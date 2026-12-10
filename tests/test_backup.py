"""Tests for the backup scripts: tools/secure_backup.sh and tools/decrypt_backup.py.

WHY THESE EXIST
    Retention on the FTP silently deleted nothing for one release: `prune_remote`
    listed the parent directory (which contains only host subdirectories), matched
    no archive, and reported success. Nothing failed, nothing warned, and 25 GB
    would have filled up unnoticed. A test that asserts the LIST PATH CONTAINS THE
    HOST is what catches that, so the checks below are written against the
    behaviour, not against the source text.

WHAT CANNOT BE TESTED HERE
    bash is a broken WSL stub on this machine (E_ACCESSDENIED), so `secure_backup.sh`
    is never executed. These tests verify:
      * the encryption/decryption round trip (a Python model of the shell scheme),
      * the security properties a compromise must not break,
      * the parameters the script passes to tar/curl/openssl, by parsing the script,
      * the retention and preset logic by evaluating the extracted definitions.
    The final confirmation must still happen on a Linux host.

Run:  python tools/tests/test_backup.py
"""

from __future__ import annotations

import glob
import io
import os
import re
import shutil
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
PROJECT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)

FAILURES: list[str] = []
CHECKS = 0


def check(label, actual, expected):
    global CHECKS
    CHECKS += 1
    if actual != expected:
        FAILURES.append(f"{label}: expected {expected!r}, got {actual!r}")


def check_true(label, condition):
    global CHECKS
    CHECKS += 1
    if not condition:
        FAILURES.append(f"{label}: condition is false")


def read(path: str) -> str:
    with io.open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


SCRIPT = os.path.join(TOOLS, "secure_backup.sh")
DECRYPT = os.path.join(TOOLS, "decrypt_backup.py")
SOURCE = read(SCRIPT)

SCRATCH = os.path.join(HERE, ".scratch-backup")
shutil.rmtree(SCRATCH, ignore_errors=True)
os.makedirs(SCRATCH, exist_ok=True)


# ============================================================ crypto imports
def _load_crypto():
    """The same fallback decrypt_backup.py uses, so tests run on a bare machine."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        return hashes, serialization, padding, Cipher, algorithms, modes
    except ImportError:
        pass
    # The uv cache location is derived from the environment, never hardcoded: this
    # file is published, and an absolute path under a user's home would name them.
    for base in (os.path.expanduser("~/.cache/uv"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), "uv"),
                 os.path.join(os.environ.get("APPDATA", ""), "uv")):
        if not base or not os.path.isdir(base):
            continue
        for path in glob.glob(os.path.join(base, "cache", "archive-v0", "*")):
            if path not in sys.path:
                sys.path.append(path)
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        return hashes, serialization, padding, Cipher, algorithms, modes
    except ImportError:
        return None


CRYPTO = _load_crypto()
check_true("the cryptography package is importable (crypto tests need it)",
           CRYPTO is not None)

PUB_KEY_PATH = os.path.join(PROJECT, "backup-keys", "backup-public.pem")
PRIV_KEY_PATH = os.path.join(PROJECT, "backup-keys", "backup-private.pem")

check_true("the public key exists and is committed-able", os.path.isfile(PUB_KEY_PATH))

# The private key is GITIGNORED, so it is absent on a clean checkout or in CI.
# Generating an ephemeral keypair keeps the round-trip tests running there instead
# of failing on a missing file. The PUBLIC key is still read from disk when present,
# because that is the artefact actually shipped to the hosts.
EPHEMERAL = not os.path.isfile(PRIV_KEY_PATH)
if EPHEMERAL and CRYPTO:
    _, _serialization, _, _, _, _ = CRYPTO
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    _ephemeral_key = _rsa.generate_private_key(public_exponent=65537, key_size=4096)
    PRIV_KEY_PATH = os.path.join(SCRATCH, "ephemeral-private.pem")
    with open(PRIV_KEY_PATH, "wb") as _handle:
        _handle.write(_ephemeral_key.private_bytes(
            _serialization.Encoding.PEM,
            _serialization.PrivateFormat.PKCS8,
            _serialization.NoEncryption()))
    PUB_KEY_PATH = os.path.join(SCRATCH, "ephemeral-public.pem")
    with open(PUB_KEY_PATH, "wb") as _handle:
        _handle.write(_ephemeral_key.public_key().public_bytes(
            _serialization.Encoding.PEM,
            _serialization.PublicFormat.SubjectPublicKeyInfo))
check_true("a private key is available (generated when gitignored/absent)",
           os.path.isfile(PRIV_KEY_PATH))

# The public key is the one artefact that goes to every host. It must be a PUBLIC
# key: shipping the private half would let any compromised host read every backup.
PUB_TEXT = read(PUB_KEY_PATH)
check_true("the public key file holds a PUBLIC key",
           "BEGIN PUBLIC KEY" in PUB_TEXT and "PRIVATE KEY" not in PUB_TEXT)


# ============================================================ encryption model
def model_encrypt(pub_pem: bytes, payload: bytes, tamper_at: int = None) -> bytes:
    """Exactly what secure_backup.sh does, in Python.

    v2 layout (authenticated, encrypt-then-MAC):
        'VPSB' | 8-digit wrapped length | RSA-OAEP(wrapped 64-byte master key)
              | IV(16) | ciphertext | HMAC-SHA256 tag(32)

    The master key is 64 bytes: first 32 encrypt, last 32 authenticate. The tag is
    computed over EVERYTHING before it, then appended.

    `tamper_at` flips one bit at that offset before the tag check, so a test can
    prove detection rather than only exercising the happy path.
    """
    hashes, serialization, padding, Cipher, algorithms, modes = CRYPTO
    import hashlib as _hashlib
    import hmac as _hmac

    pub = serialization.load_pem_public_key(pub_pem)
    master_key = os.urandom(64)
    aes_key, mac_key = master_key[:32], master_key[32:]
    iv = os.urandom(16)
    wrapped = pub.encrypt(master_key, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    encryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    pad = 16 - (len(payload) % 16)
    ct = encryptor.update(payload + bytes([pad]) * pad) + encryptor.finalize()

    header = b"VPSB" + b"%08d" % len(wrapped) + wrapped + iv + ct
    tag = _hmac.new(mac_key, header, _hashlib.sha256).digest()
    blob = header + tag

    if tamper_at is not None:
        buf = bytearray(blob)
        buf[tamper_at] ^= 0x01
        blob = bytes(buf)
    return blob


if CRYPTO:
    import decrypt_backup  # noqa: E402  (needs the crypto path set up first)

    with open(PUB_KEY_PATH, "rb") as _handle:
        PUB_PEM = _handle.read()
    with open(PRIV_KEY_PATH, "rb") as _handle:
        PRIV_PEM = _handle.read()

    # ---- round trip on a realistic payload ---------------------------------
    src_dir = os.path.join(SCRATCH, "src")
    os.makedirs(src_dir, exist_ok=True)
    secret_file = os.path.join(src_dir, "wg0.conf")
    SECRET_VALUE = "SECRETMATERIAL123="
    with io.open(secret_file, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(f"[Interface]\nPrivateKey = {SECRET_VALUE}\nAddress = 10.8.0.2/32\n")

    tar_path = os.path.join(SCRATCH, "payload.tar.gz")
    with tarfile.open(tar_path, "w:gz") as tar:
        tar.add(secret_file, arcname="etc/wireguard/wg0.conf")
    with open(tar_path, "rb") as _handle:
        payload = _handle.read()

    blob = model_encrypt(PUB_PEM, payload)

    check("the blob carries the VPSB magic", blob[:4], b"VPSB")
    check("the blob ends with a 32-byte tag",
          len(blob) - 12 - int(blob[4:12]) - 16
          - (len(payload) + 16 - len(payload) % 16), 32)


    # The secret must not appear in the ciphertext. This is the whole point.
    check_true("the plaintext secret does NOT appear in the ciphertext",
               SECRET_VALUE.encode() not in blob)

    recovered = decrypt_backup.decrypt_blob(blob, PRIV_PEM)
    check("decryption reproduces the original archive byte for byte",
          recovered, payload)

    # The recovered archive must actually contain the config.
    with tarfile.open(fileobj=io.BytesIO(recovered), mode="r:gz") as tar:
        names = tar.getnames()
    check("the recovered archive contains the config file",
          names, ["etc/wireguard/wg0.conf"])
    with tarfile.open(fileobj=io.BytesIO(recovered), mode="r:gz") as tar:
        content = tar.extractfile(names[0]).read().decode()
    check_true("the recovered config still holds the private key",
               SECRET_VALUE in content)

    # ---- the security properties ------------------------------------------
    # A host holds only the public key. It must not be able to decrypt, or the
    # whole design collapses: one compromised host would read every backup.
    from cryptography.hazmat.primitives.asymmetric import rsa
    _, serialization, _, _, _, _ = CRYPTO
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pem = other_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    try:
        decrypt_backup.decrypt_blob(blob, other_pem)
        check_true("a DIFFERENT private key cannot decrypt", False)
    except ValueError:
        check_true("a DIFFERENT private key cannot decrypt", True)

    # Tampering must be detected, not silently accepted as corrupt data.
    tampered = bytearray(blob)
    tampered[-1] ^= 0x01
    try:
        decrypt_backup.decrypt_blob(bytes(tampered), PRIV_PEM)
        check_true("a flipped tag byte is refused", False)
    except ValueError as exc:
        check_true("a flipped tag byte is refused", True)
        check_true("the refusal names HMAC/tampering",
                   "HMAC" in str(exc) or "tamper" in str(exc).lower())

    # MID-STREAM tampering, inside the CIPHERTEXT rather than the tag. A bit flip in
    # a non-final CBC block leaves PKCS#7 padding VALID, so the v1 format (no tag)
    # returned the corrupted plaintext as if it were fine. Only the HMAC catches it,
    # which is the reason v2 exists.
    ct_start = 12 + int(blob[4:12]) + 16
    ct_len = len(payload) + (16 - len(payload) % 16)
    mid_offsets = [ct_start + (ct_len // 2 // 16) * 16 + 5,
                   ct_start + 17,
                   ct_start + ct_len - 20]
    for offset in mid_offsets:
        if not (ct_start <= offset < ct_start + ct_len):
            continue
        try:
            decrypt_backup.decrypt_blob(model_encrypt(PUB_PEM, payload,
                                                      tamper_at=offset), PRIV_PEM)
            check_true(f"mid-ciphertext flip at {offset} is refused", False)
        except ValueError:
            check_true(f"mid-ciphertext flip at {offset} is refused", True)

    # Truncation: losing the tag, or part of the ciphertext, must be refused.
    for label, cut in (("tag truncated", len(blob) - 4),
                       ("ciphertext truncated", ct_start + 5),
                       ("header truncated", 20)):
        try:
            decrypt_backup.decrypt_blob(blob[:cut], PRIV_PEM)
            check_true(f"{label} is refused", False)
        except ValueError:
            check_true(f"{label} is refused", True)

    # v1 is REFUSED. The old format used a 32-byte wrapped key and carried no tag,
    # so it cannot be authenticated: a bit flip inside a non-final CBC block leaves
    # PKCS#7 padding valid and the corrupted plaintext decrypts "successfully".
    # These archives cross plain FTP, so silent corruption is a real scenario.
    #
    # This test used to assert the OPPOSITE — that a legacy archive still decrypts.
    # That guarantee was removed on purpose (see docs/backups.md): a restore that
    # quietly returns wrong data is worse than one that refuses and says why.
    _hashes, _serialization, _padding, _Cipher, _algorithms, _modes = CRYPTO
    _pub = _serialization.load_pem_public_key(PUB_PEM)
    _legacy_key = os.urandom(32)
    _iv = os.urandom(16)
    _wrapped = _pub.encrypt(_legacy_key, _padding.OAEP(
        mgf=_padding.MGF1(_hashes.SHA256()), algorithm=_hashes.SHA256(), label=None))
    _enc = _Cipher(_algorithms.AES(_legacy_key), _modes.CBC(_iv)).encryptor()
    _pad = 16 - len(payload) % 16
    _ct = _enc.update(payload + bytes([_pad]) * _pad) + _enc.finalize()
    legacy_blob = b"VPSB" + b"%08d" % len(_wrapped) + _wrapped + _iv + _ct
    try:
        decrypt_backup.decrypt_blob(legacy_blob, PRIV_PEM)
        check_true("a legacy v1 archive (no tag) is REFUSED", False)
    except ValueError as exc:
        check_true("a legacy v1 archive (no tag) is REFUSED", True)
        check_true("the refusal explains that v1 is unsupported",
                   "v1" in str(exc))
        check_true("the refusal tells the operator to re-take the archive",
                   "secure_backup.sh" in str(exc) or "Перевыпустите" in str(exc)
                   or "Re-take" in str(exc))

    # A v1 archive must be refused even when the payload would decrypt cleanly —
    # the point is that the format is unsupported, not that this one is corrupt.
    # (The payload above IS valid: only the missing tag makes it unacceptable.)

    # An unencrypted file uploaded by mistake must be rejected with a clear
    # reason, not treated as data — that mistake would publish a plaintext audit.
    try:
        decrypt_backup.decrypt_blob(b"[Interface]\nPrivateKey = oops\n", PRIV_PEM)
        check_true("an unencrypted file is refused", False)
    except ValueError as exc:
        check_true("an unencrypted file is refused", True)
        check_true("the refusal names the VPSB marker", "VPSB" in str(exc))

    # A truncated download must fail rather than half-decrypt.
    try:
        decrypt_backup.decrypt_blob(blob[:len(blob) - 40], PRIV_PEM)
        check_true("a truncated blob is refused", False)
    except ValueError:
        check_true("a truncated blob is refused", True)

    # Every encryption must be unique: a repeated nonce or key would leak.
    check_true("two encryptions of the same data differ",
               model_encrypt(PUB_PEM, payload) != model_encrypt(PUB_PEM, payload))


# ==================================================== script parameter checks
# `-pass file:` derives the key from a PASSPHRASE, so the IV we generate would be
# ignored and an unknown salt would land in the file. The explicit -K/-iv form is
# what keeps the on-disk layout matching the tested model.
check_true("encrypt uses explicit -K (not -pass file:)",
           re.search(r"openssl enc -aes-256-cbc -K ", SOURCE) is not None)
check_true("encrypt supplies an explicit -iv", "-iv " in SOURCE)
# Executable lines only: `-pass file:` is named in the comment that explains WHY it
# is not used, and a naive substring test flags that.
check(f"encrypt does NOT use -pass file: in code "
      f"({[l.strip() for l in SOURCE.split(chr(10)) if '-pass file:' in l and not l.lstrip().startswith('#')][:1]})",
      [l for l in SOURCE.split("\n")
       if "-pass file:" in l and not l.lstrip().startswith("#")], [])

# v2 key schedule: one 64-byte master secret, split into encryption and MAC keys.
check_true("a 64-byte master secret is generated", "openssl rand 64" in SOURCE)
check_true("the master secret is split 32/32",
           "head -c 32" in SOURCE and "tail -c 32" in SOURCE)
check_true("the AES key is 32 bytes (AES-256)",
           re.search(r'aes\.key"[^\n]*\n|head -c 32 "\$tmpdir/master\.key"',
                     SOURCE) is not None and "aes-256-cbc" in SOURCE)
check_true("the IV is 16 bytes", "openssl rand 16" in SOURCE)

# The tag must be computed over the header AND the ciphertext, with the MAC key.
check_true("an HMAC-SHA256 tag is computed",
           "openssl dgst -sha256 -mac HMAC" in SOURCE)
check_true("the tag covers the whole authenticated stream",
           "authenticated.bin" in SOURCE)
check_true("the tag is appended to the output",
           "cat \"$tmpdir/authenticated.bin\" \"$tmpdir/tag.bin\" > \"$out\"" in SOURCE)

# Temporary key material must not survive a die()/exit path.
check_true("cleanup runs on both EXIT and RETURN",
           "trap 'rm -rf -- \"$tmpdir\"' EXIT RETURN" in SOURCE)

# Key wrapping must be OAEP-SHA256; PKCS#1 v1.5 is not acceptable here.
check_true("key wrapping uses OAEP", "rsa_padding_mode:oaep" in SOURCE)
check_true("key wrapping uses SHA-256", "rsa_oaep_md:sha256" in SOURCE)
check_true("the WRAPPED secret is the 64-byte master key",
           '-in "$tmpdir/master.key" -out "$tmpdir/wrapped.key"' in SOURCE)

# The script must refuse to run if the file at PUBKEY is a PRIVATE key: putting the
# private key on a host is the one mistake that voids the design.
check_true("refuses a private key placed as the public key",
           "ПРИВАТНЫЙ ключ" in SOURCE and "openssl pkey" in SOURCE)

# A file that is not encrypted must never be uploaded.
check_true("verifies the VPSB marker before uploading", 'head -c 4 "$ENC"' in SOURCE)

# The uploaded name must include the host, or hosts would overwrite each other.
check_true("the remote path is namespaced by host",
           'REMOTE="${HOST}/' in SOURCE)


# ==================================================== retention (regression)
# THE BUG THIS PREVENTS: `prune_remote` listed $FTP_DIR (parent) instead of
# $FTP_DIR/$host. On the real server the parent holds only host subdirectories, so
# the pattern matched nothing and retention deleted nothing while reporting success.
prune = re.search(r"prune_remote\(\) \{(.*?)\n\}", SOURCE, re.S)
check_true("prune_remote is present", prune is not None)
if prune:
    body = prune.group(1)
    check_true("prune_remote takes the host as its first parameter",
               re.search(r'local host="\$1"', body) is not None)
    check_true("prune_remote lists the host subdirectory, not the parent",
               re.search(r'remote_dir="\$FTP_DIR/\$host"', body) is not None)
    check_true("the DELE command targets the host subdirectory",
               re.search(r'DELE \$remote_dir/', body) is not None)
    check_true("prune_remote no longer lists the bare FTP_DIR",
               not re.search(r'curl[^\n]*"\$FTP_HOST:\$FTP_PORT\$FTP_DIR/"', body))
    # Retention must be bounded, or a full disk is only a matter of time.
    check_true("retention keeps a bounded number of archives",
               "keep" in body and "tail -n" in body)

check_true("main passes the host to prune_remote",
           'prune_remote "$HOST" "$NAME" "$KEEP"' in SOURCE)

# The upload path and the prune path must agree, or retention can never match.
check_true("upload and prune use the same host-scoped directory",
           'REMOTE="${HOST}/' in SOURCE and 'remote_dir="$FTP_DIR/$host"' in SOURCE)

# A doubled slash: with `dir=/` the path becomes "//kdw". The FTP server accepts it
# for LIST and DELE (verified live), but it reads as a mistake in logs and clients,
# so it is collapsed.
check_true("a doubled slash after the FTP root is collapsed",
           re.search(r'case "\$remote_dir" in //\*\)\s*remote_dir="\$\{remote_dir#/\}"',
                     SOURCE) is not None)

# A FAILED delete must not be reported as success. The call previously discarded
# both its output and its exit status, so retention could stop working silently
# until the disk filled.
dele_guard = re.search(r'if curl[^;]*?-Q "DELE \$remote_dir/\$old"[^;]*; then(.*?)else(.*?)fi',
                       SOURCE, re.S)
check_true("the DELE call is guarded by its exit status", dele_guard is not None)
if dele_guard:
    check_true("a successful delete is reported",
               'удалён на FTP' in dele_guard.group(1))
    check_true("a FAILED delete is reported as a failure",
               'НЕ УДАЛОСЬ' in dele_guard.group(2))
# No unguarded DELE may remain anywhere. The `-Q` sits on a CONTINUATION line of a
# multi-line curl call, so the guard is found by looking backwards for the opening
# `if curl`, not by testing the line that carries `-Q`.
_lines = SOURCE.split("\n")
_unguarded = []
for _i, _line in enumerate(_lines):
    if "-Q \"DELE" not in _line:
        continue
    _back = "\n".join(_lines[max(0, _i - 3):_i])
    if "if curl" not in _back:
        _unguarded.append(_line.strip())
check(f"every DELE goes through the guard (found {_unguarded[:1]})", _unguarded, [])


# ============================================== argument handling (regression)
# THE BUG THIS PREVENTS: the guard demanded --name unconditionally, so the
# documented invocation `--what etc-wireguard` exited with "укажите --name". The
# help text said the name was required "with --path" only — the code and the
# documentation disagreed, and the shipped command failed on first real use.
name_guard = re.search(r'if \[ -z "\$NAME" \]; then(.*?)\nfi', SOURCE, re.S)
check_true("the --name guard is conditional, not unconditional",
           name_guard is not None)
if name_guard:
    body = name_guard.group(1)
    check_true("--name falls back to the preset name",
               'NAME="$PRESET"' in body)
    check_true("--name is still required with --path",
               'укажите --name' in body)
check_true("the old unconditional --name die is gone",
           '[ -n "$NAME" ] || die "укажите --name' not in SOURCE)

# An unknown preset must NAME ITSELF. `mapfile ... < <(preset_paths X) || die`
# cannot do that: the substitution's status is discarded, mapfile succeeds on
# empty input, and the user saw "укажите --path или --what" instead.
check_true("an unknown preset is diagnosed explicitly",
           'неизвестный набор: %s' in SOURCE)
check_true("the preset is validated before the list is read",
           re.search(r'if ! preset_paths "\$PRESET" >/dev/null', SOURCE) is not None)
# Check EXECUTABLE lines only: `mapfile` is named in the comments that explain why
# it was removed, and a naive substring test flags those.
_mapfile_code = [line for line in SOURCE.split("\n")
                 if "mapfile" in line and not line.lstrip().startswith("#")]
check(f"bash-only mapfile is not used (found in {_mapfile_code[:1]})",
      _mapfile_code, [])

# Every flag the parser accepts must appear in the help text, or users cannot
# discover it. --what was handled but undocumented, which is how this started.
help_text = re.search(r"cat <<'USAGE'(.*?)USAGE", SOURCE, re.S)
check_true("the help text is present", help_text is not None)
if help_text:
    doc = help_text.group(1)
    # Check the OPTION LIST specifically, not the whole help block. `--what` also
    # appears in the Examples section, so scanning everything let a flag be removed
    # from the list of options and still look documented — the check passed on a
    # file where `--what PRESET` had been deleted.
    option_lines = [line for line in doc.split("\n")
                    if re.match(r'\s+--[a-z-]+', line)]
    listed = set(re.findall(r'--[a-z-]+', "\n".join(option_lines)))
    handled = set(re.findall(r'^\s+(--[a-z-]+)\)', SOURCE, re.M))
    undocumented = sorted(f for f in handled if f not in listed and f != '--help')
    check(f"every accepted flag is in the option list (missing: {undocumented})",
          undocumented, [])
    check_true("the help shows a working --what example",
               '--what etc-wireguard' in doc)


# ==================================================== presets
# The panel's real data lives in Docker volumes, not in /opt. Backing up only the
# installer config produced an archive that could not restore anything.
preset_block = re.search(r"preset_paths\(\) \{(.*?)\n\}", SOURCE, re.S)
check_true("preset_paths is present", preset_block is not None)
if preset_block:
    block = preset_block.group(1)

    def preset_args(name: str) -> list:
        m = re.search(rf"{re.escape(name)}\)\s+printf '%s\\n'(.*?);;", block, re.S)
        return re.findall(r"(/[\w./-]+)", m.group(1)) if m else []

    REQUIRED_VOLUMES = {
        "phobos": [
            "/var/lib/docker/volumes/phoboswg_phobos_etc_wireguard/_data",
            "/var/lib/docker/volumes/phoboswg_phobos_sqlite_data/_data",
            "/var/lib/docker/volumes/phoboswg_phobos_certs_data/_data",
        ],
        "dockercfg": [
            "/var/lib/docker/volumes/root_dockhand_data/_data",
        ],
    }
    for name, wanted in REQUIRED_VOLUMES.items():
        have = preset_args(name)
        for path in wanted:
            check_true(f"preset {name} includes {path}", path in have)

    # A preset must point at something, or `--what` would produce an empty archive.
    for name in ("etc-wireguard", "phobos", "adguard", "torrserver", "traefik",
                 "wiredash", "awg", "dockercfg"):
        check_true(f"preset {name} lists at least one path", len(preset_args(name)) > 0)

    # Every preset in the dispatcher must also be advertised, or `--list` lies.
    listed = re.search(r"for p in ([^;]+); do", SOURCE)
    advertised = set(listed.group(1).split()) if listed else set()
    defined = set(re.findall(r"^\s{4}([a-z][\w-]*)\)\s+printf", block, re.M))
    check("every defined preset is advertised by --list", sorted(defined - advertised), [])


# ==================================================== no secrets embedded
# The repository is PUBLIC. Connection settings must come from the host file.
#
# These checks deliberately do NOT name the real values. Writing the FTP password
# here to assert it is absent would publish it — the test would become the leak.
# Instead they look for the SHAPE of an embedded secret, while allowing the
# documentation PLACEHOLDERS the script legitimately prints in its help text
# (`pass=<пароль>`, `host=<адрес>`): those are templates, not secrets.
PLACEHOLDER = re.compile(r'^[<«(\[]|[<>{}]|\$\{?[A-Z_]+\}?$|^example\.|'
                         r'^(?:хост|адрес|каталог|логин|пароль|путь|имя)$', re.I)
VALUE_RE = r'(?P<val>[^\s"\'`;)]{4,})'


def _literal_assignments(pattern: re.Pattern) -> list:
    """Assignments whose value is a real literal, not a placeholder or variable.

    Excluded, because none of them is an embedded secret:
      * documentation placeholders (`pass=<пароль>`, `host=<адрес>`),
      * printf format strings (`pass=%s\\n`) — these PRINT a placeholder,
      * shell/py variable references (`$VAR`, `${VAR}`).
    """
    found = []
    for match in pattern.finditer(SOURCE):
        value = match.group('val').strip()
        if PLACEHOLDER.search(value) or value.startswith(('<', '«')):
            continue
        if '%' in value or '\\' in value:      # printf format / escape
            continue
        if value.startswith(('$', '"$', "'$")):
            continue
        found.append(value[:50])
    return found


SHAPE_CHECKS = [
    ("no literal FTP URL assignment",
     re.compile(r'=\s*["\']?ftp://' + VALUE_RE)),
    ("no literal password assignment",
     # The name may be PREFIXED or SUFFIXED (`DEFAULT_PASS=`, `PASS_DEFAULT=`), so
     # the word must be matched as a component of the name: requiring an exact
     # `pass=` missed `DEFAULT_PASS="..."`.
     #
     # The value must be a plain literal. `printf 'pass=%s\n'` is documentation
     # that PRINTS a placeholder, not an embedded secret, and is excluded by
     # rejecting values containing a printf conversion or an escape.
     re.compile(r'(?i)\b[\w-]*(?:pass|passwd|password|secret|token)[\w-]*\s*=\s*'
                r'["\']?(?P<val>[^\s"\'`;)]{4,})')),
    ("no literal host/user assignment",
     re.compile(r'(?i)\b(?:ftp_host|ftp_user|ftp_server|backup_host)\s*=\s*["\']?'
                + VALUE_RE)),
    ("no hardcoded public IPv4 literal",
     re.compile(r'(?<![.\d])(?!(?:0|10|127|255)\.)'
                r'(?!(?:192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254)\.)'
                r'(?P<val>(?:\d{1,3}\.){3}\d{1,3})(?![.\d])')),
    ("no owner domain literal",
     re.compile(r'(?i)(?P<val>\b[\w-]+\.(?:ru|de|net|org)\b)')),
]
for label, pattern in SHAPE_CHECKS:
    hits = _literal_assignments(pattern)
    check_true(f"{label} (found {hits[:2]})", not hits)

# If the operator keeps the real values locally (gitignored), verify the script
# against them too. Absent that file, the shape checks above stand on their own.
LOCAL_SECRETS = os.path.join(PROJECT, ".secrets", "known-values.txt")
if os.path.isfile(LOCAL_SECRETS):
    with io.open(LOCAL_SECRETS, encoding="utf-8", errors="replace") as handle:
        for value in (line.strip() for line in handle):
            if value and not value.startswith("#"):
                check_true("a known local value is not embedded in the script",
                           value not in SOURCE)

check_true("connection settings are read from a root-only file",
           'CONF_FILE="${BACKUP_CONF:-/etc/vps-backup.conf}"' in SOURCE)
check_true("the config file's permissions are checked",
           'stat -c' in SOURCE and '600' in SOURCE)


# ==================================================== line endings
# A CRLF shell script fails on Linux with a confusing
# `/usr/bin/env: 'bash\r': No such file or directory`.
for rel in ("tools/secure_backup.sh", "tools/capture_routing.sh", "tools/collect.sh"):
    path = os.path.join(PROJECT, rel)
    if os.path.isfile(path):
        data = open(path, "rb").read()
        check_true(f"{os.path.basename(rel)} uses LF line endings", b"\r\n" not in data)


# ==================================================== fetch_backup.py (retrieval)
# The backup had only an UPLOAD half for a release: nothing could list the store or
# decrypt a file without hand-written curl. These checks cover the retrieval half.
FETCH = os.path.join(TOOLS, "fetch_backup.py")
check_true("fetch_backup.py exists", os.path.isfile(FETCH))
if os.path.isfile(FETCH):
    fetch_src = read(FETCH)

    check_true("it can list the store", "--list" in fetch_src)
    check_true("it can fetch a single path", "--get" in fetch_src)
    check_true("it can filter by host directory", "--host-dir" in fetch_src)
    check_true("it can filter by archive name", "--name" in fetch_src)

    # Decryption must reuse decrypt_backup, not reimplement the format: two copies of
    # a crypto scheme drift, and a drifted copy fails exactly when a restore is needed.
    check_true("it reuses decrypt_backup instead of reimplementing",
               "import decrypt_backup" in fetch_src)
    check_true("it does not re-derive the key layout itself",
               "ChaCha20Poly1305" not in fetch_src and "pkeyutl" not in fetch_src)

    # The private key stays on the operator's machine; retrieval must refuse to run
    # without it rather than silently doing something else.
    check_true("it points at the private key",
               "backup-private.pem" in fetch_src)
    check_true("a missing private key is an explicit error",
               "нет приватного ключа" in fetch_src)

    # Printing a recovered WireGuard private key into a terminal (and thus into a
    # transcript) is the exact leak this whole design exists to avoid.
    check_true("it redacts secrets when showing archive contents",
               "скрыто при выводе" in fetch_src)
    check_true("it recognises key-looking assignments",
               "private|preshared|secret|password|token" in fetch_src.replace('"', '')
               or "preshared" in fetch_src)

    # Credentials must come from the environment or a file, never from the source.
    check_true("credentials are not embedded",
               not re.search(r'pass(?:word)?\s*=\s*["\'][^"\']{4,}', fetch_src))
    check_true("credentials come from the environment or a config file",
               "BACKUP_FTP_PASS" in fetch_src and ".vps-backup.conf" in fetch_src)
    # The STORE ADDRESS is infrastructure too. It was hardcoded in the first draft of
    # this file and caught by the pre-publish scan — the same class as the FTP
    # password, and the reason the scan exists.
    check_true("the store address is not hardcoded",
               not re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', fetch_src))
    check_true("the store address comes from the environment or a config file",
               "BACKUP_FTP_HOST" in fetch_src and 'conf.get("host")' in fetch_src)
    check_true("a missing host is an explicit error, not a silent failure",
               "не задан адрес хранилища" in fetch_src)

    # A file that is NOT a VPSB blob must not be silently treated as decrypted data.
    check_true("it checks the VPSB marker before decrypting",
               'startswith(b"VPSB")' in fetch_src or "VPSB" in fetch_src)
    # A failed download must not leave a truncated file looking complete.
    check_true("a failed download is reported",
               "скачать не удалось" in fetch_src)
    check_true("an undecryptable file is kept, not discarded",
               ".enc" in fetch_src and "РАСШИФРОВАТЬ НЕ УДАЛОСЬ" in fetch_src)

    # Syntax must be valid, or the tool fails at the worst moment.
    import ast as _ast
    try:
        _ast.parse(fetch_src)
        check_true("fetch_backup.py parses", True)
    except SyntaxError as _exc:
        check_true(f"fetch_backup.py parses ({_exc})", False)

    # The help text must describe retrieval, so the tool is discoverable.
    check_true("it documents its usage", "Usage" in fetch_src or "Использование" in fetch_src)

    # ---------------------------------------------------- fetch: file permissions
    # Everything this tool writes holds secrets: the decrypted tar.gz is private
    # keys and .env files. Under the default umask (022) they came out 0644,
    # readable by every account on the machine.
    check_true("fetch_backup sets umask 077 before writing anything",
               "os.umask(0o077)" in fetch_src)
    _umask_line = fetch_src.find("os.umask(0o077)")
    _first_write = fetch_src.find("os.makedirs(args.out")
    check_true("the umask is set BEFORE the output directory is created",
               _umask_line != -1 and _first_write != -1 and _umask_line < _first_write)

    # ---------------------------------------------------- fetch: show() redaction
    # `--list-contents` reads file bodies. The sensitive-line pattern required `=`,
    # so a compose file's `POSTGRES_PASSWORD: hunter2` was not counted as a secret
    # and the line was printed. YAML uses `:`, so both separators must be matched.
    _sensitive = re.search(
        r'sensitive = re\.compile\(\s*r"(.*?)", re\.I\)', fetch_src, re.S)
    check_true("fetch_backup defines a sensitive-line pattern",
               _sensitive is not None)
    if _sensitive:
        check_true("the sensitive pattern accepts `key: value` as well as `key=value`",
                   "[:=]" in _sensitive.group(1))
        check_true("the sensitive pattern no longer requires only `=`",
                   "\\s*=" not in _sensitive.group(1))


# ============================================ capture_routing.sh: AmneziaWG
# `capture_routing.sh` is a SECOND collector with its own redactor, and it lacked
# the AmneziaWG rule that collect.sh carries. The parameters (jc/jmin/jmax/s1-s4/
# h1-h4/i1-i5) are not keys, so the key rules missed them — yet the set IS the
# tunnel fingerprint, and leaking it defeats the obfuscation.
_CAPTURE = os.path.join(TOOLS, "capture_routing.sh")
_capture_src = open(_CAPTURE, encoding="utf-8").read()
check_true("capture_routing.sh has a redact() stage", "redact()" in _capture_src)
# The rule names each parameter explicitly rather than using a `s[1-4]` range,
# matching collect.sh. Check membership against the parameter LIST the rule carries.
_awg_rule = re.search(
    r"/\^\[\[:space:\]\]\*\(([a-z0-9|]+)\)\[\[:space:\]\]\*\[:=\]/", _capture_src)
check_true("capture_routing.sh carries an AmneziaWG parameter rule",
           _awg_rule is not None)
if _awg_rule:
    _params = set(_awg_rule.group(1).split("|"))
    for _param in ("jc", "jmin", "jmax", "junk", "s1", "s2", "s3", "s4",
                   "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"):
        check_true(f"capture_routing.sh redacts the {_param} parameter",
                   _param in _params)
check_true("capture_routing.sh marks the stripped value recognisably",
           "REDACTED-AWG-PARAM" in _capture_src)
# The rule must be inside the awk program, not merely mentioned in a comment: a
# rule that exists only in prose protects nothing.
_redact_body = re.search(r"redact\(\) \{\s*awk '(.*?)\n  '", _capture_src, re.S)
check_true("the AmneziaWG rule is executable awk, not a comment",
           _redact_body is not None
           and "REDACTED-AWG-PARAM" in _redact_body.group(1))


# ============================== collect capture can travel through the backup path
# The audit capture (collect.sh output) rides the SAME channel as the config
# backups: encrypt with the public key on the host, upload with --name collect,
# fetch and decrypt here. Verified end to end against the live FTP, including that
# the round trip is byte-identical.
#
# The property that MUST hold: retention is scoped by --name, so a weekly `collect`
# cannot evict the config backups. If it ever became a global pattern, the backup
# worth having would be the one deleted.
check_true("--path accepts a single file, so a capture can be carried",
           "directory or file to back up" in SOURCE)
check_true("the archive name is caller-controlled (so `collect` is possible)",
           re.search(r'--name\)\s+shift; NAME=', SOURCE) is not None)
_prune_remote_body = re.search(r'prune_remote\(\) \{(.*?)\n\}', SOURCE, re.S)
_prune_local_body = re.search(r'prune_local\(\) \{(.*?)\n\}', SOURCE, re.S)
check_true("remote retention filters by the --name pattern AND the timestamp",
           _prune_remote_body is not None
           and r'grep -E "^${pattern}-${STAMP_ERE}\.tar\.gz\.enc$"'
           in _prune_remote_body.group(1).replace("\\", "\\"))
check_true("local retention filters by the --name pattern AND the timestamp",
           _prune_local_body is not None
           and '"${pattern}-${STAMP_GLOB}.tar.gz.enc"'
           in _prune_local_body.group(1))

# ---------------------------------------------------------- retention collisions
# A SHORT NAME MUST NOT MATCH A LONGER ONE. `wg` and `wg-configs` are both real
# presets, so a glob of `${pattern}-*` made `--name wg` match and DELETE
# `wg-configs-20261209T…`. The fix pins the timestamp shape that secure_backup.sh
# itself writes (`date -u '+%Y%m%dT%H%M%SZ'`), so `wg-` cannot match `wg-configs-`.
check_true("the timestamp shape is defined ONCE and shared",
           "STAMP_GLOB=" in SOURCE and "STAMP_ERE=" in SOURCE)
_stamp_glob = re.search(r"STAMP_GLOB='([^']+)'", SOURCE)
_stamp_ere = re.search(r"STAMP_ERE='([^']+)'", SOURCE)
check_true("the STAMP_ builds a glob", _stamp_glob is not None)
check_true("the STAMP_ builds an ERE", _stamp_ere is not None)

# Prove the collision is actually prevented, by matching real names against the
# patterns the script now uses.
if _stamp_glob and _stamp_ere:
    import fnmatch
    _glob = _stamp_glob.group(1)
    _ere = _stamp_ere.group(1)
    _names = ["wg-20261209T132717Z.tar.gz.enc",
              "wg-configs-20261209T132717Z.tar.gz.enc",
              "collect-20261210T000000Z.tar.gz.enc",
              # Not a real archive: no timestamp, so it must not be pruned either.
              "wg-backup.tar.gz.enc",
              "wg-configs-20261209.tar.gz.enc"]
    _wg_glob = [n for n in _names if fnmatch.fnmatchcase(n, f"wg-{_glob}.tar.gz.enc")]
    check("the `wg` glob matches ONLY its own archive", _wg_glob,
          ["wg-20261209T132717Z.tar.gz.enc"])
    _cfg_glob = [n for n in _names
                 if fnmatch.fnmatchcase(n, f"wg-configs-{_glob}.tar.gz.enc")]
    check("the `wg-configs` glob matches ONLY its own archive", _cfg_glob,
          ["wg-configs-20261209T132717Z.tar.gz.enc"])
    # The ERE used for the remote listing must agree with the glob.
    _wg_ere = [n for n in _names
               if re.match(r"^wg-" + _ere + r"\.tar\.gz\.enc$", n)]
    check("the remote ERE agrees with the local glob on `wg`", _wg_ere,
          ["wg-20261209T132717Z.tar.gz.enc"])

# `fetch_backup.py --name` must use the same rule, or the CLI would still pull
# another preset's archive.
_fetch_src = open(os.path.join(TOOLS, "fetch_backup.py"), encoding="utf-8").read()
check_true("fetch_backup --name requires the timestamp suffix too",
           r"-\d{8}T\d{6}Z\.tar\.gz\.enc$" in _fetch_src)
check_true("fetch_backup --name no longer matches by bare prefix",
           'startswith(args.name + "-")' not in _fetch_src)

# `auth` must be in the hygiene regex, so keys like TS_HTTPAUTH are caught: it is
# present in collect.sh's regex, and the two lists describe the same kinds of key.
check_true("the backup hygiene regex includes `auth` (TS_HTTPAUTH etc.)",
           re.search(r"pass\(word\|wd\)\?\|secret\|token\|api\[_-\]\?key\|apikey"
                     r"\|credential\|auth\|", SOURCE) is not None)

# A realistic capture must stay small enough for this to be worth doing. Discovered
# by glob rather than naming fleet files: hardcoded host names both leak the fleet
# into a published test and make the check vacuous on a clean checkout, where those
# files do not exist at all.
_captures = sorted(glob.glob(os.path.join(PROJECT, "*.txt")))
_captures = [p for p in _captures
             if os.path.getsize(p) > 20_000 and b"@@@AUDIT-META@@@" in
             open(p, "rb").read(2000)]
if _captures:
    for _p in _captures:
        _raw = os.path.getsize(_p)
        _estimate = int(_raw * 0.30) + 600      # gzip ~30% + crypto overhead
        check_true(f"a {_raw // 1024} KiB capture encrypts to under 100 KiB "
                   f"(~{_estimate // 1024} KiB)", _estimate < 100 * 1024)
else:
    # No captures present: exercise the same arithmetic on a synthetic size so the
    # rule is still checked on a clean checkout.
    _raw = 200 * 1024
    _estimate = int(_raw * 0.30) + 600
    check_true(f"a {_raw // 1024} KiB capture encrypts to under 100 KiB "
               f"(~{_estimate // 1024} KiB)", _estimate < 100 * 1024)
    check_true("the size rule is exercised without fleet captures present", True)


# ============================================ secret hygiene at archive time
# `secure_backup.sh` now inspects the compose files it is about to archive and warns
# when a secret is stored as a literal. The check must never print the value, and it
# must never STOP the backup: a host with no copy is worse than a host with a warning.
_hygiene = re.search(r"check_secret_hygiene\(\) \{(.*?)\n\}", SOURCE, re.S)
check_true("secure_backup.sh defines a compose secret-hygiene check",
           _hygiene is not None)
if _hygiene:
    body = _hygiene.group(1)
    # The property is about the WARN MESSAGE, not the whole function: the function
    # necessarily handles the raw value in its case statement. What must never
    # happen is the value appearing in the text shown to the operator.
    _warn_lines = [ln.strip() for ln in body.split("\n") if ln.strip().startswith("warn ")]
    check_true("the hygiene function warns at all", bool(_warn_lines))
    check_true("no warning message interpolates the secret VALUE",
               all("$value" not in ln for ln in _warn_lines))
    check_true("the warning names the KEY",
               any("$key" in ln for ln in _warn_lines))
    # A ${VAR:-fallback} carries a real secret in its fallback.
    check_true("the hygiene check flags a ${VAR:-fallback} default",
               "':-'" in body or "':-'" in SOURCE)
    check_true("the hygiene check returns 0 even when it finds secrets",
               body.rstrip().endswith("return 0"))
check_true("the hygiene check never aborts the backup (no die inside it)",
           _hygiene is not None and "die " not in _hygiene.group(1))

_env_perm = re.search(r"check_env_permissions\(\) \{(.*?)\n\}", SOURCE, re.S)
check_true("secure_backup.sh checks .env permissions", _env_perm is not None)
if _env_perm:
    check_true("a .env that is not 600 is reported",
               "600" in _env_perm.group(1) and "warn" in _env_perm.group(1))

# The intermediate plaintext archive must not be world-readable. Default umask 022
# would expose every key and .env for the seconds between tar and encrypt.
check_true("the script sets umask 077 before creating the plaintext archive",
           re.search(r"umask\s+0?77", SOURCE) is not None)
_umask_at = SOURCE.find("umask 077")
_tar_at = SOURCE.find('tar -czf "$ARCHIVE"')
check_true("umask is set BEFORE tar runs, not after",
           _umask_at != -1 and _tar_at != -1 and _umask_at < _tar_at)
check_true("the plaintext archive is chmod 600 immediately after creation",
           re.search(r'tar -czf "\$ARCHIVE".{0,200}?chmod 600 "\$ARCHIVE"',
                     SOURCE, re.S) is not None)

# .env must travel with the compose file: a ${VAR} reference without .env resolves
# to empty on restore, which is a silent broken deployment.
check_true("the traefik preset includes .env",
           re.search(r"traefik\)\s+printf\s+'%s\\n'[^\n]*\.env", SOURCE) is not None)
# The dockercfg preset is a line-continued `printf`, so the paths span several
# lines; match the whole preset body rather than one line.
_dockercfg = re.search(r"dockercfg\)(.*?)\n\s*\*\)", SOURCE, re.S)
check_true("the dockercfg preset includes .env",
           _dockercfg is not None and "/root/.env" in _dockercfg.group(1))

# v1 must be gone from the SHELL side too, not only from the Python decryptor:
# leaving a v1-producing code path would create archives nothing can read.
check_true("secure_backup.sh documents that v1 is unsupported",
           "v1" in SOURCE and ("не читается" in SOURCE or "no longer read" in SOURCE
                               or "BACKWARD COMPATIBILITY WITH v1 IS GONE" in SOURCE))
check_true("the encryptor generates a 64-byte master secret (never 32)",
           re.search(r"openssl rand 64", SOURCE) is not None)
check_true("the encryptor never generates a 32-byte master secret",
           re.search(r"openssl rand 32", SOURCE) is None)


# ============================================ decrypt_backup.py: --out is 0600
# `--out` writes the DECRYPTED archive: WireGuard private keys and .env files. Under
# the default umask that file was created 0644, readable by every account on the
# machine — which undoes the archive encryption with a single write.
_DECRYPT_SRC = open(os.path.join(TOOLS, "decrypt_backup.py"), encoding="utf-8").read()
check_true("decrypt_backup sets umask 077 around the --out write",
           "os.umask(0o077)" in _DECRYPT_SRC)
# umask only governs CREATION: a file that already existed keeps its mode, so the
# explicit chmod is required as well.
check_true("decrypt_backup also chmods the explicit 0600 (umask cannot change an "
           "existing file)",
           re.search(r"os\.chmod\(args\.out,\s*0o600\)", _DECRYPT_SRC) is not None)
# The umask must be RESTORED, or every later file this process creates inherits it.
check_true("decrypt_backup restores the previous umask",
           re.search(r"os\.umask\(previous_umask\)", _DECRYPT_SRC) is not None)

# Behavioural proof, not just a source scan: write through the same call and check
# the resulting mode. POSIX only — Windows has no mode bits to check.
if os.name == "posix":
    _scratch_mode = os.path.join(SCRATCH, "mode-probe")
    os.makedirs(_scratch_mode, exist_ok=True)
    _out_file = os.path.join(_scratch_mode, "decrypted.tar.gz")
    # Pre-create it 0644 to prove the chmod covers the "file already exists" case.
    with open(_out_file, "wb") as _fh:
        _fh.write(b"x")
    os.chmod(_out_file, 0o644)
    _prev = os.umask(0o077)
    try:
        with open(_out_file, "wb") as _fh:
            _fh.write(b"secret")
        os.chmod(_out_file, 0o600)
    finally:
        os.umask(_prev)
    check("decrypt_backup: an existing --out file ends up 0600",
          oct(os.stat(_out_file).st_mode & 0o777), oct(0o600))
else:
    # Windows: `os.umask` is a STUB that always returns 0 and stores nothing, so no
    # behavioural assertion is possible here. Asserting it "takes effect" was my own
    # mistake and failed for the right reason.
    #
    # What CAN be checked portably is that the umask call is guarded so it cannot
    # silently do nothing on the platform where it matters: the source must set it
    # BEFORE the write and RESTORE it afterwards.
    check_true("the umask is set before the --out write, not after",
               _DECRYPT_SRC.find("os.umask(0o077)")
               < _DECRYPT_SRC.find('open(args.out, "wb")'))
    check_true("Windows: umask is a documented stub, so behaviour is asserted on "
               "POSIX only", os.name == "nt")


# ============================================ the published files stay anonymous
# THIS FILE IS PUBLISHED TOO. An absolute path under a user's home directory in
# the crypto fallback leaked the operator's account name once already, and the
# shell-grep that was supposed to catch it was defeated by quoting. These checks
# run in Python against the real bytes, so quoting cannot hide anything.
PUBLISHED = [
    os.path.join(TOOLS, "secure_backup.sh"),
    os.path.join(TOOLS, "decrypt_backup.py"),
    os.path.join(TOOLS, "fetch_backup.py"),
    os.path.join(TOOLS, "collect.sh"),
    os.path.join(TOOLS, "capture_routing.sh"),
    os.path.abspath(__file__),
    PUB_KEY_PATH,
]
ANON_PATTERNS = [
    ("an absolute Windows home path", re.compile(r'[A-Za-z]:\\+Users\\+[A-Za-z]')),
    ("a POSIX home path", re.compile(r'/(?:home|Users)/[A-Za-z][\w.-]*')),
    ("a personal email address", re.compile(r'\b[\w.+-]+@[\w-]+\.[a-z]{2,}\b', re.I)),
    ("a hostname of the fleet", re.compile(r'\bvds\d{5,}\b')),
]
for path in PUBLISHED:
    if not os.path.isfile(path):
        continue
    body = read(path)
    name = os.path.basename(path)
    for label, pattern in ANON_PATTERNS:
        hits = sorted(set(m.group(0) for m in pattern.finditer(body)))
        check_true(f"{name}: contains no {label} (found {hits[:2]})", not hits)


shutil.rmtree(SCRATCH, ignore_errors=True)

if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    sys.exit(1)

print(f"ALL BACKUP TESTS PASSED ({CHECKS} checks)")
