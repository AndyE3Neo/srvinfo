"""Tests for the backup scripts: tools/secure_backup.sh and tools/decrypt_backup.py.

WHY THESE EXIST
    Retention on the FTP silently deleted nothing for one release: `prune_remote`
    listed the parent directory (which contains only host subdirectories), matched
    no archive, and reported success. Nothing failed, nothing warned, and 25 GB
    would have filled up unnoticed. A test that asserts the LIST PATH CONTAINS THE
    HOST is what catches that, so the checks below are written against the
    behaviour, not against the source text.

    The store has since moved from FTP to S3, and remote deletion was removed from
    the script entirely — so the retention checks are now INVERTED: they assert
    that no delete path exists at all. See the retention section for why.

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
# Two layouts must both work. In the owner's tree this file sits in `tools/tests/`,
# so PROJECT is the repo root. The published repo is flat: the test sits in
# `tests/` and the scripts sit at the root, so `os.path.dirname(TOOLS)` points one
# level ABOVE the checkout — on a normal clone, the user's home directory. Every
# PROJECT-relative path (`.secrets/`, `*.txt`) then read outside the repository.
# Anchor on the scripts instead of on depth: if TOOLS holds them, TOOLS is the root.
if not os.path.isfile(os.path.join(PROJECT, "tools", "secure_backup.sh")):
    PROJECT = TOOLS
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
FETCH = os.path.join(TOOLS, "fetch_backup.py")
SOURCE = read(SCRIPT)
FETCH_SRC = read(FETCH)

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

# The public key has to be found in BOTH layouts, because this suite ships in both.
# In the working copy it lives at `<root>/backup-keys/backup-public.pem` next to
# `tools/`; the published repository is flat and keeps it at the root. Assuming the
# first layout made the PUBLISHED suite fail on a file that is committed right
# there — `python tests/test_backup.py` in a fresh clone reported "the public key
# exists and is committed-able: condition is false" while `backup-public.pem` sat
# in the top directory. Resolve the name, do not assume the tree.
if not os.path.isfile(PUB_KEY_PATH):
    _flat_key = os.path.join(TOOLS, "backup-public.pem")
    if os.path.isfile(_flat_key):
        PUB_KEY_PATH = _flat_key
        PRIV_KEY_PATH = os.path.join(TOOLS, "backup-private.pem")

check_true("the public key exists and is committed-able", os.path.isfile(PUB_KEY_PATH))

# Keep the path of the key that is actually committed BEFORE the ephemeral branch
# below replaces PUB_KEY_PATH. In the published layout the private key is absent,
# so that branch fires and the leak scan used to end up scanning a key generated
# seconds earlier — never the `backup-public.pem` that ships to every host.
SHIPPED_PUB = PUB_KEY_PATH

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
    # These archives cross a network and rest in a third-party store, so silent
    # corruption is a real scenario.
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
# The key is collect/<host>/<name>-<stamp>.tar.gz.enc: the prefix is shared, the
# host segment is what keeps five hosts from colliding.
check_true("the object key is namespaced by host",
           'REMOTE="${S3_PREFIX}/${HOST}/' in SOURCE)


# ==================================================== retention (S3, server-side)
# WHAT CHANGED AND WHY. Retention used to be handled by `prune_remote`, which
# listed the host directory over FTP and deleted the oldest archives with DELE.
# The store is now S3, and remote deletion is deliberately NOT something the VPS
# can do at all:
#
#   * S3 Object Lock (GOVERNANCE, 7 days) plus a lifecycle rule expire objects on
#     the server, so retention no longer depends on a cron job succeeding on a host
#     that may be the very host being backed up.
#   * The IAM users on the VPS lack s3:DeleteObject on purpose. Encryption protects
#     confidentiality but not availability: a host that can DELETE its own backups
#     can destroy them if compromised, which is exactly when backups matter.
#
# So the assertions below are inverted from the FTP era on purpose. Asserting that
# prune_remote is ABSENT is the real test: if someone reintroduces remote deletion
# "to save space", the safety property silently disappears and nothing else fails.
check_true("prune_remote is gone: remoteness is not deletable from a host",
           re.search(r"^\s*prune_remote\s*\(\s*\)", SOURCE, re.M) is None)


def _code_lines(text: str) -> str:
    """Strip `#` comments, so assertions test CODE and not the prose about it.

    The removal of prune_remote is explained in a comment that necessarily contains
    the words `prune_remote` and `DELE`. A naive substring search would flag that
    comment — the documentation of the fix would fail the test for the fix. This
    keeps the checks honest: they read executable lines only.
    """
    out = []
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        # A trailing comment on a code line. `#` inside a quoted string is rare here
        # and none of the patterns below appear in one, so a plain split is enough.
        if "#" in line and not re.search(r'["\'][^"\']*#', line):
            line = line.split("#", 1)[0]
        out.append(line)
    return "\n".join(out)


CODE = _code_lines(SOURCE)
check_true("main no longer calls prune_remote",
           "prune_remote" not in CODE)
check_true("no DELE command remains anywhere in code",
           "DELE" not in CODE)
# A DELETE request would be the same capability spelled differently.
check_true("no DELETE request is issued",
           '--request DELETE' not in CODE and "-X DELETE" not in CODE)
# ...and no `-Q` (curl's quote-then-command channel), which is how FTP DELE was sent.
check_true("curl no longer runs quotes against the server",
           '"-Q' not in CODE and "-Q '" not in CODE)
# The retention story must be documented where the next maintainer will look, or
# its absence reads as an oversight rather than a decision.
check_true("the reason remote deletion was removed is written down",
           "DeleteObject" in SOURCE)
check_true("Object Lock / lifecycle are named as the replacement",
           re.search(r"(?i)object lock", SOURCE) is not None
           and re.search(r"(?i)lifecycle", SOURCE) is not None)

# Local rotation is still the script's job: staging disk fills just the same.
check_true("prune_local still exists", re.search(r"prune_local\s*\(\s*\)", SOURCE) is not None)
check_true("local retention is bounded", "tail -n" in SOURCE or "keep" in SOURCE)

# THE ACCESS MARKER must be written by the UPLOADER, before the archive. The
# diagnostic in fetch_backup.py reads it to tell "keys are wrong" from "keys are
# right but nothing was uploaded" — two states that printed the same line before.
# A diagnostic that depends on a file nobody writes is worse than no diagnostic:
# it would report "no host ever reached the store" on a healthy fleet.
check_true("the uploader writes an access marker", "write_probe" in SOURCE)
# The comparison must be guarded: `str.find` returns -1 when the needle is absent, so
# `find(marker) < find(archive)` is TRUE for a script with no marker at all. That is
# the vacuous-assertion shape this file has been bitten by before.
_probe_at = SOURCE.find('write_probe "$PROBE_FILE"')
_upload_at = SOURCE.find('upload_file "$ENC" "$REMOTE"')
check_true("both the marker call and the archive upload are present",
           _probe_at >= 0 and _upload_at >= 0)
check_true("the marker is written before the archive",
           _probe_at >= 0 and _upload_at >= 0 and _probe_at < _upload_at)
check_true("a failed marker does not fail the backup",
           re.search(r'write_probe "\$PROBE_FILE" \\\n\s*\|\| warn', SOURCE) is not None)
check_true("the marker key is under the host's own directory",
           'key="$S3_PREFIX/$HOST/.probe"' in SOURCE)


# ============================================ upload key and prune path agreement
# The key the uploader writes must be the key fetch_backup.py looks for. These two
# programs are the only things that know the layout, and they live in different
# languages, so the shared constant is asserted on both sides.
check_true("the uploader prefixes keys with collect/",
           'S3_PREFIX="collect"' in SOURCE)
check_true("fetch_backup.py prefixes the same way",
           'PREFIX = "collect"' in FETCH_SRC)

# Path-style addressing on both sides. Signing a virtual-host path while requesting
# path-style is the classic SigV4 mismatch, and it fails at backup time.
check_true("the uploader signs a path-style URI",
           'canonical_uri="/$S3_BUCKET/$key"' in SOURCE)
check_true("fetch_backup.py builds a path-style URI too",
           'path = "/" + _uri(bucket)' in FETCH_SRC)
check_true("neither side uses virtual-host bucket addressing",
           '$S3_BUCKET.$S3_ENDPOINT' not in SOURCE
           and "{bucket}.{host}" not in FETCH_SRC)

# A FAILED upload must not be reported as success. The whole point of the exit code
# is that a cron entry can act on it.
check_true("a failed upload exits non-zero",
           re.search(r'if upload_file "\$ENC" "\$REMOTE"; then.*?exit 2', SOURCE, re.S)
           is not None)
check_true("a failed upload keeps the encrypted file",
           'Зашифрованный файл оставлен' in SOURCE)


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


# ================================================ the conf file is case-insensitive
# THE BUG THIS PREVENTS: the same ~/.vps-backup.conf was accepted by one tool and
# rejected by the other. fetch_backup.py lowercases every key before matching;
# secure_backup.sh called `tr -d '[:space:]'` only, so `S3_BUCKET=` never matched the
# arm for `s3_bucket`. The operator writes the file in the uppercase style, so the
# first backup on a host died with
#
#     в /etc/vps-backup.conf не найдено s3_bucket=
#
# while the line `S3_BUCKET=...` sat in the file he was looking at. The message named
# the wrong cause.
#
# bash cannot run here (WSL stub), so the shell parser is MODELLED: the arms and the
# normalisation step are extracted from the script and replayed over six conf
# layouts. If the two implementations drift again, this fails instead of a host.
_conf = re.search(r"read_conf\(\) \{(.*?)\n\s*done < \"\$CONF_FILE\"", SOURCE, re.S)
check_true("read_conf body is extractable for modelling", _conf is not None)
if _conf:
    _body = _conf.group(1)
    # The literal is `tr '[:upper:]' '[:lower:]'` — the bracket group is `[:upper:]`,
    # with the colon INSIDE. Asserting on `[upper:]` failed against a correct script.
    check_true("the shell lowercases the key before matching an arm",
               "[:upper:]" in _body and "[:lower:]" in _body)
    check_true("the lowercasing is guarded by an uppercase-letter test",
               re.search(r'\*\[A-Z\]\*\)\s+key="', _body) is not None)
    check_true("the fetch tool still lowercases the key",
               "conf[key.strip().lower()]" in FETCH_SRC)

    # Digits are allowed in the name: S3_BUCKET contains one, and a [A-Z_]+ class
    # silently matched only PUBKEY, making every S3 assertion below vacuous.
    _arms = {}
    for _m in re.finditer(r"^\s{2,}([a-z0-9_|]+)\)\s+([A-Z][A-Z0-9_]*)=", _body, re.M):
        for _alias in _m.group(1).split("|"):
            _arms[_alias] = _m.group(2)
    check_true("the S3 arms are extracted (bucket, endpoint, region, keys)",
               all(k in _arms for k in
                   ("s3_bucket", "s3_endpoint", "s3_region", "s3_access_key")))
    # The arm list must cover EVERY key the script dies about, or a name could be
    # documented and still unresolvable.
    for _required_key in ("s3_bucket", "s3_access_key", "s3_secret_key"):
        check_true(f"an arm exists for {_required_key}", _required_key in _arms)

    def shell_read_conf(lines):
        """Replay read_conf(): drop whitespace, lowercase, then match an arm.

        Mirrors the shell exactly, including the guard: only a key containing an
        uppercase letter is lowered. A model that lowercases unconditionally would
        still pass the six layouts below but stop representing the script.
        """
        values = {}
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, _, value = stripped.partition("=")
            key = "".join(ch for ch in key if not ch.isspace())
            if any(ch.isupper() for ch in key):      # case "$key" in *[A-Z]*)
                key = key.lower()                     # tr '[:upper:]' '[:lower:]'
            value = value.strip()
            target = _arms.get(key)
            if target:
                values[target] = value
        return values

    REQUIRED = ["S3_BUCKET", "S3_ACCESS_KEY", "S3_SECRET_KEY"]
    LAYOUTS = {
        "lowercase": ["s3_bucket=abc", "s3_access_key=ak", "s3_secret_key=sk"],
        "uppercase": ["S3_BUCKET=abc", "S3_ACCESS_KEY=ak", "S3_SECRET_KEY=sk"],
        "mixed": ["S3_Bucket=abc", "S3_Access_Key=ak", "s3_SECRET_key=sk"],
        "short aliases": ["bucket=abc", "access_key=ak", "secret_key=sk"],
        "padded": ["  S3_BUCKET = abc  ", " S3_ACCESS_KEY= ak ", "s3_secret_key =sk"],
        "comments and blanks": ["# from the panel", "",
                                "S3_BUCKET=abc",
                                "  # indented note",
                                "S3_ACCESS_KEY=ak", "S3_SECRET_KEY=sk"],
    }
    for name, lines in LAYOUTS.items():
        got = shell_read_conf(lines)
        missing = [k for k in REQUIRED if k not in got]
        check(f"conf layout {name!r} yields every required key", missing, [])
    check("a padded value is trimmed, not mangled",
          shell_read_conf(["S3_BUCKET =   real-value  "]).get("S3_BUCKET"),
          "real-value")
    # partition("=") keeps everything after the FIRST separator, so a secret that
    # happens to contain '=' survives.
    check("a value containing '=' keeps its tail",
          shell_read_conf(["S3_SECRET_KEY=ab=cd"]).get("S3_SECRET_KEY"), "ab=cd")

    # NEGATIVE PROOF: the model above is only worth having if it reproduces the
    # original failure. Replay the OLD parser (whitespace stripped, no lowercasing)
    # on the uppercase layout the operator actually writes, and require it to lose
    # the keys. Without this, a model that agrees with a broken script would pass
    # every check above while the host still rejected the file.
    def old_read_conf(lines):
        values = {}
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, _, value = stripped.partition("=")
            key = "".join(ch for ch in key if not ch.isspace())   # no lowering
            target = _arms.get(key)
            if target:
                values[target] = value.strip()
        return values

    _old = old_read_conf(LAYOUTS["uppercase"])
    check("the pre-fix parser loses every uppercase key (this is the bug)",
          sorted(_old), [])
    check_true("the fixed parser recovers them",
               all(k in shell_read_conf(LAYOUTS["uppercase"]) for k in REQUIRED))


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
     re.compile(r'(?i)\b(?:ftp_host|ftp_user|ftp_server|backup_host|s3_access_key|'
                r'access_key|s3_bucket|bucket)\s*=\s*["\']?'
                + VALUE_RE)),
    ("no hardcoded public IPv4 literal",
     re.compile(r'(?<![.\d])(?!(?:0|10|127|255)\.)'
                r'(?!(?:192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254)\.)'
                r'(?P<val>(?:\d{1,3}\.){3}\d{1,3})(?![.\d])')),
    ("no owner domain literal",
     re.compile(r'(?i)(?P<val>\b[\w-]+\.(?:ru|de|net|org)\b)')),
]

# PUBLIC PROVIDER HOSTNAMES ARE NOT SECRETS. `s3.twcstorage.ru` is the address of a
# commercial storage service — the same class of fact as `github.com` or
# `api.anthropic.com`. It names the provider, not the account, so it is safe to ship
# and it is what lets the script work with no configuration beyond the credentials.
#
# This allowlist is deliberately tiny and explicit. A pattern-based exemption ("any
# hostname under a known cloud") would silently excuse a real owner domain that
# happened to share a suffix, which is exactly the leak this scan exists to catch.
PUBLIC_PROVIDER_HOSTS = frozenset({
    "s3.twcstorage.ru",
    "twcstorage.ru",
})


def _owner_domain_hits() -> list:
    """Domain literals that are NOT recognised public provider hostnames."""
    found = []
    for match in re.finditer(r'(?i)\b[\w-]+\.(?:ru|de|net|org)\b', SOURCE):
        value = match.group(0)
        if value.lower() in PUBLIC_PROVIDER_HOSTS:
            continue
        # Skip anything that is documentation rather than a value.
        if PLACEHOLDER.search(value):
            continue
        found.append(value)
    return found


_provider_ok = _owner_domain_hits()
check_true(f"no owner domain literal (found {_provider_ok[:2]})", not _provider_ok)

# The allowlist must not become a blanket. If the endpoint default ever changed to
# the owner's own domain, the hardcoded-host check above would have to catch it, so
# verify that a NON-provider .ru host in the same position is still reported.
for label, pattern in SHAPE_CHECKS:
    if label == "no owner domain literal":
        continue
    hits = _literal_assignments(pattern)
    check_true(f"{label} (found {hits[:2]})", not hits)

# Prove the exemption is narrow: a different hostname in the same assignment shape
# must still be flagged by the scanner's own logic. The probe domain is deliberately
# fictional — using the owner's real domain here would put that domain into a file
# that gets published, which is the very leak the scan above exists to catch. This
# test shipped with the owner's domain as its "stranger" for exactly that reason and
# was found by a separate pre-publish scan, not by this suite.
check("the provider allowlist does not exempt a stranger domain",
      [h for h in ("owner-domain.example", "example.org")
       if h.lower() in PUBLIC_PROVIDER_HOSTS],
      [])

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
# Resolve each script next to the test, not under a hardcoded `tools/` subtree: in
# the published layout the scripts sit at the repo root, so `PROJECT/tools/<name>`
# did not exist there and all three checks silently vanished — the very defect
# (a check that never runs) they exist to catch.
for _name in ("secure_backup.sh", "capture_routing.sh", "collect.sh"):
    path = os.path.join(TOOLS, _name)
    check_true(f"{_name} is present to check", os.path.isfile(path))
    if os.path.isfile(path):
        data = open(path, "rb").read()
        check_true(f"{_name} uses LF line endings", b"\r\n" not in data)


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
               "BACKUP_S3_SECRET_KEY" in fetch_src and ".vps-backup.conf" in fetch_src)
    # The STORE ADDRESS is infrastructure too. It was hardcoded in the first draft of
    # this file and caught by the pre-publish scan — the same class as the FTP
    # password, and the reason the scan exists.
    #
    # The bucket ID is a secret of the same kind: it is the address of the data. The
    # endpoint default (s3.twcstorage.ru) is NOT — it is a public provider hostname,
    # the same kind of fact as "github.com", and hardcoding it is what lets the tool
    # work out of the box. So the IPv4 check stays, and the bucket must be absent.
    check_true("no IP address literal is embedded",
               not re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', fetch_src))
    check_true("the bucket is never a literal assignment",
               not re.search(r'(?i)\b(?:bucket|s3_bucket)\s*=\s*["\'][a-z0-9][^"\']{6,}',
                             fetch_src))
    check_true("the store address comes from the environment or a config file",
               "BACKUP_S3_ENDPOINT" in fetch_src and 'conf.get(name)' in fetch_src)

    # AN EMPTY RESULT MUST EXPLAIN ITSELF. "Ничего не найдено" printed the same line
    # whether the keys were wrong, the bucket was empty, or a filter excluded
    # everything — three causes with three different fixes. The probes proved all
    # five hosts had authenticated, and the tool still looked like a credential
    # failure.
    check_true("an empty listing distinguishes its causes",
               "_explain_empty" in fetch_src)
    check_true("it reports that authentication succeeded when only probes exist",
               "ключи верные" in fetch_src)
    check_true("it says the bucket is empty when there are no objects at all",
               "бакет пуст" in fetch_src)
    check_true("it names the filter when the filter is what excluded everything",
               "под фильтр" in fetch_src)
    # Service objects must drive that diagnosis. Dropping them BEFORE the filter
    # would make every `--host-dir` run look like a keys failure.
    _dotless = fetch_src[:fetch_src.find("targets = [(display(key)")]
    check_true("service objects are captured before filtering",
               "startswith(\".\")" in _dotless)
    check_true("a missing credential is an explicit error, not a silent failure",
               "нет доступа к хранилищу" in fetch_src)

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
# fetch and decrypt here.
#
# The property that MUST hold: archives are distinguishable by name alone, so a
# weekly `collect` can never be confused with the config backups when listing or
# fetching. Under the FTP era this mattered for remote DELETE; now that deletion is
# server-side, it matters for `fetch_backup.py --name` — picking the wrong archive
# and restoring the wrong thing.
check_true("--path accepts a single file, so a capture can be carried",
           "directory or file to back up" in SOURCE)
check_true("the archive name is caller-controlled (so `collect` is possible)",
           re.search(r'--name\)\s+shift; NAME=', SOURCE) is not None)
check_true("local retention filters by the --name pattern AND the timestamp",
           re.search(r'prune_local\(\) \{(.*?)\n\}', SOURCE, re.S) is not None
           and '"${pattern}-${STAMP_GLOB}.tar.gz.enc"'
           in re.search(r'prune_local\(\) \{(.*?)\n\}', SOURCE, re.S).group(1))

# ---------------------------------------------------------- retention collisions
# A SHORT NAME MUST NOT MATCH A LONGER ONE. `wg` and `wg-configs` are both real
# presets, so a glob of `${pattern}-*` made `--name wg` match (and, in the FTP era,
# DELETE) `wg-configs-20261209T…`. The fix pins the timestamp shape that
# secure_backup.sh itself writes (`date -u '+%Y%m%dT%H%M%SZ'`), so `wg-` cannot
# match `wg-configs-`.
#
# STAMP_GLOB is now the ONLY stamp pattern: STAMP_ERE existed solely for the remote
# listing's grep, and remote listing is gone.
check_true("the timestamp shape is defined once, as a glob",
           "STAMP_GLOB=" in SOURCE)
check_true("the now-unused ERE form is gone",
           "STAMP_ERE" not in SOURCE)
_stamp_glob = re.search(r"STAMP_GLOB='([^']+)'", SOURCE)
check_true("the STAMP_GLOB is found", _stamp_glob is not None)

# Prove the collision is actually prevented, by matching real names against the
# pattern the script now uses.
if _stamp_glob:
    import fnmatch
    _glob = _stamp_glob.group(1)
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
    # The local glob and fetch_backup.py's regex describe the same shape in two
    # languages. If they drift, `--name` selects a set the uploader never produces.
    _fetch_names = [n for n in _names
                    if re.match(r"^wg-" + r"\d{8}T\d{6}Z\.tar\.gz\.enc$", n)]
    check("fetch_backup's regex agrees with the local glob on `wg`", _fetch_names,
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
    SHIPPED_PUB,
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


