"""Tests for the linting and validation layers.

Proves the checkers actually reject bad input — a linter that only ever prints
"PASSED" is worse than no linter, because it creates false confidence.

Run:  python tools/tests/test_checks.py
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)

import check_mermaid  # noqa: E402
import check_secrets  # noqa: E402
import validate  # noqa: E402

# All scratch files stay inside the project so the tests work under a file sandbox
# that only permits writes to the workspace.
SCRATCH = os.path.join(HERE, ".scratch")
if os.path.isdir(SCRATCH):
    shutil.rmtree(SCRATCH, ignore_errors=True)
os.makedirs(SCRATCH, exist_ok=True)

FAILURES: list[str] = []
CHECKS = 0
_counter = [0]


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


def with_temp_file(content: str, suffix=".mmd"):
    """Write a scratch file inside the workspace and return its path."""
    _counter[0] += 1
    path = os.path.join(SCRATCH, f"case{_counter[0]}{suffix}")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return path


@contextmanager
def temp_dir(name: str):
    """A scratch directory inside the workspace, removed on exit."""
    _counter[0] += 1
    path = os.path.join(SCRATCH, f"dir{_counter[0]}-{name}")
    os.makedirs(path, exist_ok=True)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


# ================================================================ mermaid lint

GOOD = """flowchart TB
  A["start"]
  B(["round"])
  A -->|"label"| B
  classDef host fill:#eee,stroke:#333
  class A host
"""

problems, statements = check_mermaid.check_file(with_temp_file(GOOD))
check("good diagram has no problems", problems, [])
check_true("good diagram counts statements", statements >= 4)

BAD_CASES = [
    ("missing direction", "flowchart\n  A --> B\n", "direction"),
    ("undeclared edge target", "flowchart TB\n  A[\"x\"]\n  A --> B\n", "undeclared"),
    ("unclosed bracket", 'flowchart TB\n  A["unclosed\n', "not closed"),
    ("unknown class", 'flowchart TB\n  A["x"]:::ghost\n', "never defined"),
    ("undeclared class assignment", 'flowchart TB\n  A["x"]\n  class A ghost\n', "never defined"),
    ("no header", '  A["x"]\n', "open a diagram"),
    ("garbage statement", "flowchart TB\n  A[\"x\"]\n  this is not mermaid at all !!!\n", "unrecognised"),
    ("odd quotes", 'flowchart TB\n  A["x"]\n  B["unterminated\n', "quote"),
    # Both of these shipped in topology.mmd. Mermaid keeps one definition of a
    # repeated id and drops the other, so the diagram silently loses a node — and it
    # claimed one subnet lived on two hosts. A classDef that styles nothing leaves a
    # node looking ordinary, so the emphasis is invisible.
    ("duplicate node id",
     'flowchart TB\n  A["first"]\n  A["again"]\n  A --> B["b"]\n', "more than once"),
    ("classDef with no appearance",
     'flowchart TB\n  classDef critical stroke-width:3px\n  A["x"]:::critical\n',
     "no fill"),
    # Only `end` without `subgraph` was ever reported. The reverse — a `subgraph`
    # with no `end` — passed silently, and Mermaid then swallows the rest of the
    # file into the block or fails to render.
    ("unclosed subgraph at EOF",
     'flowchart TB\n  subgraph cluster_a["A"]\n    A["x"]\n', "never closed"),
    ("nested unclosed subgraph",
     'flowchart TB\n  subgraph outer["O"]\n  subgraph inner["I"]\n    A["x"]\n',
     "never closed"),
]

for label, text, expected_fragment in BAD_CASES:
    problems, _ = check_mermaid.check_file(with_temp_file(text))
    check_true(f"rejects: {label}",
               any(expected_fragment.lower() in p.message.lower() for p in problems))

# The stadium shape must be accepted (this was a real generator bug).
problems, _ = check_mermaid.check_file(with_temp_file('flowchart TB\n  A(["round"])\n'))
check("stadium shape accepted", problems, [])
# Circle shape.
problems, _ = check_mermaid.check_file(with_temp_file('flowchart TB\n  A(("circle"))\n'))
check("circle shape accepted", problems, [])
# Subroutine / parallelogram.
problems, _ = check_mermaid.check_file(with_temp_file('flowchart TB\n  A[["sub"]]\n  B[/"para"/]\n'))
check("subroutine and parallelogram accepted", problems, [])

# A PROPERLY closed subgraph must not raise the new EOF rule. This is the guard
# that makes the previous two cases meaningful: without it, a rule that flagged
# every subgraph would also "pass" the bad cases.
problems, _ = check_mermaid.check_file(with_temp_file(
    'flowchart TB\n  subgraph cluster_a["A"]\n    A["x"]\n  end\n'
    '  subgraph cluster_b["B"]\n    B["y"]\n  end\n  A --> B\n'))
check("a closed subgraph pair is accepted", problems, [])

# A class that DOES set an appearance is accepted, and a node declared once is too:
# the two new rules must not fire on correct input.
problems, _ = check_mermaid.check_file(with_temp_file(
    'flowchart TB\n'
    '  classDef critical fill:#ffebee,stroke:#c62828,color:#b71c1c\n'
    '  A["x"]:::critical\n'
    '  B["y"]\n'
    '  A --> B\n'))
check("a styled class and single declaration are accepted", problems, [])


# ================================================================ secrets scanner

SECRET_CASES = [
    ("pem private key",
     "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----\n"),
    ("wireguard private key", "[Interface]\nPrivateKey = aGVsbG9Xb3JsZFRoaXNJc0FGYWtlS2V5PT0=\n"),
    # `wg show` prints the colon form. This leaked in an earlier revision because
    # only the config-file spelling was handled.
    ("wg show private key", "interface: wg0\n  private key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"),
    ("wireguard preshared key", "[Peer]\nPresharedKey = aGVsbG9Xb3JsZFRoaXNJc0FGYWtlS2V5PT0=\n"),
    ("ssh private key file", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----\n"),
    ("password assignment", "DB_PASSWORD=supersecretvalue123\n"),
    ("api token", "CF_DNS_API_TOKEN=abcdef1234567890abcdef\n"),
    ("bearer token", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"),
    ("url with credentials", "postgres://app:hunter2@10.8.0.3:5432/app\n"),
    ("aws access key", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"),
    ("proxmox style password", 'password: "hunter2hunter2"\n'),
    ("github token", "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"),
    # AmneziaWG obfuscation parameters. Not keys, so key-oriented rules miss them,
    # but the whole set IS the tunnel fingerprint — publishing it defeats the DPI
    # evasion the tunnel exists for. Observed in real `awg show` output.
    ("amneziawg jc", "  jc: 6\n"),
    ("amneziawg jmin", "  jmin: 46\n"),
    ("amneziawg s1", "  s1: 85\n"),
    ("amneziawg h1 range", "  h1: 118845844-503943929\n"),
    ("amneziawg i1 junk packet",
     "  i1: <r 2><b 0x858000010002000000003c><rc 60><b 0x0463646e73>\n"),
    # INLINE forms. The parameters normally sit on their own line, but JSON
    # (`"jc": 3`) and flow YAML (`{jc: 3, jmin: 10}`) put them after `{`, `,` or a
    # quote — never at a line start, which is what the old `^\s*` rule required. All
    # three shapes below passed the scanner untouched before the fix.
    ("amneziawg inline json", '{"jc": 3, "jmin": 10, "jmax": 20}\n'),
    ("amneziawg inline flow yaml", "{jc: 3, jmin: 10, s1: 12}\n"),
    ("amneziawg single-quoted key", "{'s1': 12}\n"),
    # AmneziaWG 2.0 adds four more fingerprint fields. The header protection key is
    # base64, not a number; the padding is a range; the switches are off/on. A
    # numeric-only rule missed all four, and the capture from a real host carried
    # them through redaction. The value below is synthetic, not a real key.
    ("amneziawg 2.0 header protection key",
     "  header protection key: AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKK=\n"),
    ("amneziawg 2.0 content padding", "  content padding addition: 32-128\n"),
    ("amneziawg 2.0 random trailers", "  random trailers: off\n"),
    ("amneziawg 2.0 disable cookies", "  disable cookies: off\n"),
    # An EMPTY private key field is a placeholder too, but a real base64 value in
    # the same field must still be an error — the placeholder rule must not become
    # a blanket exemption for the word "private key".
    ("real key after placeholder syntax",
     "  private key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"),
]

for label, content in SECRET_CASES:
    path = with_temp_file(content, suffix=".txt")
    findings = check_secrets.scan_file(path)
    check_true(f"detects: {label}", len(findings) > 0)
    # Anything naming a private key must be an ERROR, never merely a warning.
    if "private" in label or "preshared" in label:
        check_true(f"escalates to error: {label}",
                   any(f.severity == "error" for f in findings))
    os.unlink(path)

CLEAN_CASES = [
    ("normal audit output",
     "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=845,fd=3))\n"),
    ("redacted private key", "PrivateKey = [REDACTED]\n"),
    ("env var names only", "DB_PASSWORD\nCF_DNS_API_TOKEN\n"),
    ("documentation ip", "ipv4_public: 203.0.113.10\n"),
    ("public key is fine",
     "peer: aGVsbG9Xb3JsZFRoaXNJc0FGYWtlS2V5PT0=\n  allowed ips: 10.8.0.2/32\n"),
    # `wg show` prints these placeholders when it cannot read the keys. They name a
    # private key but carry no secret, so flagging them would train the reader to
    # ignore the scanner. This appeared in a real routing capture.
    ("wg hidden placeholder", "  private key: (hidden)\n"),
    ("wg hidden preshared", "  preshared key: (hidden)\n"),
    ("redaction marker with colon", "  private key: [REDACTED]\n"),
    ("asterisk mask", "private_key = ****\n"),
    # The widened AWG pattern must not fire on ordinary text that merely contains
    # these letter pairs. Without the `(?<![A-Za-z0-9_])` lookbehind, `majc: 3` and
    # a line like `total s1x = 3` matched and produced false errors.
    ("a word merely ending in jc", "majc: 3\n"),
    ("a longer identifier starting with s1", "total s1x = 3\n"),
    ("jc with no assignment", "the jc value is documented above\n"),
    # `s3` is both an AmneziaWG parameter name and the S3 service prefix in an IAM
    # action. A bare `\S+` value made this prose match as a leaked obfuscation
    # parameter — an ERROR that failed the build on the documentation page that
    # explains why the hosts' key cannot delete objects. A real parameter value is
    # a number, a numeric range, or a `<`-prefixed junk packet; anything else is text.
    ("IAM action mentioning s3",
     "и lifecycle), а у ключа на хосте нет права `s3:DeleteObject`. Смысл в том,\n"),
    ("S3 policy action list", "s3:GetObject, s3:PutObject, s3:ListBucket\n"),
    ("s3 as a service name", "the s3 service in region ru-1\n"),
    # An empty value is a stripped field, not a fingerprint: `s1 =` with nothing
    # after it must not fire, or the collector's own placeholder becomes an error.
    ("parameter with an empty value", "  s1:\n  h2 =\n"),
    # The new AmneziaWG 2.0 fields follow the same rule: a redacted/placeholder
    # value is not a finding.
    ("redacted awg 2.0 header protection key",
     "  header protection key: [REDACTED-AWG-PARAM]\n"),
    ("redacted awg 2.0 padding",
     "  content padding addition: [REDACTED-AWG-PARAM]\n"),
    ("redacted awg 2.0 switches",
     "  random trailers: [REDACTED-AWG-PARAM]\n  disable cookies: [REDACTED-AWG-PARAM]\n"),
    ("empty awg 2.0 fields", "  header protection key:\n  random trailers:\n"),
]

for label, content in CLEAN_CASES:
    path = with_temp_file(content, suffix=".txt")
    findings = check_secrets.scan_file(path)
    check(f"does not flag: {label}", findings, [])
    os.unlink(path)

# The project's own files must contain no credential-material (errors). Warnings
# about long opaque strings are expected and legitimate: a WireGuard PUBLIC key is
# base64 and is not a secret — peers exchange it by design. Only `error` findings
# mean something must be removed before committing.
def secret_errors(paths):
    return [f for f in check_secrets.scan_paths(paths) if f.severity == "error"]


project_root = os.path.abspath(os.path.join(TOOLS, ".."))
inventory_findings = secret_errors([os.path.join(project_root, "inventory")])
check("inventory contains no secrets", inventory_findings, [])
docs_findings = secret_errors([os.path.join(project_root, "docs")])
check("generated docs contain no secrets", docs_findings, [])
diagram_findings = secret_errors([os.path.join(project_root, "diagrams")])
check("generated diagrams contain no secrets", diagram_findings, [])
# The real collected audit must be free of credential material: this is the file
# where a redaction failure would actually show up.
raw_findings = secret_errors([os.path.join(project_root, "audit-raw")])
check("collected audit output contains no secrets", raw_findings, [])

# The shipped fixtures must be clean too (they are committed).
fixture_findings = secret_errors([os.path.join(TOOLS, "fixtures")])
check("committed fixtures contain no secrets", fixture_findings, [])


# ================================================== the PUBLISHED README contract
# `README.public.md` is the file that gets pushed to the public repository as
# `README.md`. It is the one document an outsider reads first, so two things must
# hold that no other test covers: it must describe the CURRENT transport, and it
# must not carry the owner's fleet.
#
# BOTH FAILURES ARE REAL. The published README spent a release documenting plain
# FTP with `host=`/`port=`/`user=`/`pass=` after the tooling moved to S3, and it
# invoked `tools/fetch_backup.py` — a path that does not exist in the published
# repo, which is flat. Neither was caught by any test, because nothing checked the
# README against the tools.
# The file must be found in BOTH layouts this suite runs in, because publishing
# moves it and this test files itself. Locally the source copy is
# `<root>/README.public.md` next to `tools/`; in the published repo the SAME content
# IS `<root>/README.md` and there is no `tools/` directory at all, so the path above
# resolves one level too high. Resolving the name instead of assuming the layout is
# what makes the guard work on the very repo it protects — the first version of this
# block crashed with FileNotFoundError on `C:/DSH/README.public.md` when the tests
# were run from a flat tree.
def _find_public_readme():
    for candidate in (
        os.path.join(project_root, "README.public.md"),   # working copy
        os.path.join(TOOLS, "README.md"),                 # published copy
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


PUBLIC_README = _find_public_readme()
_PUBLISHED_LAYOUT = PUBLIC_README == os.path.join(TOOLS, "README.md")

check_true("a publishable README exists",
           PUBLIC_README is not None)
_public = ""
if PUBLIC_README:
    with open(PUBLIC_README, encoding="utf-8") as _handle:
        _public = _handle.read()

check_true("the publishable README has substance", len(_public) > 1000)

# --- it documents the transport the tools actually use
for _key in ("s3_bucket", "s3_endpoint", "s3_region", "s3_access_key", "s3_secret_key"):
    check_true(f"the public README documents {_key}=", _key + "=" in _public)
check_true("the public README names the SigV4 algorithm",
           "Signature Version 4" in _public)
check_true("the public README says no awscli is needed", "awscli" in _public)
check_true("the public README explains that remote retention is server-side",
           "Object Lock" in _public and "DeleteObject" in _public)

# --- and does NOT still describe the retired FTP setup
check_true("the public README has no FTP conf keys",
           not re.search(r"(?m)^\s*(host|port|user|pass)=", _public))
check_true("the public README does not promise FTP anywhere",
           not re.search(r"\bFTP\b", _public))
check_true("the public README does not point at tools/ (the repo is flat)",
           "tools/" not in _public)

# --- invocations match the flat layout: `python fetch_backup.py`, not `tools/...`
_fenced = re.findall(r"```bash\n(.*?)```", _public, re.S)
_invocations = [line.strip() for block in _fenced for line in block.splitlines()
                if line.strip().startswith("python ")]
check_true("the public README shows at least one python invocation",
           len(_invocations) >= 3)
for _line in _invocations:
    check_true(f"invocation uses the flat layout: {_line}",
               _line.startswith("python ") and not _line.startswith("python tools/"))

# --- no fleet identity. THESE PATTERNS MUST NOT CONTAIN THE VALUES THEY GUARD
# AGAINST. The first version embedded the owner's account name, the retired FTP
# password, the owner's domain and the owner's address — as regex literals, in a
# file that is published. The guard had become the leak it exists to prevent, and
# it took a separate pre-publish scan to notice. Every pattern below is a SHAPE: it
# matches the class of value, never a particular one, so it can be published safely
# and still fails on a real hostname, account, address or UUID.
_HOST_SHAPE = re.compile(r"\bvds\d{5,}\b")
_ACCOUNT_SHAPE = re.compile(r"\buser\d{6,}\b")
# Any address other than loopback. `127.0.0.1` is how the local viewer is reached,
# so it is documentation, not identity; a routable address never is.
_IPV4_SHAPE = re.compile(r"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b")
_UUID_SHAPE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                         r"[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
# A Windows home path. The backslashes are written for a RAW string: `\\` in the
# pattern is one literal backslash. The first version used `\\\\`, which matches TWO
# backslashes and therefore never matched the real thing — a mutation that pasted
# `C:\Users\dm\work` into the document was not caught. Both separators are checked
# because a path copied out of a terminal may use either.
_WIN_HOME_SHAPE = re.compile(r"[A-Za-z]:\\Users\\|[A-Za-z]:/Users/")
# Host suffixes here are public service domains, not the owner's. Anything ending in
# one of them that is not an allowlisted public endpoint is reported. `.sh` is NOT a
# domain suffix: `collect.sh` and `secure_backup.sh` are script names this document
# has to mention, and the first version of this rule reported them as private
# domains.
_DOMAIN_SHAPE = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:ru|de|net|org|io|ai|dev)\b",
                           re.I)
_PUBLIC_ENDPOINTS = {"s3.twcstorage.ru", "twcstorage.ru", "github.com",
                     "raw.githubusercontent.com", "127.0.0.1", "localhost"}

check_true("the public README names no fleet hostname",
           not _HOST_SHAPE.search(_public))
check_true("the public README names no provider account",
           not _ACCOUNT_SHAPE.search(_public))
check_true("the public README carries no IP address",
           not _IPV4_SHAPE.search(_public))
check_true("the public README carries no bucket UUID",
           not _UUID_SHAPE.search(_public))
check_true("the public README carries no Windows home path",
           not _WIN_HOME_SHAPE.search(_public))
_domains = {m.group(0).lower() for m in _DOMAIN_SHAPE.finditer(_public)}
_strangers = sorted(d for d in _domains if d not in _PUBLIC_ENDPOINTS)
check(f"the public README names no private domain (found {_strangers[:3]})",
      _strangers, [])
# DELIBERATELY NOT CHECKED HERE: the retired FTP password, and the owner's exact
# address. Both have no SHAPE — they are single fixed strings — so the only way to
# match them is to write them down, and writing them down in a published file is the
# leak. That check belongs at publish time, where the literal can live in a
# gitignored scanner instead; see the pre-publish gate that runs over the exact file
# set being pushed. The shapes above cover everything a future edit could paste in
# by accident, which is what a committed test can honestly do.
# The placeholders must be visibly placeholders, not plausible real values.
for _placeholder in ("<bucket-id>", "<access-key>", "<secret-key>"):
    check_true(f"the public README uses the placeholder {_placeholder}",
               _placeholder in _public)

# The recipe body is shell. It cannot be executed here (no usable bash on Windows),
# so the quote structure is checked statically — the same class of error that once
# broke collect.sh with a stray apostrophe inside a single-quoted awk program.
_recipe = re.search(r"```bash\n(cd /tmp.*?)```", _public, re.S)
check_true("the public README carries the one-command recipe", _recipe is not None)
if _recipe:
    _body = _recipe.group(1)
    check_true("the recipe sets umask 077", "umask 077" in _body)
    check_true("the recipe has an even number of single quotes",
               _body.count("'") % 2 == 0)
    check_true("the recipe stages before replacing", "mktemp -d" in _body)
    check_true("the recipe validates with bash -n", "bash -n" in _body)
    # The ordering rule is "delete the plaintext ONLY after a successful upload".
    # Keying on the string `secure_backup.sh` was WRONG: that name first appears in
    # the download loop at the top of the recipe, so the comparison held no matter
    # where the removal sat — a mutation that deleted the capture before uploading
    # still passed. Anchor on the upload CALL (`--name collect`) and the removal
    # (`rm -f`), both of which occur exactly once.
    _upload_at = _body.find("--name collect")
    _remove_at = _body.find('rm -f')
    check_true("the recipe invokes the uploader with --name collect", _upload_at >= 0)
    check_true("the recipe removes the plaintext", _remove_at >= 0)
    if _upload_at >= 0 and _remove_at >= 0:
        check_true("the recipe removes the plaintext only after the upload",
                   _upload_at < _remove_at)
        # And the removal must be inside the success branch: the `then` that
        # follows the upload, not a bare statement before it.
        _then_at = _body.find("then", _upload_at)
        check_true("the removal sits in the success branch of the upload",
                   0 <= _then_at < _remove_at)

# The published README must stay publishable on its own: no OTHER copy of it may
# silently become the source. Point the reader at the tool instead of drifting.
# Only meaningful in the working copy — in the published repo this document IS the
# README, so there is nothing to point at.
if not _PUBLISHED_LAYOUT:
    _project_readme = os.path.join(project_root, "README.md")
    check_true("the project README points at the publishable copy",
               os.path.isfile(_project_readme)
               and "README.public.md" in open(_project_readme, encoding="utf-8").read())

# A WireGuard public key IS expected to be warned about (base64), and that is fine:
# assert the scanner distinguishes it from a private key rather than staying silent.
public_key_warning = check_secrets.scan_text(
    "  public key: RIjSFI/GPPW9eGp7WWqYVSeZw47SYNoHIacN58VA/yM=\n", "probe")
check_true("public keys are surfaced as warnings, not errors",
           all(f.severity == "warning" for f in public_key_warning))
private_key_error = check_secrets.scan_text(
    "  private key: RIjSFI/GPPW9eGp7WWqYVSeZw47SYNoHIacN58VA/yM=\n", "probe")
check_true("the same value under 'private key' is an error",
           any(f.severity == "error" for f in private_key_error))


# ================================================================ validator

def write_inventory(tmpdir: str, servers: str, services: str = "[]\n",
                    containers: str = "[]\n", links: str = "[]\n",
                    clients: str = "[]\n", networks: str = "[]\n",
                    domains: str = "[]\n", meta: str = None,
                    backups: str = "[]\n"):
    meta = meta or (
        "project: test\ndata_status: verified\nupdated: 2026-11-01\n"
        "review_cycle_days: 180\nowner: tester\n"
    )
    files = {
        "meta.yaml": meta, "servers.yaml": servers, "services.yaml": services,
        "containers.yaml": containers, "interconnects.yaml": links,
        "clients.yaml": clients, "networks.yaml": networks, "domains.yaml": domains,
        "backups.yaml": backups,
    }
    for name, content in files.items():
        with open(os.path.join(tmpdir, name), "w", encoding="utf-8") as handle:
            handle.write(content)


BASE_SERVER = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  criticality_reason: "fixture: nothing else depends on it"
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: somewhere, schedule: daily, last_restore_test: 2026-01-01}
  secrets_ref: "vault://a"
"""

with temp_dir("inv") as tmpdir:
    write_inventory(tmpdir, BASE_SERVER)
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check("clean minimal inventory passes", [f["code"] for f in report.errors], [])

# A backup target that nobody references. The rule was emitted INSIDE the per-server
# loop, so one condition produced one warning PER HOST (five for five servers), and the
# message hardcoded the first target's id. It must now fire exactly once and name the
# target from backups.yaml.
BACKUP_TARGET = """- id: ftp-probe
  name: "probe target"
  type: ftp
  capacity_gb: 25
"""

with temp_dir("inv") as tmpdir:
    write_inventory(tmpdir, BASE_SERVER, backups=BACKUP_TARGET)
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    unused = [f for f in report.warnings if f["code"] == "backups.unused_target"]
    check("unused target: exactly ONE warning, not one per server", len(unused), 1)
    if unused:
        check("unused target: names the target from backups.yaml",
              unused[0]["entity"], "ftp-probe")
        check("unused target: attributed to backups.yaml",
              unused[0]["file"], "backups.yaml")

# The rule must stay SILENT once a server actually references the target, or it would
# be noise on a correctly configured inventory.
with temp_dir("inv") as tmpdir:
    write_inventory(tmpdir,
                    BASE_SERVER.replace("  backups: {",
                                        "  backups: {target_ref: ftp-probe, "),
                    backups=BACKUP_TARGET)
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check("unused target: silent when a server references it",
          [f["code"] for f in report.warnings if f["code"] == "backups.unused_target"],
          [])

# A server with no `backups` block at all must not trigger the unused-target rule:
# that is a different finding (server.backup), and conflating them would double-report.
with temp_dir("inv") as tmpdir:
    write_inventory(tmpdir, BASE_SERVER.replace("  backups: {enabled: true, "
                                                "target: somewhere, schedule: daily, "
                                                "last_restore_test: 2026-01-01}\n", ""),
                    backups=BACKUP_TARGET)
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check("unused target: fires when the only server has no reference",
          len([f for f in report.warnings if f["code"] == "backups.unused_target"]), 1)

with temp_dir("inv") as tmpdir:
    write_inventory(tmpdir, BASE_SERVER.replace("criticality: high", "criticality: nonsense"))
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("rejects bad criticality",
               any(f["code"] == "server.criticality" for f in report.errors))

with temp_dir("inv") as tmpdir:
    write_inventory(tmpdir, BASE_SERVER.replace(
        "  secrets_ref: \"vault://a\"\n", ""))
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("requires secrets_ref",
               any(f["code"] == "server.secrets" for f in report.errors))

with temp_dir("inv") as tmpdir:
    write_inventory(tmpdir, BASE_SERVER.replace(
        "  backups: {enabled: true, target: somewhere, schedule: daily, last_restore_test: 2026-01-01}\n",
        "  backups: {enabled: true, target: somewhere, schedule: daily}\n"))
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("requires a restore test",
               any(f["code"] == "server.backup.untested" for f in report.errors))

# Duplicate ids across files must be rejected (ambiguous references).
with temp_dir("inv") as tmpdir:
    write_inventory(
        tmpdir,
        BASE_SERVER + """- id: srv-b
  name: B
  provider: P
  status: active
  role: [db]
  environment: prod
  criticality: high
  criticality_reason: "fixture: second host, nothing depends on it"
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: somewhere, schedule: daily, last_restore_test: 2026-01-01}
  secrets_ref: "vault://b"
""",
        services="""- id: srv-a
  server_id: srv-a
  name: clash
  kind: native
  status: running
  purpose: "id collides with a server id"
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("rejects cross-file id collision",
               any(f["code"] == "id.crossfile" for f in report.errors))

# Port collision on one host.
with temp_dir("inv") as tmpdir:
    write_inventory(
        tmpdir, BASE_SERVER,
        services="""- id: svc-one
  server_id: srv-a
  name: one
  kind: native
  status: running
  purpose: "first"
  ports:
    - {proto: tcp, port: 8080, bind: "0.0.0.0", exposure: public, purpose: "x"}
- id: svc-two
  server_id: srv-a
  name: two
  kind: native
  status: running
  purpose: "second"
  ports:
    - {proto: tcp, port: 8080, bind: "0.0.0.0", exposure: private, purpose: "y"}
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("detects port collision",
               any(f["code"] == "port.collision" for f in report.errors))

# Dependency cycle.
with temp_dir("inv") as tmpdir:
    write_inventory(
        tmpdir, BASE_SERVER,
        services="""- id: svc-x
  server_id: srv-a
  name: x
  kind: native
  status: running
  purpose: "x"
  depends_on: [svc-y]
- id: svc-y
  server_id: srv-a
  name: y
  kind: native
  status: running
  purpose: "y"
  depends_on: [svc-x]
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("detects dependency cycle",
               any(f["code"] == "dep.cycle" for f in report.errors))

# Unknown reference.
with temp_dir("inv") as tmpdir:
    write_inventory(
        tmpdir, BASE_SERVER,
        services="""- id: svc-x
  server_id: srv-ghost
  name: x
  kind: native
  status: running
  purpose: "x"
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("detects unknown server reference",
               any(f["code"] == "service.server" for f in report.errors))

# Overlapping non-public networks are a warning, not an error.
with temp_dir("inv") as tmpdir:
    write_inventory(
        tmpdir, BASE_SERVER,
        networks="""- {id: net-1, name: one, cidr: 10.9.0.0/24, purpose: wireguard}
- {id: net-2, name: two, cidr: 10.9.0.128/25, purpose: management}
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
    check_true("detects network overlap",
               any(f["code"] == "network.overlap" for f in report.warnings))
    check("overlap is not an error", report.errors, [])

# A missing inventory directory is an error, not a crash.
report = validate.validate(os.path.join(TOOLS, "does-not-exist"), "nowhere", with_audit=False)
check_true("missing inventory reported", any(f["code"] == "inventory.load" for f in report.errors))


# ================================================================ audit drift
# The drift checks compare the inventory against parsed audit output. These use a
# synthetic audit so the behaviour is pinned without depending on the fixtures.
import json  # noqa: E402


def audit_for(host: str, **overrides) -> dict:
    base = {
        "host": host,
        "format": "collect.sh",
        "redacted": True,
        "sections_missing": [],
        "warnings": [],
        "facts": {
            "hostname": host,
            "listening": [],
            "public_binds": [],
            "docker_containers": [],
            "systemd_running": [],
        },
        "parsed": {},
    }
    base["facts"].update(overrides.pop("facts", {}))
    base["parsed"].update(overrides.pop("parsed", {}))
    base.update(overrides)
    return base


def drift(hosts_yaml, audit, services="[]\n"):
    """Run validation with one synthetic parsed audit in a scratch dir."""
    with temp_dir("drift") as tmpdir:
        parsed = os.path.join(tmpdir, "parsed")
        os.makedirs(parsed, exist_ok=True)
        write_inventory(tmpdir, hosts_yaml, services=services)
        with open(os.path.join(parsed, f"{audit['host']}.json"), "w",
                  encoding="utf-8", newline="\n") as handle:
            json.dump(audit, handle)
        return validate.validate(tmpdir, parsed, with_audit=True)


# An undocumented world-reachable port must be reported.
report = drift(BASE_SERVER, audit_for("srv-a", facts={
    "listening": [{"proto": "tcp", "port": 9000, "bind": "0.0.0.0", "wildcard": True,
                   "process": "watchtower"}],
    "public_binds": [{"proto": "tcp", "port": 9000, "bind": "0.0.0.0", "wildcard": True,
                      "process": "watchtower"}],
}))
check_true("drift: undocumented public port reported",
           any(f["code"] == "audit.port.undocumented" for f in report.warnings))

# The inventory's own SSH port is documented on the server, not as a service, so it
# must NOT be reported as undocumented.
report = drift(BASE_SERVER, audit_for("srv-a", facts={
    "listening": [{"proto": "tcp", "port": 22, "bind": "0.0.0.0", "wildcard": True,
                   "process": "sshd"}],
    "public_binds": [{"proto": "tcp", "port": 22, "bind": "0.0.0.0", "wildcard": True,
                      "process": "sshd"}],
}))
check("drift: documented SSH port is not flagged",
      [f for f in report.warnings if f["code"] == "audit.port.undocumented"], [])

# A container running but absent from containers.yaml.
report = drift(BASE_SERVER, audit_for("srv-a", facts={
    "docker_containers": [{"name": "watchtower", "status": "Up 3 days"}],
}))
check_true("drift: undocumented container reported",
           any(f["code"] == "audit.container.undocumented" for f in report.warnings))

# A container documented but not running.
with temp_dir("drift-missing") as tmpdir:
    parsed = os.path.join(tmpdir, "parsed")
    os.makedirs(parsed, exist_ok=True)
    write_inventory(tmpdir, BASE_SERVER,
                    containers="""- id: ctr-ghost
  server_id: srv-a
  name: ghost
  image: x
  tag: "1"
  restart_policy: unless-stopped
  update_policy: manual
  networks: [{name: net, mode: bridge}]
  volumes: [{host: /a, container: /b, mode: rw}]
""")
    with open(os.path.join(parsed, "srv-a.json"), "w", encoding="utf-8",
              newline="\n") as handle:
        json.dump(audit_for("srv-a", facts={"docker_containers": []}), handle)
    report = validate.validate(tmpdir, parsed, with_audit=True)
check_true("drift: documented-but-absent container reported",
           any(f["code"] == "audit.container.missing" for f in report.warnings))

# An unredacted --raw audit must be a hard error.
report = drift(BASE_SERVER, audit_for("srv-a", redacted=False))
check_true("drift: unredacted audit is an error",
           any(f["code"] == "audit.unredacted" for f in report.errors))

# An audit for a host that is not in servers.yaml.
report = drift(BASE_SERVER, audit_for("srv-ghost"))
check_true("drift: unknown host reported",
           any(f["code"] == "audit.unknownhost" for f in report.warnings))

# Firewall: installed but inactive is an error; undetermined is not.
report = drift(BASE_SERVER, audit_for("srv-a", parsed={
    "firewall": {"active": False, "tools": [{"name": "ufw", "active": False}]}}))
check_true("drift: inactive firewall is an error",
           any(f["code"] == "audit.firewall" for f in report.errors))

report = drift(BASE_SERVER, audit_for("srv-a", parsed={
    "firewall": {"active": True, "default_deny": True,
                 "tools": [{"name": "nftables", "active": True}]}}))
check("drift: healthy firewall produces no firewall finding",
      [f for f in report.findings if f["code"].startswith("audit.firewall")], [])

report = drift(BASE_SERVER, audit_for("srv-a", parsed={
    "firewall": {"active": None, "tools": [{"name": "ufw", "active": None}]}}))
check("drift: undetermined firewall is not an error",
      [f for f in report.errors if f["code"] == "audit.firewall"], [])

# sshd hardening signals.
report = drift(BASE_SERVER, audit_for("srv-a", facts={
    "sshd": {"port": 22, "password_authentication": "yes", "permit_root_login": "yes"}}))
check_true("drift: password auth flagged",
           any(f["code"] == "audit.ssh.password" for f in report.warnings))
check_true("drift: root login flagged",
           any(f["code"] == "audit.ssh.root" for f in report.warnings))

# An SSH port mismatch.
report = drift(BASE_SERVER, audit_for("srv-a", facts={"sshd": {"port": 2222}}))
check_true("drift: ssh port mismatch reported",
           any(f["code"] == "audit.ssh.port" for f in report.warnings))

# A full disk.
report = drift(BASE_SERVER, audit_for("srv-a", parsed={
    "disk_usage": [{"mount": "/", "use_percent_int": 94}]}))
check_true("drift: full disk reported",
           any(f["code"] == "audit.disk" for f in report.warnings))

# A service documented as running but absent from the active units.
report = drift(
    BASE_SERVER,
    audit_for("srv-a", facts={"systemd_running": []}),
    services="""- id: svc-x
  server_id: srv-a
  name: x
  kind: systemd
  unit: x.service
  status: running
  purpose: "x"
""")
check_true("drift: service not running reported",
           any(f["code"] == "audit.service.missing" for f in report.warnings))

# A host with no audit at all is an informational note, not a failure.
report = drift(BASE_SERVER, audit_for("srv-other"))
check_true("drift: unaudited host noted",
           any(f["code"] == "audit.host.missing" for f in report.findings))
check("drift: unaudited host is not an error", report.errors, [])


# ================================================================ port namespaces
# Two real-server bugs fixed here:
#  * a container's own bridge address is NOT a host bind, so a VPN-only DNS port
#    must not be reported as colliding with the host's own resolver on 53;
#  * a `kind: docker` service and the container it describes are one socket.
DOCKER_HOST = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  criticality_reason: "fixture: docker host, nothing depends on it"
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: t, schedule: s, last_restore_test: 2026-01-01}
  secrets_ref: "vault://a"
"""

with temp_dir("ns") as tmpdir:
    write_inventory(
        tmpdir, DOCKER_HOST,
        services="""- id: svc-host-dns
  server_id: srv-a
  name: host resolver
  kind: systemd
  unit: dnsmasq.service
  status: running
  purpose: "host DNS"
  ports:
    - {proto: udp, port: 53, bind: "0.0.0.0", exposure: public, allowed_from: any, purpose: "x"}
""",
        containers="""- id: ctr-dns
  server_id: srv-a
  name: adguard
  image: adguard/adguardhome
  tag: latest
  restart_policy: unless-stopped
  update_policy: manual
  networks: [{name: net, mode: bridge}]
  volumes: [{host: /a, container: /b, mode: rw}]
  ports:
    - {proto: udp, port: 53, bind: "172.24.77.24", exposure: vpn, allowed_from: net-x, purpose: "container DNS"}
""",
        networks="""- id: net-docker-x
  name: bridge
  cidr: 172.24.77.0/24
  purpose: docker-bridge
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)

check("container port on its own bridge does not collide with the host",
      [f for f in report.errors if f["code"] == "port.collision"], [])

# But a container port published to 0.0.0.0 DOES collide with a host listener.
with temp_dir("ns2") as tmpdir:
    write_inventory(
        tmpdir, DOCKER_HOST,
        services="""- id: svc-host-web
  server_id: srv-a
  name: host web
  kind: systemd
  unit: nginx.service
  status: running
  purpose: "host web"
  ports:
    - {proto: tcp, port: 8080, bind: "0.0.0.0", exposure: public, allowed_from: any, purpose: "x"}
""",
        containers="""- id: ctr-web
  server_id: srv-a
  name: web
  image: nginx
  tag: latest
  restart_policy: unless-stopped
  update_policy: manual
  networks: [{name: net, mode: bridge}]
  volumes: [{host: /a, container: /b, mode: rw}]
  ports:
    - {proto: tcp, port: 8080, bind: "0.0.0.0", exposure: public, allowed_from: any, purpose: "published"}
""",
        networks="""- id: net-docker-x
  name: bridge
  cidr: 172.24.77.0/24
  purpose: docker-bridge
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)

check_true("a container port published to 0.0.0.0 does collide with the host",
           any(f["code"] == "port.collision" for f in report.errors))

# A docker service and its own container must never be reported as colliding.
with temp_dir("ns3") as tmpdir:
    write_inventory(
        tmpdir, DOCKER_HOST,
        services="""- id: svc-t
  server_id: srv-a
  name: traefik
  kind: docker
  container_id: ctr-t
  status: running
  purpose: "proxy"
  ports:
    - {proto: tcp, port: 443, bind: "0.0.0.0", exposure: public, allowed_from: any, purpose: "x"}
""",
        containers="""- id: ctr-t
  server_id: srv-a
  name: traefik
  image: traefik
  tag: v3
  restart_policy: unless-stopped
  update_policy: manual
  networks: [{name: net, mode: bridge}]
  volumes: [{host: /a, container: /b, mode: rw}]
  ports:
    - {proto: tcp, port: 443, bind: "0.0.0.0", exposure: public, allowed_from: any, purpose: "x"}
""",
        networks="""- id: net-docker-x
  name: bridge
  cidr: 172.24.77.0/24
  purpose: docker-bridge
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)

check("a docker service and its own container are one socket, not a collision",
      [f for f in report.errors if f["code"] == "port.collision"], [])

# A prose value in the unit field is reported, not silently treated as a unit.
with temp_dir("ns4") as tmpdir:
    write_inventory(
        tmpdir, DOCKER_HOST,
        services="""- id: svc-x
  server_id: srv-a
  name: x
  kind: systemd
  unit: "wg-quick NOT FOUND in the audit"
  status: running
  purpose: "x"
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)
check_true("prose in the unit field is reported",
           any(f["code"] == "service.unit.invalid" for f in report.warnings))

# An enabled, not-failed unit absent from the running list is a note (oneshot),
# not a warning: apparmor.service behaves exactly this way on a real host.
with temp_dir("ns5") as tmpdir:
    write_inventory(
        tmpdir, DOCKER_HOST,
        services="""- id: svc-aa
  server_id: srv-a
  name: AppArmor
  kind: systemd
  unit: apparmor.service
  status: running
  purpose: "MAC"
""")
    parsed = os.path.join(tmpdir, "parsed")
    os.makedirs(parsed, exist_ok=True)
    with open(os.path.join(parsed, "srv-a.json"), "w", encoding="utf-8",
              newline="\n") as handle:
        json.dump(audit_for("srv-a", facts={"systemd_running": []},
                            parsed={"systemd_enabled": [{"unit": "apparmor.service"}]}),
                  handle)
    report = validate.validate(tmpdir, parsed, with_audit=True)

check("oneshot unit absent from --state=running is not a failure",
      [f for f in report.warnings if f["code"] == "audit.service.missing"], [])
check_true("oneshot unit is noted instead",
           any(f["code"] == "audit.service.oneshot" for f in report.findings))


# A client that authenticates with something of OURS must have a secrets_ref; a
# client that holds nothing of ours must not be nagged about one.
with temp_dir("cli") as tmpdir:
    write_inventory(
        tmpdir, BASE_SERVER,
        clients="""- id: cli-ours
  name: "Our workstation"
  type: workstation
  access_via: vpn
  connects_to: [srv-a]
  auth: "ssh-key"
- id: cli-theirs
  name: "Cloudflare DoT"
  type: external-service
  access_via: public
  connects_to: [srv-a]
  auth: "TLS"
- id: cli-scanners
  name: "Internet scanners"
  type: external-service
  access_via: public
  connects_to: [srv-a]
  auth: "нет (нежелательный трафик)"
""")
    report = validate.validate(tmpdir, os.path.join(tmpdir, "none"), with_audit=False)

secrets_findings = [f for f in report.warnings if f["code"] == "client.secrets"]
check("only the client holding our credential is nagged",
      [f["entity"] for f in secrets_findings], ["cli-ours"])


# ================================================================ port ranges
# Docker publishes ranges as ONE mapping (`-p 51822-51861:51822-51861/udp`), so the
# inventory documents `51822-51861` while the audit reports 40 separate sockets.
# Without expansion every port in the range looks undocumented — on a real hub this
# produced 140 spurious warnings that buried the genuine findings.
def drift_with_ports(ports_yaml, listening, public_binds, server_id="srv-a"):
    with temp_dir("rng") as tmpdir:
        parsed = os.path.join(tmpdir, "parsed")
        os.makedirs(parsed, exist_ok=True)
        write_inventory(tmpdir, BASE_SERVER, containers=ports_yaml)
        with open(os.path.join(parsed, "srv-a.json"), "w", encoding="utf-8",
                  newline="\n") as handle:
            json.dump(audit_for("srv-a", facts={
                "listening": listening, "public_binds": public_binds,
                "docker_containers": [],
            }), handle)
        return validate.validate(tmpdir, parsed, with_audit=True)


RANGE_CONTAINER = """- id: ctr-hub
  server_id: srv-a
  name: hub
  image: hub
  tag: latest
  restart_policy: unless-stopped
  update_policy: manual
  networks: [{name: net, mode: bridge}]
  volumes: [{host: /a, container: /b, mode: rw}]
  ports:
    - {proto: udp, port: "51822-51825", bind: "0.0.0.0", exposure: public, allowed_from: any, purpose: "peer range"}
"""

RANGE_LISTENING = [
    {"proto": "udp", "port": p, "bind": "0.0.0.0", "wildcard": True, "process": "dockerd"}
    for p in range(51822, 51826)
]

report = drift_with_ports(RANGE_CONTAINER, RANGE_LISTENING, RANGE_LISTENING)
check("a documented port range covers every port in it",
      [f for f in report.warnings if f["code"] == "audit.port.undocumented"], [])
check("a documented range is not reported as missing either",
      [f for f in report.warnings if f["code"] == "audit.port.missing"], [])

# A port just OUTSIDE the declared range must still be reported.
OUTSIDE = list(RANGE_LISTENING) + [
    {"proto": "udp", "port": 51826, "bind": "0.0.0.0", "wildcard": True, "process": "dockerd"}]
report = drift_with_ports(RANGE_CONTAINER, OUTSIDE, OUTSIDE)
undocumented = [f for f in report.warnings if f["code"] == "audit.port.undocumented"]
check("a port outside the declared range is still flagged", len(undocumented), 1)
check_true("the flagged port is the one outside the range",
           "51826" in undocumented[0]["message"])

# A range declared but NOT listening must be reported per port.
report = drift_with_ports(RANGE_CONTAINER, [], [])
missing = [f for f in report.warnings if f["code"] == "audit.port.missing"]
check("each port of a silent range is reported missing", len(missing), 4)

# Malformed ranges must not crash or expand absurdly.
check("an empty port expands to nothing", validate._expand_ports(""), set())
check("a single port expands to itself", validate._expand_ports("443"), {443})
check("a reversed range is ignored", validate._expand_ports("100-50"), set())
check("an absurd range is refused", validate._expand_ports("1-99999"), set())
check("a non-numeric value is ignored", validate._expand_ports("http"), set())
check("a range with spaces still parses", validate._expand_ports("80 - 82"), {80, 81, 82})


# ============================================== kernel-assigned (ephemeral) ports
# A WireGuard interface with no `ListenPort` gets a port from the kernel's ephemeral
# range at each start, so the number CHANGES ON EVERY REBOOT. Observed in the field:
# udp/45608 before a reboot, udp/52613 after.
#
# Recording a literal number produced two contradictory warnings after each reboot —
# the old port "not listening", the new port "undocumented" — so such an entry
# declares the RANGE with `ephemeral: true` instead.
EPHEMERAL_CONTAINER = """\
- id: ctr-eph
  server_id: srv-a
  name: eph
  image: eph
  tag: latest
  restart_policy: unless-stopped
  update_policy: manual
  networks: [{name: net, mode: bridge}]
  volumes: [{host: /a, container: /b, mode: rw}]
  ports:
    - {proto: udp, port: "32768-60999", ephemeral: true, bind: "0.0.0.0", exposure: public, allowed_from: any, purpose: "kernel-assigned"}
"""


def _eph(kernel_port):
    """Listening/public facts for a host whose kernel picked `kernel_port`."""
    entry = [{"proto": "udp", "port": kernel_port, "bind": "0.0.0.0",
              "wildcard": True, "process": None}]
    return drift_with_ports(EPHEMERAL_CONTAINER, entry, entry)


# A port the kernel picked INSIDE the declared range is documented.
report = _eph(52613)
check("an ephemeral range covers a port the kernel picked inside it",
      [f for f in report.warnings if f["code"] == "audit.port.undocumented"], [])
check("an ephemeral port is not reported as missing just because it moved",
      [f for f in report.warnings if f["code"] == "audit.port.missing"], [])

# The range must not swallow everything: a port OUTSIDE it is still a finding.
report = _eph(12345)
outside = [f for f in report.warnings if f["code"] == "audit.port.undocumented"]
check("a port outside the ephemeral range is still flagged", len(outside), 1)

# A DIFFERENT port in the range must be equally acceptable — that is the whole
# point, since the number changes on every reboot.
for candidate in (45608, 52613, 32768, 60999):
    report = _eph(candidate)
    check(f"udp/{candidate} inside the range is accepted",
          [f for f in report.warnings
           if f["code"] in ("audit.port.undocumented", "audit.port.missing")], [])

# The helpers must not expand a 28 000-port range into a set.
_inv = None
with temp_dir("eph") as tmpdir:
    write_inventory(tmpdir, BASE_SERVER, containers=EPHEMERAL_CONTAINER)
    import inventory as _inventory
    _inv = _inventory.Inventory(tmpdir)
    ranges = validate.ephemeral_ranges(_inv, "srv-a")
    check("an ephemeral range is listed as a range, not expanded",
          ranges, [("udp", 32768, 60999)])
    check("a port inside the range matches",
          validate.in_ephemeral_range(ranges, "udp", 52613), True)
    check("a port outside the range does not match",
          validate.in_ephemeral_range(ranges, "udp", 12345), False)
    check("the wrong protocol does not match",
          validate.in_ephemeral_range(ranges, "tcp", 52613), False)
    check("a non-numeric port does not match",
          validate.in_ephemeral_range(ranges, "udp", "http"), False)


# ================================================================ inventory ports
# `public_ports()` merges a host's services and containers. A container port is
# skipped when a service already accounts for it — and the comparison used the PORT
# NUMBER alone, so a container's `53/udp` disappeared whenever a service held
# `53/tcp`. The protocol is part of the identity.
import inventory as _inventory  # noqa: E402

INV_DIR = os.path.join(SCRATCH, "inv-ports")
os.makedirs(INV_DIR, exist_ok=True)


def _write(name, text):
    with open(os.path.join(INV_DIR, name), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


_write("meta.yaml", "project: t\ndata_status: verified\nupdated: 2026-01-01\n")
_write("servers.yaml", "- id: srv-a\n  name: A\n  provider: P\n  status: active\n"
                       "  role: [app]\n  environment: prod\n  criticality: high\n"
                       "  secrets_ref: vault://a\n")
_write("networks.yaml", "[]\n")
_write("clients.yaml", "[]\n")
_write("domains.yaml", "[]\n")
_write("interconnects.yaml", "[]\n")
_write("containers.yaml",
       "- id: ctr-a\n  name: A\n  server_id: srv-a\n  image: img\n  ports:\n"
       "    - {proto: udp, port: 53, bind: 0.0.0.0, exposure: public}\n"
       "    - {proto: tcp, port: 53, bind: 0.0.0.0, exposure: public}\n")
_write("services.yaml",
       "- id: svc-a\n  name: A\n  server_id: srv-a\n  ports:\n"
       "    - {proto: tcp, port: 53, bind: 0.0.0.0, exposure: public}\n")

_inv = _inventory.Inventory(INV_DIR)
_ports = _inv.public_ports("srv-a")
_pairs = sorted((p.get("proto"), p.get("port")) for _, p in _ports)
# Two entries: the service's tcp/53, and the container's udp/53. The container also
# declares tcp/53, but that IS the service's socket and is correctly folded in.
# Before the fix the container's udp/53 was dropped and only tcp/53 remained, so a
# DNS service reachable only over UDP vanished from the report.
check("inventory: container udp/53 survives a service on tcp/53", _pairs,
      [("tcp", 53), ("udp", 53)])

# The de-duplication must still WORK for the same protocol: a service and a
# container both declaring tcp/53 is one socket, not two.
_write("containers.yaml",
       "- id: ctr-a\n  name: A\n  server_id: srv-a\n  image: img\n  ports:\n"
       "    - {proto: tcp, port: 53, bind: 0.0.0.0, exposure: public}\n")
_inv2 = _inventory.Inventory(INV_DIR)
check("inventory: the same protocol and port is still de-duplicated",
      len(_inv2.public_ports("srv-a")), 1)

# A missing `proto` on either side compares as equal, so the same socket is not
# listed twice just because one record omitted the field.
check("inventory: a missing proto is treated as matching",
      _inventory._same_port({"port": 53}, {"port": 53, "proto": "tcp"}), True)
check("inventory: a different proto is not a match",
      _inventory._same_port({"port": 53, "proto": "udp"},
                            {"port": 53, "proto": "tcp"}), False)
check("inventory: a different port is not a match",
      _inventory._same_port({"port": 53, "proto": "tcp"},
                            {"port": 54, "proto": "tcp"}), False)


# ================================================================ validate roles
# `mermaid._role_label` renders web/media/proxy/gateway, but `validate` did not list
# them, so the inventory was warned about roles the toolkit fully supported.
_ROLE_SRC = open(os.path.join(TOOLS, "validate.py"), encoding="utf-8").read()
for _role in ("web", "media", "proxy", "gateway"):
    check(f"validate: role {_role!r} is accepted", f'"{_role}"' in _ROLE_SRC, True)
# And they must be roles mermaid can actually label, or the lists would have been
# made to agree by inventing roles.
_MERMAID_SRC = open(os.path.join(TOOLS, "mermaid.py"), encoding="utf-8").read()
for _role in ("web", "media", "proxy", "gateway"):
    check(f"mermaid: role {_role!r} has a label",
          f'"{_role}":' in _MERMAID_SRC, True)


# ================================================ audit drift: peer sources
# `check_audit_drift` reports WireGuard peers whose `allowed_ips` the inventory does
# not account for. Three peer sources feed it, and their DATA SHAPES DIFFER:
#
#   facts["wireguard"]             -> {"interfaces": [...], "peers": [...]}   (dict)
#   parsed["awg_status"]           -> {"interfaces": [...], "peers": [...]}   (dict)
#   facts["wireguard_containers"]  -> [ {container, peers: [...]}, ... ]       (list)
#
# The AmneziaWG branch iterated `parsed["awg_status"]` as if it were a list of
# interface dicts. Iterating a dict yields its STRING KEYS, so `isinstance(iface,
# dict)` was always False and the branch never reported anything — six real
# AmneziaWG peers across two hosts went unchecked. These tests pin all three shapes.

DRIFT_NETWORKS = """- id: net-wg
  name: wg0
  cidr: 10.50.0.0/24
  purpose: wireguard
  members:
    - {ip: 10.50.0.2}
"""


def _drift_audit(parsed=None, facts=None, redacted=True):
    """A minimal parsed-audit record, in the shape parse_audit.py produces."""
    return {
        "host": "srv-a",
        "format": "collect.sh",
        "redacted": redacted,
        "sections_found": sorted((parsed or {}).keys()),
        "sections_missing": [],
        "sections_not_applicable": [],
        "warnings": [],
        "parsed": parsed or {},
        "facts": facts or {},
    }


def _drift_findings(parsed=None, facts=None):
    with temp_dir("drift") as tmpdir:
        write_inventory(tmpdir, BASE_SERVER, networks=DRIFT_NETWORKS)
        inv = _inventory.Inventory(tmpdir)
        report = validate.Report()
        validate.check_audit_drift(inv, {"srv-a": _drift_audit(parsed, facts)}, report)
        return [f for f in report.findings if f["code"] == "audit.wg.undocumented"]


# --- shape 1: AmneziaWG. The peer lives in parsed["awg_status"]["peers"].
_awg_findings = _drift_findings(parsed={
    "awg_status": {
        "interfaces": [{"name": "awg0"}],
        "peers": [{"allowed_ips": ["10.99.0.5/32"]}],
    },
})
check("drift: an undocumented AmneziaWG peer is reported",
      len(_awg_findings), 1)
if _awg_findings:
    check_true("drift: the AmneziaWG finding names AmneziaWG",
               "AmneziaWG" in _awg_findings[0]["message"])
    check_true("drift: the AmneziaWG finding names the address",
               "10.99.0.5/32" in _awg_findings[0]["message"])
    # A single interface is unambiguous, so it is named.
    check_true("drift: a single awg interface is named in the message",
               "awg0" in _awg_findings[0]["message"])

# With SEVERAL interfaces the flat `peers` list does not say which peer belongs to
# which tunnel, so naming one would attribute the peer to the wrong interface.
_awg_multi = _drift_findings(parsed={
    "awg_status": {
        "interfaces": [{"name": "awg0"}, {"name": "awg1"}],
        "peers": [{"allowed_ips": ["10.99.0.9/32"]}],
    },
})
check("drift: a multi-interface AmneziaWG peer is still reported",
      len(_awg_multi), 1)
if _awg_multi:
    check_true("drift: no interface is named when several are present",
               "awg0" not in _awg_multi[0]["message"]
               and "awg1" not in _awg_multi[0]["message"])

# --- shape 2: a peer INSIDE a container. The peer lives under each list element.
_ctr_findings = _drift_findings(facts={
    "wireguard_containers": [
        {"container": "wiredash", "peers": [{"allowed_ips": ["10.99.0.6/32"]}]},
    ],
})
check("drift: an undocumented container peer is reported",
      len(_ctr_findings), 1)
if _ctr_findings:
    check_true("drift: the container finding names the container",
               "wiredash" in _ctr_findings[0]["message"])
    check_true("drift: the container finding names the address",
               "10.99.0.6/32" in _ctr_findings[0]["message"])

# --- shape 3: the HOST itself, the original source, must keep working.
_host_findings = _drift_findings(facts={
    "wireguard": {
        "interfaces": [{"name": "wg0"}],
        "peers": [{"allowed_ips": ["10.99.0.7/32"]}],
    },
})
check("drift: an undocumented host peer is still reported",
      len(_host_findings), 1)

# --- a DOCUMENTED peer must stay silent on every source, or the check is noise.
_documented = {"wireguard": {"peers": [{"allowed_ips": ["10.50.0.2/32"]}]},
               "wireguard_containers": [
                   {"container": "c", "peers": [{"allowed_ips": ["10.50.0.2/32"]}]}]}
check("drift: a documented host peer is silent",
      _drift_findings(facts=_documented), [])
check("drift: a documented AmneziaWG peer is silent",
      _drift_findings(parsed={"awg_status": {
          "interfaces": [{"name": "awg0"}],
          "peers": [{"allowed_ips": ["10.50.0.2/32"]}]}}), [])

# --- malformed / empty shapes must not crash. The fix reads a dict, so every one of
# these was a plausible input that the old iteration silently skipped.
for _label, _value in (("absent", None), ("empty dict", {}), ("a list", []),
                       ("a string", "nonsense"),
                       ("peers not a list", {"peers": "nonsense"}),
                       ("null fields", {"interfaces": None, "peers": None}),
                       ("peer not a dict", {"peers": ["nonsense"]})):
    try:
        _res = _drift_findings(parsed={"awg_status": _value})
        check(f"drift: awg_status of {_label} is handled without crashing",
              _res, [])
    except Exception as _exc:                     # noqa: BLE001 - the point
        check_true(f"drift: awg_status of {_label} crashed: "
                   f"{type(_exc).__name__}: {_exc}", False)


# ================================================================ report
if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    sys.exit(1)

print(f"ALL CHECK TESTS PASSED ({CHECKS} checks)")
