"""Tests for the linting and validation layers.

Proves the checkers actually reject bad input — a linter that only ever prints
"PASSED" is worse than no linter, because it creates false confidence.

Run:  python tools/tests/test_checks.py
"""

from __future__ import annotations

import os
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


# ================================================================ report
if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    sys.exit(1)

print(f"ALL CHECK TESTS PASSED ({CHECKS} checks)")
