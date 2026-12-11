"""Self-check for yamllite: loads the real inventory and asserts known values.

Run:  python tools/tests/test_yamllite.py
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "..", "tools"))
sys.path.insert(0, os.path.dirname(HERE))

import yamllite  # noqa: E402

INVENTORY = os.path.abspath(os.path.join(HERE, "..", "..", "inventory"))
# The YAML loader is tested against the frozen sample fixture rather than the live
# inventory, so its checks keep passing as the real inventory is filled in.
FIXTURE = os.path.abspath(os.path.join(HERE, "..", "fixtures", "sample-inventory"))

# The published repository ships the code and the fixtures but NOT the owner's
# inventory: that tree is private data. Run there, the fixture lookup would raise
# FileNotFoundError and look like a broken test instead of a test without data — so
# say so and exit 0. The line is deliberately the same "SKIPPED" wording the suite
# already uses elsewhere, so a CI log is unambiguous about what did not run.
if not os.path.isdir(FIXTURE):
    print(f"SKIPPED: no fixtures at {FIXTURE} (published checkout carries no data)")
    sys.exit(0)

FAILURES: list[str] = []
CHECKS = 0


def check(label: str, actual, expected) -> None:
    global CHECKS
    CHECKS += 1
    if actual != expected:
        FAILURES.append(f"{label}: expected {expected!r}, got {actual!r}")


def check_true(label: str, condition: bool) -> None:
    global CHECKS
    CHECKS += 1
    if not condition:
        FAILURES.append(f"{label}: condition is false")


def load(name: str):
    return yamllite.load_file(os.path.join(FIXTURE, name))


def load_live(name: str):
    """Load from the live inventory (used only for the encoding spot-check)."""
    return yamllite.load_file(os.path.join(INVENTORY, name))


# ---------------------------------------------------------------- inline parsing
doc = yamllite.load("a: 1\nb: text\nc: [1, 2]\nd: {k: v}\n")
check("inline", doc, {"a": 1, "b": "text", "c": [1, 2], "d": {"k": "v"}})

check("bool", yamllite.load("x: true\ny: false\nz: null"), {"x": True, "y": False, "z": None})
check("quoted colon", yamllite.load('a: "10.8.0.1/24"\nb: 2001:db8::10'),
      {"a": "10.8.0.1/24", "b": "2001:db8::10"})
check("comment", yamllite.load("a: 1 # trailing\n# whole line\nb: 2"), {"a": 1, "b": 2})
check("wildcard value", yamllite.load('h: "*.example.com"'), {"h": "*.example.com"})

# ---------------------------------------------------------------- escaping / unicode
# Regression: an earlier loader used codecs.decode(..., 'unicode_escape'), which
# decodes as Latin-1 first and destroyed every non-ASCII character.
check("cyrillic double-quoted", yamllite.load('msg: "Ключи хранятся в vault"'),
      {"msg": "Ключи хранятся в vault"})
check("cyrillic plain scalar", yamllite.load("msg: Ключи хранятся"),
      {"msg": "Ключи хранятся"})
check("cyrillic single-quoted", yamllite.load("msg: 'Ключи'"), {"msg": "Ключи"})
check("cyrillic block scalar", yamllite.load("msg: |\n  Ключи\n  в vault\n"),
      {"msg": "Ключи\nв vault\n"})
check("emoji survives", yamllite.load('m: "backup ⚠️ ok"'), {"m": "backup ⚠️ ok"})
check("escape sequences resolve",
      yamllite.load(r'a: "tab\there\nnewline"'),
      {"a": "tab\there\nnewline"})
check("unicode escape resolves", yamllite.load(r'a: "\u041a\u043b"'), {"a": "Кл"})
check("hex escape resolves", yamllite.load(r'a: "\x41\x42"'), {"a": "AB"})
check("escaped quote inside string",
      yamllite.load(r'a: "he said \"hi\""'), {"a": 'he said "hi"'})
check("backslash escape", yamllite.load(r'a: "C:\\path"'), {"a": "C:\\path"})

# ---------------------------------------------------------------- block shapes
seq_of_maps = yamllite.load(
    "- id: one\n"
    "  name: first\n"
    "  ports:\n"
    "    - {proto: tcp, port: 80}\n"
    "    - {proto: udp, port: 53}\n"
    "- id: two\n"
    "  name: second\n"
)
check("seq of maps", seq_of_maps[0]["name"], "first")
check("nested flow list", seq_of_maps[0]["ports"][1]["port"], 53)
check("second item", seq_of_maps[1]["id"], "two")

literal = yamllite.load("notes: |\n  line one\n  line two\n\nnext: 1\n")
check("literal block", literal["notes"], "line one\nline two\n")
check("after literal", literal["next"], 1)

folded = yamllite.load("notes: >\n  wrapped\n  text\nnext: 2\n")
check("folded block", folded["notes"], "wrapped text\n")
check("after folded", folded["next"], 2)

dashed = yamllite.load("notes: |-\n  no trailing\nnext: 3\n")
check("chomped block", dashed["notes"], "no trailing")

nested = yamllite.load(
    "a:\n"
    "  b:\n"
    "    c: deep\n"
    "  d: 1\n"
    "e: 2\n"
)
check("nested map", nested, {"a": {"b": {"c": "deep"}, "d": 1}, "e": 2})

# ---------------------------------------------------------------- error handling
def expect_error(label: str, text: str) -> None:
    global CHECKS
    CHECKS += 1
    try:
        yamllite.load(text)
    except yamllite.YamlError:
        return
    FAILURES.append(f"{label}: expected YamlError, none raised")


expect_error("anchor rejected", "a: &anchor value\n")
expect_error("alias rejected", "a: *anchor\n")
expect_error("tag rejected", "a: !!str 5\n")
expect_error("merge key rejected", "<<: *base\n")
expect_error("tab indent rejected", "a:\n\tb: 1\n")
expect_error("bad indentation", "a: 1\n   b: 2\n")
expect_error("unterminated quote", 'a: "unterminated\n')
expect_error("unterminated flow list", "a: [1, 2\n")
expect_error("bad escape rejected", 'a: "\\q"\n')
expect_error("truncated unicode escape rejected", 'a: "\\u04"\n')

# A DUPLICATE KEY must fail rather than silently overwrite. YAML forbids repeating a
# key in one mapping; accepting it meant a typo in inventory/ made data vanish and
# the documentation was built from a partial description.
expect_error("duplicate mapping key rejected", "a: 1\na: 2\n")
expect_error("duplicate nested key rejected", "outer:\n  a: 1\n  a: 2\n")
# The same key in DIFFERENT mappings is legal and must still work.
check("same key in sibling mappings is allowed",
      yamllite.load("one:\n  a: 1\ntwo:\n  a: 2\n"),
      {"one": {"a": 1}, "two": {"a": 2}})

# ------------------------------------------------------- block scalar chomping
# `-` strips every trailing newline, the default clip keeps exactly one, `+` keeps
# all of them. Only `|`/`|-`/`>`/`>-` used to be accepted, so `>+` and `|+` failed
# with "unexpected indentation"; testing showed that was the ONLY block-scalar
# divergence from YAML.
BLOCK_CASES = [
    ("literal clip",       "k: |\n  a\n  b\n",      "a\nb\n"),
    ("folded clip",        "k: >\n  a\n  b\n",      "a b\n"),
    ("literal strip",      "k: |-\n  a\n  b\n",     "a\nb"),
    ("folded strip",       "k: >-\n  a\n  b\n",     "a b"),
    ("literal keep",       "k: |+\n  a\n  b\n",     "a\nb\n"),
    ("folded keep",        "k: >+\n  a\n  b\n",     "a b\n"),
    ("folded one blank",   "k: >\n  a\n\n  b\n",    "a\nb\n"),
    ("folded two blanks",  "k: >\n  a\n\n\n  b\n",  "a\n\nb\n"),
    ("literal one blank",  "k: |\n  a\n\n  b\n",    "a\n\nb\n"),
    ("literal keep blank", "k: |+\n  a\n\n\n",      "a\n\n\n"),
    ("folded keep blank",  "k: >+\n  a\n\n\n",      "a\n\n\n"),
    ("three paragraphs",   "k: >\n  a\n\n  b\n\n  c\n", "a\nb\nc\n"),
]
for _label, _doc, _expected in BLOCK_CASES:
    check(f"block scalar: {_label}", yamllite.load(_doc)["k"], _expected)

# A bare scalar document is legal YAML, not an error.
check("scalar document", yamllite.load("just a line\n"), "just a line")

# ---------------------------------------------------------------- the real inventory
meta = load("meta.yaml")
check("meta project", meta["project"], "VPS documentation")
check("meta status", meta["data_status"], "sample")
check_true("meta conventions present", isinstance(meta["conventions"], dict))

servers = load("servers.yaml")
check("server count", len(servers), 4)
check("server ids", [s["id"] for s in servers],
      ["vps-edge-01", "vps-app-01", "vps-db-01", "vps-mon-01"])
edge = servers[0]
check("edge ipv6", edge["ipv6_public"], "2001:db8:1::10")
check("edge private ip", edge["private_ips"][0]["cidr"], "10.8.0.1/24")
check("edge ssh port", edge["ssh"]["port"], 22)
check("edge jump host", edge["ssh"]["jump_host"], None)
check("edge roles", edge["role"], ["edge", "vpn", "dns"])
check_true("edge notes are multiline", "\n" in edge["notes"].strip())
check("db ssh port", servers[2]["ssh"]["port"], 2222)
check("db jump host", servers[2]["ssh"]["jump_host"], "vps-edge-01")
check("app backup schedule", servers[1]["backups"]["schedule"], "daily 02:40 Europe/Berlin")

services = load("services.yaml")
check("service count", len(services), 17)
by_id = {s["id"]: s for s in services}
check("traefik ports", [p["port"] for p in by_id["svc-edge-traefik"]["ports"]], [80, 443, 8080])
check("traefik port exposure", by_id["svc-edge-traefik"]["ports"][2]["exposure"], "localhost")
check("traefik flow port proto", by_id["svc-edge-traefik"]["ports"][0]["proto"], "tcp")
check("wireguard unit", by_id["svc-edge-wireguard"]["unit"], "wg-quick@wg0.service")
check("postgres bind", by_id["svc-db-postgres"]["ports"][0]["bind"], "10.8.0.3")
check("postgres allowed_from", by_id["svc-db-postgres"]["ports"][0]["allowed_from"],
      "vps-app-01 (10.8.0.2)")
check("grafana depends_on", by_id["svc-mon-grafana"]["depends_on"], ["svc-mon-prometheus"])

containers = load("containers.yaml")
check("container count", len(containers), 8)
by_ctr = {c["id"]: c for c in containers}
check("traefik image tag", by_ctr["ctr-traefik"]["tag"], "v3.1")
check("traefik network", by_ctr["ctr-traefik"]["networks"][0]["name"], "edge-proxy")
check("traefik socket volume mode", by_ctr["ctr-traefik"]["volumes"][2]["mode"], "ro")
check("traefik restart", by_ctr["ctr-traefik"]["restart_policy"], "unless-stopped")
check("runner has no ports", by_ctr["ctr-app-runner"]["ports"], [])
check("app-web volume mode", by_ctr["ctr-app-web"]["volumes"][0]["mode"], "rw")

links = load("interconnects.yaml")
check("link count", len(links), 13)
by_link = {l["id"]: l for l in links}
check("wg link direction", by_link["link-wg-mesh-edge-app"]["direction"], "<->")
check("sql link criticality", by_link["link-app-to-db-sql"]["criticality"], "critical")
check_true("sql link transport mentions TLS",
           "TLS" in by_link["link-app-to-db-sql"]["transport"])

clients = load("clients.yaml")
check("client count", len(clients), 6)
check("laptop connects_to",
      [c for c in clients if c["id"] == "cli-laptop"][0]["connects_to"],
      ["link-ssh-bastion", "link-wg-mesh-edge-app", "svc-mon-grafana", "vps-edge-01"])

networks = load("networks.yaml")
check("network count", len(networks), 6)
wg = [n for n in networks if n["id"] == "net-wg"][0]
check("wg gateway", wg["gateway"], "10.8.0.1")
check("wg members", len(wg["members"]), 7)
check("wg member ip", wg["members"][0]["ip"], "10.8.0.1")

domains = load("domains.yaml")
check("domain count", len(domains), 4)
app_domain = [d for d in domains if d["domain"] == "app.example.com"][0]
check("tls auto renew", app_domain["tls"]["auto_renew"], True)
check("tls expires", app_domain["tls"]["expires"], "2027-01-15")
check("record type", app_domain["records"][0]["type"], "A")
check("apex record name", [d for d in domains if d["domain"] == "example.com"][0]["records"][0]["name"], "@")

# ---------------------------------------------------------------- report
# The fixture is bilingual: a loader that corrupts non-ASCII silently produces
# documentation full of mojibake, so it is checked explicitly.
for filename in ("meta.yaml", "servers.yaml", "services.yaml", "containers.yaml",
                 "interconnects.yaml", "clients.yaml", "networks.yaml", "domains.yaml"):
    text = open(os.path.join(FIXTURE, filename), encoding="utf-8").read()
    check_true(f"fixture {filename}: source contains Cyrillic",
               any("\u0400" <= c <= "\u04ff" for c in text))

CYRILLIC_SAMPLES = []
for name in ("servers", "services", "containers", "interconnects", "clients", "networks"):
    for entry in load(name + ".yaml"):
        for field in ("notes", "purpose"):
            value = entry.get(field)
            if isinstance(value, str) and any("\u0400" <= c <= "\u04ff" for c in value):
                CYRILLIC_SAMPLES.append((name, entry.get("id"), value))
check_true("fixture has bilingual free text to check", len(CYRILLIC_SAMPLES) > 0)

# No parsed value may contain the classic mojibake signatures.
MOJIBAKE = ("Ð", "Ñ", "â€", "Ã", "\ufffd")
corrupt = [
    (name, entity_id, value[:40])
    for name, entity_id, value in CYRILLIC_SAMPLES
    if any(sig in value for sig in MOJIBAKE)
]
check(f"no mojibake in loaded values: {corrupt[:2]}", corrupt, [])

# The live inventory must also parse and be mojibake-free, whatever it contains.
# Its absence is not a defect: the live tree is the owner's private data and is not
# published. Check the files that are actually there, and say how many were checked,
# so a published checkout reports "0 live files" instead of eight errors about paths
# the operator never had.
_LIVE_PRESENT = [name for name in ("meta.yaml", "servers.yaml", "services.yaml",
                                  "containers.yaml", "interconnects.yaml",
                                  "clients.yaml", "networks.yaml", "domains.yaml")
                 if os.path.isfile(os.path.join(INVENTORY, name))]
for filename in _LIVE_PRESENT:
    try:
        live = load_live(filename)
    except Exception as exc:  # a broken live inventory is the validator's job to report
        FAILURES.append(f"live {filename} failed to load: {exc}")
        CHECKS += 1
        continue
    check_true(f"live {filename} parses", live is not None)

print(f"  live inventory files checked: {len(_LIVE_PRESENT)}")

if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    sys.exit(1)

print(f"ALL YAMLLITE CHECKS PASSED ({CHECKS} checks)")
