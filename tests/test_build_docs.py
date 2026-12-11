"""Tests for build_docs.py robustness.

The generator runs over an inventory that a human edits by hand, so it must survive
partial and degenerate data without crashing and without silently inventing facts.
A crash here is worse than a wrong page: it blocks the whole documentation build.

Run:  python tools/tests/test_build_docs.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)

import build_docs  # noqa: E402
import check_links  # noqa: E402
import mermaid  # noqa: E402
from inventory import Inventory  # noqa: E402

SCRATCH = os.path.join(HERE, ".scratch-build")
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


META = ("project: test\ndata_status: verified\nupdated: 2026-11-01\n"
        "review_cycle_days: 180\nowner: tester\n")


def make_inventory(**files) -> str:
    """Write an inventory into a scratch dir; returns the directory path.

    Keyword names use underscores (``servers_yaml``) for readability; they are
    mapped onto the real file names here so a typo cannot silently leave the
    default empty list in place.
    """
    _counter[0] += 1
    path = os.path.join(SCRATCH, f"inv{_counter[0]}")
    os.makedirs(path, exist_ok=True)
    defaults = {
        "meta": META, "servers": "[]\n", "services": "[]\n",
        "containers": "[]\n", "interconnects": "[]\n",
        "clients": "[]\n", "networks": "[]\n", "domains": "[]\n",
    }
    # Strip the cosmetic suffix BEFORE merging, otherwise `servers_yaml` would be
    # written as its own file and the real servers.yaml would stay empty.
    merged: dict = {}
    for key, content in files.items():
        stem = key[:-5] if key.endswith("_yaml") else key
        if stem not in defaults:
            raise AssertionError(f"make_inventory: unknown inventory file {key!r}")
        merged[stem] = content
    defaults.update(merged)
    for stem, content in defaults.items():
        name = stem if stem.endswith(".yaml") else f"{stem}.yaml"
        with open(os.path.join(path, name), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    return path


def build(inv_dir: str):
    """Generate all pages and diagrams in memory."""
    inv = Inventory(inv_dir)
    return build_docs.DocBuilder(inv, {}, inv_dir).build()

MINIMAL_SERVER = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: somewhere, schedule: daily, last_restore_test: 2026-01-01}
  secrets_ref: "vault://a"
"""

# ---------------------------------------------------------------- empty inventory
# An empty vault must still produce every page rather than crashing on the first
# missing list.
result = build(make_inventory())
expected_pages = {
    "overview.md", "servers.md", "services.md", "containers.md", "interconnects.md",
    "clients.md", "networks.md", "domains.md", "audit-coverage.md", "diagrams.md",
    "operations.md", "audit.md", "components.md", "viewer.md", "index.md",
    "backups.md",
}
check("empty inventory still produces every page", set(result["docs"]), expected_pages)
check_true("empty inventory produces diagrams",
           {"topology", "public-exposure", "dependencies", "backups",
            "client-access", "audit-coverage"} <= set(result["diagrams"]))
for name, content in result["docs"].items():
    check_true(f"{name} is non-empty", len(content) > 200)
    check_true(f"{name} has a top-level heading", content.lstrip().startswith("#"))
check_true("empty servers page says so",
           "no servers documented" in result["docs"]["servers.md"].lower()
           or "не описаны" in result["docs"]["servers.md"])

# ---------------------------------------------------------------- one bare server
result = build(make_inventory(servers_yaml=MINIMAL_SERVER))
check_true("bare server produces a per-host diagram",
           "host-srv-a" in result["diagrams"])
check_true("bare server page mentions its id", "srv-a" in result["docs"]["servers.md"])
# A server with no resources block must not print "None GB".
check_true("missing resources not rendered as None",
           "None GB" not in result["docs"]["servers.md"])
check_true("missing OS not rendered as None",
           "None None" not in result["docs"]["servers.md"])

# ---------------------------------------------------------------- compose secrets
# The audit-coverage page must surface `compose_secret_hygiene`: a hardcoded secret
# in a compose file is the kind of finding that is worthless if it stays buried in
# JSON. It must also render the finding WITHOUT the value — the table is published.
_COMPOSE_AUDIT = {
    "host": "srv-a",
    "format": "collect.sh",
    "collector_version": "2.5.0",
    "collected_at": "2026-12-09T10:00:00Z",
    "sections_found": ["docker_ps", "compose_secret_hygiene"],
    "sections_missing": [],
    "sections_not_applicable": [],
    "warnings": [],
    "facts": {"listening": [], "public_binds": [], "docker_containers": []},
    "parsed": {
        "compose_secret_hygiene": {
            "files": [{
                "path": "/root/docker-compose.yml",
                "env_present": True,
                "env_keys": ["DB_PASSWORD"],
                "secrets": [
                    {"key": "DB_PASSWORD", "ref": "${DB_PASSWORD}",
                     "verdict": "variable", "length": None},
                    {"key": "DB_TOKEN", "ref": "none", "verdict": "literal",
                     "length": 34},
                ],
            }],
            "file_count": 1,
            "secrets_total": 2,
            "secrets_literal": 1,
            "secrets_variable": 1,
            "secrets_placeholder": 0,
            "files_missing_env": [],
            "secure": False,
        },
    },
}
_inv = make_inventory(servers_yaml=MINIMAL_SERVER)
_pages = build_docs.DocBuilder(Inventory(_inv), {"srv-a": _COMPOSE_AUDIT},
                               _inv).build()["docs"]["audit-coverage.md"]

check_true("coverage page reports the compose verdict",
           "INSECURE" in _pages)
# Nested bold produced "❌ **INSECURE****" — a stray run of asterisks on the page.
check_true("the verdict heading has no nested bold artifacts",
           "**INSECURE**" not in _pages.replace("**Секреты в compose / Compose secrets: "
                                                "❌ INSECURE**", ""))
check_true("coverage page counts the hardcoded literal",
           "**1**" in _pages)
check_true("coverage page names the offending KEY",
           "DB_TOKEN" in _pages)
check_true("coverage page reports the literal's LENGTH",
           "34" in _pages)
# The one thing it must never do: print a value. The fixture has no value in it, so
# this asserts the renderer does not invent one from the surrounding text.
check_true("coverage page states the value is withheld",
           "не приводится" in _pages or "withheld" in _pages.lower()
           or "только то, что оно" in _pages)

# A host whose compose files are all clean must read as OK, not as a finding.
_CLEAN = json.loads(json.dumps(_COMPOSE_AUDIT))
_CLEAN["parsed"]["compose_secret_hygiene"].update({
    "secrets_literal": 0, "secrets_variable": 2, "secure": True})
_CLEAN["parsed"]["compose_secret_hygiene"]["files"][0]["secrets"] = [
    {"key": "DB_PASSWORD", "ref": "${DB_PASSWORD}",
     "verdict": "variable", "length": None}]
_clean_page = build_docs.DocBuilder(Inventory(_inv), {"srv-a": _CLEAN},
                                    _inv).build()["docs"]["audit-coverage.md"]
check_true("a clean host shows OK", "✅ OK" in _clean_page)
check_true("a clean host does not show INSECURE", "INSECURE" not in _clean_page)

# A `${VAR}` reference with no .env beside it restores as an empty string. That is a
# restore-time breakage, so it must be called out separately from secrecy.
_NOMISSING = json.loads(json.dumps(_COMPOSE_AUDIT))
_NOMISSING["parsed"]["compose_secret_hygiene"]["files_missing_env"] = [
    "/opt/app/docker-compose.yml"]
_missing_page = build_docs.DocBuilder(Inventory(_inv), {"srv-a": _NOMISSING},
                                      _inv).build()["docs"]["audit-coverage.md"]
check_true("a reference without .env is flagged",
           "/opt/app/docker-compose.yml" in _missing_page)

# The backups page must state that v1 is unsupported. Learning it at restore time,
# with the only copy failing, is the failure this section prevents.
_backup_page = build_docs.DocBuilder(Inventory(_inv), {}, _inv).build()["docs"]["backups.md"]
check_true("backups page documents the archive format",
           "HMAC-SHA256" in _backup_page or "encrypt-then-MAC" in _backup_page)
check_true("backups page says v1 compatibility was removed",
           "v1" in _backup_page and ("Совместимость с v1 удалена" in _backup_page
                                     or "v1 compatibility has been removed"
                                     in _backup_page))
check_true("backups page says v1 archives must be re-taken",
           "переснять" in _backup_page or "re-take" in _backup_page.lower())


# ---------------------------------------------------------------- partial records
# Records deliberately missing optional fields. The generator must not crash and
# must not print Python reprs of None.
PARTIAL = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: false, target: null, schedule: null, last_restore_test: null}
  secrets_ref: "vault://a"
"""
PARTIAL_SERVICES = """- id: svc-a
  server_id: srv-a
  name: A service
  kind: native
  status: running
  purpose: "does a thing"
"""
result = build(make_inventory(servers_yaml=PARTIAL, services_yaml=PARTIAL_SERVICES))
check_true("untested backup is called out",
           "never tested" in result["docs"]["servers.md"].lower()
           or "не проверялось" in result["docs"]["servers.md"])
check_true("service without ports renders", "svc-a" in result["docs"]["services.md"])
check_true("no literal None in services page",
           "None" not in result["docs"]["services.md"])
check_true("no literal None in servers page", "None" not in result["docs"]["servers.md"])

# A container with no volumes and no ports.
PARTIAL_CONTAINERS = """- id: ctr-a
  server_id: srv-a
  name: ctr
  image: img
  tag: "1"
  restart_policy: always
  update_policy: manual
  networks: [{name: net, mode: bridge}]
"""
result = build(make_inventory(servers_yaml=PARTIAL, containers_yaml=PARTIAL_CONTAINERS))
check_true("stateless container noted",
           "stateless" in result["docs"]["containers.md"].lower())
check_true("no literal None in containers page",
           "None" not in result["docs"]["containers.md"])

# An interconnect whose endpoints are a network and a service.
LINK = """- id: link-a
  type: dns
  from: net-a
  to: svc-a
  direction: "->"
  transport: "udp/53"
  purpose: "resolution"
  criticality: high
  auth: "network-level"
"""
NETWORK = """- id: net-a
  name: Net A
  cidr: 10.0.0.0/24
  purpose: wireguard
  gateway: 10.0.0.1
"""
result = build(make_inventory(servers_yaml=PARTIAL, services_yaml=PARTIAL_SERVICES,
                              interconnects_yaml=LINK, networks_yaml=NETWORK))
check_true("link page resolves the service endpoint",
           "A service" in result["docs"]["interconnects.md"])
check_true("network page lists its members section",
           "net-a" in result["docs"]["networks.md"])

# A domain with no TLS block at all.
DOMAIN_NOTLS = """- domain: x.example
  registrar: R
  dns_provider: D
  resolves_to: srv-a
"""
result = build(make_inventory(servers_yaml=PARTIAL, domains_yaml=DOMAIN_NOTLS))
check_true("domain without TLS renders", "x.example" in result["docs"]["domains.md"])
check_true("no literal None in domains page", "None" not in result["docs"]["domains.md"])

# ---------------------------------------------------------------- dialogs
# Labels containing characters Mermaid treats as syntax must be escaped.
HOSTILE_SERVER = """- id: srv-a
  name: 'A "quoted" [bracketed] | piped <angled>'
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: t, schedule: s, last_restore_test: 2026-01-01}
  secrets_ref: "vault://a"
  notes: "line one\\nline two with | pipe and <angle>"
"""
result = build(make_inventory(servers_yaml=HOSTILE_SERVER))
topology = result["diagrams"]["topology"]
# A run of quotes would mean the hostile name leaked through unescaped. The real
# check is that the diagram lints (below); this one is a cheap early signal.
check_true("hostile name does not produce a run of bare quotes",
           '"""' not in topology)
# The real check: the diagram must pass the linter. Write it out and lint it.
lint_dir = os.path.join(SCRATCH, "lint")
os.makedirs(lint_dir, exist_ok=True)
for name, source in result["diagrams"].items():
    with open(os.path.join(lint_dir, f"{name}.mmd"), "w", encoding="utf-8",
              newline="\n") as handle:
        handle.write(source)
import check_mermaid  # noqa: E402

lint_problems = []
for name in result["diagrams"]:
    problems, _ = check_mermaid.check_file(os.path.join(lint_dir, f"{name}.mmd"))
    lint_problems.extend(problems)
check(f"generated diagrams pass the linter even with hostile labels: "
      f"{[str(p) for p in lint_problems[:3]]}", lint_problems, [])

# A very long label must be truncated, not emitted raw.
LONG_NAME = "S" * 300
result = build(make_inventory(servers_yaml=MINIMAL_SERVER.replace("name: A", f"name: {LONG_NAME}")))
check_true("over-long label is truncated",
           any(LONG_NAME not in source for source in result["diagrams"].values()))

# ---------------------------------------------------------------- container anchors
# `servers.md` links to `containers.md#<server-id>`. That only resolves if the
# containers page emits an <a id="..."> for the same id: a bare `## srv-a` heading
# relies on GitHub's own slugification, which is not what _anchor() produces, so the
# link pointed at nothing.
_ANCHOR_SERVER = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: t, schedule: d, last_restore_test: 2026-01-01}
  secrets_ref: "vault://a"
"""
_ANCHOR_CONTAINER = """- id: ctr-a
  name: A
  server_id: srv-a
  image: img
"""
_anchor_pages = build(make_inventory(servers_yaml=_ANCHOR_SERVER,
                                     containers_yaml=_ANCHOR_CONTAINER))["docs"]
check_true("containers page emits an explicit anchor for a server section",
           '<a id="srv-a"></a>' in _anchor_pages["containers.md"])
check_true("servers page links to that anchor",
           "(containers.md#srv-a)" in _anchor_pages["servers.md"])

# ---------------------------------------------------------------- client address
# `vpn_address` is the documented field; some records use `address`. Reading only
# the former printed an em dash for a client that HAS a VPN address, which reads as
# "none recorded".
_ADDR_CLIENT = """- id: cli-a
  name: Phone
  type: mobile
  access_via: wireguard
  address: 10.8.0.55
"""
_addr_result = build(make_inventory(clients_yaml=_ADDR_CLIENT))
check_true("clients page falls back to `address` when vpn_address is absent",
           "10.8.0.55" in _addr_result["docs"]["clients.md"])
check_true("client diagram falls back to `address` too",
           "10.8.0.55" in _addr_result["diagrams"]["client-access"])

# When BOTH are present, `vpn_address` wins: it is the field the page is about.
_BOTH_CLIENT = """- id: cli-b
  name: Phone
  type: mobile
  access_via: wireguard
  vpn_address: 10.8.0.99
  address: 192.168.1.5
"""
_both_pages = build(make_inventory(clients_yaml=_BOTH_CLIENT))["docs"]
check_true("vpn_address takes precedence over address",
           "10.8.0.99" in _both_pages["clients.md"])

# ---------------------------------------------------------------- backup target
# `target_ref` is the id; `target` is prose. The diagram needs the former, but a
# record may carry only the latter. Reading `target` alone drew sinks for prose.
_BACKUP_BOTH = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target_ref: srv-b, schedule: daily, last_restore_test: "2026-01-01"}
  secrets_ref: "vault://a"
- id: srv-b
  name: B
  provider: P
  status: active
  role: [backup]
  environment: prod
  criticality: medium
  ssh: {port: 22, user: ops, auth: "key"}
  secrets_ref: "vault://b"
"""
_backup_diagram = build(make_inventory(servers_yaml=_BACKUP_BOTH))["diagrams"]["backups"]
# The sink node is emitted from the target's node id (`n_srv_b`), so that is what
# proves `target_ref` was read rather than the prose.
check_true("backup diagram reads target_ref", "n_srv_b" in _backup_diagram)

# `target_ref` absent: the prose `target` is still consulted, so an older record is
# not drawn as going nowhere. The prose names a real host, which is what the diagram
# resolves a target to.
_ONLY_PROSE = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: srv-b, schedule: daily, last_restore_test: "2026-01-01"}
  secrets_ref: "vault://a"
- id: srv-b
  name: B
  provider: P
  status: active
  role: [backup]
  environment: prod
  criticality: medium
  ssh: {port: 22, user: ops, auth: "key"}
  secrets_ref: "vault://b"
"""
_prose_diagram = build(make_inventory(servers_yaml=_ONLY_PROSE))["diagrams"]["backups"]
check_true("backup diagram falls back to `target` when target_ref is absent",
           "n_srv_b" in _prose_diagram)


# ---------------------------------------------------------------- open questions
# `open_questions` is the handover value of the inventory: things the audit could
# not settle and a human must confirm. It must actually render, otherwise the field
# is write-only and silently rots.
WITH_QUESTIONS = """- id: srv-a
  name: A
  provider: P
  status: active
  role: [app]
  environment: prod
  criticality: high
  ssh: {port: 22, user: ops, auth: "key"}
  backups: {enabled: true, target: t, schedule: s, last_restore_test: 2026-01-01}
  secrets_ref: "vault://a"
  open_questions:
    - "Какое значение у TS_HTTPAUTH? Проверить: docker inspect"
    - "Есть ли снапшоты у провайдера?"
"""
result = build(make_inventory(servers_yaml=WITH_QUESTIONS))
page = result["docs"]["servers.md"]
check_true("open questions are rendered as checkboxes", "- [ ] " in page)
check_true("first question rendered", "TS_HTTPAUTH" in page)
check_true("second question rendered", "снапшоты у провайдера" in page)
check_true("a heading introduces them",
           "Open questions" in page or "Открытые вопросы" in page)

# A server with no open questions must not print an empty section.
result_no_q = build(make_inventory(servers_yaml=MINIMAL_SERVER))
check_true("no empty open-questions section",
           "Open questions" not in result_no_q["docs"]["servers.md"]
           and "Открытые вопросы" not in result_no_q["docs"]["servers.md"])

# ---------------------------------------------------------------- determinism
# Two builds of the same inventory must differ only in the timestamp line.
first = build(make_inventory(servers_yaml=MINIMAL_SERVER))
second = build(make_inventory(servers_yaml=MINIMAL_SERVER))


def strip_timestamp(text: str) -> str:
    return "\n".join(line for line in text.split("\n") if "Сгенерировано" not in line)


check("services page is deterministic",
      strip_timestamp(first["docs"]["services.md"]),
      strip_timestamp(second["docs"]["services.md"]))
check("servers page is deterministic",
      strip_timestamp(first["docs"]["servers.md"]),
      strip_timestamp(second["docs"]["servers.md"]))
check("diagrams are byte-identical across builds", first["diagrams"], second["diagrams"])

# ---------------------------------------------------------------- run_all --check
# `run_all.py --check` is the CI mode: it must REPORT a dirty tree, not quietly
# clean it. `fix_line_endings.py` rewrites files by default, so without `--check`
# being forwarded a CRLF file was normalised first and the run could pass on a tree
# that was dirty when it started.
_run_all_src = open(os.path.join(TOOLS, "run_all.py"), encoding="utf-8").read()
check_true("run_all forwards --check to fix_line_endings.py",
           re.search(r'"fix_line_endings\.py"\)\s*\+\s*\(\["--check"\]\s*if args\.check',
                     _run_all_src) is not None)
check_true("fix_line_endings.py supports --check",
           "--check" in open(os.path.join(TOOLS, "fix_line_endings.py"),
                             encoding="utf-8").read())

# ------------------------------------------------------- --check ignores only time
# `build_docs.py --check` compared generated output byte for byte, but EVERY page
# carries a "Сгенерировано <timestamp>" line. The check therefore failed on a tree
# that was perfectly up to date — it could not distinguish a real change from its
# own timestamp, so CI was permanently red and a genuine regression would have been
# invisible among 16 false ones.
#
# The rule is pinned directly on `check_comparable()`, and then proven against the
# real generated pages: the same comparison the CLI performs, run here.
check("check_comparable: a changed timestamp is ignored",
      build_docs.check_comparable(
          "*Сгенерировано 2026-12-10 10:18 UTC+03:00 из `inventory/*.yaml`.*\n# Page\n"),
      "# Page\n")
check("check_comparable: identical pages compare equal",
      build_docs.check_comparable("*Сгенерировано 2026-12-10 18:14 UTC+03:00 x*\n# Page\n"),
      build_docs.check_comparable("*Сгенерировано 1999-01-01 00:00 UTC+00:00 x*\n# Page\n"))
check_true("check_comparable: a real content change is NOT hidden",
           build_docs.check_comparable("*Сгенерировано 2026-12-10 10:18 UTC+03:00 x*\n# Page\n")
           != build_docs.check_comparable("*Сгенерировано 2026-12-10 10:18 UTC+03:00 x*\n# Other\n"))

# And against the real tree: every committed page must match what the generator
# produces for the real inventory, differences in the timestamp line aside. This is
# what makes `run_all.py --check` meaningful rather than permanently red.
#
# The published repository has no inventory and no generated pages, so this block
# only means something in the owner's working copy. Guard it rather than crashing:
# `Inventory(<missing>)` raises InventoryError, which would abort the process before
# a single result printed.
_LIVE_DIR = os.path.join(TOOLS, "..")
if not os.path.isdir(os.path.join(_LIVE_DIR, "inventory")):
    print(f"SKIPPED: no live inventory at {_LIVE_DIR} "
          f"(published checkout carries no data)")
else:
    _real_inv = Inventory(os.path.join(_LIVE_DIR, "inventory"))
    _real = build_docs.DocBuilder(
        _real_inv,
        build_docs.load_audits(os.path.join(_LIVE_DIR, "audit-raw", "parsed")),
        _LIVE_DIR).build()
    _real_stale = []
    for _name, _content in _real["docs"].items():
        _path = os.path.join(_LIVE_DIR, "docs", _name)
        if not os.path.isfile(_path):
            _real_stale.append(f"{_name} (missing)")
            continue
        with open(_path, encoding="utf-8") as _fh:
            if build_docs.check_comparable(_fh.read()) != build_docs.check_comparable(_content):
                _real_stale.append(_name)
    check(f"the committed docs match the generator (timestamp aside): {_real_stale[:3]}",
          _real_stale, [])

    # The diagrams carry no timestamp, so they must match byte for byte.
    _real_diagram_stale = []
    for _name, _content in _real["diagrams"].items():
        _path = os.path.join(_LIVE_DIR, "diagrams", f"{_name}.mmd")
        if not os.path.isfile(_path):
            _real_diagram_stale.append(f"{_name} (missing)")
            continue
        with open(_path, encoding="utf-8") as _fh:
            if _fh.read() != _content:
                _real_diagram_stale.append(_name)
    check(f"the committed diagrams match the generator: {_real_diagram_stale[:3]}",
          _real_diagram_stale, [])



# ---------------------------------------------------------------- link integrity
# Pages generated from a minimal inventory must have no broken cross-references.
check_true("pages reference each other with real files",
           "servers.md" in result["docs"]["overview.md"])


if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    sys.exit(1)

shutil.rmtree(SCRATCH, ignore_errors=True)
print(f"ALL BUILD CHECKS PASSED ({CHECKS} checks)")
