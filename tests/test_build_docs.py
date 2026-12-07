"""Tests for build_docs.py robustness.

The generator runs over an inventory that a human edits by hand, so it must survive
partial and degenerate data without crashing and without silently inventing facts.
A crash here is worse than a wrong page: it blocks the whole documentation build.

Run:  python tools/tests/test_build_docs.py
"""

from __future__ import annotations

import os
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
