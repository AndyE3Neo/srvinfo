"""validate.py — check the inventory for contradictions, then check it against the audit.

Two independent layers:

1. **Internal integrity** — ids, references, port collisions, dependency cycles,
   overlapping networks, missing security/backup declarations, stale review dates.
2. **Audit drift** — compares the hand-written inventory with the parsed collector
   output in ``audit-raw/parsed/``: a host that is not reachable, a public port the
   inventory forgot, a container that is not documented, a service that has stopped.

Drift findings are reported separately from integrity errors, because an audit may
legitimately be older than the inventory. Only integrity errors fail the build by
default.

Usage
-----
    python tools/validate.py                 # integrity + drift (if any audits exist)
    python tools/validate.py --no-audit      # integrity only
    python tools/validate.py --json          # machine-readable report
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from inventory import (CRITICALITY_ORDER, EXPOSURE_ORDER, Inventory, InventoryError,
                       cidr_overlap, format_port, parse_date, ports_conflict)

SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2}
VALID_KINDS = {"systemd", "docker", "native", "external"}
VALID_CONTAINER_NETWORK_MODES = {"bridge", "host", "macvlan", "overlay", "none"}
VALID_STATUSES = {"running", "stopped", "planned", "retired"}
VALID_LINK_TYPES = {"wireguard", "ssh-tunnel", "db-replication", "backup", "monitoring",
                    "dns", "http-api", "reverse-proxy", "smtp", "file-share", "mesh-vpn"}
VALID_CLIENT_ACCESS = {"public", "vpn", "bastion", "none"}
VALID_NETWORK_PURPOSES = {"public", "wireguard", "docker-bridge", "db-replication",
                          "management", "backup"}
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
# A real systemd unit name: name@instance.service, name.service, name.timer ...
UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@:_.\\-]+\.(service|socket|timer|mount|target|path|slice)$")

# Health thresholds used when checking audit drift.
MAX_DISK_USED_PERCENT = 85


class Report:
    def __init__(self):
        self.findings: list[dict] = []

    def add(self, severity: str, code: str, message: str, *, entity=None, file=None):
        self.findings.append({
            "severity": severity,
            "code": code,
            "message": message,
            "entity": entity,
            "file": file,
        })

    def error(self, code, message, **kwargs):
        self.add("error", code, message, **kwargs)

    def warning(self, code, message, **kwargs):
        self.add("warning", code, message, **kwargs)

    def info(self, code, message, **kwargs):
        self.add("info", code, message, **kwargs)

    def by_severity(self, severity):
        return [f for f in self.findings if f["severity"] == severity]

    @property
    def errors(self):
        return self.by_severity("error")

    @property
    def warnings(self):
        return self.by_severity("warning")

    @property
    def ok(self):
        return not self.errors


# ------------------------------------------------------------------ integrity

def check_basics(inv: Inventory, report: Report) -> None:
    """Required top-level metadata."""
    if not inv.meta:
        report.error("meta.empty", "meta.yaml is empty")
        return
    status = inv.data_status
    if status not in ("sample", "partial", "verified"):
        report.error("meta.status", f"data_status must be sample|partial|verified, got {status!r}")
    elif status == "sample":
        report.warning("meta.sample",
                       "inventory still contains sample data — generated documentation "
                       "describes an EXAMPLE fleet, not the real one")
    if not parse_date(inv.meta.get("updated")):
        report.error("meta.updated", "meta.updated must be a YYYY-MM-DD date")
    if not isinstance(inv.meta.get("review_cycle_days"), int):
        report.error("meta.cycle", "review_cycle_days must be an integer")
    if not inv.meta.get("owner"):
        report.error("meta.owner", "meta.owner is required")
    if inv.is_stale():
        report.warning("meta.stale",
                       f"inventory was last updated {inv.staleness_days()} days ago, "
                       f"beyond the {inv.meta.get('review_cycle_days')}-day review cycle")


def check_unique_ids(inv: Inventory, report: Report) -> None:
    tables = [
        ("servers.yaml", [s.get("id") for s in inv.servers], "server"),
        ("services.yaml", [s.get("id") for s in inv.services], "service"),
        ("containers.yaml", [c.get("id") for c in inv.containers], "container"),
        ("interconnects.yaml", [l.get("id") for l in inv.interconnects], "interconnect"),
        ("clients.yaml", [c.get("id") for c in inv.clients], "client"),
        ("networks.yaml", [n.get("id") for n in inv.networks], "network"),
    ]
    for filename, ids, kind in tables:
        seen = {}
        for position, entity_id in enumerate(ids, start=1):
            if not entity_id:
                report.error("id.missing", f"{kind} #{position} has no id", file=filename)
                continue
            if not SLUG_RE.match(str(entity_id)):
                report.error("id.slug",
                             f"{kind} id {entity_id!r} is not a valid slug "
                             f"(lowercase letters, digits, hyphens)",
                             entity=entity_id, file=filename)
            if entity_id in seen:
                report.error("id.duplicate",
                             f"{kind} id {entity_id!r} is used more than once "
                             f"(entries {seen[entity_id]} and {position})",
                             entity=entity_id, file=filename)
            seen[entity_id] = position

    # ids must also be unique ACROSS files, otherwise references are ambiguous.
    all_ids: dict[str, str] = {}
    for filename, ids, kind in tables:
        for entity_id in ids:
            if not entity_id:
                continue
            if entity_id in all_ids and all_ids[entity_id] != kind:
                report.error("id.crossfile",
                             f"id {entity_id!r} is used as both a {all_ids[entity_id]} "
                             f"and a {kind}; references to it are ambiguous",
                             entity=entity_id, file=filename)
            all_ids[entity_id] = kind
    for domain in inv.domains:
        if not domain.get("domain"):
            report.error("id.missing", "domain entry without a domain name", file="domains.yaml")


def check_servers(inv: Inventory, report: Report) -> None:
    # `web`, `media`, `proxy` and `gateway` are missing here but PRESENT in
    # mermaid._role_label, which renders them as "веб", "медиа", "прокси" and
    # "шлюз". The inventory was therefore warned about roles the diagrams fully
    # support — the warning said "unrecognised" about something the toolkit
    # recognised. The two lists must agree; this one is the authority.
    #
    # The four were added to match mermaid._role_label, which already handles them.
    valid_roles = {"edge", "app", "db", "monitoring", "backup", "dns", "mail", "vpn",
                   "ci", "storage", "web", "media", "proxy", "gateway"}
    for server in inv.servers:
        server_id = server.get("id", "?")
        for field in ("name", "provider", "status", "role", "environment", "criticality"):
            if server.get(field) in (None, "", []):
                report.error("server.required",
                             f"server {server_id} is missing required field {field!r}",
                             entity=server_id, file="servers.yaml")
        for role in server.get("role") or []:
            if role not in valid_roles:
                report.warning("server.role",
                               f"server {server_id} has unrecognised role {role!r}",
                               entity=server_id, file="servers.yaml")
        if server.get("criticality") not in CRITICALITY_ORDER:
            report.error("server.criticality",
                         f"server {server_id} has invalid criticality "
                         f"{server.get('criticality')!r}",
                         entity=server_id, file="servers.yaml")

        # A critical or high rating MUST carry its reason. The field is a judgement,
        # not a measurement, and the schema says it drives RTO/RPO and backup
        # expectations — so a reader has to be able to see WHY. Without this, the
        # diagram showed a "critical" badge that nothing in the data explained.
        if server.get("criticality") in ("critical", "high") \
                and not str(server.get("criticality_reason") or "").strip():
            report.error("server.criticality_reason",
                         f"server {server_id} is rated {server['criticality']!r} with "
                         f"no criticality_reason: state what breaks and what does not "
                         f"when this host is down",
                         entity=server_id, file="servers.yaml")

        ssh = server.get("ssh") or {}
        for field in ("port", "user", "auth"):
            if not ssh.get(field):
                report.error("server.ssh",
                             f"server {server_id} ssh.{field} is required",
                             entity=server_id, file="servers.yaml")
        if ssh.get("jump_host"):
            if not inv.server(ssh["jump_host"]):
                report.error("server.jump",
                             f"server {server_id} jumps through unknown host "
                             f"{ssh['jump_host']!r}",
                             entity=server_id, file="servers.yaml")
            elif ssh["jump_host"] == server_id:
                report.error("server.jump.self",
                             f"server {server_id} is its own jump host",
                             entity=server_id, file="servers.yaml")

        # Credentials must be referenced, never stored.
        secrets_ref = server.get("secrets_ref")
        if not secrets_ref:
            report.error("server.secrets",
                         f"server {server_id} has no secrets_ref: document WHERE its "
                         f"credentials live", entity=server_id, file="servers.yaml")
        elif not str(secrets_ref).startswith(("vault://", "1password://", "bitwarden://",
                                              "keepass://", "sops://", "file://")):
            report.warning("server.secrets.scheme",
                           f"server {server_id} secrets_ref {secrets_ref!r} does not use a "
                           f"recognised scheme (vault://, sops://, ...)",
                           entity=server_id, file="servers.yaml")

        if not server.get("backups"):
            report.error("server.backup",
                         f"server {server_id} has no backups block: state explicitly "
                         f"whether it is backed up", entity=server_id, file="servers.yaml")
        else:
            backups = server["backups"]
            if backups.get("enabled") and not backups.get("last_restore_test"):
                report.error("server.backup.untested",
                             f"server {server_id} claims backups but has no "
                             f"last_restore_test: an untested backup is not a backup",
                             entity=server_id, file="servers.yaml")
            if backups.get("enabled") is None:
                report.error("server.backup.enabled",
                             f"server {server_id} backups.enabled must be true or false",
                             entity=server_id, file="servers.yaml")
        if server.get("status") != "retired" and not server.get("monitoring"):
            report.warning("server.monitoring",
                           f"server {server_id} is active but has no monitoring block",
                           entity=server_id, file="servers.yaml")

        # A host superseded by another is a decommission candidate. The link must
        # resolve, and an active superseded host is worth a decision rather than
        # silently running on.
        superseded_by = server.get("superseded_by")
        if superseded_by:
            if not inv.server(superseded_by):
                report.error("server.superseded.unknown",
                             f"server {server_id} is superseded_by {superseded_by!r}, "
                             f"which is not a known server",
                             entity=server_id, file="servers.yaml")
            elif superseded_by == server_id:
                report.error("server.superseded.self",
                             f"server {server_id} is superseded by itself",
                             entity=server_id, file="servers.yaml")
            elif server.get("status") == "active":
                report.warning("server.superseded.active",
                               f"server {server_id} is marked superseded_by "
                               f"{superseded_by} but still has status active: decide "
                               f"whether to decommission it or drop the link",
                               entity=server_id, file="servers.yaml")

    # A backup TARGET that exists but is wired to nothing is worth surfacing: the
    # per-server rule accepts `enabled: false` as a complete answer, so "no host is
    # backed up anywhere" passes silently even once storage is available.
    #
    # OUTSIDE the loop above. Inside it, the same fact was reported once per server —
    # five identical warnings for one condition — and the message named `ftp-owner`
    # literally, which would be wrong the moment a second target was added.
    #
    # The test is `target_ref` ONLY. `target` is free prose describing where backups
    # SHOULD go ("Работающего бэкапа нет…"), so accepting it as a reference made the
    # rule unreachable: every host has a `target` string, so the condition was always
    # false and the warning could never fire. Only `target_ref` names a real entry in
    # backups.yaml.
    if inv.backups and not any(
            isinstance(s.get("backups"), dict)
            and s["backups"].get("target_ref")
            for s in inv.active_servers()):
        first_target = inv.backups[0].get("id", "backups")
        report.warning("backups.unused_target",
                       f"{len(inv.backups)} backup target(s) are declared in "
                       f"backups.yaml but no active server references one via "
                       f"backups.target_ref: the storage exists and nothing is "
                       f"copied to it",
                       entity=first_target, file="backups.yaml")


def check_services(inv: Inventory, report: Report) -> None:
    for service in inv.services:
        service_id = service.get("id", "?")
        server_id = service.get("server_id")
        if not inv.server(server_id):
            report.error("service.server",
                         f"service {service_id} points at unknown server {server_id!r}",
                         entity=service_id, file="services.yaml")
        kind = service.get("kind")
        if kind not in VALID_KINDS:
            report.error("service.kind",
                         f"service {service_id} has invalid kind {kind!r}",
                         entity=service_id, file="services.yaml")
        if service.get("status") and service["status"] not in VALID_STATUSES:
            report.error("service.status",
                         f"service {service_id} has invalid status {service['status']!r}",
                         entity=service_id, file="services.yaml")
        if kind == "systemd" and not service.get("unit"):
            report.error("service.unit",
                         f"service {service_id} is a systemd service but declares no unit",
                         entity=service_id, file="services.yaml")
        # A `unit` holding prose ("wg-quick not found in the audit") means the
        # inventory is recording an open question in a structured field. That breaks
        # every downstream check that tries to match it against real units, so it is
        # reported here rather than only during audit comparison.
        if service.get("unit") and not UNIT_NAME_RE.match(str(service["unit"])):
            report.warning("service.unit.invalid",
                           f"service {service_id} has {service['unit']!r} in its unit "
                           f"field, which is not a systemd unit name — if the unit is "
                           f"unknown, leave the field empty and explain in notes",
                           entity=service_id, file="services.yaml")
        if kind == "docker":
            container_id = service.get("container_id")
            if not container_id:
                report.error("service.container",
                             f"service {service_id} is a docker service but declares no "
                             f"container_id", entity=service_id, file="services.yaml")
            else:
                container = inv.get("container", container_id)
                if not container:
                    report.error("service.container.unknown",
                                 f"service {service_id} references unknown container "
                                 f"{container_id!r}", entity=service_id, file="services.yaml")
                elif container.get("server_id") != server_id:
                    report.error("service.container.host",
                                 f"service {service_id} runs on {server_id} but its container "
                                 f"{container_id} is defined on {container.get('server_id')}",
                                 entity=service_id, file="services.yaml")
        if not service.get("purpose"):
            report.warning("service.purpose",
                           f"service {service_id} has no purpose line",
                           entity=service_id, file="services.yaml")

        for port in service.get("ports") or []:
            exposure = port.get("exposure")
            if exposure not in EXPOSURE_ORDER:
                report.error("port.exposure",
                             f"service {service_id} port {port.get('port')} has invalid "
                             f"exposure {exposure!r}", entity=service_id, file="services.yaml")
            if not port.get("purpose"):
                report.warning("port.purpose",
                               f"service {service_id} port {port.get('port')} has no purpose",
                               entity=service_id, file="services.yaml")
            allowed = port.get("allowed_from")
            if exposure in ("vpn", "private") and not allowed:
                report.warning("port.allowed_from",
                               f"service {service_id} port {port.get('port')} is restricted "
                               f"but does not say allowed_from",
                               entity=service_id, file="services.yaml")
            if allowed and allowed not in ("any", "anywhere", "localhost"):
                # allowed_from may name a host, a network, or a host with an address.
                token = str(allowed).split("(")[0].strip()
                if not (inv.get("server", token) or inv.get("network", token)
                        or inv.get("client", token) or "/" in token or token.startswith("10.")
                        or re.match(r"^\d+\.\d+\.\d+\.\d+$", token)):
                    report.warning("port.allowed_from.unknown",
                                   f"service {service_id} port {port.get('port')} allows "
                                   f"{allowed!r}, which matches no known host or network",
                                   entity=service_id, file="services.yaml")
        if not service.get("backup"):
            report.warning("service.backup",
                           f"service {service_id} has no backup block: say whether its data "
                           f"is covered or why it needs none",
                           entity=service_id, file="services.yaml")


def check_containers(inv: Inventory, report: Report) -> None:
    for container in inv.containers:
        container_id = container.get("id", "?")
        server_id = container.get("server_id")
        if not inv.server(server_id):
            report.error("container.server",
                         f"container {container_id} points at unknown server {server_id!r}",
                         entity=container_id, file="containers.yaml")
        for field in ("name", "image", "tag", "restart_policy", "update_policy"):
            if not container.get(field):
                report.error("container.required",
                             f"container {container_id} is missing required field {field!r}",
                             entity=container_id, file="containers.yaml")
        if container.get("update_policy") not in ("manual", "watchtower", "renovate", "pinned"):
            report.error("container.update",
                         f"container {container_id} has invalid update_policy "
                         f"{container.get('update_policy')!r}",
                         entity=container_id, file="containers.yaml")
        if not container.get("networks"):
            report.warning("container.networks",
                           f"container {container_id} declares no networks",
                           entity=container_id, file="containers.yaml")
        for network in container.get("networks") or []:
            if network.get("mode") not in VALID_CONTAINER_NETWORK_MODES:
                report.error("container.network.mode",
                             f"container {container_id} network {network.get('name')!r} has "
                             f"invalid mode {network.get('mode')!r}",
                             entity=container_id, file="containers.yaml")
        if not container.get("volumes") and not container.get("ports"):
            report.warning("container.state",
                           f"container {container_id} has no volumes and no ports: "
                           f"confirm it really is stateless",
                           entity=container_id, file="containers.yaml")
        for volume in container.get("volumes") or []:
            if volume.get("mode") not in ("rw", "ro"):
                report.error("container.volume.mode",
                             f"container {container_id} volume {volume.get('host')} has "
                             f"invalid mode {volume.get('mode')!r} (expected rw or ro)",
                             entity=container_id, file="containers.yaml")
            if str(volume.get("container", "")).endswith("docker.sock") \
                    and volume.get("mode") == "rw":
                report.warning("container.socket.rw",
                               f"container {container_id} mounts the Docker socket "
                               f"read-write: that is root-equivalent access to the host",
                               entity=container_id, file="containers.yaml")
        if container.get("restart_policy") in (None, "no") and \
                container.get("status") != "planned":
            report.warning("container.restart",
                           f"container {container_id} has restart_policy "
                           f"{container.get('restart_policy')!r}: it will not come back "
                           f"after a reboot", entity=container_id, file="containers.yaml")


def _in_container_subnet(inv: Inventory, server_id: str, address: str) -> bool:
    """Is this bind address inside one of the host's Docker bridge subnets?

    A container port bound to e.g. 172.24.77.24 is only reachable from that bridge,
    so it cannot collide with a host-namespace listener.

    Membership is decided by REAL CIDR containment. The previous version compared the
    first two octets as a string, which answers "same /16" rather than "inside this
    network": it treated 10.20.30.40 as inside a 10.99.0.0/24 bridge, and any private
    range sharing a /16 prefix was accepted as a container address.
    """
    import ipaddress
    try:
        candidate = ipaddress.ip_address(str(address).split("/")[0])
    except ValueError:
        return False
    for network in inv.networks:
        if network.get("purpose") != "docker-bridge":
            continue
        cidr = str(network.get("cidr") or "")
        if not cidr:
            continue
        try:
            if candidate in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def check_ports(inv: Inventory, report: Report) -> None:
    """Two processes cannot bind the same socket in the same network namespace.

    Container ports live in the container's own namespace, so they only conflict
    with host ports when they are actually PUBLISHED to the host (`-p 825:51825`).
    A bare `53/udp` in `docker ps` is merely exposed inside the container network
    and cannot collide with the host's own dnsmasq on 53. Collisions are therefore
    checked among services (host namespace) and among containers separately, plus
    across the two only for published ports.
    """
    for server in inv.servers:
        server_id = server["id"]

        host_ports = []
        for service in inv.services_of(server_id):
            for port in service.get("ports") or []:
                host_ports.append((service, port, f"service {service.get('id')}"))

        container_ports = []
        for container in inv.containers_of(server_id):
            for port in container.get("ports") or []:
                # A container port reaches the HOST network namespace only when it
                # is published to a host address. Docker's `-p 172.24.77.24:53:53`
                # binds the host interface, but a port bound to the container's own
                # bridge address (or left to the container network) stays inside the
                # container namespace. Judging by `exposure` alone would wrongly
                # report a VPN-only DNS port as a host-level collision.
                bind = str(port.get("bind") or "")
                published = bool(bind) and bind not in (
                    "127.0.0.1", "::1", "localhost") and not _in_container_subnet(
                    inv, server_id, bind)
                container_ports.append(
                    (container, port, f"container {container.get('id')}", published))

        def collide(entries, scope):
            for index, left in enumerate(entries):
                for right in entries[index + 1:]:
                    left_owner, left_port = left[0], left[1]
                    right_owner, right_port = right[0], right[1]
                    if left_owner.get("id") == right_owner.get("id"):
                        continue
                    if not ports_conflict(left_port, right_port):
                        continue
                    # A `kind: docker` service and the container it describes are
                    # the SAME listening socket seen from two angles.
                    if left_owner.get("container_id") == right_owner.get("id"):
                        continue
                    if right_owner.get("container_id") == left_owner.get("id"):
                        continue
                    report.error("port.collision",
                                 f"{server_id}: {left[2]} and {right[2]} both bind "
                                 f"{format_port(left_port)} ({scope})",
                                 entity=server_id, file="services.yaml")

        collide(host_ports, "host network namespace")

        # Across namespaces only published container ports can clash with the host.
        for container, port, label, published in container_ports:
            if not published:
                continue
            for service, host_port, host_label in host_ports:
                if service.get("container_id") == container.get("id"):
                    continue
                if ports_conflict(host_port, port):
                    report.error("port.collision",
                                 f"{server_id}: {host_label} and {label} both bind "
                                 f"{format_port(host_port)} on the host "
                                 f"(the container port is published)",
                                 entity=server_id, file="services.yaml")

    # Every public port must be deliberate: it either has a justification or a
    # firewall rule. Anything else is a finding.
    for server in inv.active_servers():
        server_id = server["id"]
        for owner, port in inv.public_ports(server_id):
            if not port.get("purpose"):
                report.warning("port.public.unjustified",
                               f"{server_id}: public port {format_port(port)} on "
                               f"{owner.get('id')} has no stated purpose",
                               entity=server_id, file="services.yaml")
    if not any(inv.public_ports(s["id"]) for s in inv.active_servers()):
        report.warning("ports.none_public",
                       "no host declares a public port: if any service really is "
                       "internet-facing, the inventory is incomplete")


def check_dependencies(inv: Inventory, report: Report) -> None:
    """Cycles in service and container dependency graphs."""
    graphs = [
        ("service", inv.services, "services.yaml"),
        ("container", inv.containers, "containers.yaml"),
    ]
    for kind, items, filename in graphs:
        table = {item.get("id"): item for item in items if item.get("id")}
        for item in items:
            for dependency in item.get("depends_on") or []:
                if dependency in table:
                    continue
                # A service may depend on a container it is the public face of;
                # the two files describe one deployment, so ids cross-reference.
                other_kind = "container" if kind == "service" else "service"
                if inv.get(other_kind, dependency):
                    continue
                report.error("dep.unknown",
                             f"{kind} {item.get('id')} depends on unknown {kind} "
                             f"{dependency!r}", entity=item.get("id"), file=filename)

        WHITE, GREY, BLACK = 0, 1, 2
        colour = {key: WHITE for key in table}

        def visit(node, path):
            colour[node] = GREY
            for dependency in table[node].get("depends_on") or []:
                if dependency not in table:
                    continue
                if colour[dependency] == GREY:
                    cycle = " -> ".join(path + [node, dependency])
                    report.error("dep.cycle",
                                 f"{kind} dependency cycle: {cycle}",
                                 entity=node, file=filename)
                elif colour[dependency] == WHITE:
                    visit(dependency, path + [node])
            colour[node] = BLACK

        for node in table:
            if colour[node] == WHITE:
                visit(node, [])

        if kind == "service":
            for item in items:
                for dependency in item.get("depends_on") or []:
                    other = table.get(dependency)
                    if other and other.get("server_id") != item.get("server_id"):
                        report.info("dep.crosshost",
                                    f"service {item.get('id')} on {item.get('server_id')} "
                                    f"depends on {dependency} on {other.get('server_id')}: "
                                    f"that link must appear in interconnects.yaml",
                                    entity=item.get("id"), file=filename)


def check_interconnects(inv: Inventory, report: Report) -> None:
    for link in inv.interconnects:
        link_id = link.get("id", "?")
        for field in ("type", "from", "to", "direction", "transport", "purpose",
                      "criticality", "auth"):
            if not link.get(field):
                report.error("link.required",
                             f"interconnect {link_id} is missing required field {field!r}",
                             entity=link_id, file="interconnects.yaml")
        if link.get("type") not in VALID_LINK_TYPES:
            report.error("link.type",
                         f"interconnect {link_id} has invalid type {link.get('type')!r}",
                         entity=link_id, file="interconnects.yaml")
        if link.get("direction") not in ("->", "<->"):
            report.error("link.direction",
                         f"interconnect {link_id} direction must be '->' or '<->', got "
                         f"{link.get('direction')!r}",
                         entity=link_id, file="interconnects.yaml")
        if link.get("criticality") not in CRITICALITY_ORDER:
            report.error("link.criticality",
                         f"interconnect {link_id} has invalid criticality "
                         f"{link.get('criticality')!r}",
                         entity=link_id, file="interconnects.yaml")
        for endpoint in ("from", "to"):
            value = link.get(endpoint)
            if not value:
                continue
            kind, _ = inv.resolve(value)
            if kind == "unknown":
                report.error("link.endpoint",
                             f"interconnect {link_id} {endpoint}={value!r} matches no "
                             f"server, service, container, client, network or domain",
                             entity=link_id, file="interconnects.yaml")
        if link.get("from") == link.get("to") and link.get("from"):
            report.error("link.self",
                         f"interconnect {link_id} connects {link['from']} to itself",
                         entity=link_id, file="interconnects.yaml")

    # A host that no link touches is probably documented incompletely.
    linked = set()
    for link in inv.interconnects:
        for endpoint in (link.get("from"), link.get("to")):
            if inv.get("server", endpoint):
                linked.add(endpoint)
    for server in inv.active_servers():
        if server["id"] not in linked and server.get("status") != "planned":
            report.warning("link.orphan",
                           f"server {server['id']} appears in no interconnect",
                           entity=server["id"], file="interconnects.yaml")


def check_clients(inv: Inventory, report: Report) -> None:
    for client in inv.clients:
        client_id = client.get("id", "?")
        for field in ("name", "type", "access_via", "connects_to", "auth"):
            if client.get(field) in (None, "", []):
                report.error("client.required",
                             f"client {client_id} is missing required field {field!r}",
                             entity=client_id, file="clients.yaml")
        if client.get("access_via") and client["access_via"] not in VALID_CLIENT_ACCESS:
            report.error("client.access",
                         f"client {client_id} has invalid access_via "
                         f"{client['access_via']!r}",
                         entity=client_id, file="clients.yaml")
        for target in client.get("connects_to") or []:
            kind, _ = inv.resolve(target)
            if kind == "unknown":
                report.error("client.target",
                             f"client {client_id} connects to {target!r}, which matches "
                             f"nothing in the inventory",
                             entity=client_id, file="clients.yaml")
        # A client reaching the fleet must have a documented path in.
        if client.get("access_via") == "vpn" and not any(
            link.get("type") in ("wireguard", "mesh-vpn")
            for link in inv.interconnects
        ):
            report.error("client.vpn.nolink",
                         f"client {client_id} claims VPN access but no wireguard/mesh-vpn "
                         f"interconnect exists", entity=client_id, file="clients.yaml")
        if not client.get("secrets_ref"):
            auth = str(client.get("auth") or "").lower()
            # Some clients hold nothing of ours, so there is no secret to locate:
            #  * "none ..." — anonymous or public access;
            #  * an external service we call out to (Cloudflare DoT, a mail relay) —
            #    the credential belongs to the provider, or there is none;
            #  * unwanted traffic (scanners), which authenticates with nothing.
            no_credential = (
                auth.startswith("none")
                or "n/a" in auth
                or client.get("type") == "external-service"
                or "нежелательный" in auth
                or "unwanted" in auth
            )
            if auth and not no_credential:
                report.warning("client.secrets",
                               f"client {client_id} authenticates with "
                               f"{client['auth']!r} but has no secrets_ref",
                               entity=client_id, file="clients.yaml")


def check_networks(inv: Inventory, report: Report) -> None:
    for network in inv.networks:
        network_id = network.get("id", "?")
        for field in ("name", "cidr", "purpose"):
            if not network.get(field):
                report.error("network.required",
                             f"network {network_id} is missing required field {field!r}",
                             entity=network_id, file="networks.yaml")
        if network.get("purpose") not in VALID_NETWORK_PURPOSES:
            report.error("network.purpose",
                         f"network {network_id} has invalid purpose "
                         f"{network.get('purpose')!r}",
                         entity=network_id, file="networks.yaml")
        for member in network.get("members") or []:
            reference = member.get("ref")
            kind, _ = inv.resolve(reference) if reference else ("unknown", None)
            if kind == "unknown":
                report.error("network.member",
                             f"network {network_id} lists member {reference!r}, which "
                             f"matches nothing", entity=network_id, file="networks.yaml")
    public = [n for n in inv.networks if n.get("purpose") != "public"]
    for index, left in enumerate(public):
        for right in public[index + 1:]:
            if cidr_overlap(left.get("cidr", ""), right.get("cidr", "")):
                report.warning("network.overlap",
                               f"networks {left.get('id')} ({left.get('cidr')}) and "
                               f"{right.get('id')} ({right.get('cidr')}) overlap; if this "
                               f"is deliberate, note it in both entries",
                               entity=left.get("id"), file="networks.yaml")


def check_domains(inv: Inventory, report: Report) -> None:
    today = _dt.date.today()
    for domain in inv.domains:
        name = domain.get("domain", "?")
        for field in ("registrar", "dns_provider", "resolves_to"):
            if not domain.get(field):
                report.error("domain.required",
                             f"domain {name} is missing required field {field!r}",
                             entity=name, file="domains.yaml")
        target = domain.get("resolves_to")
        if target:
            kind, _ = inv.resolve(target)
            if kind == "unknown":
                report.error("domain.target",
                             f"domain {name} resolves to {target!r}, which matches nothing",
                             entity=name, file="domains.yaml")
        tls = domain.get("tls") or {}
        expires = parse_date(tls.get("expires"))
        if expires:
            days_left = (expires - today).days
            if days_left < 0:
                report.error("tls.expired",
                             f"certificate for {name} expired {abs(days_left)} days ago",
                             entity=name, file="domains.yaml")
            elif days_left <= 30:
                report.warning("tls.expiring",
                               f"certificate for {name} expires in {days_left} days",
                               entity=name, file="domains.yaml")
            if not tls.get("auto_renew"):
                report.warning("tls.manual",
                               f"certificate for {name} is not auto-renewed",
                               entity=name, file="domains.yaml")
        if tls.get("issuer") not in (None, "n/a") and not tls.get("method"):
            report.warning("tls.method",
                           f"domain {name} has a certificate but no renewal method",
                           entity=name, file="domains.yaml")


def check_reachability(inv: Inventory, report: Report) -> None:
    """Every service on a host must be reachable through a documented link."""
    for service in inv.services:
        service_id = service.get("id")
        if service.get("status") in ("retired", "planned"):
            continue
        # A service reachable only from its own host needs no interconnect.
        external_reach = any(
            port.get("exposure") in ("public", "vpn", "private")
            for port in service.get("ports") or []
        )
        if not external_reach:
            continue
        server_id = service.get("server_id")
        touching = [link for link in inv.interconnects
                    if link.get("to") in (service_id, server_id)
                    or link.get("from") in (service_id, server_id)]
        if not touching:
            report.warning("reachability.orphan",
                           f"service {service_id} accepts traffic from the network but no "
                           f"interconnect explains who reaches it",
                           entity=service_id, file="services.yaml")


# ------------------------------------------------------------------ audit drift

def load_audits(parsed_dir: str) -> dict:
    audits = {}
    for path in sorted(glob.glob(os.path.join(parsed_dir, "*.json"))):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            audits[os.path.basename(path)] = {"_error": str(exc)}
            continue
        audits[data.get("host") or os.path.basename(path)] = data
    return audits


def _expand_ports(port) -> set:
    """Expand an inventory port value into individual port numbers.

    Docker publishes port ranges as a single mapping (`-p 51822-51861:51822-51861/udp`),
    so the inventory documents `51822-51861` in one entry while the audit reports 40
    separate listening sockets. Without expansion every port in the range looks
    undocumented.
    """
    text = str(port or "").strip()
    if not text:
        return set()
    if "-" not in text:
        value = None
        try:
            value = int(text)
        except ValueError:
            return set()
        return {value}
    start_text, _, end_text = text.partition("-")
    try:
        start, end = int(start_text), int(end_text)
    except ValueError:
        return set()
    if end < start or end - start > 4096:
        return set()
    return set(range(start, end + 1))


# Порты, которые выбирает ЯДРО, а не конфигурация. `ListenPort` в файле WireGuard
# может отсутствовать, и тогда интерфейс получает произвольный порт из
# ephemeral-диапазона при каждом подъёме — то есть номер меняется после каждой
# перезагрузки. Записать конкретное число здесь нельзя: оно верно ровно до
# следующего рестарта. Такие записи помечаются `ephemeral: true`, и валидатор
# считает ЛЮБОЙ порт из указанного диапазона задокументированным — без раскрытия
# диапазона в 28 000 значений.
#
# Ports the KERNEL chooses rather than the configuration. A WireGuard interface may
# omit ListenPort, in which case it gets an arbitrary port from the ephemeral range
# at each start — the number changes on every reboot. Such an entry carries
# `ephemeral: true`; the range is consulted as a RANGE rather than expanded, so a
# 28 000-port kernel range costs nothing.
def ephemeral_ranges(inv: Inventory, host: str) -> list:
    """[(proto, start, end)] for ports the kernel assigns."""
    ranges = []
    for owner, port in inv.all_ports(host):
        if not port.get("ephemeral"):
            continue
        text = str(port.get("port") or "").strip()
        start_text, _, end_text = text.partition("-")
        try:
            start, end = int(start_text), int(end_text)
        except ValueError:
            continue
        ranges.append((str(port.get("proto") or "").lower(), start, end))
    return ranges


def in_ephemeral_range(ranges: list, proto: str, port) -> bool:
    try:
        value = int(port)
    except (TypeError, ValueError):
        return False
    return any(p == proto and start <= value <= end
               for p, start, end in ranges)


def documented_ports(inv: Inventory, host: str) -> set:
    """Every (proto, port) pair the inventory claims is reachable on a host."""
    pairs = set()
    for _, port in inv.public_ports(host):
        proto = str(port.get("proto") or "").lower()
        for value in _expand_ports(port.get("port")):
            pairs.add((proto, value))
    return pairs


def check_audit_drift(inv: Inventory, audits: dict, report: Report) -> None:
    if not audits:
        report.info("audit.none",
                    "no parsed audit output found: run tools/collect.sh on each host, "
                    "copy the output to audit-raw/raw/<server-id>.txt and run "
                    "tools/parse_audit.py --all")
        return

    known_hosts = {s["id"] for s in inv.servers}

    for host, audit in audits.items():
        if "_error" in audit:
            report.error("audit.unreadable",
                         f"could not read parsed audit {host}: {audit['_error']}",
                         file="audit-raw/parsed")
            continue
        if host not in known_hosts:
            report.warning("audit.unknownhost",
                           f"audit found for {host!r}, which is not in servers.yaml",
                           entity=host)
            continue
        if audit.get("redacted") is False and audit.get("format") == "collect.sh":
            report.error("audit.unredacted",
                         f"audit for {host} was collected with --raw and is NOT redacted; "
                         f"do not commit it to the documentation repository",
                         entity=host)

        facts = audit.get("facts") or {}
        for warning in audit.get("warnings") or []:
            if warning.startswith("section not present"):
                report.warning("audit.gap", f"{host}: {warning}", entity=host)

        # --- ports the audit saw open to the world but the inventory does not claim
        documented_public = documented_ports(inv, host)
        ephemeral = ephemeral_ranges(inv, host)
        # SSH is documented on the server itself rather than as a service.
        ssh_port = (inv.server(host) or {}).get("ssh", {}).get("port")
        if ssh_port:
            documented_public.add(("tcp", int(ssh_port)))
        # A port published by a container counts as documented when the container
        # declares it, even if no service does.
        for container in inv.containers_of(host):
            for port in container.get("ports") or []:
                if port.get("exposure") not in ("public",):
                    continue
                proto = str(port.get("proto") or "").lower()
                for value in _expand_ports(port.get("port")):
                    documented_public.add((proto, value))
        for socket in facts.get("public_binds") or []:
            key = (socket.get("proto"), socket.get("port"))
            if key in documented_public:
                continue
            if in_ephemeral_range(ephemeral, socket.get("proto"),
                                  socket.get("port")):
                continue
            report.warning("audit.port.undocumented",
                           f"{host}: {socket.get('proto')}/{socket.get('port')} is bound "
                           f"to {socket.get('bind')} (world-reachable) but is not in "
                           f"the inventory"
                           + (f" [process: {socket['process']}]"
                              if socket.get("process") else ""),
                           entity=host, file="audit-raw/parsed")

        # --- ports the inventory claims but the audit did not see listening
        if facts.get("listening") is not None:
            listening = set()
            for socket in facts.get("listening") or []:
                proto = str(socket.get("proto") or "").lower()
                for value in _expand_ports(socket.get("port")):
                    listening.add((proto, value))
            for owner, port in inv.all_ports(host):
                if owner.get("status") in ("planned", "stopped"):
                    continue
                # A kernel-assigned port cannot be checked by number: the recorded
                # range is where it MAY appear, not where it must. Checking it as a
                # literal reproduced the "claims udp/45608 ... does not show it
                # listening" warning after every reboot.
                if port.get("ephemeral"):
                    continue
                proto = str(port.get("proto") or "").lower()
                for value in _expand_ports(port.get("port")):
                    if (proto, value) not in listening:
                        report.warning("audit.port.missing",
                                       f"{host}: inventory claims "
                                       f"{proto}/{value} for {owner.get('id')} but the "
                                       f"audit does not show it listening",
                                       entity=host, file="audit-raw/parsed")

        # --- containers
        if facts.get("docker_containers") is not None:
            audited = {c["name"] for c in facts["docker_containers"] if c.get("name")}
            documented = {c["name"] for c in inv.containers_of(host)}
            for name in sorted(audited - documented):
                report.warning("audit.container.undocumented",
                               f"{host}: container {name!r} is running but is not in "
                               f"containers.yaml", entity=host, file="audit-raw/parsed")
            for name in sorted(documented - audited):
                report.warning("audit.container.missing",
                               f"{host}: containers.yaml documents container {name!r} but "
                               f"the audit does not show it running",
                               entity=host, file="audit-raw/parsed")

        # --- services that the audit shows as not running
        # An EMPTY unit list is meaningful: the audit ran and found nothing active.
        # Only a missing key means "not collected".
        units = {u["unit"]: u for u in (facts.get("systemd_running") or [])}
        if facts.get("systemd_running") is not None:
            enabled = {u["unit"] for u in (audit.get("parsed", {}).get("systemd_enabled") or [])}
            failed = {u["unit"] for u in (audit.get("parsed", {}).get("systemd_failed") or [])}
            for service in inv.services_of(host):
                unit = service.get("unit")
                if not unit or service.get("status") in ("planned", "stopped", "retired"):
                    continue
                # Prose in the unit field is already reported by check_services; skip
                # it here so one mistake does not produce two findings.
                if not UNIT_NAME_RE.match(unit):
                    continue
                if unit in units:
                    continue
                # `systemctl --state=running` omits Type=oneshot services that ran at
                # boot and exited successfully (apparmor.service is the classic case).
                # Such a unit is enabled and not failed, so reporting it as "not
                # running" would be a false alarm.
                if unit in enabled and unit not in failed:
                    report.info("audit.service.oneshot",
                                f"{host}: service {service['id']} ({unit}) is enabled and "
                                f"not failed but absent from the running list — expected "
                                f"for a oneshot unit; confirm it is not simply stopped",
                                entity=host, file="audit-raw/parsed")
                    continue
                report.warning("audit.service.missing",
                               f"{host}: service {service['id']} should be running "
                               f"({unit}) but the audit does not list it as active",
                               entity=host, file="audit-raw/parsed")

        # --- SSH port
        sshd = facts.get("sshd") or {}
        declared = (inv.server(host) or {}).get("ssh", {}).get("port")
        if sshd.get("port") and declared and int(sshd["port"]) != int(declared):
            report.warning("audit.ssh.port",
                           f"{host}: sshd listens on port {sshd['port']} but the inventory "
                           f"declares {declared}", entity=host, file="audit-raw/parsed")

        # --- WireGuard peers the inventory does not account for
        #
        # ТРИ ИСТОЧНИКА ПИРОВ, А НЕ ОДИН. Раньше проверялся только
        # `facts.wireguard` — пиры на ХОСТЕ. Две другие группы оставались вне
        # проверки: AmneziaWG (`awg show`, отдельный бинарник, `wg show` его не
        # видит) и пиры ВНУТРИ контейнеров (панели Phobos и WGDashboard держат
        # туннель у себя). То есть пир мог быть задокументирован нигде, а
        # валидатор молчал.
        #
        # THREE PEER SOURCES, NOT ONE. Only `facts.wireguard` (peers on the HOST)
        # was checked. AmneziaWG (`awg show` — a separate binary that `wg show`
        # cannot see) and peers INSIDE containers (the Phobos and WGDashboard panels
        # run their tunnel there) were never checked, so an undocumented peer could
        # sit in the audit with the validator silent about it.
        documented_allowed = set()
        for network in inv.networks:
            if network.get("purpose") in ("wireguard", "management"):
                for member in network.get("members") or []:
                    if member.get("ip"):
                        documented_allowed.add(str(member["ip"]).split("/")[0])

        # (source-name, peer, extra context for the message)
        peer_sources = []
        for peer in (facts.get("wireguard") or {}).get("peers") or []:
            peer_sources.append(("WireGuard", peer, ""))
        # `awg_status` is parsed by `parse_wireguard`, which returns a DICT of
        # `{"interfaces": [...], "peers": [...]}` — NOT a list of interface dicts.
        #
        # Iterating that dict yields its STRING KEYS ("interfaces", "peers"), so the
        # `isinstance(iface, dict)` guard below skipped every one of them and the
        # AmneziaWG branch never reported anything. It was dead code that looked
        # correct: on the real fleet two hosts each carry three awg peers
        # and none was ever checked.
        #
        # The peers are therefore read from the dict directly. The interface name is
        # included only when there is exactly ONE interface, because `awg show all`
        # lists several peers under several interfaces and the flat `peers` list does
        # not say which belongs to which; naming a single interface in that case
        # would attribute a peer to the wrong tunnel.
        awg = (audit.get("parsed") or {}).get("awg_status") or {}
        if isinstance(awg, dict):
            awg_interfaces = [i for i in (awg.get("interfaces") or [])
                              if isinstance(i, dict)]
            if len(awg_interfaces) == 1:
                awg_where = f" on {awg_interfaces[0].get('name') or 'awg'}"
            else:
                awg_where = ""
            for peer in awg.get("peers") or []:
                if isinstance(peer, dict):
                    peer_sources.append(("AmneziaWG", peer, awg_where))
        # `wireguard_containers` is a LIST of containers, each with its own
        # `peers`, not a single dict — the shape produced by
        # parse_wireguard_in_containers.
        for container in facts.get("wireguard_containers") or []:
            if not isinstance(container, dict):
                continue
            label = container.get("container") or "?"
            for peer in container.get("peers") or []:
                peer_sources.append(("WireGuard in container " + str(label),
                                     peer, ""))

        for source, peer, where in peer_sources:
            for allowed in peer.get("allowed_ips") or []:
                base = str(allowed).split("/")[0]
                if base and base not in documented_allowed:
                    report.info("audit.wg.undocumented",
                                f"{host}: {source} peer{where} with allowed IP {allowed} "
                                f"is not listed in any network's members",
                                entity=host, file="audit-raw/parsed")

        # --- hygiene from the audit itself
        for mount in facts.get("disk_usage") or audit.get("parsed", {}).get("disk_usage") or []:
            used = mount.get("use_percent_int")
            if used is not None and used >= MAX_DISK_USED_PERCENT:
                report.warning("audit.disk",
                               f"{host}: {mount.get('mount')} is {used}% full",
                               entity=host, file="audit-raw/parsed")
        firewall = (audit.get("parsed") or {}).get("firewall") or {}
        tools = firewall.get("tools") or []
        detected = [t for t in tools if t.get("name") not in (None, "none")]
        if firewall.get("active") is False and detected:
            names = ", ".join(str(t["name"]) for t in detected)
            report.error("audit.firewall",
                         f"{host}: a firewall is installed ({names}) but none of it is "
                         f"active — the host is unfiltered",
                         entity=host, file="audit-raw/parsed")
        elif firewall.get("active") is None and not detected:
            report.warning("audit.firewall.none",
                           f"{host}: the audit found no firewall tool at all",
                           entity=host, file="audit-raw/parsed")
        elif firewall.get("default_deny") is False:
            report.warning("audit.firewall.default",
                           f"{host}: firewall default policy is not 'deny incoming'",
                           entity=host, file="audit-raw/parsed")
        sshd_settings = facts.get("sshd") or {}
        if sshd_settings.get("password_authentication") == "yes":
            report.warning("audit.ssh.password",
                           f"{host}: sshd allows password authentication",
                           entity=host, file="audit-raw/parsed")
        if str(sshd_settings.get("permit_root_login", "")).lower() == "yes":
            report.warning("audit.ssh.root",
                           f"{host}: sshd permits root login",
                           entity=host, file="audit-raw/parsed")

    # --- hosts documented but never audited
    audited_hosts = set(audits)
    for server in inv.active_servers():
        if server["id"] not in audited_hosts and server.get("status") != "planned":
            report.info("audit.host.missing",
                        f"server {server['id']} has no parsed audit output: documentation "
                        f"for it is unverified",
                        entity=server["id"])


# ------------------------------------------------------------------ entry point

def validate(inventory_dir: str, parsed_dir: str, with_audit: bool = True) -> Report:
    report = Report()
    try:
        inv = Inventory(inventory_dir)
    except InventoryError as exc:
        report.error("inventory.load", str(exc))
        return report

    check_basics(inv, report)
    check_unique_ids(inv, report)
    check_servers(inv, report)
    check_services(inv, report)
    check_containers(inv, report)
    check_ports(inv, report)
    check_dependencies(inv, report)
    check_interconnects(inv, report)
    check_clients(inv, report)
    check_networks(inv, report)
    check_domains(inv, report)
    check_reachability(inv, report)

    if with_audit:
        check_audit_drift(inv, load_audits(parsed_dir), report)

    return report


def print_report(report: Report, verbose: bool = True) -> None:
    icons = {"error": "ERROR  ", "warning": "WARNING", "info": "note   "}
    for severity in ("error", "warning", "info"):
        findings = report.by_severity(severity)
        if not findings:
            continue
        if severity == "info" and not verbose:
            continue
        print(f"\n--- {severity.upper()} ({len(findings)}) ---")
        for finding in findings:
            location = finding.get("entity") or finding.get("file") or ""
            prefix = f"[{location}] " if location else ""
            print(f"  {icons[severity]} {prefix}{finding['message']}")
    counts = {s: len(report.by_severity(s)) for s in ("error", "warning", "info")}
    print(f"\n{counts['error']} error(s), {counts['warning']} warning(s), "
          f"{counts['info']} note(s)")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate the VPS inventory.")
    parser.add_argument("--inventory", help="inventory directory")
    parser.add_argument("--parsed", help="parsed audit directory")
    parser.add_argument("--no-audit", action="store_true",
                        help="skip comparison against parsed audit output")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--quiet", action="store_true", help="suppress info findings")
    args = parser.parse_args(argv)

    project_root = os.path.abspath(os.path.join(HERE, ".."))
    inventory_dir = args.inventory or os.path.join(project_root, "inventory")
    parsed_dir = args.parsed or os.path.join(project_root, "audit-raw", "parsed")

    report = validate(inventory_dir, parsed_dir, with_audit=not args.no_audit)

    if args.json:
        print(json.dumps({
            "ok": report.ok,
            "counts": {s: len(report.by_severity(s)) for s in ("error", "warning", "info")},
            "findings": report.findings,
        }, indent=2, ensure_ascii=False))
    else:
        print_report(report, verbose=not args.quiet)

    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
