"""Inventory model: loads the YAML files and gives the tools typed lookups.

Everything the documentation pipeline knows about the fleet comes from here.
No other module reads the YAML directly, so the file layout can change in one place.
"""

from __future__ import annotations

import datetime as _dt
import os
import re

import yamllite

FILES = {
    "meta": "meta.yaml",
    "servers": "servers.yaml",
    "services": "services.yaml",
    "containers": "containers.yaml",
    "interconnects": "interconnects.yaml",
    "clients": "clients.yaml",
    "networks": "networks.yaml",
    "domains": "domains.yaml",
    "backups": "backups.yaml",
}

# Entity kinds, in resolution priority order (a server id wins over anything else).
KINDS = ("server", "interconnect", "service", "container", "client", "network",
         "domain", "backup")

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
CIDR_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$")

EXPOSURE_ORDER = ["public", "vpn", "private", "localhost"]
CRITICALITY_ORDER = ["low", "medium", "high", "critical"]


class InventoryError(Exception):
    """The inventory is structurally unusable (missing file, wrong shape)."""


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def parse_date(value):
    """Return a date from a YAML value, or None."""
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        try:
            return _dt.date.fromisoformat(value.strip())
        except ValueError:
            return None
    return None


def cidr_overlap(a: str, b: str) -> bool:
    """Do two CIDRs overlap? Handles IPv4 and IPv6; malformed input returns False."""
    def to_range(cidr: str):
        if not cidr or "/" not in cidr:
            return None
        address, _, prefix_text = cidr.partition("/")
        try:
            prefix = int(prefix_text)
        except ValueError:
            return None
        if ":" in address:
            import ipaddress
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                return None
            return int(net.network_address), int(net.broadcast_address)
        match = CIDR_RE.match(cidr)
        if not match or prefix > 32:
            return None
        octets = [int(part) for part in address.split(".")]
        if any(part > 255 for part in octets):
            return None
        value = 0
        for part in octets:
            value = (value << 8) | part
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix else 0
        start = value & mask
        return start, start | (~mask & 0xFFFFFFFF)

    left, right = to_range(a), to_range(b)
    if not left or not right:
        return False
    return not (left[1] < right[0] or right[1] < left[0])


def ports_conflict(left: dict, right: dict) -> bool:
    """Would two port entries try to bind the same socket?

    Same proto + same port + a bind address that overlaps (`0.0.0.0`/`::` collide
    with everything) is a conflict.
    """
    if left.get("proto") != right.get("proto"):
        return False
    if str(left.get("port")) != str(right.get("port")):
        return False
    wildcard = {"0.0.0.0", "::", "*", ""}
    left_bind = str(left.get("bind") or "0.0.0.0")
    right_bind = str(right.get("bind") or "0.0.0.0")
    if left_bind in wildcard or right_bind in wildcard:
        return True
    return left_bind == right_bind


def format_port(entry: dict) -> str:
    """`tcp/443 on 0.0.0.0 (public)` — one readable port line."""
    proto = entry.get("proto", "?")
    port = entry.get("port", "?")
    bind = entry.get("bind") or "0.0.0.0"
    exposure = entry.get("exposure", "?")
    return f"{proto}/{port} on {bind} ({exposure})"


def _same_port(left: dict, right: dict) -> bool:
    """Do two port entries describe the SAME protocol and port number?

    Used to decide whether a service already accounts for a container's port.
    The protocol is part of the identity: `53/tcp` and `53/udp` are separate
    services, and comparing the number alone made one of them disappear.

    A missing protocol on either side compares as "equal": the inventory format
    allows `proto` to be omitted, and treating an absent one as "different from
    everything" would list the same socket twice instead of once.
    """
    if str(left.get("port")) != str(right.get("port")):
        return False
    left_proto = left.get("proto")
    right_proto = right.get("proto")
    if left_proto is None or right_proto is None:
        return True
    return str(left_proto) == str(right_proto)


class Inventory:
    """All inventory entities, indexed for lookup."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        if not os.path.isdir(self.root):
            raise InventoryError(f"inventory directory not found: {self.root}")
        raw = {}
        for key, filename in FILES.items():
            path = os.path.join(self.root, filename)
            if not os.path.isfile(path):
                # backups.yaml is optional: a small inventory (or a test fixture)
                # need not declare backup targets at all. An empty list is the
                # correct reading of "no targets declared", and the validator's
                # unused-target rule stays silent rather than firing on a file that
                # was never meant to be there.
                if key == "backups":
                    raw[key] = []
                    continue
                raise InventoryError(f"missing inventory file: {path}")
            try:
                raw[key] = yamllite.load_file(path)
            except yamllite.YamlError as exc:
                raise InventoryError(f"{filename}: {exc}") from exc

        self.meta = raw["meta"] or {}
        if not isinstance(self.meta, dict):
            raise InventoryError("meta.yaml must be a mapping")

        self.servers = _as_list(raw["servers"])
        self.services = _as_list(raw["services"])
        self.containers = _as_list(raw["containers"])
        self.interconnects = _as_list(raw["interconnects"])
        self.clients = _as_list(raw["clients"])
        self.networks = _as_list(raw["networks"])
        self.domains = _as_list(raw["domains"])
        self.backups = _as_list(raw["backups"])

        for name in ("servers", "services", "containers", "interconnects",
                     "clients", "networks", "domains", "backups"):
            items = getattr(self, name)
            if not isinstance(items, list):
                raise InventoryError(f"{FILES[name]} must be a list of entries")
            for index, item in enumerate(items):
                if not isinstance(item, dict):
                    raise InventoryError(f"{FILES[name]}: entry #{index + 1} is not a mapping")

        self._index = {}
        for kind, items, key in (
            ("server", self.servers, "id"),
            ("service", self.services, "id"),
            ("container", self.containers, "id"),
            ("interconnect", self.interconnects, "id"),
            ("client", self.clients, "id"),
            ("network", self.networks, "id"),
            ("domain", self.domains, "domain"),
            ("backup", self.backups, "id"),
        ):
            table = {}
            for item in items:
                item_id = item.get(key)
                if item_id:
                    table[str(item_id)] = item
            self._index[kind] = table

    # ------------------------------------------------------------ lookups
    def table(self, kind: str) -> dict:
        return self._index.get(kind, {})

    def get(self, kind: str, entity_id: str):
        return self._index.get(kind, {}).get(entity_id)

    def server(self, server_id: str):
        return self.get("server", server_id)

    def server_name(self, server_id: str) -> str:
        server = self.server(server_id)
        return server.get("name", server_id) if server else server_id

    def resolve(self, entity_id: str):
        """-> (kind, entity) for any id used anywhere in the inventory."""
        for kind in KINDS:
            table = self._index.get(kind if kind != "server" else "server", {})
            if entity_id in table:
                return kind, table[entity_id]
        return "unknown", None

    def label(self, entity_id: str) -> str:
        """Human label for any id, falling back to the id itself."""
        kind, entity = self.resolve(entity_id)
        if entity is None:
            return entity_id
        if kind == "domain":
            return entity_id
        return entity.get("name", entity_id)

    def services_of(self, server_id: str) -> list:
        return [s for s in self.services if s.get("server_id") == server_id]

    def containers_of(self, server_id: str) -> list:
        return [c for c in self.containers if c.get("server_id") == server_id]

    def services_using(self, container_id: str) -> list:
        return [s for s in self.services if s.get("container_id") == container_id]

    def links_of(self, entity_id: str) -> list:
        return [l for l in self.interconnects
                if l.get("from") == entity_id or l.get("to") == entity_id]

    def active_servers(self) -> list:
        return [s for s in self.servers if s.get("status") != "retired"]

    # ------------------------------------------------------------ ports
    def public_ports(self, server_id: str) -> list:
        """Every internet-reachable port on a host, from services and containers."""
        found = []
        for service in self.services_of(server_id):
            for port in _as_list(service.get("ports")):
                if port.get("exposure") == "public":
                    found.append((service, port))
        for container in self.containers_of(server_id):
            for port in _as_list(container.get("ports")):
                if port.get("exposure") == "public":
                    # Skip if a service already owns this container's port.
                    #
                    # СРАВНИВАЕТСЯ ПАРА (proto, port), А НЕ ОДИН НОМЕР. `53/tcp` и
                    # `53/udp` — разные сервисы; при сравнении только по номеру
                    # UDP-порт контейнера отбрасывался, если TCP-порт с тем же
                    # номером уже был у сервиса, и в отчёте порт «исчезал».
                    #
                    # COMPARE (proto, port), NOT THE NUMBER ALONE. `53/tcp` and
                    # `53/udp` are different services; matching on the number alone
                    # dropped a container's UDP port whenever a service already had
                    # TCP on the same number, so the port vanished from the report.
                    if any(_same_port(c, port) for _, c in found):
                        continue
                    found.append((container, port))
        return found

    def all_ports(self, server_id: str) -> list:
        found = []
        for item in self.services_of(server_id) + self.containers_of(server_id):
            for port in _as_list(item.get("ports")):
                found.append((item, port))
        return found

    # ------------------------------------------------------------ dates
    def updated(self):
        return parse_date(self.meta.get("updated"))

    def staleness_days(self, today=None) -> int | None:
        updated = self.updated()
        if not updated:
            return None
        today = today or _dt.date.today()
        return (today - updated).days

    def is_stale(self, today=None) -> bool:
        days = self.staleness_days(today)
        cycle = self.meta.get("review_cycle_days")
        if days is None or not isinstance(cycle, int):
            return False
        return days > cycle

    @property
    def data_status(self) -> str:
        return str(self.meta.get("data_status", "unknown")).lower()

    @property
    def project(self) -> str:
        return str(self.meta.get("project", "VPS documentation"))
