"""parse_audit.py — turn raw collector output into structured JSON.

Reads the output of ``tools/collect.sh`` (structured, ``@@@SECTION name@@@`` markers)
or of the original AndyE3Neo/srvinfo ``audit.sh`` (``=== TITLE ===`` headers) and
produces one JSON file per host describing what is really running there.

Usage
-----
    python tools/parse_audit.py audit-raw/raw/vps-edge-01.txt --label vps-edge-01
    python tools/parse_audit.py --all            # parse everything in audit-raw/raw/

The JSON is the evidence base: `validate.py` compares the hand-written inventory
against it, and the generated docs quote it.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# ------------------------------------------------------------------ section names

# collect.sh emits these markers.
# collect.sh emits these markers. re.M matters: the patterns are applied both
# line-by-line (split_sections) and to a whole block (looks_like_audit).
NEW_SECTION = re.compile(r"^@@@SECTION (.+?)@@@\s*$", re.M)
NEW_END = re.compile(r"^@@@END (.+?)@@@\s*$", re.M)
# Markers that carry their own name, e.g. @@@AUDIT-META@@@ ... @@@END AUDIT-META@@@
NEW_BARE = re.compile(r"^@@@([A-Za-z][A-Za-z0-9_-]*)@@@\s*$", re.M)

# The original audit.sh emits these headers. re.M for the same reason as above.
LEGACY_HEADER = re.compile(r"^===+ *(.*?) *===+\s*$", re.M)

# Legacy titles -> canonical section names.
LEGACY_MAP = {
    "SYSTEM INFO": "system_info",
    "NETWORK & INTERFACES": "net_addresses",
    "LISTENING PORTS & SERVICES": "listening_ports",
    "ACTIVE CONNECTIONS (OUTBOUND/INBOUND)": "established",
    "FIREWALL RULES": "firewall",
    "RUNNING SYSTEMD SERVICES": "systemd_running",
    "DOCKER CONTAINERS & NETWORKS": "docker_ps",
    "CRON JOBS": "cron_jobs",
    "MANUALLY INSTALLED PACKAGES": "installed_packages",
}

# Sections whose absence is worth reporting: the documentation relies on them.
# Sections the ORIGINAL audit.sh cannot produce at all — their absence is expected
# for legacy input and is reported as informational rather than as a gap.
LEGACY_UNAVAILABLE = {"users", "sshd_config", "docker_inspect_summary",
                      "docker_container_env_keys", "tls_certificates",
                      "wireguard_status", "kernel_params", "systemd_enabled",
                      "compose_secret_hygiene"}

# Sections missing from ANY audit that the documentation genuinely needs.
IMPORTANT_SECTIONS = [
    "system_info", "net_addresses", "listening_ports", "firewall",
    "systemd_running", "docker_ps", "cron_jobs", "installed_packages",
]

# Everything the toolkit would like to have; gaps become warnings.
DESIRABLE_SECTIONS = [
    "system_info", "net_addresses", "listening_ports", "firewall",
    "systemd_running", "docker_ps", "cron_jobs", "installed_packages",
    "users", "sshd_config", "docker_inspect_summary", "tls_certificates",
    "wireguard_status", "kernel_params", "compose_secret_hygiene",
]

SERVICE_UNIT_RE = re.compile(r"^([A-Za-z0-9@_.\\-]+\.(?:service|socket|timer|mount|target))")
PORT_RE = re.compile(r"^(.*):(\d+|\*)$")

# Table header words that must never be mistaken for data rows.
DOCKER_PS_HEADERS = ("CONTAINER ID", "NAMES", "NAME")
DOCKER_NETWORK_HEADERS = ("NETWORK ID", "NETWORK NAME")
DOCKER_IMAGE_HEADERS = ("REPOSITORY", "IMAGE ID")

# Words that appear in the STATUS cell of `docker ps`. Used to validate that a
# candidate split actually found the columns, rather than trusting padding alone.
DOCKER_STATUS_WORDS = ("up ", "up\t", "exited", "created", "restarting", "paused",
                       "removing", "dead", "running", "healthy", "unhealthy")

# Statuses that mean the container is running.
DOCKER_RUNNING_WORDS = ("up ", "running", "healthy")


# ------------------------------------------------------------------ helpers

def _split_columns(line: str, min_run: int = 2) -> list[str]:
    """Split a fixed-width table row into columns.

    Tabs win when present. Otherwise the row is split on runs of at least
    ``min_run`` spaces, which is how docker, `systemctl` and `df` separate columns
    while keeping multi-word cells (``Up 5 days``) intact. Pass ``min_run=1`` for a
    plain whitespace split.
    """
    if "\t" in line:
        parts = [part.strip() for part in line.split("\t")]
        if len(parts) > 1:
            return [p for p in parts]
    if min_run <= 1:
        return [p for p in line.strip().split() if p != ""]
    return [p.strip() for p in re.split(rf"\s{{{min_run},}}", line.strip()) if p.strip() != ""]


def _kv_lines(lines: list[str]) -> dict:
    """Collect ``key: value`` / ``key=value`` pairs, preserving the last value."""
    out = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or ":" not in stripped and "=" not in stripped:
            continue
        if ":" in stripped and ("=" not in stripped or stripped.index(":") < stripped.index("=")):
            key, _, value = stripped.partition(":")
        else:
            key, _, value = stripped.partition("=")
        key = key.strip().lower().replace(" ", "_")
        value = value.strip()
        if key and value:
            out[key] = value
    return out


def _first_value(mapping: dict, *keys, default=None):
    for key in keys:
        if key in mapping:
            return mapping[key]
    return default


def _human_size_to_gb(text: str):
    """'7.8Gi' / '512M' / '2.0G' -> float GB, or None."""
    if not text:
        return None
    match = re.match(r"^([\d.]+)\s*([KMGTP]?)i?B?$", text.strip(), re.I)
    if not match:
        return None
    value = float(match.group(1))
    unit = (match.group(2) or "").upper()
    factor = {"": 1 / (1024 ** 3), "K": 1 / (1024 ** 2), "M": 1 / 1024,
              "G": 1.0, "T": 1024.0, "P": 1024.0 ** 2}[unit]
    return round(value * factor, 2)


def _to_int(text):
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ splitter

def split_sections(text: str):
    """-> (sections: {name: [lines]}, order: [names], legacy: bool)."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    sections: dict[str, list[str]] = {}
    order: list[str] = []

    # Format detection: the older audit.sh is recognisable by its `=== TITLE ===`
    # headers. Anything else is treated as collector output, so an empty or
    # truncated file is reported as "sections missing" rather than silently
    # reinterpreted as a legacy audit.
    #
    # A LEGACY FILE HAS NO `@@@SECTION` MARKERS. Presence of the markers settles the
    # question, whatever else the text contains. This matters because
    # capture_routing.sh — collected INTO a modern section — prints its own
    # `=== TITLE ===` headers. Treating any such line as proof of the legacy format
    # re-read a perfectly good capture as an old-format audit: every modern section
    # was then "missing" and the parse produced empty facts for all five hosts.
    # Not a hypothetical: that is exactly what happened on 2026-12-04.
    has_markers = NEW_SECTION.search(text) is not None or NEW_BARE.search(text) is not None
    is_legacy = (not has_markers) and any(
        LEGACY_HEADER.match(line.strip()) for line in lines)

    if not is_legacy:
        current = None
        for line in lines:
            # Single-line markers such as @@@AUDIT-META@@@ and @@@SUMMARY@@@
            # open a section whose name is the marker itself.
            bare = NEW_BARE.match(line)
            if bare:
                current = bare.group(1).strip()
                if current not in sections:
                    sections[current] = []
                    order.append(current)
                continue
            start = NEW_SECTION.match(line)
            if start:
                current = start.group(1).strip()
                if current not in sections:
                    sections[current] = []
                    order.append(current)
                continue
            end = NEW_END.match(line)
            if end:
                current = None
                continue
            if current:
                sections[current].append(line)
        return sections, order, False

    # Legacy audit.sh output.
    current = "preamble"
    sections[current] = []
    order.append(current)
    for line in lines:
        header = LEGACY_HEADER.match(line.strip())
        if header:
            title = header.group(1).strip()
            name = LEGACY_MAP.get(title, title.lower().replace(" ", "_").replace("&", "and"))
            current = name
            if current not in sections:
                sections[current] = []
                order.append(current)
            continue
        sections[current].append(line)

    # audit.sh glued cpu/memory/disk/uptime into the SYSTEM INFO block.
    if "system_info" in sections:
        split = split_legacy_system_info(sections["system_info"])
        for name, bucket in split.items():
            if bucket and name not in sections:
                sections[name] = bucket
                order.append(name)

    return sections, order, True


# ------------------------------------------------------------------ parsers

def parse_meta(lines) -> dict:
    meta = {}
    for line in lines:
        if "=" in line:
            key, _, value = line.partition("=")
            meta[key.strip()] = value.strip()
    return meta


def parse_system_info(lines) -> dict:
    info = {}
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if ":" in stripped:
            key, _, value = stripped.partition(":")
            info[key.strip().lower().replace(" ", "_")] = value.strip()
    up = re.search(r"up\s+(.+?),\s+\d+\s+user", " ".join(lines))
    return {
        "hostname": _first_value(info, "static_hostname", "hostname"),
        "os": _first_value(info, "operating_system"),
        "kernel": _first_value(info, "kernel"),
        "architecture": _first_value(info, "architecture"),
        "machine_id": _first_value(info, "machine_id"),
        "chassis": _first_value(info, "chassis"),
        "virtualization": _first_value(info, "virtualization"),
        "uptime": up.group(1).strip() if up else None,
        "raw_keys": sorted(info.keys()),
    }


def parse_uptime(lines) -> dict:
    joined = " ".join(line.strip() for line in lines if line.strip())
    load = re.search(r"load average:\s*([\d.]+),?\s*([\d.]+),?\s*([\d.]+)", joined)
    return {
        "load_1": float(load.group(1)) if load else None,
        "load_5": float(load.group(2)) if load else None,
        "load_15": float(load.group(3)) if load else None,
        "raw": joined or None,
    }


def parse_cpu(lines) -> dict:
    # lscpu writes "Model name:" with a colon, but original audit.sh filtered the
    # output through `grep "Model name\|CPU(s):"` which strips the colon from the
    # printed line, so both spellings must be accepted.
    info = {}
    for line in lines:
        stripped = line.strip()
        if ":" in stripped:
            key, _, value = stripped.partition(":")
        else:
            match = re.match(r"^(Model name|CPU\(s\))\s+(.+)$", stripped)
            if not match:
                continue
            key, value = match.group(1), match.group(2)
        info[key.strip().lower().replace(" ", "_")] = value.strip()
    return {
        "model": _first_value(info, "model_name", "model name"),
        "cores": _to_int(_first_value(info, "cpu(s)")),
        "threads_per_core": _to_int(_first_value(info, "thread(s)_per_core")),
        "architecture": _first_value(info, "architecture"),
        "virtualization": _first_value(info, "virtualization"),
        "mhz": _first_value(info, "cpu_max_mhz", "cpu_mhz"),
    }


def parse_memory(lines) -> dict:
    result = {}
    for line in lines:
        stripped = line.strip()
        for label, key in (("Mem:", "ram"), ("Swap:", "swap")):
            if stripped.startswith(label):
                fields = stripped[len(label):].split()
                if len(fields) >= 3:
                    result[key] = {
                        "total": fields[0],
                        "used": fields[1],
                        "free": fields[2],
                        "total_gb": _human_size_to_gb(fields[0]),
                        "used_gb": _human_size_to_gb(fields[1]),
                    }
    return result


def parse_disk_usage(lines) -> list:
    mounts = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("filesystem"):
            continue
        fields = stripped.split()
        if len(fields) < 6:
            continue
        mounts.append({
            "filesystem": fields[0],
            "size": fields[1],
            "used": fields[2],
            "avail": fields[3],
            "use_percent": fields[4],
            "mount": " ".join(fields[5:]),
            "size_gb": _human_size_to_gb(fields[1]),
            "use_percent_int": _to_int(fields[4].rstrip("%")),
        })
    return mounts


def parse_net_addresses(lines) -> dict:
    interfaces = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.lower().startswith(("lo ", "interface")):
            if stripped.startswith("lo "):
                pass
            else:
                continue
        fields = stripped.split()
        if len(fields) < 2:
            continue
        addresses = []
        for token in fields[2:]:
            if "/" in token or ":" in token:
                addresses.append(token)
        interfaces.append({
            "iface": fields[0],
            "state": fields[1],
            "addresses": addresses,
            "ipv4": [a for a in addresses if ":" not in a],
            "ipv6": [a for a in addresses if ":" in a],
        })
    return {"interfaces": interfaces}


def parse_routes(lines) -> list:
    routes = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        entry = {"raw": stripped, "default": stripped.startswith("default")}
        via = re.search(r"\bvia\s+(\S+)", stripped)
        dev = re.search(r"\bdev\s+(\S+)", stripped)
        src = re.search(r"\bsrc\s+(\S+)", stripped)
        if via:
            entry["via"] = via.group(1)
        if dev:
            entry["dev"] = dev.group(1)
        if src:
            entry["src"] = src.group(1)
        if entry["default"]:
            entry["destination"] = "default"
        else:
            entry["destination"] = stripped.split()[0]
        routes.append(entry)
    return routes


def parse_listening_ports(lines) -> list:
    """Parse `ss -tulnp`. Returns one entry per listening socket."""
    sockets = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("Netid", "State")):
            continue
        fields = stripped.split()
        if len(fields) < 5:
            continue
        proto, state = fields[0].lower(), fields[1]
        if proto not in ("tcp", "udp", "tcp6", "udp6"):
            continue
        local = fields[4]
        process = " ".join(fields[6:]) if len(fields) > 6 else ""
        match = PORT_RE.match(local)
        if match:
            bind, port = match.group(1), match.group(2)
        else:
            bind, port = local, None
        # Normalise IPv6 bind notation so it can be compared with inventory entries.
        bind = bind.strip("[]")
        if bind in ("*", ""):
            bind = "0.0.0.0"
        process_name = None
        if process:
            name = re.search(r'users:\(\("([^"]+)"', process)
            process_name = name.group(1) if name else None
        sockets.append({
            "proto": "tcp" if proto.startswith("tcp") else "udp",
            "proto_raw": proto,
            "state": state,
            "bind": bind,
            "port": _to_int(port),
            "process": process_name,
            "wildcard": bind in ("0.0.0.0", "::"),
        })
    return sockets


def parse_established(lines) -> dict:
    entries = [line.strip() for line in lines if line.strip() and "ESTAB" in line.upper()]
    peers = set()
    for entry in entries:
        fields = entry.split()
        for field in fields:
            if ":" in field and not field.startswith(("users:", "tcp", "udp")):
                peers.add(field)
    return {"count": len(entries), "sample": entries[:25], "distinct_endpoints": sorted(peers)[:60]}


def parse_firewall(lines) -> dict:
    """Parse the firewall section, which may describe SEVERAL tools.

    The collector probes every tool present, because ufw is frequently installed
    but inactive while nftables or iptables is the one actually filtering. The
    result therefore reports each tool found and picks the *most protective*
    combined verdict rather than trusting the first tool listed.
    """

    def _already_open(port, proto):
        """Is this (port, protocol) pair already recorded?

        DEDUPE BY THE PAIR, NOT BY THE PORT. `53/tcp ALLOW` and `53/udp ALLOW` are
        two different services, but keying on the port alone meant the second one
        was silently dropped — so a host allowing only DNS over UDP looked like it
        also allowed TCP/53. Rule order decides which spelling survived, which made
        the result depend on the order the tools were probed in.
        """
        return any(p["port"] == port and p.get("proto") == proto
                   for p in result["open_ports"])

    text = "\n".join(lines)
    result = {
        "tool": None,
        "tools": [],
        "active": None,
        "rules_count": None,
        "default_deny": None,
        "open_ports": [],
        "raw_head": [line for line in lines if line.strip()][:40],
    }

    # --- ufw
    if re.search(r"^Status: active", text, re.M):
        result["tools"].append({"name": "ufw", "active": True})
    elif re.search(r"^Status: inactive", text, re.M):
        result["tools"].append({"name": "ufw", "active": False})
    elif re.search(r"^---\s*ufw", text, re.M):
        result["tools"].append({"name": "ufw", "active": None})

    if "Status: active" in text or "Status: inactive" in text:
        for line in lines:
            lowered = line.strip().lower()
            if lowered.startswith("default:"):
                result["default_deny"] = "deny" in lowered
            match = re.match(r"^(\d+)/(tcp|udp)\s+(?:\(v6\)\s+)?ALLOW\s+(?:IN\s+)?(\S*)",
                             line.strip(), re.I)
            if match:
                entry = {
                    "port": _to_int(match.group(1)),
                    "proto": match.group(2).lower(),
                    "from": match.group(3) or "anywhere",
                    "via": "ufw",
                }
                if not _already_open(entry["port"], entry["proto"]):
                    result["open_ports"].append(entry)

    # --- nftables
    # `nft list ruleset` prints `table <family> <name> {`, with an indented
    # `chain <name> {`. On modern Debian/Ubuntu the iptables binary IS
    # iptables-nft, so `nft list ruleset` and `iptables -L` describe the SAME
    # ruleset and both appear in the audit. Suppressing nftables whenever iptables
    # output is present (as an earlier version did) loses the inbound policy of the
    # nft side. Both are reported; `default_deny` is resolved across both.
    nft_table = re.search(r"^\s*table\s+\w+\s+\w+\s*\{", text, re.M)
    nft_chain = re.search(r"^\s*chain\s+\w+\s*\{", text, re.M)
    if nft_table or nft_chain:
        result["tools"].append({"name": "nftables", "active": True})
        # Match a dport accept regardless of the preceding selectors and counters,
        # e.g. `ip daddr 172.24.77.69 iifname != "br-x" ... udp dport 34512 counter
        # packets 1 bytes 2 accept`. Anchoring on `dport <n>` and requiring `accept`
        # later on the same line covers that without hard-coding the selector order.
        for line in text.split("\n"):
            if "dport" not in line or "accept" not in line:
                continue
            proto_match = re.search(r"\b(tcp|udp)\b", line)
            for match in re.finditer(r"dport\s+\{?\s*([\d,\s]+?)\s*\}?(?:\s|$)", line):
                for port in re.findall(r"\d+", match.group(1)):
                    value = _to_int(port)
                    if not value:
                        continue
                    entry = {"port": value,
                             "proto": proto_match.group(1) if proto_match else "tcp",
                             "from": "parsed", "via": "nftables"}
                    if not _already_open(value, entry["proto"]):
                        result["open_ports"].append(entry)

    # --- inbound policy
    # The verdict the documentation cares about is: for traffic arriving on the
    # INPUT path, is the default drop or accept? A `drop` anywhere on that path
    # means default-deny; an explicit `accept` means everything not otherwise
    # matched gets through.
    policies = []
    for match in re.finditer(r"Chain\s+INPUT\s+\(policy\s+(\w+)", text):
        policies.append(match.group(1).lower())
    for match in re.finditer(r"hook\s+input\b[^;]*;\s*policy\s+(\w+)", text):
        policies.append(match.group(1).lower())
    if "drop" in policies:
        result["default_deny"] = True
    elif "accept" in policies:
        result["default_deny"] = False
    result["input_policies"] = policies

    # ПРАВИЛО-ОСНОВАННЫЙ default-deny. Политика базовой цепочки — не единственный
    # способ закрыть вход. Очень часто цепочка объявлена `policy ACCEPT`, но
    # ПОСЛЕДНИМ правилом стоит безусловный `DROP`/`REJECT`: фактически это тот же
    # запрет по умолчанию, а по политике хост выглядел бы открытым. Смотрим только
    # НЕусловные вердикты в конце цепочки — правило с `-s`/`-d`/`--dport`
    # условное и default-deny не создаёт.
    #
    # Only UNCONDITIONAL verdicts at the end of the chain count: a rule with
    # `-s`/`-d`/`--dport` is conditional and does not establish a default.
    if result["default_deny"] is not True:
        # iptables -L style: verdict, then columns. The source/destination are
        # POSITIONAL, not `-s`/`-d`, so an unconditional rule is recognisable by
        # `0.0.0.0/0 0.0.0.0/0` in both address columns. Anything else is scoped to
        # a host or network and does NOT establish a default.
        #
        #   DROP  all  --  0.0.0.0/0  0.0.0.0/0          <- unconditional
        #   DROP  all  --  10.0.0.0/8 0.0.0.0/0          <- conditional, not a default
        itables_tail = re.findall(
            r"^(?:-A\s+INPUT\s+)?(DROP|REJECT)\s+all\s+--\s+"
            r"(0\.0\.0\.0/0|::/0)\s+(0\.0\.0\.0/0|::/0)\s*$",
            text, re.M)
        # A bare `-A INPUT -j DROP` has no address columns at all.
        itables_bare = re.findall(
            r"^-A\s+INPUT\s+-j\s+(DROP|REJECT)\s*$", text, re.M)
        # nftables style: a bare `drop` / `reject` statement on its own line.
        nft_tail = re.findall(r"^\s*(drop|reject)\s*$", text, re.M)
        if itables_tail or itables_bare or nft_tail:
            result["default_deny"] = True
            verdict = (itables_tail or itables_bare or nft_tail)[0]
            if isinstance(verdict, tuple):
                verdict = verdict[0]
            result["default_deny_reason"] = (
                f"the input chain ends with an unconditional {verdict} rule "
                f"while the chain policy is accept")

    # --- firewalld
    # Both markers describe the same tool, so it must be added only once: a host
    # running firewalld prints the section header AND the `public (active)` zone.
    firewalld_marker = re.search(r"^---\s*firewalld", text, re.M)
    firewalld_zone = re.search(r"^\s*\w+ \(active\)\s*$", text, re.M)
    if firewalld_marker or firewalld_zone:
        result["tools"].append({"name": "firewalld", "active": True})
        if re.search(r"target:\s*drop", text):
            result["default_deny"] = True

    # --- iptables
    if re.search(r"^Chain (INPUT|INPUT_ZONES)", text, re.M):
        # An INPUT chain means iptables is loaded and filtering; whether it is
        # default-deny is captured by `default_deny` above.
        result["tools"].append({"name": "iptables", "active": True})
        result["rules_count"] = sum(1 for line in lines
                                    if line.strip().startswith(("ACCEPT", "DROP", "REJECT", "-A")))
        # ПРОТОКОЛ И ДИАПАЗОН БЕРУТСЯ ИЗ СТРОКИ, А НЕ ПРЕДПОЛАГАЮТСЯ.
        # Раньше протокол был жёстко "tcp", поэтому `udp dpt:51861` попадал в
        # документацию как TCP. В парке 47 UDP-правил против 32 TCP — то есть
        # большая часть правил была описана неверно. Диапазоны (`dpts:8000:8100`)
        # не разбирались вовсе и терялись.
        #
        # THE PROTOCOL AND RANGE COME FROM THE LINE, NOT FROM A GUESS. The protocol
        # was hardcoded "tcp", so `udp dpt:51861` was documented as TCP — and the
        # fleet has 47 UDP rules against 32 TCP, so most of them were mislabelled.
        # Ranges (`dpts:8000:8100`) were not parsed at all and were lost.
        #
        # iptables prints the protocol token before the port:
        #   0 0 ACCEPT udp -- ... udp dpt:51861
        # and a range as `dpts:start:end`. A single port expands to one entry; a
        # range is recorded with `range: [start, end]` rather than materialised into
        # thousands of rows, which would bloat every downstream report.
        for line in text.split("\n"):
            port_match = re.search(r"\b(tcp|udp)\s+dpts?:(\d+)(?::(\d+))?", line)
            if not port_match:
                # `-A INPUT -p udp -m udp --dport 53` form, used by `iptables-save`
                # and by hand-written rules rather than the `-L` listing. The gap
                # between `-p` and `--dport` contains further flags (`-m udp`), so it
                # cannot be `[^-\n]*` — that stops at the first hyphen.
                port_match = re.search(
                    r"-p\s+(tcp|udp)\b.*?--dport[s]?\s+(\d+)(?::(\d+))?", line)
            if not port_match:
                continue
            proto = port_match.group(1).lower()
            start = _to_int(port_match.group(2))
            end = _to_int(port_match.group(3)) if port_match.group(3) else None
            if not start:
                continue
            entry = {"port": start, "proto": proto,
                     "from": "parsed", "via": "iptables"}
            if end and end != start:
                entry["range"] = [start, end]
            if not _already_open(start, proto):
                result["open_ports"].append(entry)

    no_tool = "no recognised firewall tool" in text
    if no_tool:
        result["tools"].append({"name": "none", "active": False})

    # `tool` is the primary (first) tool for readability. `active` answers "is
    # anything filtering traffic here?" and ignores the explicit "none" marker.
    if result["tools"]:
        result["tool"] = result["tools"][0]["name"]
    filtering = [t for t in result["tools"] if t["name"] != "none"]
    if no_tool and not filtering:
        result["active"] = False
        result["no_firewall_installed"] = True
    else:
        actives = [t["active"] for t in filtering if t["active"] is not None]
        result["active"] = any(actives) if actives else None
        result["all_inactive"] = bool(actives) and not any(actives)
    return result


def parse_systemd_units(lines) -> list:
    units = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("UNIT", "LOAD", "To show", "Legend", "0 loaded")):
            continue
        # systemctl right-aligns the UNIT column, so a leading bullet may appear.
        stripped = stripped.lstrip("●* ").strip()
        match = SERVICE_UNIT_RE.match(stripped)
        if match:
            fields = stripped.split()
            # `systemctl list-units`: UNIT LOAD ACTIVE SUB DESCRIPTION
            # ACTIVE holds the high-level state (active), SUB the detail (running).
            units.append({
                "unit": match.group(1),
                "load": fields[1] if len(fields) > 1 else None,
                "active": fields[2] if len(fields) > 2 else None,
                "sub": fields[3] if len(fields) > 3 else None,
                "state": fields[3] if len(fields) > 3 else (fields[2] if len(fields) > 2 else None),
                "description": " ".join(fields[4:]) if len(fields) > 4 else None,
            })
    return units


def parse_docker_ps(lines) -> list:
    """Parse `docker ps -a` output.

    The columns are detected from the header rather than assumed, because the
    default output (`CONTAINER ID IMAGE COMMAND CREATED STATUS PORTS NAMES`) and
    the custom `--format "table {{.Names}}\\t{{.Image}}..."` output used by the
    collectors place the name differently.

    Docker pads every column — header included — to the width of its widest cell,
    so when a header is present its column starts are authoritative. That matters
    because the PORTS cell itself contains spaces
    (`0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp`) and a width-agnostic split would
    shear the row. Tab-separated output is handled first, since a tab is
    unambiguous.
    """
    columns: list[str] = []
    offsets: list[int] = []
    containers = []

    for line in lines:
        stripped = line.rstrip()
        if not stripped.strip():
            continue
        upper = stripped.strip().upper()

        if upper.startswith(DOCKER_PS_HEADERS):
            columns, offsets = _header_columns(stripped)
            continue
        if upper.startswith(DOCKER_NETWORK_HEADERS) or upper.startswith(DOCKER_IMAGE_HEADERS):
            # A different table started (legacy audit.sh glues them together);
            # stop rather than parse the other table's rows as containers.
            break

        fields = _docker_fields(stripped, columns, offsets)
        if len(fields) < 2:
            # A single field is never a container: it is an error message such as
            # "docker: command not found" or a stray stanza.
            continue

        entry = _docker_row(fields, columns)
        if entry:
            containers.append(entry)
    return containers


def _header_columns(header: str) -> tuple:
    """-> (column names, start offsets) from a fixed-width docker header row."""
    if "\t" in header:
        names = [part.strip().upper() for part in header.strip().split("\t")]
        return names, []
    names = []
    offsets = []
    for match in re.finditer(r"\S+(?: \S+)*?(?=\s{2,}|$)", header.strip()):
        # Multi-word headers such as "CONTAINER ID" are one column.
        names.append(match.group(0).strip().upper())
        offsets.append(match.start())
    return names, offsets


def _docker_fields(line: str, columns: list, offsets: list) -> list:
    """Split one data row into exactly ``len(columns)`` fields.

    Tabs are unambiguous and win outright.

    Otherwise the header's column offsets are used, because real `docker ps` output
    is a properly padded fixed-width table and the offsets are exact for it. Slicing
    is the only method that separates cells containing single spaces — both
    ``Up 5 days`` and ``0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp`` do.

    Because output can be hand-pasted, re-wrapped or trimmed (which shifts the
    columns and would shear ``Up 5 days`` into ``p 5 days``, silently reporting a
    running container as stopped), every candidate split is validated against the
    STATUS cell before being accepted, and a 2+ space split is tried as a fallback.
    """
    if "\t" in line:
        return _pad_left([part.strip() or None for part in line.strip().split("\t")],
                         len(columns))

    status_index = _column_index(columns, "STATUS")

    candidates = []
    if offsets and len(offsets) == len(columns):
        sliced = []
        for index, start in enumerate(offsets):
            end = offsets[index + 1] if index + 1 < len(offsets) else len(line)
            value = line[start:end].strip() if start < len(line) else ""
            sliced.append(value or None)
        candidates.append(sliced)
    candidates.append(_split_columns(line.strip()))
    candidates.append(_split_columns(line.strip(), min_run=1))

    best = None
    for candidate in candidates:
        padded = _pad_left([f or None for f in candidate], len(columns))
        verdict = _docker_row_quality(padded, status_index)
        if verdict == "good":
            return padded
        if verdict == "plausible" and best is None:
            best = padded
    if best is not None:
        return best
    return _pad_left([f or None for f in candidates[0]], len(columns))


def _column_index(columns: list, name: str):
    try:
        return columns.index(name)
    except ValueError:
        return None


def _docker_row_quality(fields: list, status_index) -> str:
    """Grade a candidate split: "good", "plausible" or "bad".

    The STATUS cell is the tell. A row split on the correct boundaries has a STATUS
    that starts with a known state word; a sheared row has a fragment there.
    """
    if not fields or not fields[0]:
        return "bad"
    if status_index is None or status_index >= len(fields):
        return "plausible"
    status = (fields[status_index] or "").strip().lower()
    if status.startswith(DOCKER_STATUS_WORDS):
        return "good"
    if not status:
        # No status at all: acceptable only if nothing follows it either, otherwise
        # the row was mis-split and a later cell absorbed the status text.
        if not any(f for f in fields[status_index + 1:]):
            return "plausible"
        return "bad"
    return "bad"


def _pad_left(fields: list, width: int) -> list:
    """Fit a row to exactly ``width`` columns.

    Docker never omits a *leading* column, so a short row means trailing cells were
    dropped (an empty PORTS cell) and None is the right filler for them.
    """
    fields = list(fields)
    if len(fields) == width:
        return fields
    if len(fields) > width:
        return fields[: width - 1] + [fields[-1]] if width > 1 else fields[:1]
    return fields + [None] * (width - len(fields))


def _docker_row(fields: list, columns: list) -> dict:
    """Map one docker ps row onto known column names."""
    if not columns:
        # No header seen: fall back to the collector's Names-first format.
        columns = ["NAMES", "IMAGE", "STATUS", "PORTS"]

    # Rows with FEWER fields than headers mean empty trailing columns were dropped
    # (docker does this for "no ports"); pad so indices still line up.
    values = list(fields) + [None] * (len(columns) - len(fields))
    row = {}
    for index, name in enumerate(columns):
        if index < len(values):
            row[name] = values[index]

    name = row.get("NAMES") or row.get("NAME")
    if not name:
        return None

    container_id = row.get("CONTAINER ID")
    # Guard against a mis-split row whose "name" is really a bare hex id.
    if not row.get("NAMES") and container_id and len(values) > len(columns) - 1:
        name = container_id
    if name.upper() in ("NAMES", "NAME", "CONTAINER ID"):
        return None

    status = row.get("STATUS")
    return {
        "name": name,
        "container_id": container_id if container_id != name else None,
        "image": row.get("IMAGE"),
        "command": row.get("COMMAND"),
        "created": row.get("CREATED"),
        "status": status,
        "ports": row.get("PORTS"),
        "running": ("up" in status.lower()) if status else None,
    }


def parse_docker_images(lines) -> list:
    images = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.upper().startswith(("REPOSITORY", "IMAGE ID")):
            continue
        columns = _split_columns(stripped)
        if len(columns) < 2:
            continue
        images.append({
            "repository": columns[0],
            "tag": columns[1] if len(columns) > 1 else None,
            "id": columns[2] if len(columns) > 2 else None,
            "created": columns[3] if len(columns) > 3 else None,
            "size": columns[4] if len(columns) > 4 else None,
        })
    return images


def parse_simple_list(lines, header_words) -> list:
    out = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.upper().startswith(tuple(header_words)):
            continue
        out.append(stripped)
    return out


def parse_named_blocks(lines) -> dict:
    """Parse output grouped by `--- <name>` markers into a name -> lines mapping.

    Used for `net_tables` (one block per routing table) and `routing_capture`
    (sections emitted by capture_routing.sh). Keeping the grouping matters: a flat
    list loses which rule belongs to which table, and that association is the whole
    point of the capture.
    """
    blocks: dict = {}
    current = None
    for line in lines:
        stripped = line.rstrip()
        if stripped.startswith("--- "):
            current = stripped[4:].strip()
            blocks.setdefault(current, [])
            continue
        if current is None:
            # Text before the first marker still belongs somewhere.
            current = "(preamble)"
            blocks.setdefault(current, [])
        if stripped.strip():
            blocks[current].append(stripped)
    return blocks


def parse_docker_networks(lines) -> list:
    """Parse `docker network ls` output.

    Handles both the standalone collection (collect.sh runs `docker network ls`
    alone) and the legacy audit.sh form where the network table is glued onto the
    end of `docker ps` output — `split_docker_section` separates those before this
    is called.
    """
    networks = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        upper = stripped.upper()
        if upper.startswith(DOCKER_NETWORK_HEADERS) or upper.startswith(
                ("NETWORK ID", "DRIVER", "SCOPE")):
            continue
        if upper.startswith(DOCKER_PS_HEADERS) or upper.startswith(DOCKER_IMAGE_HEADERS):
            continue
        columns = _split_columns(stripped)
        if len(columns) < 2:
            continue
        networks.append({
            "id": columns[0],
            "name": columns[1],
            "driver": columns[2] if len(columns) > 2 else None,
            "scope": columns[3] if len(columns) > 3 else None,
        })
    return networks


def split_docker_section(lines: list) -> tuple:
    """Split a `DOCKER CONTAINERS & NETWORKS` block into (ps_lines, network_lines).

    The original audit.sh emitted both tables under one header, so they must be
    separated before either parser sees them; otherwise network rows are counted as
    containers and vice versa.
    """
    ps_lines: list = []
    network_lines: list = []
    target = ps_lines
    for line in lines:
        stripped = line.strip()
        if stripped.upper().startswith(DOCKER_NETWORK_HEADERS):
            target = network_lines
        target.append(line)
    return ps_lines, network_lines


def parse_docker_inspect(lines) -> list:
    """Parse the `--- name` blocks emitted by collect.sh's inspect loop."""
    containers = []
    current = None
    for line in lines:
        stripped = line.rstrip()
        if stripped.startswith("--- "):
            current = {"name": stripped[4:].strip().lstrip("/"), "raw": {}}
            containers.append(current)
            continue
        if current is None or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key, value = key.strip(), value.strip()
        current["raw"][key] = value
        if key == "image":
            current["image"] = value
        elif key == "restart":
            current["restart_policy"] = value
        elif key == "health":
            current["healthcheck"] = value == "yes"
        elif key == "status":
            current["status"] = value
        elif key == "networks":
            current["networks"] = dict(
                part.split("=", 1) for part in value.split() if "=" in part
            )
        elif key == "mounts":
            current["mounts"] = []
            for part in value.split():
                pieces = part.rsplit(":", 2)
                if len(pieces) == 3:
                    current["mounts"].append({
                        "host": pieces[0], "container": pieces[1], "mode": pieces[2],
                    })
    return containers


def parse_env_keys(lines) -> dict:
    """Map container name -> sorted list of environment variable NAMES only."""
    result = {}
    current = None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("--- "):
            current = stripped[4:].strip()
            result[current] = []
        elif current and stripped:
            result[current].append(stripped.split("=", 1)[0].strip())
    return result


def parse_cron(lines) -> dict:
    entries = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("---"):
            continue
        if stripped.startswith("[") or re.match(r"^(total|d|-|l)", stripped):
            continue
        if re.match(r"^(@\w+|[\d*/,\-]+ [\d*/,\-]+)", stripped):
            entries.append(stripped)
    return {"entries": entries, "count": len(entries)}


def parse_packages(lines) -> list:
    return [line.strip() for line in lines
            if line.strip() and not line.strip().startswith(("[", "!!!", "no supported"))]


def parse_users(lines) -> dict:
    users, groups, keys = [], [], []
    mode = None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("--- login-capable"):
            mode = "users"
            continue
        if stripped.startswith("--- sudo group"):
            mode = "groups"
            continue
        if stripped.startswith("--- authorized_keys"):
            mode = "keys"
            continue
        if not stripped or stripped.startswith("!!!"):
            continue
        if mode == "users" and ":" in stripped:
            parts = stripped.split(":")
            users.append({"user": parts[0], "uid": _to_int(parts[1]) if len(parts) > 1 else None,
                          "home": parts[2] if len(parts) > 2 else None,
                          "shell": parts[3] if len(parts) > 3 else None})
        elif mode == "groups":
            groups.append(stripped)
        elif mode == "keys":
            keys.append(stripped)
    return {"login_users": users, "sudo_groups": groups, "authorized_keys": keys}


def parse_sshd_config(lines) -> dict:
    """Parse `sshd -T` / sshd_config output into the settings that matter.

    MATCH BLOCKS ARE CONDITIONAL AND MUST NOT OVERWRITE THE GLOBAL VALUE.
    `Match User backup` opens a block whose settings apply only to matching
    sessions. An earlier version kept assigning every `Key value` it saw, so

        PasswordAuthentication no      # global
        Match User backup
            PasswordAuthentication yes # only for that user

    reported `password_authentication: yes` — i.e. the documentation claimed
    password logins were enabled on a host that disables them for everyone. The
    global value is what the audit means to describe, so assignment stops at the
    first `Match`.

    The Match-scoped values are still recorded under `match_blocks`, because "this
    host allows passwords for one specific user" is worth knowing; it just must not
    masquerade as the global setting.
    """
    settings = {}
    match_blocks = []
    in_match = False
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("!!!", "[")):
            continue
        # `Match ` opens a conditional block; bare `Match all` also ends it, but the
        # header itself is enough to know the global section is over.
        if re.match(r"^match\b", stripped, re.I):
            in_match = True
            match_blocks.append(stripped)
            continue
        fields = stripped.split(None, 1)
        if len(fields) == 2:
            if in_match:
                match_blocks.append(stripped)
            else:
                settings[fields[0].lower()] = fields[1].strip()
    return {
        "port": _to_int(settings.get("port")) or 22,
        "permit_root_login": settings.get("permitrootlogin"),
        "password_authentication": settings.get("passwordauthentication"),
        "pubkey_authentication": settings.get("pubkeyauthentication"),
        "permit_empty_passwords": settings.get("permitemptypasswords"),
        "max_auth_tries": _to_int(settings.get("maxauthtries")),
        "allow_users": settings.get("allowusers"),
        "allow_groups": settings.get("allowgroups"),
        "match_blocks": match_blocks,
        "raw": settings,
    }


def parse_wireguard(lines) -> dict:
    interfaces, peers = [], []
    current_iface, current_peer = None, None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("interface:"):
            current_iface = {"name": stripped.split(":", 1)[1].strip(), "peers": 0,
                             "listening_port": None, "public_key": None}
            interfaces.append(current_iface)
            current_peer = None
            continue
        if stripped.startswith("peer:"):
            current_peer = {"public_key": stripped.split(":", 1)[1].strip(),
                            "endpoint": None, "allowed_ips": []}
            peers.append(current_peer)
            if current_iface:
                current_iface["peers"] += 1
            continue
        if ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "listening port" and current_iface:
            current_iface["listening_port"] = _to_int(value)
        elif key == "public key" and current_iface and current_peer is None:
            current_iface["public_key"] = value
        elif key == "endpoint" and current_peer:
            current_peer["endpoint"] = value
        elif key == "allowed ips" and current_peer:
            current_peer["allowed_ips"] = [ip.strip() for ip in value.split(",") if ip.strip()]
    return {"interfaces": interfaces, "peers": peers}


def parse_tls_certificates(lines) -> list:
    """collect.sh prints `path | expires=... | <openssl subject line>`."""
    certificates = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("["):
            continue
        parts = [part.strip() for part in stripped.split("|")]
        if not parts:
            continue
        entry = {"path": parts[0], "expires": None, "subject": None}
        for part in parts[1:]:
            if part.startswith("expires="):
                entry["expires"] = part[len("expires="):]
            elif part:
                # `subject=CN=app.example.com` or a bare `CN=...`; keep the CN value.
                text = part[len("subject="):] if part.startswith("subject=") else part
                match = re.search(r"CN\s*=\s*([^,/]+)", text)
                entry["subject"] = match.group(1).strip() if match else text
        certificates.append(entry)
    return certificates


def parse_sysctl(lines) -> dict:
    values = {}
    for line in lines:
        stripped = line.strip()
        if "=" in stripped and not stripped.startswith(("---", "[")):
            key, _, value = stripped.partition("=")
            values[key.strip()] = value.strip()
    return values


def parse_compose_files(lines) -> list:
    return [line.strip() for line in lines
            if line.strip() and not line.strip().startswith(("[", "---", "!!!"))]


def parse_compose_secret_hygiene(lines) -> dict:
    """Parse `compose_secret_hygiene`: compose secrets by SHAPE only.

    The collector never prints a literal secret — it prints the key name and a
    verdict (``ref=${VAR}``, ``ref=none verdict=LITERAL len=N``). This parser turns
    that into counts the docs can act on:

    * ``literal``  — secrets hardcoded in a compose file, i.e. a real finding;
    * ``variable`` — secrets correctly referenced from .env, not a finding;
    * ``missing_env`` — a compose file that references variables while no .env sits
      beside it. The reference resolves to empty at run time, which breaks the
      service on restore, so it is reported separately from the secrecy question.
    """
    files = []
    current = None
    literal = 0
    variable = 0
    placeholder = 0
    nested = 0
    missing_env = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("--- file "):
            current = {"path": stripped[len("--- file "):].strip(),
                       "env_present": None, "env_keys": [], "secrets": []}
            files.append(current)
            continue
        if current is None:
            continue
        if stripped.startswith("env_file="):
            current["env_present"] = "present=yes" in stripped.replace(" ", "")
            continue
        if stripped.startswith("env_keys="):
            raw = stripped[len("env_keys="):].strip()
            current["env_keys"] = [k for k in raw.split(",") if k.strip()]
            continue
        if stripped.startswith("secret_key="):
            # The collector writes:
            #   secret_key=NAME<TAB>ref=${VAR}
            #   secret_key=NAME<TAB>ref=none verdict=LITERAL len=32
            #   secret_key=NAME<TAB>ref=nested-or-empty
            # A plain split on "=" is wrong: a `${VAR:-default=x}` reference
            # contains "=" itself, so the value must be taken from the marker that
            # follows the name, not by splitting the whole tail.
            tail = stripped[len("secret_key="):]
            name = tail.split()[0] if tail.split() else ""
            rest = tail[len(name):]
            ref_match = re.search(r"ref=(\S+)", rest)
            verdict_match = re.search(r"verdict=(\S+)", rest)
            len_match = re.search(r"\blen=(\d+)", rest)
            ref = ref_match.group(1) if ref_match else ""
            if not verdict_match and ref == "nested-or-empty":
                # `KEY:` with the value on the following YAML lines. The collector
                # has no inline value to inspect, so this is NOT a literal. Counting
                # it as one turned every block key whose NAME contains "secret" or
                # "auth" (`secrets:`, `traefik_forward_auth:`) into a hardcoded
                # secret — the coverage page said INSECURE with four "literals"
                # whose value length was shown as "—" on two clean hosts. The
                # collector's own summary already excludes empty values, so the
                # parser was the outlier.
                nested += 1
                verdict = "nested"
            # A value is a variable reference when it starts with `$`; that is the
            # only case where the collector echoes it back.
            elif verdict_match:
                # The collector writes the verdict as `LITERAL` in capitals (it is a
                # flag in the report) while the other values are lowercase. Normalise
                # so the counting below cannot miss one spelling.
                verdict = verdict_match.group(1).strip().lower()
            elif ref.startswith("$"):
                verdict = "variable"
            else:
                verdict = "literal"
            entry = {
                "key": name,
                "ref": ref,
                "verdict": verdict,
                "length": _to_int(len_match.group(1)) if len_match else None,
            }
            current["secrets"].append(entry)
            if verdict == "variable":
                variable += 1
            elif verdict == "literal-placeholder":
                placeholder += 1
            elif verdict in ("literal", "literal-with-interpolation"):
                literal += 1
            continue
        if stripped.startswith("compose_files_scanned="):
            continue

    # A compose file with ${VAR} references but no .env beside it will resolve them
    # to empty strings. That is a restore-time breakage, not a secrecy problem.
    for item in files:
        if item["env_present"] is False and any(
                s["verdict"] == "variable" for s in item["secrets"]):
            missing_env.append(item["path"])

    return {
        "files": files,
        "file_count": len(files),
        "secrets_total": literal + variable + placeholder + nested,
        "secrets_literal": literal,
        "secrets_variable": variable,
        "secrets_placeholder": placeholder,
        "secrets_nested": nested,
        "files_missing_env": missing_env,
        "secure": literal == 0,
    }

def split_legacy_system_info(lines: list) -> dict:
    """The original audit.sh dumps hostnamectl+lscpu+free+df+uptime into one section.

    Split that stream back into the sections collect.sh produces, so downstream
    code sees the same shape regardless of which collector ran.
    """
    buckets = {"cpu_info": [], "memory_info": [], "disk_usage": [], "system_uptime": []}
    in_disk = False
    for line in lines:
        stripped = line.strip()
        if re.search(r"load average:", stripped):
            buckets["system_uptime"].append(line)
            continue
        if stripped.startswith(("Mem:", "Swap:")):
            buckets["memory_info"].append(line)
            continue
        if stripped.lower().startswith("filesystem"):
            in_disk = True
            buckets["disk_usage"].append(line)
            continue
        if in_disk:
            fields = stripped.split()
            # A df row: filesystem size used avail use% mount
            if len(fields) >= 5 and fields[4].endswith("%"):
                buckets["disk_usage"].append(line)
                continue
            in_disk = False
        if re.match(r"^(Model name|CPU\(s\)|Thread\(s\) per core|Core\(s\) per socket|"
                    r"CPU max MHz|Architecture|Virtualization|Socket\(s\)|"
                    r"NUMA node|BogoMIPS|Flags|Hypervisor vendor)", stripped):
            buckets["cpu_info"].append(line)
            continue
    return buckets


# ------------------------------------------------------------------ fact extraction

def parse_wireguard_in_containers(lines) -> list:
    """Parse per-container WireGuard output.

    A WireGuard interface inside a container is invisible to `wg show` on the host,
    so its peers must be collected container by container. On a real host this gap
    hid every client device (phone, router) from the documentation.

    Format produced by collect.sh:

        --- container wiredash
        configs: wg0.conf
        interface: wg0
          public key: ...
          listening port: 51825
        peer: ...
          allowed ips: 10.66.77.2/32
    """
    containers = []
    current = None
    for line in lines:
        stripped = line.rstrip()
        # Left-stripped form for every content test: `ip a` output is indented, and
        # checking `stripped` for a leading keyword silently fails on such lines.
        body = stripped.strip()
        if stripped.startswith("--- container "):
            current = {
                "container": stripped[len("--- container "):].strip(),
                "configs": [], "interfaces": [], "peers": [], "addresses": [],
            }
            containers.append(current)
            continue
        if current is None:
            continue
        if stripped.startswith("configs:"):
            current["configs"] = [c for c in stripped[len("configs:"):].split() if c]
            continue
        if not stripped or stripped.startswith("["):
            continue
        if stripped.startswith("interface:"):
            current["interfaces"].append({
                "name": stripped.split(":", 1)[1].strip(), "listening_port": None,
            })
            continue
        if stripped.startswith("peer:"):
            current["peers"].append({
                "public_key": stripped.split(":", 1)[1].strip(), "allowed_ips": [],
                "latest_handshake": None,
            })
            continue
        # Interface lines, in either form collect.sh emits. This MUST come before
        # the generic key:value fallback below, because an `ip a` line contains
        # colons ("3: WG0: <...>") and would otherwise be read as a bogus setting.
        #
        #   ip -brief address:  "WG0   UNKNOWN   10.66.77.1/26"
        #   ip a:               "3: WG0: <POINTOPOINT,...> mtu 1280 state UNKNOWN"
        #
        # Matching is case-insensitive on purpose: WGDashboard names its interface
        # WG0, and a lowercase-only match silently found nothing on a real host. For
        # `ip a` the name follows a numeric index, which must be skipped rather than
        # read as the interface name.
        fields = stripped.split()
        if fields:
            iface_name = None
            iface_addresses = []
            if re.match(r"^\d+:$", fields[0]) and len(fields) > 1:
                candidate = fields[1].rstrip(":")
                if re.match(r"^(wg|awg|tun)", candidate, re.I):
                    iface_name = candidate
                    iface_addresses = [f for f in fields[2:] if "/" in f]
            elif re.match(r"^(wg|awg|tun)[0-9]*$", fields[0], re.I):
                iface_name = fields[0]
                iface_addresses = [f for f in fields[1:] if "/" in f]
            if iface_name:
                current["addresses"].append(
                    {"iface": iface_name, "addresses": iface_addresses})
                continue
            # Any other interface line closes the tunnel section: a following
            # `inet` belongs to THAT interface, not to the last tunnel seen. Without
            # this, the container's eth0 address was appended to WG0.
            #
            # The test must be `NN: name` (an `ip a` interface header) and nothing
            # else. A looser `":" in fields[0]` also matched ordinary settings like
            # `endpoint: 127.0.0.1:33212`, silently discarding every peer endpoint
            # and handshake in the container output.
            if re.match(r"^\d+:$", fields[0]):
                current["addresses"].append({"iface": None, "addresses": []})
                continue
            if fields[0].startswith("link/"):
                continue

        # `ip a` puts the address on the NEXT line ("    inet 10.66.77.1/26"), and
        # that line is INDENTED. `stripped` only right-strips, so a startswith check
        # against it fails on leading whitespace — `body` is the left-stripped form
        # used for every such test.
        if body.startswith(("inet ", "inet6 ")):
            parts = body.split()
            if len(parts) >= 2 and "/" in parts[1] and current["addresses"]:
                # Attach only when the target is a tunnel interface; a None marker
                # means the address belongs to a non-tunnel interface we skip.
                if current["addresses"][-1]["iface"]:
                    current["addresses"][-1]["addresses"].append(parts[1])
            continue

        key, _, value = body.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not current["interfaces"]:
            continue
        if key == "listening port":
            current["interfaces"][-1]["listening_port"] = _to_int(value)
        elif key == "public key" and current["interfaces"] and not current["peers"]:
            current["interfaces"][-1]["public_key"] = value
        elif key == "allowed ips" and current["peers"]:
            current["peers"][-1]["allowed_ips"] = [
                ip.strip() for ip in value.split(",") if ip.strip()]
        elif key == "endpoint" and current["peers"]:
            current["peers"][-1]["endpoint"] = value
        elif key == "latest handshake" and current["peers"]:
            # `wg show` prints e.g. "latest handshake: 33 seconds ago", or
            # "latest handshake: 2 days, 4 hours, 11 minutes ago". Kept as the raw
            # phrase: the value answers "is this peer alive?", and converting it to
            # an age would make the answer depend on when the audit was parsed
            # rather than when it was collected. A peer with no handshake yet omits
            # the line entirely, which is itself the signal (recently added).
            current["peers"][-1]["latest_handshake"] = value
    return containers


def build_facts(sections: dict) -> dict:
    """Normalised facts used to check the inventory against reality."""
    listening = sections.get("listening_ports")
    sockets = parse_listening_ports(listening) if listening is not None else None

    # `docker ps` and `docker network ls` may be one glued section (legacy audit.sh)
    # or two separate ones (collect.sh). Normalise both into the same shape.
    docker_ps = sections.get("docker_ps")
    containers = None
    networks = None
    # A host where Docker is NOT INSTALLED still emits the `docker_ps` section, with
    # the single marker line `[docker not installed]` inside it. Parsing that yields
    # zero containers — indistinguishable from "Docker runs here with no containers",
    # so the coverage page printed "containers: 0" for a host that has no Docker at
    # all (verified against such a host's capture). `None` means "not collected /
    # not applicable", which is the honest value and what every reader guards on.
    docker_absent = docker_ps is not None and \
        "[docker not installed]" in "\n".join(docker_ps).lower()
    if docker_ps is not None and not docker_absent:
        ps_lines, glued_network_lines = split_docker_section(list(docker_ps))
        containers = [c for c in parse_docker_ps(ps_lines) if c.get("status")]
        if any(line.strip().upper().startswith(DOCKER_NETWORK_HEADERS)
               for line in docker_ps):
            networks = parse_docker_networks(glued_network_lines)
    if sections.get("docker_networks") is not None and not docker_absent:
        networks = parse_docker_networks(list(sections["docker_networks"]))

    addresses = parse_net_addresses(list(sections.get("net_addresses", [])))["interfaces"] \
        if "net_addresses" in sections else None

    units = parse_systemd_units(list(sections.get("systemd_running", []))) \
        if "systemd_running" in sections else None

    return {
        "hostname": parse_system_info(list(sections.get("system_info", []))).get("hostname"),
        "listening": sockets,
        "public_binds": [s for s in (sockets or []) if s["wildcard"]],
        "docker_containers": containers,
        "systemd_running": units,
        "docker_networks": networks,
        "addresses": addresses,
        "sshd": parse_sshd_config(list(sections.get("sshd_config", [])))
                if "sshd_config" in sections else None,
        "wireguard": parse_wireguard(list(sections.get("wireguard_status", [])))
                    if "wireguard_status" in sections else None,
        # WireGuard running INSIDE containers: invisible to the host's `wg show`.
        "wireguard_containers": parse_wireguard_in_containers(
            list(sections.get("wireguard_in_containers", [])))
        if "wireguard_in_containers" in sections else None,
    }


# ------------------------------------------------------------------ top level

# Section name -> parser. Declared at module level so the tests can verify that every
# section collect.sh emits is either handled here or tolerated as informational.
PARSERS = {
    "system_info": parse_system_info,
    "system_uptime": parse_uptime,
    "cpu_info": parse_cpu,
    "memory_info": parse_memory,
    "disk_usage": parse_disk_usage,
    "disk_layout": lambda lines: parse_simple_list(lines, ("NAME", "SIZE")),
    "swap_info": lambda lines: parse_simple_list(lines, ("NAME", "TYPE")),
    "net_addresses": parse_net_addresses,
    "net_addresses4": lambda lines: {"raw": parse_simple_list(lines, ())},
    "net_routes": parse_routes,
    "net_routes6": parse_routes,
    "net_neigh": lambda lines: parse_simple_list(lines, ()),
    "net_dns": lambda lines: parse_simple_list(lines, ("nameserver", "#")),
    # Policy-based routing. `net_routes` alone misses this: routing can be driven by
    # `ip rule` (fwmark -> table), by ipset sets and by the owner's own scripts.
    # Without a parser entry the sections were emitted and then silently DROPPED,
    # which is worse than not collecting them — the audit looks complete and is not.
    "net_rules": lambda lines: parse_simple_list(lines, ()),
    "net_tables": parse_named_blocks,
    "net_ipsets": lambda lines: {"raw": parse_simple_list(lines, ())},
    "net_fwmarks": lambda lines: parse_simple_list(lines, ()),
    "routing_capture": parse_named_blocks,
    "listening_ports": parse_listening_ports,
    "established": parse_established,
    "socket_summary": lambda lines: parse_simple_list(lines, ("Total:", "TCP:")),
    "firewall": parse_firewall,
    "systemd_running": parse_systemd_units,
    "systemd_failed": parse_systemd_units,
    "systemd_enabled": parse_systemd_units,
    "systemd_timers": parse_systemd_units,
    "systemd_sockets": parse_systemd_units,
    "docker_version": lambda lines: (parse_simple_list(lines, ()) or [None])[0],
    "docker_info": lambda lines: parse_simple_list(lines, ()),
    "docker_ps": parse_docker_ps,
    "docker_images": parse_docker_images,
    "docker_networks": parse_docker_networks,
    "docker_volumes": lambda lines: parse_simple_list(lines, ("DRIVER", "VOLUME NAME")),
    "docker_inspect_summary": parse_docker_inspect,
    "docker_container_env_keys": parse_env_keys,
    "docker_compose_files": parse_compose_files,
    "compose_secret_hygiene": parse_compose_secret_hygiene,
    "docker_compose": lambda lines: parse_simple_list(lines, ()),
    "podman_ps": parse_docker_ps,
    "podman_images": parse_docker_images,
    "cron_jobs": parse_cron,
    "installed_packages": parse_packages,
    "users": parse_users,
    "sshd_config": parse_sshd_config,
    "wireguard_status": parse_wireguard,
    "awg_status": parse_wireguard,
    "wireguard_configs": parse_compose_files,
    "awg_configs": parse_compose_files,
    "wireguard_in_containers": parse_wireguard_in_containers,
    "openvpn_status": lambda lines: parse_simple_list(lines, ()),
    "fail2ban_status": lambda lines: parse_simple_list(lines, ("Status",)),
    "apparmor_status": lambda lines: parse_simple_list(lines, ()),
    "selinux_status": lambda lines: (parse_simple_list(lines, ()) or [None])[0],
    "tls_certificates": parse_tls_certificates,
    "web_server_configs": parse_compose_files,
    "kernel_params": parse_sysctl,
    "recent_access": lambda lines: {"raw": parse_simple_list(lines, ())},
}

# Sections that carry information the documentation uses but that are not parsed
# into structured facts. Their presence is still reported.
INFORMATIONAL_SECTIONS = ["docker_version", "docker_compose", "system_reboot",
                          "system_uname", "system_virt", "web_server_configs",
                          "recent_access", "disk_layout", "swap_info", "socket_summary",
                          "wireguard_configs", "awg_status", "awg_configs", "wireguard_in_containers", "podman_ps", "podman_images",
                          "openvpn_status", "fail2ban_status", "apparmor_status",
                          "selinux_status", "systemd_enabled", "systemd_timers",
                          "systemd_sockets", "docker_info", "net_addresses4",
                          "net_routes6", "net_neigh", "net_dns", "docker_volumes",
                          "docker_compose_files", "docker_images",
                          # Policy-based routing. These were parsed but listed
                          # nowhere, so the coverage page never mentioned them and a
                          # section that failed on all five hosts went unnoticed.
                          # Reporting presence is what makes a silent failure visible.
                          "net_rules", "net_tables", "net_ipsets", "net_fwmarks",
                          "routing_capture",
                          # Плюс всё остальное, что коллектор снимает и парсер
                          # разбирает, но ни один отчёт не называл. Проверено
                          # тестом: parsed, но не reported = невидимая секция.
                          # Plus everything else the collector emits and the parser
                          # reads but no report named. Verified by test: parsed but
                          # not reported means an invisible section.
                          "cpu_info", "memory_info", "disk_usage", "system_uptime",
                          "net_routes", "established", "docker_networks",
                          "docker_container_env_keys", "systemd_failed"]


def _raw_section_text(sections: dict, name: str) -> str:
    """The raw text of one section, or "" when it is absent."""
    return "\n".join(sections.get(name) or [])


# A section can be ABSENT for two very different reasons:
#
#   * the collector tried and failed, or the tool it needs is not installed — a real
#     gap the reader should know about;
#   * the host has nothing of that kind at all, so there was nothing to collect.
#
# `sections_missing` used to list both, so the coverage page showed "1 section
# missing" against three hosts whose audits were in fact complete. The three flagged
# cases, verified against the captures:
#
#   two hosts   : `wg` is NOT INSTALLED on the host, so the collector's `if have wg`
#                 block emits nothing at all. cdn runs WireGuard INSIDE a container
#                 and that is captured in `wireguard_in_containers`; the other has no
#                 WireGuard anywhere.
#   one host    : Docker is NOT INSTALLED, so `docker ps -aq` yields nothing and the
#                 inspect loop has nothing to iterate over.
#
# Each rule below is derived from a marker the collector ALREADY writes, rather than
# from a guess, so the inference cannot drift from the collector's own logic.
def _not_applicable_sections(sections: dict) -> set:
    """Sections that are legitimately absent because the host lacks the subject.

    Returns the set of section names whose absence must NOT be reported as a gap.
    """
    na = set()

    # WireGuard on the host. The collector wraps its whole host-WireGuard block in
    # `if have wg`, so when `wg` is missing the section simply does not exist — there
    # is no empty section and no marker of its own. The evidence lives in
    # `routing_capture`, which always prints a `=== WireGuard ===` block and writes
    # `# [wg не установлен / not installed]` when the tool is absent.
    routing = _raw_section_text(sections, "routing_capture")
    wg_missing = bool(re.search(r"wg\s+не\s+установлен", routing, re.I)) \
        or bool(re.search(r"\[\s*wg\s+not\s+installed\s*\]", routing, re.I))
    if wg_missing:
        na.update({"wireguard_status", "wireguard_configs"})

    # Docker. `collect.sh` emits `[docker not installed]` inside `docker_ps` instead
    # of running the rest of the Docker block, so `docker_inspect_summary` is never
    # created. Everything Docker-shaped is then N/A, not missing.
    docker_ps_text = _raw_section_text(sections, "docker_ps")
    docker_missing = "[docker not installed]" in docker_ps_text.lower()
    if docker_missing:
        na.update({"docker_inspect_summary", "docker_container_env_keys",
                   "docker_version", "docker_compose", "docker_compose_files",
                   "docker_images", "docker_networks", "docker_volumes",
                   "docker_info", "compose_secret_hygiene"})

    # Podman, by the same shape.
    podman_ps_text = _raw_section_text(sections, "podman_ps")
    if "[podman not installed]" in podman_ps_text.lower():
        na.update({"podman_images"})

    return na


def parse_text(text: str, label: str, source: str = "") -> dict:
    sections, order, legacy = split_sections(text)
    parsers = PARSERS

    parsed = {}
    for name, lines in sections.items():
        if name in ("preamble",):
            continue
        parser = parsers.get(name)
        if parser is None:
            continue
        try:
            parsed[name] = parser(list(lines))
        except Exception as exc:  # a malformed section must not sink the whole audit
            parsed[name] = {"_parse_error": f"{type(exc).__name__}: {exc}"}

    meta = parse_meta(sections.get("AUDIT-META", [])) if "AUDIT-META" in sections \
        else parse_meta(sections.get("audit-meta", []))

    expected = DESIRABLE_SECTIONS if not legacy else \
        [name for name in DESIRABLE_SECTIONS if name not in LEGACY_UNAVAILABLE]

    # Sections the host has no reason to produce are removed from the expectation
    # BEFORE reporting, so they are neither warned about nor listed as missing. They
    # are reported separately in `sections_not_applicable` for transparency.
    not_applicable = _not_applicable_sections(sections)
    expected = [name for name in expected if name not in not_applicable]

    warnings = []
    for section in expected:
        if section not in sections:
            warnings.append(f"section not present in the audit: {section}")
    for name, value in parsed.items():
        if isinstance(value, dict) and "_parse_error" in value:
            warnings.append(f"could not parse section {name}: {value['_parse_error']}")
    if legacy:
        warnings.append("input came from the original audit.sh: it cannot report "
                        "users, sshd settings, TLS certificates, WireGuard peers or "
                        "container details. Use tools/collect.sh for a complete audit.")

    facts = build_facts(sections)

    return {
        "host": label,
        "source_file": source,
        "generated_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "collector_version": meta.get("collector_version"),
        "collected_at": meta.get("collected_at"),
        "collected_at_local": meta.get("collected_at_local"),
        "redacted": (meta.get("redacted") == "yes") if meta else None,
        "format": "legacy-audit.sh" if legacy else "collect.sh",
        "sections_found": [name for name in order if name != "preamble"],
        "sections_missing": [name for name in expected if name not in sections],
        # Absent because the host has no subject for them, not because collection
        # failed. Kept in the output so the distinction is auditable rather than
        # simply invisible.
        "sections_not_applicable": sorted(not_applicable),
        "warnings": warnings,
        "parsed": parsed,
        "facts": facts,
    }


def looks_like_audit(path: str) -> bool:
    """Is this file collector output, regardless of its name or directory?

    Recognised by CONTENT, so a capture can live anywhere: audit-raw/raw/,
    audit-captures/, the project root, or a path the operator invented. Deciding by
    location would force people to move their own files to suit the tool.

    The test must be specific. `capture_routing.sh` also writes `=== section ===`
    headers, so merely matching that pattern makes a routing capture look like a
    legacy audit — which it is not. A file counts as an audit only if it carries the
    collector's own markers, or a legacy header naming a section audit.sh actually
    produced.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            head = handle.read(16384)
    except OSError:
        return False
    text = head.replace("\r\n", "\n").replace("\r", "\n")

    # collect.sh output: unmistakable markers.
    if NEW_SECTION.search(text) or NEW_BARE.search(text) or NEW_END.search(text):
        return True

    # Legacy audit.sh output: identify it by the sections ONLY audit.sh emits.
    # `systemd units (как они запускаются)`, `ip rule: policy routing` and friends
    # come from capture_routing.sh and must not qualify.
    for title in LEGACY_HEADER.findall(text):
        if title.strip().upper() in LEGACY_MAP:
            return True
    return False


# Directories never worth walking: tooling, VCS, caches, generated output.
# `routing` and `routing-capture` hold capture_routing.sh output, not audits.
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "vendor",
             ".scratch", ".scratch-build", ".scratch-bash", "tools", "docs",
             "diagrams", "inventory", "routing", "routing-capture"}


def discover_audits(project_root: str) -> list:
    """Every audit file in the project, wherever the operator put it.

    Deliberately NOT limited to ``audit-raw/raw``: the collector's output belongs
    wherever the person running it decided. ``audit-raw/parsed`` is skipped because
    it holds this tool's own JSON output.

    If the SAME capture exists under two names (e.g. the raw download in the project
    root and a renamed copy in ``audit-raw/raw``), only one is returned, so it does
    not become two hosts in the inventory comparison.
    """
    candidates = []
    for root, dirs, names in os.walk(project_root):
        dirs[:] = [d for d in dirs
                   if d not in SKIP_DIRS and not d.startswith(".")]
        # Never re-read our own parsed output.
        if os.path.basename(root) == "parsed" and "audit-raw" in root:
            continue
        for name in names:
            if not name.endswith((".txt", ".audit", ".log")):
                continue
            path = os.path.join(root, name)
            if looks_like_audit(path):
                candidates.append(path)

    # Deduplicate by label, keeping the MOST RECENTLY COLLECTED audit.
    #
    # Keying on (label, digest) kept every distinct capture of the same host, and
    # preferring ``audit-raw/raw`` then made the OLDER copy win whenever a fresh
    # capture sat elsewhere. Since parse results are keyed by label, the winner is
    # whichever file is parsed last, which made the outcome depend on alphabetical
    # path order rather than on which audit was newer. Ordering by the collector's
    # own ``collected_at`` removes that ambiguity.
    #
    # An identical capture under two names still collapses to one entry.
    chosen: dict = {}
    for path in sorted(candidates):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            continue
        found = re.search(r"^label=(.+)$", text, re.M)
        label = found.group(1).strip() if found else os.path.basename(path)
        collected = re.search(r"^collected_at=(.+)$", text, re.M)
        stamp = collected.group(1).strip() if collected else ""
        # A file without a timestamp sorts last: it cannot be shown to be newer.
        rank = (stamp, os.path.basename(path))
        if label not in chosen or rank > chosen[label][0]:
            chosen[label] = (rank, path)
    return sorted(path for _, path in chosen.values())


def parse_file(path: str, label: str = None) -> dict:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    if not label:
        # Prefer the label the COLLECTOR recorded inside the file over the file name.
        # The operator may have named the file anything ("host.example.txt"), and the same
        # content under two names must not become two different hosts.
        found = re.search(r"^label=(.+)$", text, re.M)
        if found and found.group(1).strip():
            label = found.group(1).strip()
    if not label:
        label = os.path.splitext(os.path.basename(path))[0]
        for suffix in (".audit", ".txt", ".log"):
            if label.endswith(suffix):
                label = label[: -len(suffix)]
    return parse_text(text, label, source=os.path.basename(path))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Parse VPS audit output into JSON.")
    parser.add_argument("paths", nargs="*", help="raw audit text file(s)")
    parser.add_argument("--label", help="host label (default: file name)")
    parser.add_argument("--out", help="write JSON here (single input only)")
    parser.add_argument("--all", action="store_true",
                        help="find and parse every audit file in the project, wherever "
                             "it sits (audit-raw/raw, audit-captures/, the root, ...)")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    project_root = os.path.abspath(os.path.join(HERE, ".."))
    parsed_dir = os.path.join(project_root, "audit-raw", "parsed")

    jobs: list[tuple[str, str]] = []
    if args.all:
        # Audits are DISCOVERED, not required to live in one blessed directory. The
        # person running the collector decides where the output goes; the tool adapts
        # to that instead of demanding files be moved to suit its own layout.
        for path in discover_audits(project_root):
            jobs.append((path, None))
        if not jobs:
            print("no audit files found in the project", file=sys.stderr)
            print("expected: a file whose first line is @@@AUDIT-META@@@ or that "
                  "contains '=== SYSTEM INFO ==='", file=sys.stderr)
            return 1
    else:
        if not args.paths:
            parser.print_help()
            return 1
        for path in args.paths:
            jobs.append((path, args.label))

    os.makedirs(parsed_dir, exist_ok=True)
    failures = 0
    for path, label in jobs:
        if not os.path.isfile(path):
            print(f"not a file: {path}", file=sys.stderr)
            failures += 1
            continue
        try:
            result = parse_file(path, label)
        except Exception as exc:
            print(f"failed to parse {path}: {exc}", file=sys.stderr)
            failures += 1
            continue
        out_path = args.out or os.path.join(parsed_dir, f"{result['host']}.json")
        # newline="\n" keeps the committed JSON byte-identical across platforms.
        with open(out_path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(result, handle, indent=2, ensure_ascii=False, sort_keys=False)
            handle.write("\n")
        if not args.quiet:
            facts = result["facts"]
            counts = []
            if facts["listening"] is not None:
                counts.append(f"{len(facts['listening'])} listening sockets")
            if facts["docker_containers"] is not None:
                counts.append(f"{len(facts['docker_containers'])} containers")
            if facts["systemd_running"] is not None:
                counts.append(f"{len(facts['systemd_running'])} systemd units")
            print(f"{result['host']}: {', '.join(counts) or 'no facts'}")
            print(f"  -> {os.path.relpath(out_path, project_root)}")
            for warning in result["warnings"][:6]:
                print(f"  ! {warning}")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
