"""Tests for parse_audit: both output formats, and the facts extracted from them.

Run:  python tools/tests/test_parse_audit.py
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)

import parse_audit  # noqa: E402

FIXTURES = os.path.join(TOOLS, "fixtures")

# The published repository carries the code, not the sample audits. Without them
# every check here would die on a missing file and read as a broken test rather than
# as a test with no data. Skip explicitly; the exit status stays 0 because nothing
# about the code is in doubt.
if not os.path.isdir(FIXTURES):
    print(f"SKIPPED: no fixtures at {FIXTURES} (published checkout carries no data)")
    sys.exit(0)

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


def find(entries, **criteria):
    """First dict in `entries` matching every key=value criterion."""
    for entry in entries:
        if all(entry.get(key) == value for key, value in criteria.items()):
            return entry
    return None


# ================================================================ new format
edge = parse_audit.parse_file(os.path.join(FIXTURES, "vps-edge-01.audit"))

check("edge label", edge["host"], "vps-edge-01")
check("edge format", edge["format"], "collect.sh")
check("edge collector version", edge["collector_version"], "2.0.0")
check("edge collected_at", edge["collected_at"], "2026-11-30T09:12:44Z")
check_true("edge marked redacted", edge["redacted"] is True)
check("edge missing sections", edge["sections_missing"], [])

info = edge["parsed"]["system_info"]
check("hostname", info["hostname"], "vps-edge-01")
check("os", info["os"], "Debian GNU/Linux 12 (bookworm)")
check("kernel", info["kernel"], "Linux 6.1.0-13-amd64")
check("virtualization", info["virtualization"], "kvm")

up = edge["parsed"]["system_uptime"]
check("load_1", up["load_1"], 0.14)
check("load_15", up["load_15"], 0.08)
check("uptime text", up["raw"].split(" up ")[1].startswith("41 days"), True)

cpu = edge["parsed"]["cpu_info"]
check("cpu cores", cpu["cores"], 4)
check("cpu model", cpu["model"], "AMD EPYC 7763 64-Core Processor")
check("cpu mhz", cpu["mhz"], "2445.4040")

mem = edge["parsed"]["memory_info"]
check("ram total", mem["ram"]["total"], "7.8Gi")
check("ram total gb", mem["ram"]["total_gb"], 7.8)
check("swap total", mem["swap"]["total"], "2.0Gi")

disks = edge["parsed"]["disk_usage"]
check("disk count", len(disks), 2)
check("root mount", disks[0]["mount"], "/")
check("root use percent", disks[0]["use_percent_int"], 40)
check("srv size gb", disks[1]["size_gb"], 147.0)

addresses = edge["parsed"]["net_addresses"]["interfaces"]
check("interface count", len(addresses), 4)
eth0 = find(addresses, iface="eth0")
check("eth0 ipv4", eth0["ipv4"], ["203.0.113.10/32"])
check("eth0 ipv6", eth0["ipv6"], ["2001:db8:1::10/64", "fe80::1/64"])
wg0 = find(addresses, iface="wg0")
check("wg0 address", wg0["ipv4"], ["10.8.0.1/24"])

routes = edge["parsed"]["net_routes"]
check("default route", find(routes, default=True)["via"], "203.0.113.1")

sockets = edge["parsed"]["listening_ports"]
check("socket count", len(sockets), 7)
ssh_socket = find(sockets, port=22)
check("ssh bind", ssh_socket["bind"], "0.0.0.0")
check("ssh wildcard", ssh_socket["wildcard"], True)
check("ssh process", ssh_socket["process"], "sshd")
dns_socket = find(sockets, port=53, proto="udp")
check("dns bind", dns_socket["bind"], "10.8.0.1")
check("dns not wildcard", dns_socket["wildcard"], False)
check("wg port", find(sockets, port=51820)["proto"], "udp")
check_true("no port misparsed", all(s["port"] for s in sockets))

firewall = edge["parsed"]["firewall"]
check("firewall tool", firewall["tool"], "ufw")
check("firewall active", firewall["active"], True)
check("firewall default deny", firewall["default_deny"], True)
check("firewall open ports", sorted(p["port"] for p in firewall["open_ports"]),
      [22, 80, 443, 51820])

units = edge["parsed"]["systemd_running"]
check("unit count", len(units), 6)
check("docker unit active", find(units, unit="docker.service")["active"], "active")
check("docker unit substate", find(units, unit="docker.service")["sub"], "running")
check("wg unit present", find(units, unit="wg-quick@wg0.service") is not None, True)

containers = edge["parsed"]["docker_ps"]
check("container count", len(containers), 1)
check("traefik image", containers[0]["image"], "traefik:v3.1")
check("traefik running", containers[0]["running"], True)

networks = edge["parsed"]["docker_networks"]
check("docker network count", len(networks), 2)
check("edge-proxy network", find(networks, name="edge-proxy")["driver"], "bridge")

inspect = edge["parsed"]["docker_inspect_summary"]
check("inspect count", len(inspect), 1)
traefik = inspect[0]
check("inspect name", traefik["name"], "traefik")
check("inspect restart", traefik["restart_policy"], "unless-stopped")
check("inspect healthcheck", traefik["healthcheck"], True)
check("inspect socket mount mode",
      find(traefik["mounts"], container="/var/run/docker.sock")["mode"], "ro")
check("inspect networks", traefik["networks"], {"edge-proxy": "172.19.0.2"})

env_keys = edge["parsed"]["docker_container_env_keys"]
check_true("env token name captured", "CF_DNS_API_TOKEN" in env_keys["traefik"])
check_true("env values never captured",
           all("=" not in key for key in env_keys["traefik"]))

cron = edge["parsed"]["cron_jobs"]
check("cron count", cron["count"], 1)
check_true("cron has restic", "restic backup" in cron["entries"][0])

packages = edge["parsed"]["installed_packages"]
check("package count", len(packages), 10)
check_true("docker package listed", "docker-ce" in packages)

users = edge["parsed"]["users"]
check("login user count", len(users["login_users"]), 2)
check("sudo group", users["sudo_groups"], ["sudo:x:27:ops"])
check("authorized keys", users["authorized_keys"], ["/root: 1 keys", "/home/ops: 2 keys"])

sshd = edge["parsed"]["sshd_config"]
check("sshd port", sshd["port"], 22)
check("sshd root login", sshd["permit_root_login"], "no")
check("sshd password auth", sshd["password_authentication"], "no")
check("sshd allow users", sshd["allow_users"], "ops")

# ---------------------------------------------------------------- sshd Match
# `Match` opens a CONDITIONAL block. Settings inside it apply only to matching
# sessions and must not overwrite the global value: doing so made a host that
# disables passwords for everyone read as `password_authentication: yes`.
_MATCH_SSHD = parse_audit.parse_sshd_config([
    "port 22",
    "passwordauthentication no",
    "permitrootlogin no",
    "Match User backup",
    "    passwordauthentication yes",
    "    permitrootlogin yes",
    "Match all",
    "maxauthtries 3",
])
check("sshd: a Match block does not override the global password setting",
      _MATCH_SSHD["password_authentication"], "no")
check("sshd: a Match block does not override the global root-login setting",
      _MATCH_SSHD["permit_root_login"], "no")
# A setting that appears ONLY after `Match all` is global again by sshd rules, but
# the parser deliberately stops at the first `Match`: reported as scoped, never as
# global. Understating a protection is the safe failure; overstating is not.
check("sshd: post-Match settings are not promoted to global",
      _MATCH_SSHD["max_auth_tries"], None)
check_true("sshd: the Match blocks are still recorded for the reader",
           len(_MATCH_SSHD["match_blocks"]) >= 3)


wg = edge["parsed"]["wireguard_status"]
check("wg interface count", len(wg["interfaces"]), 1)
check("wg iface name", wg["interfaces"][0]["name"], "wg0")
check("wg listen port", wg["interfaces"][0]["listening_port"], 51820)
check("wg peer count", len(wg["peers"]), 4)
check("wg peer allowed ips", wg["peers"][3]["allowed_ips"], ["10.8.0.10/32", "192.0.2.0/24"])
check_true("wg private key never stored",
           all("private" not in key.lower() for peer in wg["peers"] for key in peer))

certs = edge["parsed"]["tls_certificates"]
check("cert count", len(certs), 3)
check("cert subject CN", certs[0]["subject"], "app.example.com")
check_true("cert expiry parsed", certs[0]["expires"].startswith("Jan 15"))

sysctl = edge["parsed"]["kernel_params"]
check("ip_forward", sysctl["net.ipv4.ip_forward"], "1")
check("swappiness", sysctl["vm.swappiness"], "10")

# ---------------------------------------------------------------- edge facts
facts = edge["facts"]
check("fact hostname", facts["hostname"], "vps-edge-01")
check("fact public binds", sorted(s["port"] for s in facts["public_binds"]),
      [22, 80, 443, 51820])
check_true("ssh public bind flagged", find(facts["public_binds"], port=22) is not None)
check_true("dns bind not public", find(facts["public_binds"], port=53) is None)
check("fact container names", [c["name"] for c in facts["docker_containers"]], ["traefik"])

# ================================================================ legacy format
db = parse_audit.parse_file(os.path.join(FIXTURES, "vps-db-01.audit"))

check("db label", db["host"], "vps-db-01")
check("db format", db["format"], "legacy-audit.sh")
check("db hostname", db["facts"]["hostname"], "vps-db-01")

db_sockets = db["parsed"]["listening_ports"]
check("db socket count", len(db_sockets), 4)
check("db postgres bind", find(db_sockets, port=5432)["bind"], "10.8.0.3")
check("db ssh port", find(db_sockets, port=2222)["port"], 2222)
check("db public binds", [s["port"] for s in db["facts"]["public_binds"]], [2222])

db_firewall = db["parsed"]["firewall"]
check("db firewall tool", db_firewall["tool"], "ufw")
check("db firewall open ports", sorted(p["port"] for p in db_firewall["open_ports"]), [2222])
check("db firewall first rule from", db_firewall["open_ports"][0]["from"], "203.0.113.10")

db_units = db["parsed"]["systemd_running"]
check("db unit count", len(db_units), 5)
check_true("db postgres unit", find(db_units, unit="postgresql@16-main.service") is not None)
check("db postgres unit substate",
      find(db_units, unit="postgresql@16-main.service")["sub"], "running")

check_true("db has no docker containers", not db["parsed"].get("docker_ps"))
db_cron = db["parsed"]["cron_jobs"]
check("db cron count", db_cron["count"], 2)
check_true("db pgbackrest cron", any("pgbackrest" in e for e in db_cron["entries"]))

check("db cpu cores", db["parsed"]["cpu_info"]["cores"], 8)
check("db package count", len(db["parsed"]["installed_packages"]), 10)

# The legacy collector cannot produce users/sshd/certificates at all, so those are
# not reported as gaps — but the report does say the input was legacy.
check_true("legacy does not report users as a gap", "users" not in db["sections_missing"])
check_true("legacy does not report sshd_config as a gap",
           "sshd_config" not in db["sections_missing"])
check_true("legacy warns about the collector used",
           any("audit.sh" in w for w in db["warnings"]))
# Sections it was supposed to produce and did not are still reported.
check("legacy missing sections", db["sections_missing"], [])
check_true("new-format audit has no missing sections", edge["sections_missing"] == [])


# ================================================ not-applicable (N/A) sections
# A section can be absent because the host has NO SUCH SUBJECT, not because collection
# failed. Reporting both as "missing" put a gap against three hosts whose audits were
# in fact complete. The rules read markers the collector already writes, so the
# inference cannot drift from the collector's own logic.

# --- wg not installed: the marker lives in routing_capture
WG_ABSENT = """@@@SECTION AUDIT-META@@@
collector_version=2.4.0
@@@END AUDIT-META@@@
@@@SECTION routing_capture@@@
=== host ===
=== WireGuard ===
# [wg не установлен / not installed]
@@@END routing_capture@@@
@@@SECTION docker_ps@@@
NAMES  IMAGE  STATUS  PORTS
adguard  adguard/adguardhome:latest  Up 2 days
@@@END docker_ps@@@
"""
na = parse_audit.parse_text(WG_ABSENT, "wgless")
check_true("wg absent: wireguard_status is not reported as missing",
           "wireguard_status" not in na["sections_missing"])
check_true("wg absent: wireguard_configs is not reported as missing",
           "wireguard_configs" not in na["sections_missing"])
check_true("wg absent: it is listed as not applicable instead",
           "wireguard_status" in na["sections_not_applicable"])
check_true("wg absent: no 'section not present' warning for wireguard_status",
           not any("wireguard_status" in w for w in na["warnings"]))
# Docker IS installed here, so nothing Docker-shaped may be suppressed.
check_true("wg absent: docker_inspect_summary is still a real gap",
           "docker_inspect_summary" in na["sections_missing"])

# The English spelling is accepted too.
na_en = parse_audit.parse_text(
    WG_ABSENT.replace("[wg не установлен / not installed]", "[wg not installed]"),
    "wgless-en")
check_true("wg absent (English marker): still recognised",
           "wireguard_status" in na_en["sections_not_applicable"])

# A host WITH wg must suppress nothing: the ordinary gap logic still applies.
WG_PRESENT = WG_ABSENT.replace("# [wg не установлен / not installed]",
                               "interface: wg0\n  listening port: 51820")
na2 = parse_audit.parse_text(WG_PRESENT, "wghost")
check("wg present: nothing is not-applicable", na2["sections_not_applicable"], [])
check_true("wg present: a genuinely absent wireguard_status IS a gap",
           "wireguard_status" in na2["sections_missing"])

# --- Docker not installed: the marker lives in docker_ps
DOCKER_ABSENT = """@@@SECTION AUDIT-META@@@
collector_version=2.4.0
@@@END AUDIT-META@@@
@@@SECTION docker_ps@@@
[docker not installed]
@@@END docker_ps@@@
"""
na3 = parse_audit.parse_text(DOCKER_ABSENT, "dockerless")
check("docker absent: container facts are None, not an empty list",
      na3["facts"]["docker_containers"], None)
check("docker absent: network facts are None too",
      na3["facts"]["docker_networks"], None)
for _section in ("docker_inspect_summary", "docker_container_env_keys",
                 "docker_version", "docker_images", "docker_networks",
                 "docker_volumes", "docker_info"):
    check_true(f"docker absent: {_section} is not applicable",
               _section in na3["sections_not_applicable"])
    check_true(f"docker absent: {_section} is not reported as missing",
               _section not in na3["sections_missing"])
# WireGuard is unrelated and must NOT be suppressed by the Docker rule.
check_true("docker absent: wireguard_status is unaffected",
           "wireguard_status" not in na3["sections_not_applicable"])

# A host WITH docker: an absent inspect section is still a real gap.
DOCKER_PRESENT = DOCKER_ABSENT.replace("[docker not installed]",
                                       "NAMES  IMAGE  STATUS  PORTS\nadguard  "
                                       "adguard/adguardhome:latest  Up 2 days")
na4 = parse_audit.parse_text(DOCKER_PRESENT, "dockerhost")
check_true("docker present: an absent inspect section IS still a gap",
           "docker_inspect_summary" in na4["sections_missing"])
check("docker present: nothing is not-applicable", na4["sections_not_applicable"], [])

# ================================================================ robustness
empty = parse_audit.parse_text("", "empty-host")
check("empty parse has no facts", empty["facts"]["listening"], None)
check("empty parse warns", len(empty["sections_missing"]), len(parse_audit.DESIRABLE_SECTIONS))
# The N/A logic must not swallow everything on input that has no markers at all.
check("empty input: not-applicable is empty", empty["sections_not_applicable"], [])

garbage = parse_audit.parse_text("@@@SECTION listening_ports@@@\nnot a socket line\n@@@END listening_ports@@@\n",
                                 "garbage")
check("garbage listening yields no sockets", garbage["parsed"]["listening_ports"], [])

odd = parse_audit.parse_text(
    "@@@SECTION memory_info@@@\nMem:           1.0Ti       2.0Gi       3.0Mi\n@@@END memory_info@@@\n",
    "odd")
check("terabyte memory parsed", odd["parsed"]["memory_info"]["ram"]["total_gb"], 1024.0)

# Truncated input must not raise.
truncated = parse_audit.parse_text("@@@SECTION docker_ps@@@\nNAMES IMAGE\nhalf", "trunc")
check("truncated parses", truncated["host"], "trunc")

# ================================================================ column handling
# The default `docker ps` output puts CONTAINER ID first and NAMES last, while the
# collectors' --format puts NAMES first. Both must yield the same container names.
DEFAULT_PS = """CONTAINER ID   IMAGE                    COMMAND                  CREATED       STATUS          PORTS                    NAMES
a1b2c3d4e5f6   traefik:v3.1             "/entrypoint.sh"         3 weeks ago   Up 41 days      0.0.0.0:443->443/tcp     traefik
b2c3d4e5f6a1   postgres:16-alpine       "docker-entrypoint.s…"   2 days ago    Up 2 days       5432/tcp                 app-db
"""
parsed_default = parse_audit.parse_docker_ps(DEFAULT_PS.split("\n"))
check("default format container count", len(parsed_default), 2)
check("default format names (NAMES is last column)",
      [c["name"] for c in parsed_default], ["traefik", "app-db"])
check("default format captures the id", parsed_default[0]["container_id"], "a1b2c3d4e5f6")
check("default format image", parsed_default[0]["image"], "traefik:v3.1")
check("default format ports", parsed_default[0]["ports"], "0.0.0.0:443->443/tcp")
check("default format running flag", parsed_default[0]["running"], True)

FORMATTED_PS = """NAMES      IMAGE                     STATUS          PORTS
traefik    traefik:v3.1              Up 41 days      0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp
worker     myapp:latest              Up 3 hours
redis      redis:7-alpine            Exited (0) 2 days ago
"""
parsed_formatted = parse_audit.parse_docker_ps(FORMATTED_PS.split("\n"))
check("formatted names-first still works",
      [c["name"] for c in parsed_formatted], ["traefik", "worker", "redis"])
check("container with no ports has None ports", parsed_formatted[1]["ports"], None)
check("exited container is not running", parsed_formatted[2]["running"], False)
check("running container is flagged", parsed_formatted[1]["running"], True)

# The original audit.sh glues `docker ps` and `docker network ls` into ONE section.
# Docker pads columns to the widest cell, so these tables are written with real
# alignment — the PORTS cell contains spaces and must not be sheared apart.
GLUED = """=== DOCKER CONTAINERS & NETWORKS ===
CONTAINER ID   IMAGE               STATUS          PORTS                    NAMES
a1b2c3d4e5f6   traefik:v3.1        Up 41 days      0.0.0.0:443->443/tcp     traefik
b2c3d4e5f6a1   postgres:16-alpine  Up 2 days       5432/tcp                 app-db
NETWORK ID     NAME                DRIVER          SCOPE
9f8e7d6c5b4a   bridge              bridge          local
1a2b3c4d5e6f   app-internal        bridge          local
"""
glued = parse_audit.parse_text(GLUED, "glued")
check("glued: only real containers counted",
      [c["name"] for c in glued["facts"]["docker_containers"]], ["traefik", "app-db"])
check("glued: container id captured",
      glued["facts"]["docker_containers"][0]["container_id"], "a1b2c3d4e5f6")
check("glued: ports cell not sheared by inner spaces",
      glued["facts"]["docker_containers"][0]["ports"], "0.0.0.0:443->443/tcp")
check("glued: networks extracted from the same block",
      [n["name"] for n in glued["facts"]["docker_networks"]], ["bridge", "app-internal"])
check("glued: network driver kept", glued["facts"]["docker_networks"][1]["driver"], "bridge")
check_true("glued: header row is not a container",
           all(c["name"] != "NETWORK ID" for c in glued["facts"]["docker_containers"]))

# Standalone `docker network ls` (collect.sh) must still parse.
STANDALONE_NETS = """NETWORK ID     NAME         DRIVER    SCOPE
9f8e7d6c5b4a   bridge       bridge    local
1a2b3c4d5e6f   edge-proxy   bridge    local
"""
standalone = parse_audit.parse_text(
    "@@@SECTION docker_networks@@@\n" + STANDALONE_NETS + "@@@END docker_networks@@@\n", "nets")
check("standalone networks parse",
      [n["name"] for n in standalone["parsed"]["docker_networks"]], ["bridge", "edge-proxy"])

# --- ss output variants -----------------------------------------------------
REAL_SS = """Netid State  Recv-Q Send-Q   Local Address:Port    Peer Address:Port  Process
udp   UNCONN 0      0                [::]:51820           [::]:*          users:(("wg-quick",pid=912,fd=4))
tcp   LISTEN 0      4096             [::]:22              [::]:*          users:(("sshd",pid=845,fd=3))
tcp   LISTEN 0      511                   *:80                 *:*          users:(("nginx",pid=1234,fd=6))
tcp   LISTEN 0      128             127.0.0.1:5432        0.0.0.0:*        users:(("postgres",pid=1,fd=7))
"""
ss_sockets = parse_audit.parse_listening_ports(REAL_SS.split("\n"))
check("ss: ipv6 bracket form parsed", len(ss_sockets), 4)
check("ss: ipv6 bind normalised", find(ss_sockets, port=51820)["bind"], "::")
check("ss: ipv6 is world-reachable", find(ss_sockets, port=51820)["wildcard"], True)
check("ss: star wildcard normalised", find(ss_sockets, port=80)["bind"], "0.0.0.0")
check("ss: loopback is not world-reachable", find(ss_sockets, port=5432)["wildcard"], False)
check("ss: process name extracted", find(ss_sockets, port=80)["process"], "nginx")

# --- df with spaces in the mount point --------------------------------------
REAL_DF = """Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        75G   28G   44G  40% /
192.0.2.5:/vol   10T  2.0T  8.0T  20% /mnt/nfs share
"""
df_entries = parse_audit.parse_disk_usage(REAL_DF.split("\n"))
check("df: mount point with a space", df_entries[1]["mount"], "/mnt/nfs share")
check("df: terabytes converted", df_entries[1]["size_gb"], 10240.0)

# --- ufw with ipv6 rules ----------------------------------------------------
REAL_UFW = """Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
8080/tcp                   ALLOW IN    10.8.0.0/24
22/tcp (v6)                ALLOW IN    Anywhere (v6)
"""
ufw = parse_audit.parse_firewall(REAL_UFW.split("\n"))
check("ufw: open ports include restricted rule",
      sorted(p["port"] for p in ufw["open_ports"]), [22, 8080])
check("ufw: source restriction preserved",
      find(ufw["open_ports"], port=8080)["from"], "10.8.0.0/24")

# --- systemctl with a failed unit -------------------------------------------
FAILED_UNIT = """  UNIT                        LOAD   ACTIVE SUB     DESCRIPTION
  docker.service              loaded active running Docker Application Container Engine
● nginx.service               loaded failed failed  A high performance web server
"""
units_with_failure = parse_audit.parse_systemd_units(FAILED_UNIT.split("\n"))
check("systemctl: bullet-prefixed unit parsed", len(units_with_failure), 2)
check("systemctl: failed unit detected",
      find(units_with_failure, unit="nginx.service")["active"], "failed")
check("systemctl: failed substate",
      find(units_with_failure, unit="nginx.service")["sub"], "failed")

# --- firewall: several tools in one section ---------------------------------
# ufw is very often installed but inactive while nftables does the real filtering.
# Reporting "ufw inactive => no firewall" would be a false alarm.
UFW_INACTIVE_NFT_ACTIVE = """--- ufw
Status: inactive
--- nftables
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 22 accept
		tcp dport 443 accept
	}
}
"""
fw_mixed = parse_audit.parse_firewall(UFW_INACTIVE_NFT_ACTIVE.split("\n"))
check("mixed firewall: both tools reported",
      sorted(t["name"] for t in fw_mixed["tools"]), ["nftables", "ufw"])
check("mixed firewall: overall verdict is active (nftables filters)",
      fw_mixed["active"], True)
check("mixed firewall: default deny detected from nftables policy",
      fw_mixed["default_deny"], True)
check("mixed firewall: ports extracted from nftables rules",
      sorted(p["port"] for p in fw_mixed["open_ports"]), [22, 443])

# ufw off but iptables loaded (policy ACCEPT) is still a filtering host: the
# distinction that matters is default-deny, not "is any tool running".
UFW_OFF_IPTABLES_ON = """--- ufw
Status: inactive
--- iptables
Chain INPUT (policy ACCEPT)
ACCEPT     tcp  --  0.0.0.0/0  0.0.0.0/0  tcp dpt:22
"""
fw_ipt = parse_audit.parse_firewall(UFW_OFF_IPTABLES_ON.split("\n"))
check("ufw off + iptables on: a filter is active", fw_ipt["active"], True)
check("ufw off + iptables on: default policy is not deny", fw_ipt["default_deny"], False)
check("ufw off + iptables on: both tools reported",
      sorted(t["name"] for t in fw_ipt["tools"]), ["iptables", "ufw"])
check("ufw off + iptables on: port from iptables rule",
      [p["port"] for p in fw_ipt["open_ports"]], [22])

# ---------------------------------------------------------------- firewall proto
# DEDUPE BY (port, proto), NOT BY PORT. `53/tcp` and `53/udp` are different
# services; keying on the port alone dropped whichever came second, so a host
# allowing only UDP/53 looked like it also allowed TCP/53.
_PROTO_FW = parse_audit.parse_firewall([
    "Chain INPUT (policy ACCEPT)",
    "ACCEPT     udp  --  0.0.0.0/0  0.0.0.0/0   udp dpt:53",
    "ACCEPT     tcp  --  0.0.0.0/0  0.0.0.0/0   tcp dpt:53",
])
check("firewall: one port on two protocols yields TWO entries",
      sorted((p["port"], p["proto"]) for p in _PROTO_FW["open_ports"]),
      [(53, "tcp"), (53, "udp")])

# The protocol must come from the LINE. It was hardcoded "tcp", and the real fleet
# has 47 `udp dpt:` rules against 32 `tcp dpt:` — so most rules were mislabelled.
_UDP_FW = parse_audit.parse_firewall([
    "Chain INPUT (policy ACCEPT)",
    "0 0 ACCEPT 17 -- !br-x br-x 0.0.0.0/0 10.42.42.42 udp dpt:51861",
])
check("firewall: a udp rule is recorded as udp, not tcp",
      _UDP_FW["open_ports"][0]["proto"], "udp")
check("firewall: the udp port number is kept",
      _UDP_FW["open_ports"][0]["port"], 51861)

# Port RANGES (`dpts:start:end`) were not parsed at all and the rule vanished.
_RANGE_FW = parse_audit.parse_firewall([
    "Chain INPUT (policy ACCEPT)",
    "ACCEPT  tcp  --  0.0.0.0/0  0.0.0.0/0  tcp dpts:8000:8100",
])
check("firewall: a port range is not lost",
      len(_RANGE_FW["open_ports"]), 1)
check("firewall: a range keeps its start port",
      _RANGE_FW["open_ports"][0]["port"], 8000)
check("firewall: a range records both ends",
      _RANGE_FW["open_ports"][0].get("range"), [8000, 8100])

# A single port must NOT carry a bogus `range` key: downstream code tests for its
# presence to decide whether to render "8000-8100".
check_true("firewall: a single port has no range key",
           "range" not in _UDP_FW["open_ports"][0])

# `-A INPUT -p udp --dport` is the iptables-save / hand-written form, not the -L
# listing; it must be understood too.
_SAVE_FW = parse_audit.parse_firewall([
    "Chain INPUT (policy ACCEPT)",
    "-A INPUT -p udp -m udp --dport 41641 -j ACCEPT",
])
check("firewall: the iptables-save --dport form is parsed",
      [(p["port"], p["proto"]) for p in _SAVE_FW["open_ports"]], [(41641, "udp")])


# The genuinely alarming case: tools installed, all of them inactive.
ALL_INACTIVE = """--- ufw
Status: inactive
"""
fw_off = parse_audit.parse_firewall(ALL_INACTIVE.split("\n"))
check("ufw inactive: active is False", fw_off["active"], False)
check("ufw inactive: tool listed", [t["name"] for t in fw_off["tools"]], ["ufw"])

# No firewall software at all.
NO_FW = """--- none
[no recognised firewall tool installed]
"""
fw_none = parse_audit.parse_firewall(NO_FW.split("\n"))
check("no firewall: active is False", fw_none["active"], False)
check("no firewall: marked as not installed", fw_none["no_firewall_installed"], True)
check("no firewall: name recorded", [t["name"] for t in fw_none["tools"]], ["none"])

# Could not determine (tool present, no sudo) must stay unknown, not "off".
UNKNOWN_FW = """--- ufw
[ufw present, no sudo: status unavailable]
"""
fw_unknown = parse_audit.parse_firewall(UNKNOWN_FW.split("\n"))
check("undetermined firewall stays None", fw_unknown["active"], None)

# firewalld.
FIREWALLD = """--- firewalld
public (active)
  target: drop
  services: ssh https
"""
fw_fwd = parse_audit.parse_firewall(FIREWALLD.split("\n"))
check("firewalld detected", [t["name"] for t in fw_fwd["tools"]], ["firewalld"])
check("firewalld default drop", fw_fwd["default_deny"], True)

# --- docker: realistic 7-column ps -a --------------------------------------
WIDE_PS = """CONTAINER ID   IMAGE                    COMMAND                  CREATED        STATUS                  PORTS                                      NAMES
a1b2c3d4e5f6   traefik:v3.1             "/entrypoint.sh tr"      3 weeks ago    Up 41 days              0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp   traefik
b2c3d4e5f6a1   postgres:16-alpine       "docker-entrypoint.s…"   2 days ago     Up 2 days (healthy)     5432/tcp                                   app-db
"""
wide = parse_audit.parse_docker_ps(WIDE_PS.split("\n"))
check("wide ps: both containers", [c["name"] for c in wide], ["traefik", "app-db"])
check("wide ps: PORTS with commas and arrows intact",
      wide[0]["ports"], "0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp")
check("wide ps: COMMAND with spaces intact", wide[0]["command"], '"/entrypoint.sh tr"')
check("wide ps: health suffix kept in status", wide[1]["status"], "Up 2 days (healthy)")
check("wide ps: created column", wide[0]["created"], "3 weeks ago")

# Tab-separated (collect.sh --format) with an empty PORTS column.
TABBED_PS = "NAMES\tIMAGE\tSTATUS\tPORTS\ntraefik\ttraefik:v3.1\tUp 41 days\t0.0.0.0:443->443/tcp\nworker\tmyapp:latest\tUp 3 hours\t\n"
tabbed = parse_audit.parse_docker_ps(TABBED_PS.split("\n"))
check("tabbed ps: names", [c["name"] for c in tabbed], ["traefik", "worker"])
check("tabbed ps: empty ports become None", tabbed[1]["ports"], None)
check("tabbed ps: first container ports", tabbed[0]["ports"], "0.0.0.0:443->443/tcp")

# Error output must not become a phantom container.
ERR_PS = """=== DOCKER CONTAINERS & NETWORKS ===
docker: command not found
"""
err = parse_audit.parse_text(ERR_PS, "err")
check("docker-not-found yields no containers", err["facts"]["docker_containers"], [])

# --- ss without a process column, and with pid=? ---------------------------
SS_NO_USERS = """Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port
tcp   LISTEN 0      4096       0.0.0.0:22         0.0.0.0:*
"""
check("ss without process column still parses ports",
      [s["port"] for s in parse_audit.parse_listening_ports(SS_NO_USERS.split("\n"))], [22])

SS_NOPID = '''Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      128        127.0.0.1:25       0.0.0.0:*     users:(("master",pid=?,fd=12))
'''
nopid = parse_audit.parse_listening_ports(SS_NOPID.split("\n"))
check("ss with pid=? keeps the process name", nopid[0]["process"], "master")

# --- wireguard: peer behind NAT has no endpoint ---------------------------
WG_NAT = """interface: wg0
  public key: ABC=
  private key: [REDACTED]
  listening port: 51820

peer: PEER1=
  allowed ips: 10.8.0.10/32
  transfer: 0 B received, 0 B sent

peer: PEER2=
  endpoint: 203.0.113.20:51820
  allowed ips: 10.8.0.2/32
"""
wg_nat = parse_audit.parse_wireguard(WG_NAT.split("\n"))
check("wg: peer count", len(wg_nat["peers"]), 2)
check("wg: NAT peer has no endpoint", wg_nat["peers"][0]["endpoint"], None)
check("wg: NAT peer still contributes allowed ips",
      wg_nat["peers"][0]["allowed_ips"], ["10.8.0.10/32"])
check("wg: interface reports the peer count", wg_nat["interfaces"][0]["peers"], 2)

# --- docker: misaligned padding must not corrupt STATUS ---------------------
# Real `docker ps` output is a fixed-width table: every column is padded to its
# widest cell (header included) plus a 3-space gutter. This helper reproduces that
# exactly, so the fixture is realistic rather than hand-spaced.
def docker_table(rows, headers):
    widths = [
        max([len(headers[i])] + [len(r[i]) if i < len(r) else 0 for r in rows])
        for i in range(len(headers))
    ]

    def fmt(cells):
        parts = []
        for index, width in enumerate(widths):
            value = cells[index] if index < len(cells) else ""
            parts.append(value.ljust(width) if index < len(widths) - 1 else value)
        return "   ".join(parts).rstrip()

    return "\n".join([fmt(headers)] + [fmt(r) for r in rows]) + "\n"


DOCKER_ROWS = [
    ["app-web", "n8nio/n8n:1.64", "Up 5 days", "172.18.0.2:5678->5678/tcp"],
    ["app-db", "postgres:16.4-alpine", "Up 5 days", "5432/tcp"],
    ["ci-runner", "woodpeckerci/woodpecker-agent:2.7", "Up 5 days", ""],
    ["watchtower", "containrrr/watchtower:1.7", "Up 5 days", ""],
    ["redis", "redis:7-alpine", "Exited (0) 2 days ago", ""],
    ["nginx", "nginx:1.27", "Restarting (1) 5 seconds ago", ""],
]
REAL_PS = docker_table(DOCKER_ROWS, ["NAMES", "IMAGE", "STATUS", "PORTS"])
real = parse_audit.parse_docker_ps(REAL_PS.split("\n"))
check("real ps: every row parsed", len(real), 6)
check("real ps: all names correct", [c["name"] for c in real],
      ["app-web", "app-db", "ci-runner", "watchtower", "redis", "nginx"])
check("real ps: running status correct", [c["running"] for c in real],
      [True, True, True, True, False, False])
check("real ps: status text intact", [c["status"] for c in real],
      ["Up 5 days", "Up 5 days", "Up 5 days", "Up 5 days",
       "Exited (0) 2 days ago", "Restarting (1) 5 seconds ago"])
check("real ps: ports kept for the first row",
      real[0]["ports"], "172.18.0.2:5678->5678/tcp")
check("real ps: absent ports become None", real[2]["ports"], None)
check_true("real ps: name is never the image",
           all(c["name"] != c["image"] for c in real))

# The same rows squeezed to single spaces — what a careless hand-paste produces.
# Single-space output is genuinely ambiguous (`Up 5 days` and `5432/tcp` are both
# multi-word-looking cells), so the parser must not invent structure from it. What
# it MUST do is refuse to emit a sheared STATUS, because that would silently report
# a running container as stopped.
SQUEEZED_PS = "\n".join([
    "NAMES IMAGE STATUS PORTS",
    "app-web n8nio/n8n:1.64 Up 5 days 172.18.0.2:5678->5678/tcp",
    "app-db postgres:16.4-alpine Up 5 days 5432/tcp",
    "redis redis:7-alpine Exited (0) 2 days ago",
]) + "\n"
squeezed = parse_audit.parse_docker_ps(SQUEEZED_PS.split("\n"))
check_true("squeezed: no row reports a sheared status",
           all(c["status"] is None or c["status"].lower().startswith(parse_audit.DOCKER_STATUS_WORDS)
               for c in squeezed))
check_true("squeezed: a status is never a fragment like 'p 5 days'",
           all("p 5 days" not in (c["status"] or "") for c in squeezed))
check_true("squeezed: running is never wrongly True for an exited container",
           all(not c["running"] for c in squeezed if (c["status"] or "").lower().startswith("exited")))

# A wholly different column order (CONTAINER ID first, NAMES last) with consistent
# padding: the id must not be mistaken for the name.
ID_FIRST_ROWS = [
    ["a1b2c3d4e5f6", "traefik:v3.1", "Up 41 days", "443/tcp", "traefik"],
    ["b2c3d4e5f6a1", "postgres:16-alpine", "Exited (0) 2 days ago", "5432/tcp", "app-db"],
]
ID_FIRST_PS = docker_table(
    ID_FIRST_ROWS, ["CONTAINER ID", "IMAGE", "STATUS", "PORTS", "NAMES"])
id_first = parse_audit.parse_docker_ps(ID_FIRST_PS.split("\n"))
check("id-first: names come from NAMES, not CONTAINER ID",
      [c["name"] for c in id_first], ["traefik", "app-db"])
check("id-first: ids captured separately",
      [c["container_id"] for c in id_first], ["a1b2c3d4e5f6", "b2c3d4e5f6a1"])
check("id-first: running flags", [c["running"] for c in id_first], [True, False])
check("id-first: ports", id_first[0]["ports"], "443/tcp")

# --- firewall: iptables-nft hosts report BOTH tools -------------------------
# Regression from a real server (Ubuntu 24.04): the `iptables` binary IS
# iptables-nft there, so `nft list ruleset` and `iptables -L` describe the same
# ruleset and both appear in the audit. An earlier version suppressed nftables
# whenever iptables output was present, losing half the picture.
IPTABLES_NFT = """--- nftables
table ip filter is managed by iptables-nft, do not touch!
table ip filter {
	chain DOCKER {
		ip daddr 172.24.77.69 oifname "br-6efc" udp dport 34512 counter packets 1 bytes 2 accept
	}
	chain INPUT {
		type filter hook input priority filter; policy accept;
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
	}
}
--- iptables
Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination

Chain FORWARD (policy DROP 1 packets, 1280 bytes)
 pkts bytes target     prot opt in     out     source               destination
 176M  155G DOCKER-USER  0    --  *      *       0.0.0.0/0            0.0.0.0/0

Chain OUTPUT (policy ACCEPT 0 packets, 0 bytes)
"""
fw_nft = parse_audit.parse_firewall(IPTABLES_NFT.split("\n"))
check("iptables-nft: both tools reported",
      sorted(t["name"] for t in fw_nft["tools"]), ["iptables", "nftables"])
check("iptables-nft: a filter is active", fw_nft["active"], True)
# The INPUT path is `accept`, even though FORWARD is `drop`: only inbound matters.
check("iptables-nft: default_deny reflects the INPUT hook", fw_nft["default_deny"], False)
check("iptables-nft: input policies recorded",
      fw_nft["input_policies"], ["accept", "accept"])
check("iptables-nft: nft rule ports extracted",
      34512 in [p["port"] for p in fw_nft["open_ports"]], True)

# A genuinely default-deny host: nft INPUT policy drop.
NFT_DROP = """--- nftables
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 22 accept
	}
}
"""
fw_drop = parse_audit.parse_firewall(NFT_DROP.split("\n"))
check("nft default-deny detected", fw_drop["default_deny"], True)
check("nft default-deny: port extracted",
      [p["port"] for p in fw_drop["open_ports"]], [22])
check("nft default-deny: tool recorded",
      [t["name"] for t in fw_drop["tools"]], ["nftables"])

# ------------------------------------------- rule-based default-deny
# The chain POLICY is not the only way to close the input. A chain declared
# `policy ACCEPT` whose LAST rule is an unconditional DROP/REJECT is equally
# deny-by-default, but looking only at the policy made such a host look open.
# Conditional rules (scoped to a source or port) must NOT count as a default.
RULE_DENY_CASES = [
    ("iptables policy ACCEPT, trailing unconditional DROP",
     ["Chain INPUT (policy ACCEPT)",
      "target     prot opt source               destination",
      "ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:22",
      "DROP       all  --  0.0.0.0/0            0.0.0.0/0"], True),
    ("iptables policy ACCEPT, DROP scoped to a source",
     ["Chain INPUT (policy ACCEPT)",
      "target     prot opt source               destination",
      "DROP       all  --  10.0.0.0/8           0.0.0.0/0"], False),
    ("iptables policy ACCEPT, bare -j DROP",
     ["Chain INPUT (policy ACCEPT)",
      "-A INPUT -j DROP"], True),
    ("nftables accept, trailing bare drop",
     ["table inet filter {",
      "  chain input {",
      "    type filter hook input priority 0; policy accept;",
      "    tcp dport 22 accept",
      "    drop",
      "  }"], True),
    ("nftables accept, conditional drop only",
     ["table inet filter {",
      "  chain input {",
      "    type filter hook input priority 0; policy accept;",
      "    ip saddr 10.0.0.0/8 drop",
      "  }"], False),
    ("iptables policy ACCEPT, only ACCEPT rules",
     ["Chain INPUT (policy ACCEPT)",
      "target     prot opt source               destination",
      "ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:22"],
     False),
]
for _label, _lines, _expected in RULE_DENY_CASES:
    _fw = parse_audit.parse_firewall(_lines)
    check(f"rule-based default-deny: {_label}", _fw["default_deny"], _expected)

# ============================================== compose secret hygiene (v2.5.0)
# `compose_secret_hygiene` reports whether a compose file stores a secret as a
# literal (bad) or as a ${VAR} reference resolved from .env (good). The parser's job
# is to turn that into counts the docs can act on, and — critically — to never
# receive or reproduce a value.

_HYGIENE_SAMPLE = [
    "--- file /root/docker-compose.yml",
    "env_file=/root/.env present=yes",
    "env_keys=POSTGRES_PASSWORD,DB_USER,GRAFANA_TOKEN,",
    "secret_key=POSTGRES_PASSWORD\tref=${POSTGRES_PASSWORD}",
    "secret_key=GRAFANA_TOKEN\tref=none verdict=LITERAL len=32",
    "secret_key=SMTP_PASSWORD\tref=none verdict=literal-placeholder len=11",
    "secret_key=API_KEY\tref=nested-or-empty",
    "--- file /opt/app/compose.yaml",
    "env_file=/opt/app/.env present=no",
    "secret_key=REDIS_PASSWORD\tref=${REDIS_PASSWORD}",
    "compose_files_scanned=2",
    "compose_secrets_literal=2",
    "compose_verdict=INSECURE",
]
_hy = parse_audit.parse_compose_secret_hygiene(_HYGIENE_SAMPLE)

check("hygiene: files parsed", _hy["file_count"], 2)
check("hygiene: two literal secrets counted",
      _hy["secrets_literal"], 1)                       # GRAFANA_TOKEN only
check("hygiene: two variable references counted",
      _hy["secrets_variable"], 2)                      # POSTGRES_PASSWORD + REDIS
check("hygiene: one placeholder counted", _hy["secrets_placeholder"], 1)
# `API_KEY: ` (value on following YAML lines) is NOT a hardcoded literal. It used
# to be counted as one, which turned `secrets:` and `traefik_forward_auth:` block
# keys into "hardcoded secrets" and painted two clean hosts INSECURE.
check("hygiene: nested or empty block key is counted separately",
      _hy["secrets_nested"], 1)
check("hygiene: nested block key verdict",
      find(_hy["files"][0]["secrets"], key="API_KEY")["verdict"], "nested")
check("hygiene: the host is insecure", _hy["secure"], False)
check("hygiene: .env presence is recorded per file",
      [f["env_present"] for f in _hy["files"]], [True, False])
check("hygiene: a ${VAR} reference with no .env is flagged",
      _hy["files_missing_env"], ["/opt/app/compose.yaml"])
check("hygiene: the .env key NAMES are captured",
      _hy["files"][0]["env_keys"],
      ["POSTGRES_PASSWORD", "DB_USER", "GRAFANA_TOKEN"])

# The verdict arrives in mixed case: `LITERAL` from the collector's flag, lowercase
# elsewhere. Counting is case-sensitive only if the normalisation is missing, which
# silently reported zero findings on a file that had one.
check("hygiene: an uppercase LITERAL verdict is normalised",
      find(_hy["files"][0]["secrets"], key="GRAFANA_TOKEN")["verdict"], "literal")
check("hygiene: a literal is reported by LENGTH, never by value",
      find(_hy["files"][0]["secrets"], key="GRAFANA_TOKEN")["length"], 32)

# A `${VAR:-default=secret}` reference holds a real secret in its fallback. The
# collector reduces it to `${VAR}` before printing, so the parser must never see the
# fallback — but if one ever arrived, it must not become the "ref" value.
_fb = parse_audit.parse_compose_secret_hygiene([
    "--- file /srv/x/docker-compose.yml",
    "env_file=/srv/x/.env present=yes",
    "secret_key=DB_PASS\tref=${DB_PASS}",
])
check("hygiene: a reduced fallback reference stays a variable, not a literal",
      _fb["secrets_variable"], 1)
check("hygiene: the fallback value is absent from the parsed result",
      "default=secret" in repr(_fb), False)

# A clean host: every secret is a reference.
_clean = parse_audit.parse_compose_secret_hygiene([
    "--- file /root/docker-compose.yml",
    "env_file=/root/.env present=yes",
    "secret_key=DB_PASSWORD\tref=${DB_PASSWORD}",
    "compose_verdict=OK",
])
check("hygiene: a fully referenced file is secure", _clean["secure"], True)
check("hygiene: no literal secrets on a clean host", _clean["secrets_literal"], 0)

# No compose files at all is not a failure: it is a host that does not use compose.
_none = parse_audit.parse_compose_secret_hygiene(["[no compose file found]"])
check("hygiene: no compose files yields zero files", _none["file_count"], 0)
check("hygiene: no compose files is not insecure", _none["secure"], True)

# A host without Docker never runs the section at all, so its absence must be
# reported as not-applicable rather than as a gap — the same rule the other Docker
# sections follow.
_na = parse_audit._not_applicable_sections({
    "docker_ps": ["[docker not installed]"],
})
check_true("hygiene: absent on a host without Docker is not a gap",
           "compose_secret_hygiene" in _na)
check_true("hygiene: the section is desirable when Docker IS present",
           "compose_secret_hygiene" in parse_audit.DESIRABLE_SECTIONS)
check_true("hygiene: the legacy audit.sh cannot produce it",
           "compose_secret_hygiene" in parse_audit.LEGACY_UNAVAILABLE)
check_true("hygiene: the parser is registered",
           "compose_secret_hygiene" in parse_audit.PARSERS)


# ================================================================ discovery
# Audits must be found by CONTENT, wherever the operator put them, and the label
# must come from inside the file. A capture dropped in the project root under a name
# like "host-a.de.txt" is the same host as the copy in audit-raw/raw — it must not
# become two hosts, and it must not need renaming to be seen.

import os as _os       # noqa: E402
import shutil as _shutil  # noqa: E402
import tempfile as _tempfile  # noqa: E402

DISCOVERY_SCRATCH = _os.path.join(HERE, ".scratch-discovery")
_shutil.rmtree(DISCOVERY_SCRATCH, ignore_errors=True)
_os.makedirs(DISCOVERY_SCRATCH, exist_ok=True)

AUDIT_TEXT = """@@@AUDIT-META@@@
collector_version=2.0.0
label=srv-x
collected_at=2026-11-30T19:00:00Z
redacted=yes
@@@END AUDIT-META@@@

@@@SECTION listening_ports@@@
tcp   LISTEN 0      4096       0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=1,fd=3))
@@@END listening_ports@@@

@@@SUMMARY@@@
failed_sections=0
@@@END SUMMARY@@@
"""

NOT_AN_AUDIT = "# just a readme\n\nSome notes about the project.\n"


def place(relative: str, content: str) -> str:
    path = _os.path.join(DISCOVERY_SCRATCH, relative)
    _os.makedirs(_os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return path


# A capture in the project root, named the way the operator downloaded it.
place("srv-x.host.example.txt", AUDIT_TEXT)
# A README is not an audit and must be ignored.
place("README.md", NOT_AN_AUDIT)
# A docs page is not an audit.
place(_os.path.join("docs", "notes.md"), NOT_AN_AUDIT)

found = parse_audit.discover_audits(DISCOVERY_SCRATCH)
check("a capture in the project root is discovered", len(found), 1)
check_true("the discovered file is the audit", found[0].endswith("srv-x.host.example.txt"))

# The label comes from inside the file, not from the file name.
result = parse_audit.parse_file(found[0])
check("label is read from inside the file", result["host"], "srv-x")
check("an explicit label still wins", parse_audit.parse_file(found[0], "override")["host"],
      "override")

# The SAME capture under a second name must not become a second host.
place(_os.path.join("audit-raw", "raw", "srv-x.txt"), AUDIT_TEXT)
found = parse_audit.discover_audits(DISCOVERY_SCRATCH)
check("an identical capture under two names is deduplicated", len(found), 1)
check_true("the audit-raw/raw copy is the one kept",
           _os.path.join("audit-raw", "raw") in found[0])

# A DIFFERENT capture under another name is a different host.
place(_os.path.join("audit-raw", "raw", "srv-y.txt"),
      AUDIT_TEXT.replace("label=srv-x", "label=srv-y"))
found = parse_audit.discover_audits(DISCOVERY_SCRATCH)
check("a different host is discovered separately", len(found), 2)

# Legacy audit.sh output is recognised too, anywhere it sits.
place("legacy-root.txt", "=== SYSTEM INFO ===\n Static hostname: old-host\n")
found = parse_audit.discover_audits(DISCOVERY_SCRATCH)
check("legacy format found in the project root", len(found), 3)

# A file that merely mentions the markers inside prose is not an audit... but a
# genuine collector file always has them at line starts, so this is the safe rule.
check("looks_like_audit rejects a plain text file",
      parse_audit.looks_like_audit(_os.path.join(DISCOVERY_SCRATCH, "README.md")), False)

# REGRESSION: capture_routing.sh also writes `=== section ===` headers. Adding re.M
# to LEGACY_HEADER once made every routing capture look like a legacy audit, which
# produced junk JSON for each one. Detection must key off the sections ONLY the
# original audit.sh emitted.
ROUTING_CAPTURE = """=== host ===
srv-x
2026-11-30T19:00:00Z

=== systemd units (как они запускаются) ===
# /etc/systemd/system/x.service

=== ip rule: policy routing ===
0:\tfrom all lookup local

=== ipset ===
# [ipset не установлен / not installed]

=== WireGuard ===
# [wg не установлен / not installed]
"""
place(_os.path.join("routing-capture", "routing-fake.txt"), ROUTING_CAPTURE)
check("a routing capture is NOT treated as an audit",
      parse_audit.looks_like_audit(
          _os.path.join(DISCOVERY_SCRATCH, "routing-capture", "routing-fake.txt")), False)

# ...but a genuine legacy audit.sh file still is.
LEGACY = "=== SYSTEM INFO ===\n Static hostname: old\n\n=== LISTENING PORTS & SERVICES ===\ntcp LISTEN 0 0 0.0.0.0:22\n"
place("legacy-real.txt", LEGACY)
check("a real legacy audit is still recognised",
      parse_audit.looks_like_audit(_os.path.join(DISCOVERY_SCRATCH, "legacy-real.txt")), True)

# The routing directories are skipped entirely during discovery.
place(_os.path.join("audit-raw", "routing", "routing-x.txt"), ROUTING_CAPTURE)
found = parse_audit.discover_audits(DISCOVERY_SCRATCH)
check_true("routing captures are not discovered as audits",
           not any("routing" in p for p in found))

_shutil.rmtree(DISCOVERY_SCRATCH, ignore_errors=True)


# ============================================ WireGuard inside a container
# A real host ran WGDashboard with its own wg0 (subnet 10.66.77.0/26). `wg show` on
# the host reported only the host's own interface, so every client device — the
# phone and the home router — was missing from the documentation entirely.
CONTAINER_WG = """--- container wiredash
configs: wg0.conf 
interface: wg0
  public key: UUFMa2V5RXhhbXBsZTAwMDAwMDAwMDAwMDAwMDAwMDA=
  private key: [REDACTED]
  listening port: 51825
peer: UEhPTkVLRVlFWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhY=
  allowed ips: 10.66.77.2/32
peer: Uk9VVEVSS0VZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVk=
  allowed ips: 10.66.77.3/32
wg0    UNKNOWN  10.66.77.1/26
--- container other
[no configs]
"""
container_wg = parse_audit.parse_text(
    "@@@SECTION wireguard_in_containers@@@\n" + CONTAINER_WG
    + "@@@END wireguard_in_containers@@@\n", "ctr-wg")

check("container wg: one container with an interface",
      len([c for c in container_wg["facts"]["wireguard_containers"]
           if c["interfaces"]]), 1)
wiredash = find(container_wg["facts"]["wireguard_containers"], container="wiredash")
check_true("container wg: the wiredash container is present", wiredash is not None)
if wiredash:
    check("container wg: config file listed", wiredash["configs"], ["wg0.conf"])
    check("container wg: interface name", wiredash["interfaces"][0]["name"], "wg0")
    check("container wg: listening port",
          wiredash["interfaces"][0]["listening_port"], 51825)
    check("container wg: peer count", len(wiredash["peers"]), 2)
    check("container wg: peer allowed ips",
          [p["allowed_ips"] for p in wiredash["peers"]],
          [["10.66.77.2/32"], ["10.66.77.3/32"]])
    check("container wg: container address from ip -brief",
          wiredash["addresses"][0]["addresses"], ["10.66.77.1/26"])
    check_true("container wg: private key never stored",
               "private" not in str(wiredash).lower())

# A section that ran and found nothing must parse to an empty list, not None:
# "collected, nothing found" differs from "not collected".
empty_wg = parse_audit.parse_text(
    "@@@SECTION wireguard_in_containers@@@\n[no container with /etc/wireguard found]\n"
    "@@@END wireguard_in_containers@@@\n", "none")
check("container wg: empty result is a list",
      empty_wg["facts"]["wireguard_containers"], [])

# When the section is absent entirely, the fact is None (not collected).
absent_wg = parse_audit.parse_text("@@@SECTION system_info@@@\n@@@END system_info@@@\n",
                                   "absent")
check("container wg: absent section yields None",
      absent_wg["facts"]["wireguard_containers"], None)

# REAL output from `docker exec wiredash ip a` on a live host. It exposed three
# bugs at once: the interface is named WG0 (UPPERCASE, so a lowercase match found
# nothing), `ip a` lines are INDENTED (so a startswith check on a right-stripped
# line failed), and a non-tunnel interface's address was appended to the last
# tunnel seen (WG0 ended up holding eth0's address too).
IP_A_REAL = """--- container wiredash
configs: wg0.conf 
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
2: eth0@if33: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1280 qdisc noqueue state UP group default
    link/ether 36:58:23:54:ed:f3 brd ff:ff:ff:ff:ff:ff link-netnsid 0
    inet 172.24.77.66/24 brd 172.24.77.255 scope global eth0
       valid_lft forever preferred_lft forever
3: WG0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1280 qdisc noqueue state UNKNOWN group default qlen 1000
    link/none 
    inet 10.66.77.1/26 scope global WG0
       valid_lft forever preferred_lft forever
"""
ip_a = parse_audit.parse_wireguard_in_containers(IP_A_REAL.split("\n"))
wiredash_a = find(ip_a, container="wiredash")
check_true("ip a: container parsed", wiredash_a is not None)
if wiredash_a:
    tunnels = [a for a in wiredash_a["addresses"] if a["iface"]]
    check("ip a: exactly one tunnel interface found", len(tunnels), 1)
    check("ip a: uppercase WG0 is matched", tunnels[0]["iface"], "WG0")
    check("ip a: its /26 address is attached", tunnels[0]["addresses"],
          ["10.66.77.1/26"])
    check_true("ip a: eth0 is not mistaken for a tunnel",
               not any(a["iface"] == "eth0" for a in wiredash_a["addresses"]))
    check_true("ip a: lo is not mistaken for a tunnel",
               not any(a["iface"] == "lo" for a in wiredash_a["addresses"]))
    # The critical regression: WG0 must NOT carry eth0's address.
    check_true("ip a: eth0's address never lands on WG0",
               "172.24.77.66/24" not in tunnels[0]["addresses"])

# `ip -brief address` form, same interface, must yield the same result.
BRIEF = """--- container wiredash
configs: wg0.conf 
WG0    UNKNOWN        10.66.77.1/26 
eth0   UP             172.24.77.66/24 
"""
brief = parse_audit.parse_wireguard_in_containers(BRIEF.split("\n"))
brief_tunnels = [a for a in brief[0]["addresses"] if a["iface"]]
check("ip -brief: uppercase matched", [a["iface"] for a in brief_tunnels], ["WG0"])
check("ip -brief: address captured", brief_tunnels[0]["addresses"], ["10.66.77.1/26"])

# REAL `wg show all` from inside a phobos container. Endpoints and handshakes were
# silently dropped because the "any other interface" guard used a loose
# `":" in fields[0]` test, which also matched ordinary settings such as
# `endpoint: 127.0.0.1:33212` and skipped them before the handler ran.
WG_IN_CONTAINER = """--- container phobos
configs: phobos.db wg0.conf 
interface: wg0
  public key: GKnIjnn4D1GGeo70WI/O9MG03PibBtpBARrC7SCX1iU=
  private key: [REDACTED]
  listening port: 51820
peer: RIjSFI/GPPW9eGp7WWqYVSeZw47SYNoHIacN58VA/yM=
  preshared key: [REDACTED]
  endpoint: 127.0.0.1:33212
  allowed ips: 10.8.0.2/32, fdcc:ad94:bacf:61a4::cafe:2/128
  latest handshake: 1 minute, 13 seconds ago
  transfer: 4.49 GiB received, 26.71 GiB sent
peer: xoDy0kh4lgnxsqlnqV27PbvRvMc20I18vVZeeE1V/GA=
  preshared key: [REDACTED]
  allowed ips: 10.8.0.3/32
wg0              UNKNOWN        10.8.0.1/24 fdcc:ad94:bacf:61a4::cafe:1/112 
3: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1360 qdisc noqueue state UNKNOWN
    link/none 
    inet 10.8.0.1/24 scope global wg0
"""
wgc = parse_audit.parse_wireguard_in_containers(WG_IN_CONTAINER.split("\n"))
phobos = wgc[0]
check("container wg: interface parsed", phobos["interfaces"][0]["name"], "wg0")
check("container wg: both peers", len(phobos["peers"]), 2)
check("container wg: ENDPOINT is captured", phobos["peers"][0].get("endpoint"),
      "127.0.0.1:33212")
check_true("container wg: peer without endpoint has none",
           "endpoint" not in phobos["peers"][1])
check("container wg: allowed ips intact", phobos["peers"][0]["allowed_ips"],
      ["10.8.0.2/32", "fdcc:ad94:bacf:61a4::cafe:2/128"])
check_true("container wg: no stray interface records from peer rows",
           all(a["iface"] in (None, "wg0") for a in phobos["addresses"]))
check_true("container wg: no non-tunnel interface was invented",
           not any(a["iface"] not in (None, "wg0") for a in phobos["addresses"]))
check_true("container wg: private/preshared keys never stored",
           "private" not in str(phobos).lower() and "[REDACTED]" not in str(phobos))

# ---------------------------------------------------------- latest handshake
# The handshake answers "is this peer alive?", which is the difference between a
# configured client and a working one. It was being discarded, so every peer looked
# equally current. Kept as the raw phrase rather than an age, because converting it
# would make the answer depend on when the audit was PARSED, not collected.
_HANDSHAKE_WG = parse_audit.parse_wireguard_in_containers([
    "--- container wiredash",
    "configs: wg0.conf",
    "interface: wg0",
    "  public key: somekey",
    "  listening port: 51825",
    "peer: peerkey",
    "  allowed ips: 10.66.77.2/32",
    "  latest handshake: 33 seconds ago",
    "peer: otherkey",
    "  allowed ips: 10.66.77.3/32",
    "  latest handshake: 2 days, 4 hours, 11 minutes ago",
    "peer: newkey",
    "  allowed ips: 10.66.77.4/32",
])
_hs_peers = _HANDSHAKE_WG[0]["peers"]
check("container wg: a short handshake phrase is captured",
      _hs_peers[0]["latest_handshake"], "33 seconds ago")
check("container wg: a multi-part handshake phrase is captured whole",
      _hs_peers[1]["latest_handshake"], "2 days, 4 hours, 11 minutes ago")
# A peer that has never handshaked omits the line entirely; that absence is the
# signal (a freshly added peer), so it must be None rather than a fake value.
check("container wg: a peer with no handshake line stays None",
      _hs_peers[2]["latest_handshake"], None)


# An interface appearing in BOTH `ip -brief` and `ip a` forms must not produce a
# contradictory record; the address set is what matters.
check_true("container wg: address appears once per source, consistently",
           all("10.8.0.1/24" in a["addresses"]
               for a in phobos["addresses"] if a["iface"] == "wg0"))


# ============================================ discovery: newest capture wins
# Two captures of the same host can coexist — a fresh one in the project root and
# an older one kept elsewhere. The docs must be built from the newer, and the
# previous rule keyed on (label, digest) while favouring `audit-raw/raw`, so an OLD
# copy won whenever a new one sat elsewhere. That made the result depend on
# alphabetical path order rather than on the collection time.
DEDUP_SCRATCH = os.path.join(HERE, "..", "tests", ".scratch-dedup")
_shutil.rmtree(DEDUP_SCRATCH, ignore_errors=True)
os.makedirs(os.path.join(DEDUP_SCRATCH, "audit-raw", "raw"), exist_ok=True)


def _audit_text(label: str, collected: str, marker: str) -> str:
    return (f"@@@AUDIT-META@@@\ncollector_version=2.1.1\nlabel={label}\n"
            f"collected_at={collected}\n@@@END AUDIT-META@@@\n"
            f"@@@SECTION system_info@@@\n{marker}\n@@@END system_info@@@\n"
            f"@@@SUMMARY@@@\nfailed_sections=0\n@@@END SUMMARY@@@\n")


# The older copy sits in audit-raw/raw (which the old rule preferred); the newer
# sits in the project root. Alphabetically, "audit-raw/..." sorts first.
old_path = os.path.join(DEDUP_SCRATCH, "audit-raw", "raw", "host.txt")
new_path = os.path.join(DEDUP_SCRATCH, "host-fresh.txt")
with open(old_path, "w", encoding="utf-8", newline="\n") as handle:
    handle.write(_audit_text("dup-host", "2026-11-30T10:00:00Z", "OLD"))
with open(new_path, "w", encoding="utf-8", newline="\n") as handle:
    handle.write(_audit_text("dup-host", "2026-12-01T10:00:00Z", "NEW"))

discovered = parse_audit.discover_audits(DEDUP_SCRATCH)
check("dedup: one file per label", len(discovered), 1)
check_true("dedup: the NEWER capture is chosen",
           len(discovered) == 1 and os.path.basename(discovered[0]) == "host-fresh.txt")

# An identical capture under two names must still collapse to one entry.
same_a = os.path.join(DEDUP_SCRATCH, "same-a.txt")
same_b = os.path.join(DEDUP_SCRATCH, "same-b.txt")
for path in (same_a, same_b):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(_audit_text("same-host", "2026-12-01T11:00:00Z", "X"))
discovered_same = parse_audit.discover_audits(DEDUP_SCRATCH)
labels = set()
for path in discovered_same:
    with open(path, encoding="utf-8") as handle:
        found = re.search(r"^label=(.+)$", handle.read(), re.M)
    labels.add(found.group(1).strip())
check_true("dedup: identical duplicates collapse to one entry per label",
           len([l for l in labels if l == "same-host"]) == 1)

# A file with no timestamp cannot be shown to be newer, so it must not displace one
# that has a timestamp.
undated = os.path.join(DEDUP_SCRATCH, "zz-undated.txt")
with open(undated, "w", encoding="utf-8", newline="\n") as handle:
    handle.write("@@@AUDIT-META@@@\nlabel=dup-host\n@@@END AUDIT-META@@@\n"
                 "@@@SECTION system_info@@@\nNO-TS\n@@@END system_info@@@\n")
discovered_undated = parse_audit.discover_audits(DEDUP_SCRATCH)
dup_host = [p for p in discovered_undated
            if os.path.basename(p) in ("host-fresh.txt", "zz-undated.txt")]
check_true("dedup: an undated capture does not displace a dated one",
           len(dup_host) == 1 and os.path.basename(dup_host[0]) == "host-fresh.txt")

_shutil.rmtree(DEDUP_SCRATCH, ignore_errors=True)


# ================================================================ report
if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    sys.exit(1)

print(f"ALL PARSE CHECKS PASSED ({CHECKS} checks)")
