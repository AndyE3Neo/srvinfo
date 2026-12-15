"""test_collect_static.py — portable checks on tools/collect.sh.

The full collector suite (``test_collect.sh``) needs bash, awk and sed. On Windows
those are frequently unavailable, which would leave the shell script completely
untested. These checks are pure text analysis, so they run everywhere and catch the
mistakes that actually matter:

* shell syntax smells that bash -n would catch (unbalanced quotes, stray backticks)
* every ``section`` has a matching ``end_section`` with the same name
* no command that is guaranteed to fail is used in a way that reports a failed
  section (the `[ -f x ] && cat x` trap)
* the redaction stage still covers every secret shape the inventory mentions
* the summary counts are computed at runtime

They do not replace running the script on a real host — they make sure the script
that reaches a host is not obviously broken.

Run:  python tools/tests/test_collect_static.py
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
COLLECT = os.path.join(TOOLS, "collect.sh")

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


with open(COLLECT, "r", encoding="utf-8", newline="") as handle:
    RAW = handle.read()
SCRIPT = RAW.replace("\r\n", "\n")
LINES = SCRIPT.split("\n")

# ---------------------------------------------------------------- line endings
check_true("uses LF line endings", "\r\n" not in RAW)
check_true("starts with a shebang", SCRIPT.startswith("#!/usr/bin/env bash"))
check_true("sets pipefail", "set -o pipefail" in SCRIPT)

# ---------------------------------------------------------------- quoting
# Regression: an apostrophe inside a single-quoted awk program ("every peer's
# private key") silently terminated the program and broke the script with
#   syntax error near unexpected token `privatekey'
# on the first real run. check_shell.py is the dedicated checker; it is invoked
# here too so a regression fails this suite as well.
sys.path.insert(0, TOOLS)
import check_shell  # noqa: E402

quote_findings = check_shell.check_file(COLLECT)
check_true(f"no apostrophe breaks a quoted string: "
           f"{[str(f) for f in quote_findings[:2]]}", not quote_findings)

# An odd number of double quotes on a code line breaks parsing — but ONLY when
# those quotes are shell syntax. Inside a single-quoted span (`awk '...'`, `sed -e
# '...'`) a double quote is a literal CHARACTER, and an odd count there is normal:
# `gsub(/="[^"]*"/, "=[REDACTED]")` has five. Counting them as shell quoting made
# this check fire on correct code and would have pushed a real fix into a rewrite.
#
# The scan therefore tracks single-quote state, including across lines, so a
# multi-line awk program is skipped the way bash skips it.
odd_quotes = []
_in_single = False
for number, line in enumerate(LINES, start=1):
    stripped = line.strip()
    # Double quotes inside a single-quoted span are literal; skip them.
    if _in_single:
        relevant = False
    else:
        relevant = not stripped.startswith("#") and not stripped.endswith("\\")
    if relevant and "\\\"" not in stripped:
        # Consult only the quotes that are OUTSIDE any single-quoted span on this line.
        spans = []
        i = 0
        open_at = None
        while i < len(line):
            if line[i] == "\\" and open_at is None:
                i += 2
                continue
            if line[i] == "'":
                if open_at is None:
                    open_at = i
                else:
                    spans.append((open_at, i))
                    open_at = None
            i += 1
        count = 0
        for match in re.finditer(r'(?<!\\)"', line):
            if not any(a < match.start() < b for a, b in spans):
                count += 1
        if count % 2 == 1:
            odd_quotes.append((number, stripped))
    # Advance the cross-line single-quote state.
    i = 0
    while i < len(line):
        if line[i] == "\\" and not _in_single:
            i += 2
            continue
        if line[i] == "'":
            _in_single = not _in_single
        i += 1
check_true(f"no lines with unbalanced double quotes ({odd_quotes[:3]})", not odd_quotes)

# Backticks are only dangerous in code; comments routinely use them for emphasis.
backticks_in_code = [
    (number, line.strip())
    for number, line in enumerate(LINES, start=1)
    if "`" in line and not line.strip().startswith("#")
]
check_true(f"no backticks outside comments ({backticks_in_code[:3]})", not backticks_in_code)

# ---------------------------------------------------------------- section pairs
sections = re.findall(r"^\s*section\s+([A-Za-z0-9_]+)\s*$", SCRIPT, re.M)
end_sections = re.findall(r"^\s*end_section\s+([A-Za-z0-9_]+)\s*$", SCRIPT, re.M)
check_true("collect.sh declares sections", len(sections) > 0)
check_true(f"every section is closed (open={len(sections)}, closed={len(end_sections)})",
           len(sections) == len(end_sections))
check("section names are unique", len(set(sections)), len(sections))
check("section open/close order matches", sections, end_sections)

# Sections invoked through run/run_if also pass a name that must match its helper.
run_sections = re.findall(r"^\s*run(?:_if|_root)?\s+([A-Za-z0-9_]+)\s", SCRIPT, re.M)
check_true("helpers are used with explicit section names", len(run_sections) > 0)

# ------------------------------------------------- run_if must get a real command
# `run_if NAME TOOL COMMAND...` does `shift 2` and then runs COMMAND. So COMMAND has
# to START WITH SOMETHING EXECUTABLE. Writing `run_if NAME sh -c '...'` consumes `sh`
# as the tool name, leaving `-c '...'` as the command — bash then looks for a program
# literally called `-c` and exits 127. Three routing sections shipped that way and
# failed on ALL FIVE hosts at once, with the failure only visible in the capture.
#
# The rule is narrow: the first word of COMMAND must not be an OPTION. `sh -c '...'`
# is fine (the tool is checked separately), so this does not flag it.
_bad_run_if = []
for _line in SCRIPT.split("\n"):
    _m = re.match(r"\s*run_if\s+(\S+)\s+(\S+)\s+(.*)$", _line)
    if not _m:
        continue
    _name, _tool, _cmd = _m.group(1), _m.group(2), _m.group(3).strip()
    _first = _cmd.split()[0] if _cmd.split() else ""
    if _first.startswith("-"):
        _bad_run_if.append(f"{_name}: tool={_tool} command starts with {_first!r}")
check(f"every run_if command starts with a program, not an option "
      f"({_bad_run_if[:2]})", _bad_run_if, [])

# The tool named in run_if must be a real program, or the section is silently
# skipped as "not installed". A hardcoded whitelist is the wrong tool for this: it
# rejected lscpu, free, df and getenforce, which are all real. What is actually
# checkable without a Linux host is that the name is a bare word (not a path, not an
# option) and that the same name is not also used as a section name by mistake.
_bad_tools = []
for _line in SCRIPT.split("\n"):
    _m = re.match(r"\s*run_if\s+(\S+)\s+(\S+)\s", _line)
    if not _m:
        continue
    _name, _tool = _m.group(1), _m.group(2)
    if _tool.startswith("-") or "/" in _tool:
        _bad_tools.append(f"{_name}: {_tool!r} is not a bare command name")
    if _tool == _name:
        _bad_tools.append(f"{_name}: tool and section name are identical")
check(f"run_if names a bare command, not a path or option ({_bad_tools[:2]})",
      _bad_tools, [])

# A section that failed on EVERY host is a defect in the SCRIPT, not in the hosts.
# The routing sections are the ones that regressed, so assert they are shaped to
# succeed on a normal Linux host.
for _name in ("net_tables", "net_ipsets", "net_fwmarks"):
    _m = re.search(rf"^\s*run_if {_name}\s+(\S+)\s+(.*)$", SCRIPT, re.M)
    check_true(f"{_name} is invoked by run_if", _m is not None)
    if _m:
        check_true(f"{_name} command is not empty", bool(_m.group(2).strip()))
        check_true(f"{_name} command does not start with an option",
                   not _m.group(2).strip().startswith("-"))

# ---------------------------------------------------------------- known traps
# `[ -f x ] && cat x || echo y` reports failure when the file is absent, which is the
# normal case. It must be an if/then instead.
check_true("no `[ -f ] && ... ||` trap in system_reboot",
           "&& cat /var/run/reboot-required ||" not in SCRIPT)
check_true("reboot check uses if/then", "if [ -f /var/run/reboot-required ]" in SCRIPT)

# `docker volumes ls` is not a command; the correct one is `docker volume ls`.
check_true("uses `docker volume ls`", "docker volume ls" in SCRIPT)
check_true("does not use the invalid `docker volumes ls`", "docker volumes ls" not in SCRIPT)

# `docker info` can print registry credentials; only --format fields are requested.
check_true("docker info is field-limited", re.search(r"docker info --format", SCRIPT) is not None)
check_true("no bare `docker info`", re.search(r"docker info\s*$", SCRIPT, re.M) is None)

# Interpolation of an empty array under `set -u` aborts the script.
check_true("summary counts use the length form",
           '${#FAILED_SECTIONS[@]}' in SCRIPT and '${#SKIPPED_SECTIONS[@]}' in SCRIPT)
check_true("summary is not baked into a fixed string",
           "failed_sections=0\n" not in SCRIPT)

# sudo must never prompt.
check_true("sudo is non-interactive", 'SUDO="sudo -n"' in SCRIPT)
check_true("checks whether sudo works before using it", "sudo -n true" in SCRIPT)

# ---------------------------------------------------------------- redaction
redact_fn = re.search(r"^redact\(\) \{.*?^\}", SCRIPT, re.M | re.S)
check_true("redact() exists", redact_fn is not None)
REDACT = redact_fn.group(0) if redact_fn else ""

SECRET_RULES = [
    ("PEM private key block", r"BEGIN \[A-Z \]\*PRIVATE KEY"),
    ("PrivateKey = form", r"privatekey\|presharedkey"),
    ("wg show 'private key:' form", r"private\[\[:space:\]\]\+key"),
    ("preshared key colon form", r"preshared\[\[:space:\]\]\+key"),
    ("generic password/secret/token rule", r"password\|passwd\|passphrase\|secret"),
    ("credential-in-URL rule", r"\\/\\/"),          # the gsub on ://user:pass@host
    ("bearer token rule", r"Bearer"),
    ("long base64 blob rule", r"A-Za-z0-9"),
]
for label, pattern in SECRET_RULES:
    check_true(f"redaction covers: {label}", re.search(pattern, REDACT) is not None)

# AmneziaWG 2.0 adds four more fingerprint fields. They are printed by `awg show`
# and passed collect.sh 2.5.0 untouched: the old rule only named the numeric
# parameters (jc/jmin/...). Assert the fixed rule covers them.
for _field in ("header[[:space:]]+protection[[:space:]]+key",
               "content[[:space:]]+padding[[:space:]]+addition",
               "random[[:space:]]+trailers",
               "disable[[:space:]]+cookies"):
    check_true(f"redaction covers AmneziaWG 2.0 field: {_field}",
               _field in REDACT)

# The secret-name rule must not match its own comment text in a way that would make
# every line be rewritten; verify it is anchored to a key=value shape.
check_true("secret-name rule looks for a value",
           "=[^[:space:]]+" in REDACT or ":" in REDACT)
check_true("public keys are not redacted by the key rules",
           "public" not in REDACT.lower().replace("publickey", ""))

# ---------------------------------------------------------------- CLI surface
for flag in ("--raw", "--out", "--label", "--help"):
    check_true(f"supports {flag}", flag in SCRIPT)
check_true("help exits zero", 'sed -n' in SCRIPT and 'exit 0' in SCRIPT)
check_true("unknown flags are rejected", 'unknown option' in SCRIPT)
check_true("warns that --raw must not be committed", "Do not commit this file" in SCRIPT)

# Every parsed option must actually be USED. --out was once accepted and silently
# ignored, so the documented invocation wrote nothing to the named file.
out_uses = re.findall(r"^\s*[^#]*\bOUTFILE\b", SCRIPT, re.M)
check_true("--out is not merely parsed but used", len(out_uses) >= 3)
check_true("--out validates a write failure",
           "could not write" in SCRIPT or "exit 2" in SCRIPT)
check_true("--out refuses to write unredacted output",
           "refusing to write unredacted" in SCRIPT)

label_uses = re.findall(r"^\s*[^#]*\bLABEL\b", SCRIPT, re.M)
check_true("--label is used", len(label_uses) >= 2)

redact_uses = re.findall(r"^\s*[^#]*\bREDACT\b", SCRIPT, re.M)
check_true("--raw toggles REDACT", len(redact_uses) >= 3)

# Helpers that are defined but never called are dead code that misleads the reader.
for helper in ("section", "end_section", "run", "run_if", "have"):
    calls = len(re.findall(rf"^\s*(?!{helper}\(\))[^#]*\b{helper}\b", SCRIPT, re.M))
    check_true(f"{helper} is defined and referenced", calls >= 2)

# No dead helper may linger: every function defined at top level must be called.
defined = set(re.findall(r"^([a-z_][a-z0-9_]*)\(\)\s*\{", SCRIPT, re.M))
called = set(re.findall(r"(?<![\w])([a-z_][a-z0-9_]*)\s+(?:[A-Za-z\"'$]|\"[^\"]*\")", SCRIPT))
called |= set(re.findall(r"\|\s*([a-z_][a-z0-9_]*)", SCRIPT))
unused = sorted(name for name in defined
                if name not in ("main", "collect", "redact", "emit") and name not in called)
check_true(f"no dead helper functions: {unused}", not unused)

# Privileged sections must check $SUDO_OK inline, since each needs its own fallback.
check_true("privileged sections check SUDO_OK",
           SCRIPT.count("$SUDO_OK") >= 5)
check_true("skipped privileged work is recorded",
           "SKIPPED_SECTIONS+=(" in SCRIPT)

# ---------------------------------------------------------------- comment honesty
# A comment referring to a shell option the script does not set misleads the reader
# into thinking the file is more defensive than it is.
if "set -u" in SCRIPT and not re.search(r"^\s*set -u", SCRIPT, re.M):
    check_true("comments do not claim `set -u` is enabled",
               not re.search(r"`set -u`\s+would abort", SCRIPT))

# ---------------------------------------------------------------- output contract
# The parser keys off these markers; changing them silently breaks parse_audit.py.
for marker in ("@@@SECTION", "@@@END", "@@@AUDIT-META@@@", "@@@SUMMARY@@@"):
    check_true(f"emits {marker}", marker in SCRIPT)

# Cross-check against the parser itself so the two cannot drift apart.
sys.path.insert(0, TOOLS)
import parse_audit  # noqa: E402

check_true("parser understands the SECTION marker",
           parse_audit.NEW_SECTION.match("@@@SECTION system_info@@@") is not None)
check_true("parser understands the END marker",
           parse_audit.NEW_END.match("@@@END system_info@@@") is not None)
check_true("parser understands the metadata marker",
           parse_audit.NEW_BARE.match("@@@AUDIT-META@@@") is not None)
check_true("parser understands the summary marker",
           parse_audit.NEW_BARE.match("@@@SUMMARY@@@") is not None)

# Every section name collect.sh emits must be known to the parser — either parsed
# into structured facts, or listed as informational. A section emitted but unknown
# means the collector and the parser have drifted apart.
emitted = set(re.findall(r"^\s*section\s+([A-Za-z0-9_]+)\s*$", SCRIPT, re.M))
emitted |= set(re.findall(r"^\s*run(?:_if|_root)?\s+([A-Za-z0-9_]+)\s", SCRIPT, re.M))
emitted -= {"AUDIT-META", "SUMMARY"}

known = set(parse_audit.PARSERS) | set(parse_audit.INFORMATIONAL_SECTIONS)
unknown = sorted(name for name in emitted if name not in known)
check_true(f"every emitted section is known to the parser: unknown={unknown}", not unknown)

# Being in PARSERS is NOT enough. A section that is parsed but listed neither as
# informational nor as desirable is never REPORTED: the coverage page does not name
# it, so a section failing on every host stays invisible. That is exactly how the
# three routing sections failed on all five hosts unnoticed for a release.
reported = set(parse_audit.INFORMATIONAL_SECTIONS) | set(parse_audit.DESIRABLE_SECTIONS)
unreported = sorted(name for name in emitted
                    if name in parse_audit.PARSERS and name not in reported)
check_true(f"every parsed section is also reported somewhere: "
           f"silent={unreported}", not unreported)

# And the reverse: the parser should not define parsers for sections nothing emits.
collect_sections = set(re.findall(r"^\s*(?:section|run(?:_if|_root)?)\s+([A-Za-z0-9_]+)", SCRIPT, re.M))
# Sections only reachable through the legacy audit.sh are allowed to be parser-only.
LEGACY_ONLY = {"system_uptime", "cpu_info", "memory_info", "disk_usage",
               "net_addresses", "net_routes", "listening_ports", "established",
               "firewall", "systemd_running", "docker_ps", "cron_jobs",
               "installed_packages", "system_info", "docker_networks"}
orphan_parsers = sorted(name for name in parse_audit.PARSERS
                        if name not in collect_sections and name not in LEGACY_ONLY)
check_true(f"no parser is defined for a section nothing emits: {orphan_parsers}",
           not orphan_parsers)

# ---------------------------------------------------------------- compose secrets
# `compose_secret_hygiene` exists to prove whether a compose file stores a secret as
# a literal or as a ${VAR} reference. The whole value of the section rests on ONE
# property: it must never print a literal value. These checks pin that property.
check_true("the collector emits compose_secret_hygiene",
           re.search(r"^\s*section\s+compose_secret_hygiene\s*$", SCRIPT, re.M) is not None)

hygiene = SCRIPT[SCRIPT.index("section compose_secret_hygiene"):
                 SCRIPT.index("end_section compose_secret_hygiene")] \
    if "section compose_secret_hygiene" in SCRIPT and \
       "end_section compose_secret_hygiene" in SCRIPT else ""
check_true("the compose section is non-empty", len(hygiene) > 500)

# It must NEVER read .env values. Only the key names, via `env_keys=`.
check_true("the compose section reads .env key NAMES, not values",
           "env_keys=" in hygiene and ".env" in hygiene)
check_true("the compose section never cats a .env file",
           not re.search(r"\bcat\b[^\n]*\.env", hygiene))

# `docker compose config` resolves every variable and prints the composed result —
# i.e. all secrets in cleartext. Using it would defeat the entire section.
check_true("the compose section does NOT use `docker compose config`",
           "compose config" not in hygiene)
check_true("the compose section does NOT use `docker-compose config`",
           "docker-compose config" not in hygiene)

# A literal value must be described, never echoed. The only place a value is printed
# is a variable reference, and only after being cut down to the NAME.
#
# The verdict is assigned to a variable and then interpolated (`verdict=%s`), so
# searching for the literal text "verdict=LITERAL" in the script finds only the
# comment. The check therefore follows the mechanism: a constant named LITERAL must
# exist, and the print must interpolate a variable rather than a captured value.
check_true("a LITERAL verdict constant exists",
           re.search(r'verdict="LITERAL"', hygiene) is not None)
check_true("the verdict is printed by interpolation, not by echoing the value",
           "verdict=%s" in hygiene)
check_true("a literal is reported by length, not by value",
           re.search(r"len=%s|len=\$|wc -c", hygiene) is not None)

# `${VAR:-fallback}` holds a real secret in its FALLBACK. Printing the expression
# verbatim copies it into the audit. The name must be cut at the first delimiter.
# This regression is real: it was found by simulating the pipeline, and an earlier
# version of this section printed the whole `${DB_PASS:-hunter2}`.
check_true("a ${VAR:-fallback} reference is reduced to the bare variable name",
           re.search(r"s/\^\\\$\\\{\(\[A-Za-z_\]", hygiene) is not None
           or "refname=" in hygiene)
check_true("the fallback cut does not print the raw reference",
           "ref=%s\\n' \"$skey\" \"$sval\"" not in hygiene)

# The redactor must independently refuse to let a fallback through, so the property
# survives a future edit to the section.
check_true("the redactor masks a surviving ${VAR:-fallback}",
           "REDACTED-FALLBACK" in SCRIPT)
check_true("the redactor masks secret_key lines",
           re.search(r"/\^secret_key=/", SCRIPT) is not None)
check_true("the redactor masks env_keys values",
           re.search(r"/\^\[\[:space:\]\]\*env_keys=/", SCRIPT) is not None)

# ---------------------------------------------------------------- redactor CASES
# The awk program cannot be executed here: `bash` on PATH is the WSL stub and MSYS2
# gawk dies at startup under the antivirus. Instead the RULES ARE PORTED to Python
# and the cases below are asserted against the port. Any change to the awk must be
# mirrored here, which is a deliberate cost: the alternative is shipping a redactor
# that nothing has ever executed.
#
# Two REAL bugs came out of doing this:
#   * `secret_key=REAL<TAB>hunter2` passed every `ref=`-based rule untouched;
#   * the first `env_keys` rule destroyed the key NAMES it exists to report.
_FALLBACK_RE = re.compile(r"ref=\$\{[A-Za-z_][A-Za-z0-9_]*[:#%?/=-][^}]*\}")
_REF_MASK_RE = re.compile(r"ref=\S*")
_SANCTIONED_RE = [
    re.compile(r"^secret_key=\S+\s+ref=\$[A-Za-z_][A-Za-z0-9_]*\s*$"),
    re.compile(r"^secret_key=\S+\s+ref=\$\{[A-Za-z_][A-Za-z0-9_]*\}\s*$"),
    re.compile(r"^secret_key=\S+\s+ref=nested-or-empty\s*$"),
    re.compile(r"^secret_key=\S+\s+ref=\[REDACTED[^\]]*\]\s*$"),
    re.compile(r"^secret_key=\S+\s+ref=none\s+verdict=[A-Za-z][A-Za-z-]*\s+len=\d+\s*$"),
]


def _redact_marker_line(line):
    """Port of the two redactor rules guarding compose markers."""
    if line.startswith("secret_key="):
        out = line
        if "ref=$" not in out and not re.search(r"ref=(none|nested-or-empty)", out):
            out = _REF_MASK_RE.sub("ref=[REDACTED]", out, count=1)
        out = _FALLBACK_RE.sub("ref=[REDACTED-FALLBACK]", out, count=1)
        if any(p.match(out) for p in _SANCTIONED_RE):
            return out
        tail = out[len("secret_key="):]
        name = tail.split()[0] if tail.split() else "?"
        return f"secret_key={name} [REDACTED-UNRECOGNISED-FORM]"
    if re.match(r"^\s*env_keys=", line):
        body = re.sub(r"^\s*env_keys=", "", line)
        return "env_keys=" + ",".join(p.split("=", 1)[0] for p in body.split(","))
    return None


REDACTOR_CASES = [
    # sanctioned shapes must survive byte for byte
    ("secret_key=DB_PASS\tref=${DB_PASS}", None, "ref=${DB_PASS}"),
    ("secret_key=API_KEY\tref=$API_KEY", None, "ref=$API_KEY"),
    ("secret_key=API_KEY\tref=none verdict=LITERAL len=9", None, "verdict=LITERAL"),
    ("secret_key=API_KEY\tref=none verdict=literal-placeholder len=9", None,
     "literal-placeholder"),
    ("secret_key=K\tref=nested-or-empty", None, "nested-or-empty"),
    # a fallback carries a real secret and must be cut
    ("secret_key=DB_PASS\tref=${DB_PASS:-hunter2}", "hunter2", "REDACTED-FALLBACK"),
    ("secret_key=A\tref=${P:=s3cret}", "s3cret", "REDACTED-FALLBACK"),
    ("secret_key=B\tref=${P:?s3cret}", "s3cret", "REDACTED-FALLBACK"),
    ("secret_key=C\tref=${P%s3cret}", "s3cret", "REDACTED-FALLBACK"),
    # THE LEAK THIS FOUND: a bare value, with no `ref=` to key off.
    ("secret_key=REAL\thunter2", "hunter2", "UNRECOGNISED"),
    ("secret_key=REAL hunter2", "hunter2", "UNRECOGNISED"),
    # env_keys keeps NAMES, drops only values
    ("env_keys=DB_PASS=hunter2,TOKEN=abc123", "hunter2", "DB_PASS"),
    ("env_keys=DB_PASS=hunter2,TOKEN=abc123", "abc123", "TOKEN"),
    ("env_keys=PLAIN,OTHER", None, "PLAIN,OTHER"),
]
for _line, _forbidden, _required in REDACTOR_CASES:
    _out = _redact_marker_line(_line)
    _ok = _out is not None \
        and not (_forbidden and _forbidden in _out) \
        and (_required is None or _required in _out)
    check_true(f"redactor: {_line!r} -> {_out!r}", _ok)


# Cross-check the parser actually consumes what the collector writes: a marker the
# collector emits but the parser does not read is a silently empty report.
if hygiene:
    sys.path.insert(0, TOOLS)
    import parse_audit as _pa  # noqa: E402
    _parsed = _pa.parse_compose_secret_hygiene([
        "--- file /root/docker-compose.yml",
        "env_file=/root/.env present=yes",
        "secret_key=POSTGRES_PASSWORD\tref=${POSTGRES_PASSWORD}",
        "secret_key=TOKEN\tref=none verdict=LITERAL len=32",
    ])
    check("the parser reads the file marker", _parsed["file_count"], 1)
    check("the parser counts a variable reference", _parsed["secrets_variable"], 1)
    check("the parser counts a literal", _parsed["secrets_literal"], 1)
    check("the parser calls the file insecure", _parsed["secure"], False)

if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    sys.exit(1)

print(f"ALL COLLECT STATIC CHECKS PASSED ({CHECKS} checks)")
