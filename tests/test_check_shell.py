"""Tests for check_shell.py.

The checker exists because an apostrophe inside a single-quoted awk program shipped
in collect.sh and broke the script on first real contact. A checker that only ever
prints PASSED would repeat that failure, so these tests require it to catch the
exact original bug and to stay quiet on correct shell.

Run:  python tools/tests/test_check_shell.py
"""

from __future__ import annotations

import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)

import check_shell  # noqa: E402

SCRATCH = os.path.join(HERE, ".scratch-shell")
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


def scan(text: str) -> list:
    _counter[0] += 1
    path = os.path.join(SCRATCH, f"case{_counter[0]}.sh")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return check_shell.check_file(path)


# ---------------------------------------------------------------- the real bug
# This is the exact construct that broke collect.sh: a prose apostrophe in a
# comment INSIDE a single-quoted awk program.
THE_BUG = """\
redact() {
  awk '
    BEGIN { IGNORECASE = 1 }
    # Missing the colon form would leak every peer's private key.
    /^[[:space:]]*privatekey[[:space:]]*=/ { print "= [REDACTED]"; next }
    { print }
  '
}
"""
findings = scan(THE_BUG)
check_true("catches the apostrophe that broke collect.sh", len(findings) > 0)
check_true("reports it on the comment line",
           any(f.line == 4 for f in findings))
check_true("explains the cause",
           any("apostrophe" in f.message for f in findings))

# The fix must be accepted.
THE_FIX = THE_BUG.replace("every peer's private key", "the private key of every peer")
check("accepts the apostrophe-free rewrite", scan(THE_FIX), [])

# Both spellings of the same mistake.
for label, text in [
    ("in a sed program", "sed -e 's/foo/bar/' -e '# it's broken' file\n"),
    ("standalone awk", "awk '{ print $1 }' # fine\necho 'it's here'\n"),
]:
    check_true(f"catches a stray apostrophe {label}", len(scan(text)) > 0)

# ---------------------------------------------------------------- must not cry wolf
CLEAN_CASES = [
    ("ordinary comment with an apostrophe",
     "#!/bin/bash\n# This host's firewall is checked separately.\nset -e\n"),
    ("plain single-quoted string",
     "echo 'hello world'\n"),
    ("find with several quoted patterns",
     "find /srv -maxdepth 4 \\( -name 'a.yml' -o -name 'b.yml' -o -name 'Caddyfile' \\)\n"),
    ("sed program",
     "sed -e 's/a/b/' -e 's/c/d/' file\n"),
    ("awk program with no apostrophe",
     "awk -F: '$7 !~ /nologin$/ {print $1}' /etc/passwd\n"),
    ("quoted string followed by an operator",
     "x='abc'; y='def'\n"),
    ("quote adjacent to a redirection",
     "grep -E '^\\s*#' /etc/f > /tmp/out\n"),
    ("empty quoted string",
     "x=''\n"),
    ("double quotes containing an apostrophe",
     'echo "the host\'s name"\n'),
    ("heredoc body containing an apostrophe",
     "cat <<'EOF'\npeers' keys are listed here\nEOF\necho done\n"),
    ("comment after a command with apostrophes",
     "run --flag 'value' # don't forget the quotes\n"),
    ("continued line",
     "grep -rhvE '^\\s*$' \\\n  /etc/f 2>/dev/null | head -n 40\n"),
]
for label, text in CLEAN_CASES:
    check(f"does not flag: {label}", scan(text), [])

# ---------------------------------------------------------------- the real files
for script in check_shell.discover_scripts():
    check(f"{os.path.basename(script)} is clean", check_shell.check_file(script), [])

# The shipped scripts must be discoverable (guards against a silent empty run).
check_true("discovers the project scripts", len(check_shell.discover_scripts()) >= 2)

# A genuinely unterminated string is still reported.
check_true("reports an unterminated quote",
           len(scan("echo 'never closed\n")) > 0)

if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    sys.exit(1)

shutil.rmtree(SCRATCH, ignore_errors=True)
print(f"ALL SHELL-CHECK TESTS PASSED ({CHECKS} checks)")
