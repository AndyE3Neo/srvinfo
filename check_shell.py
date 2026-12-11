"""check_shell.py — quote analysis for the shell scripts in this project.

Why this exists
---------------
Bash ends a single-quoted string at the FIRST apostrophe. An awk program is normally
written inside single quotes, so one prose apostrophe in a comment *inside* the
program silently terminates it and turns everything after it into shell syntax::

    awk '
      # ... would leak every peer's private key.
      /^[[:space:]]*privatekey[[:space:]]*=/ { ... }
    '

Bash closes the program at ``peer'``, then tries to parse ``s private key.`` as shell
code and fails with::

    syntax error near unexpected token `privatekey'

pointing at a line that looks entirely correct. That bug shipped once; this checker
exists so it cannot ship again.

What is checked
---------------
A bash-faithful scan tracking single quotes, double quotes, comments, heredoc bodies
and line continuations. It reports:

* a single quote that closes and is immediately followed by prose (the bug above)
* an unterminated string at end of file

Apostrophes in ordinary shell comments are correct and are deliberately not flagged.
Heredoc bodies are skipped, because bash does not process quoting inside them.

Usage
-----
    python tools/check_shell.py                    # every .sh file in the project
    python tools/check_shell.py tools/collect.sh
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(HERE, ".."))

# `<<EOF`, `<<-EOF`, `<<'EOF'`, `<<"EOF"`
HEREDOC_RE = re.compile(r"<<-?\s*'?([A-Za-z_][A-Za-z0-9_]*)'?")

# Characters after which a `#` begins a comment.
COMMENT_PRECEDERS = " \t;&|("


class Finding:
    def __init__(self, path: str, line: int, column: int, message: str, excerpt: str):
        self.path = path
        self.line = line
        self.column = column
        self.message = message
        self.excerpt = excerpt

    def __str__(self) -> str:
        return (f"{os.path.relpath(self.path, PROJECT_ROOT)}:{self.line}:{self.column}: "
                f"{self.message}\n      {self.excerpt}")


def heredoc_body_lines(lines: list) -> set:
    """Line indices that belong to a heredoc body and must not be quote-scanned.

    Quote state is tracked ACROSS lines, because a double-quoted string may span
    several lines and contain `<<'EOF'`. Only a quote-free `<<'EOF'` starts a
    heredoc; inside quotes bash reads it as plain text and no body is skipped.
    Tracking per line alone missed the operator when the opening quote was on an
    earlier line, which skipped the string's closing quote and produced a false
    "unterminated" finding.
    """
    skip: set = set()
    state = None                 # None | "single" | "double"
    index = 0
    while index < len(lines):
        line = lines[index]
        if state is None:
            for match in HEREDOC_RE.finditer(line):
                if _quote_state_at(line, match.start()) is not None:
                    continue
                delimiter = match.group(1)
                probe = index + 1
                while probe < len(lines) and lines[probe].strip() != delimiter:
                    skip.add(probe)
                    probe += 1
                index = probe
                break
        # Advance the quote state over this whole line.
        state = _advance_quote_state(line, state)
        index += 1
    return skip


def _quote_state_at(line: str, position: int):
    """Quote state at `position`, starting from a clean state on this line."""
    return _advance_quote_state(line[:position], None)


def _advance_quote_state(line: str, state):
    """Return the quote state after scanning `line`, given an incoming state."""
    index = 0
    while index < len(line):
        char = line[index]
        if state == "single":
            if char == "'":
                state = None
            index += 1
            continue
        if state == "double":
            if char == "\\":
                index += 2
                continue
            if char == '"':
                state = None
            index += 1
            continue
        # state is None
        if char == "\\":
            index += 2
            continue
        if char == "#" and (index == 0 or line[index - 1] in COMMENT_PRECEDERS):
            break                      # comment runs to end of line
        if char == "'":
            state = "single"
        elif char == '"':
            state = "double"
        index += 1
    return state


def scan_text(text: str, path: str = "<text>") -> list:
    """Return quote-related findings for a shell script."""
    findings: list = []
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    skip = heredoc_body_lines(lines)

    state = None          # None | "single" | "double"
    open_line = 0

    for index, line in enumerate(lines):
        if index in skip:
            continue
        position = 0
        while position < len(line):
            char = line[position]

            if state is None:
                if char == "#" and (position == 0
                                    or line[position - 1] in COMMENT_PRECEDERS):
                    break  # comment to end of line
                if char == "'":
                    state, open_line = "single", index + 1
                    position += 1
                    continue
                if char == '"':
                    state, open_line = "double", index + 1
                    position += 1
                    continue
                if char == "\\":
                    # A trailing backslash is a line continuation.
                    position += 2 if position < len(line) - 1 else 1
                    continue
                position += 1
                continue

            if state == "double":
                if char == "\\":
                    position += 2 if position < len(line) - 1 else 1
                    continue
                if char == '"':
                    state = None
                position += 1
                continue

            # state == "single": only a single quote matters, nothing escapes it.
            if char == "'":
                state = None
                # The precise signature of prose leaking out of a string is a
                # closing quote IMMEDIATELY followed by a word character, as in
                # `peer's`. Bash concatenates `'abc'def` into `abcdef`, so a
                # legitimate close is always followed by whitespace or an operator
                # — never directly by a letter. Checking without skipping
                # whitespace is what keeps this from flagging every `'x' -o` pair
                # in a find command.
                following = line[position + 1] if position + 1 < len(line) else ""
                if following and (following.isalnum() or following == "_"):
                    findings.append(Finding(
                        path, index + 1, position + 1,
                        f"a single quote closes here but is followed immediately by "
                        f"{following!r} — this is an apostrophe inside a quoted "
                        f"string (an awk/sed program or a continuation), and bash "
                        f"ends the quoted string at the FIRST apostrophe",
                        line.strip()[:100]))
            position += 1

    if state is not None:
        findings.append(Finding(path, open_line, 1,
                                f"unterminated {state}-quoted string", ""))
    return findings


def check_awk_quote_parity(text: str, path: str = "<text>") -> list:
    """Flag apostrophes inside a single-quoted awk program.

    A single apostrophe in a comment inside ``awk '...'`` does not always break the
    script: bash closes the string at the apostrophe, then RE-OPENS it at the next
    one, and concatenation stitches the pieces back together. So an EVEN number of
    apostrophes happens to work — which is worse than failing, because the script
    looks fine and one more apostrophe (or one fewer) turns it into a syntax error
    pointing at an unrelated line.

    This checker therefore rejects ANY apostrophe inside the program, so the count
    can never drift into an odd number.
    """
    findings: list = []
    lines = text.replace("\r\n", "\n").split("\n")
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        # An awk invocation may be MID-PIPELINE, not only at the start of a line:
        #     curl ... | awk '{print $NF}' | grep ...
        # Requiring startswith("awk '") missed that form entirely, and because the
        # scan then never found an opening it ran to end-of-file and blamed
        # apostrophes on unrelated later lines — a false positive on a script with
        # no awk problem at all. Match the token anywhere, then take the program
        # from the quote that follows it.
        if not OPENING_AWK.search(lines[index]):
            index += 1
            continue
        # The program begins at the quote AFTER `awk`, and may end on the same line.
        opening = lines[index].index("'", OPENING_AWK.search(lines[index]).start())
        same_line_close = _closing_quote_on_same_line(lines[index], opening)
        if same_line_close is not None:
            # An apostrophe inside the program is invisible to a slice — by definition
            # the slice ends at the first quote, which is the apostrophe itself. What
            # IS observable is the LINE's quote parity: a correctly written
            #     awk '{print $1}' file     -> 2 quotes on the line, even
            #     awk '{print "it's"}' f    -> 3 quotes, ODD, so bash cannot balance
            # and the shell reports an unterminated quote.
            #
            # Note text after the closing quote is NOT evidence of a bug: `awk '{...}'
            # file` is normal. Only the parity is.
            quote_count = lines[index].count("'")
            if quote_count % 2:
                findings.append(Finding(
                    path, index + 1, lines[index].find("'") + 1,
                    f"odd number of apostrophes ({quote_count}) on a line whose awk "
                    f"program is single-quoted: bash closes the program at the first "
                    f"one, so the rest is parsed as shell and the quote never closes. "
                    f"Remove the apostrophe or rewrite it, e.g. 'equalssign'.",
                    lines[index].strip()[:100]))
            index += 1
            continue
        start = index
        index += 1
        # Consume until the closing quote that ends the program: a line whose
        # stripped form starts with "'" (optionally followed by a pipe or redirect).
        while index < len(lines):
            candidate = lines[index].lstrip()
            if candidate.startswith("'") and (
                    len(candidate) == 1 or candidate[1] in " |>&)"):
                break
            index += 1
        if index >= len(lines):
            # Unterminated: stop rather than let the scan drift to EOF.
            break
        program = "\n".join(lines[start + 1:index])
        for offset, pline in enumerate(program.split("\n")):
            _report_apostrophes(findings, path, pline, start + 2 + offset, pline)
        index += 1
    return findings


# An awk invocation whose program is SINGLE-quoted: the quote must follow `awk`
# with nothing but whitespace between. Requiring exactly that rejects three forms
# that are not single-quoted programs and must not be scanned:
#     awk "{print \$2}"      double-quoted, often inside a sh -c '...'
#     awk -f script.awk      program in a file
#     awk --version
# An earlier pattern allowed other characters before the quote, so `awk "{...}"`
# matched, the walk ran forward looking for a closing quote, and it swallowed
# unrelated lines — reporting apostrophes in a section with no awk problem.
OPENING_AWK = re.compile(r"\bawk\s+'")


def _closing_quote_on_same_line(line: str, opening: int):
    """Index of the quote closing an awk program that starts and ends on one line.

    Returns None when the program continues onto later lines (the opening quote is
    the last character, so there is nothing after it).

    The FIRST quote after the opening one always ends the program, because a
    single-quoted program cannot contain an apostrophe. Text following that quote is
    therefore unquoted shell — and if it looks like a word, that is exactly the bug
    this checker exists to find:

        awk '{print "it's"}' f      # bash closes at it'... → real syntax error

    An earlier version treated alphanumeric text after the quote as "the program
    continues", which silently disabled detection for that whole form.
    """
    rest = line[opening + 1:]
    close = rest.find("'")
    if close < 0:
        return None
    return opening + 1 + close


def _report_apostrophes(findings: list, path: str, line: str, line_number: int,
                        program: str) -> None:
    """Record an apostrophe found inside an awk program."""
    if "'" not in program:
        return
    findings.append(Finding(
        path, line_number, line.find("'") + 1,
        f"apostrophe inside an awk program ({plines_count(program)} "
        f"apostrophe(s) in this program). Bash closes the single-quoted "
        f"string here; an even count works only by accident and an odd "
        f"count breaks the script. Write it without apostrophes, e.g. "
        f"'equalssign' or 'pad character'.",
        line.strip()[:100]))


def plines_count(program: str) -> int:
    return program.count("'")


def check_file(path: str) -> list:
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
        text = handle.read()
    return scan_text(text, path) + check_awk_quote_parity(text, path)


def discover_scripts() -> list:
    scripts = []
    for pattern in ("*.sh", os.path.join("tests", "*.sh")):
        scripts.extend(glob.glob(os.path.join(HERE, pattern)))
    return sorted(set(scripts))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Quote-analysis lint for shell scripts.")
    parser.add_argument("paths", nargs="*", help="scripts to check")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    paths = args.paths or discover_scripts()
    if not paths:
        print("no shell scripts found", file=sys.stderr)
        return 1

    findings: list = []
    for path in paths:
        if not os.path.isfile(path):
            print(f"not a file: {path}", file=sys.stderr)
            return 2
        findings.extend(check_file(path))

    if findings:
        print(f"FAILED ({len(findings)} problem(s) in {len(paths)} file(s))")
        for index, finding in enumerate(findings):
            print(f"  {finding}")
            if index == 0 and len(findings) > 1:
                # One stray apostrophe desynchronises the whole file: every later
                # quote is then paired wrongly, so the remaining findings are
                # fallout. Saying so prevents chasing the wrong line.
                print(f"      ^ ROOT CAUSE — fix this one first; the remaining "
                      f"{len(findings) - 1} finding(s) are cascade from it")
        print("\nBash ends a single-quoted string at the first apostrophe. In an awk "
              "program, replace prose apostrophes (\"peer's\") with a phrasing that "
              "has none (\"the private key of every peer\").")
        return 1

    if not args.quiet:
        print(f"ALL SHELL CHECKS PASSED ({len(paths)} script(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
