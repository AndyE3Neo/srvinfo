"""run_all.py — the single command that checks and rebuilds everything.

Order matters: parse the audits, validate the inventory, regenerate the docs, then
lint the artefacts. A failure at any step stops the run with a non-zero exit code.

Usage
-----
    python tools/run_all.py              # validate + build + lint
    python tools/run_all.py --check      # CI mode: fail if generated files would change
    python tools/run_all.py --tests      # also run the unit test suites
    python tools/run_all.py --tests-only # just the unit tests
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(HERE, ".."))

# Printing subprocess output must not be able to CRASH the run. On Windows the
# console codec is often cp1251, which cannot encode every character a captured
# report may contain — a decoded-with-replace byte becomes U+FFFD and then raises
# UnicodeEncodeError from print(). That turned a PASSING link check into a failed
# step, hiding the real result. Reconfiguring the streams makes output lossy at
# worst instead of fatal.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass


def run(label: str, command: list, quiet: bool = False) -> int:
    """Run one step, echoing a header, and return its exit code."""
    print(f"\n{'=' * 72}\n  {label}\n{'=' * 72}")
    result = subprocess.run(command, cwd=PROJECT_ROOT,
                            capture_output=True, text=True, encoding="utf-8",
                            errors="replace")
    output = (result.stdout or "") + (result.stderr or "")
    if not quiet or result.returncode != 0:
        try:
            print(output.rstrip())
        except UnicodeEncodeError:
            # Last resort: print what the console can represent rather than dying.
            encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
            print(output.rstrip().encode(encoding, "replace").decode(encoding, "replace"))
    return result.returncode


def py(script: str) -> list:
    """A Python step, run with the interpreter running this script."""
    return [sys.executable, os.path.join(HERE, script)]


def find_usable_bash():
    """Path to a bash that can actually run a script, or None.

    On Windows `shutil.which("bash")` frequently finds the WSL launcher, which
    exists but fails with "no installed distributions". Probing once here keeps that
    from looking like a test failure.
    """
    candidate = shutil.which("bash")
    if not candidate:
        return None
    try:
        probe = subprocess.run([candidate, "-c", "echo ok"], capture_output=True,
                               text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    if probe.returncode == 0 and "ok" in (probe.stdout or ""):
        return candidate
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Check and rebuild the documentation.")
    parser.add_argument("--check", action="store_true",
                        help="fail if the generated docs are out of date")
    parser.add_argument("--tests", action="store_true", help="run the unit test suites")
    parser.add_argument("--tests-only", action="store_true", help="run only the unit tests")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    tests_dir = os.path.join(HERE, "tests")

    steps: list = []
    if args.tests or args.tests_only:
        steps += [
            ("Unit tests: YAML loader", py(os.path.join("tests", "test_yamllite.py"))),
            ("Unit tests: audit parser", py(os.path.join("tests", "test_parse_audit.py"))),
            ("Unit tests: shell quote checker",
             py(os.path.join("tests", "test_check_shell.py"))),
            ("Unit tests: collector (static)",
             py(os.path.join("tests", "test_collect_static.py"))),
            ("Unit tests: doc generator",
             py(os.path.join("tests", "test_build_docs.py"))),
            ("Unit tests: validators and linters", py(os.path.join("tests", "test_checks.py"))),
            ("Unit tests: backup and crypto",
             py(os.path.join("tests", "test_backup.py"))),
            ("Unit tests: viewer renderers", py(os.path.join("tests", "test_viewer.py"))),
        ]
        # The collector suite needs bash/awk/sed. On Windows the `bash` on PATH is
        # often the WSL stub with no distribution installed, so it is probed before
        # use; when it is unusable the suite is skipped with a note rather than
        # reported as a failure.
        bash = find_usable_bash()
        if bash:
            steps.append(("Unit tests: collector (shell)",
                          [bash, os.path.join(tests_dir, "test_collect.sh")]))
        else:
            print("note: no usable bash — skipping the collector shell tests")
    if not args.tests_only:
        steps += [
            # `--check` is forwarded so CI does not SILENTLY REWRITE files. Without
            # it, `run_all.py --check` normalised line endings in place and only
            # then compared the docs, so a CRLF file was "fixed" rather than
            # reported — and the run could pass on a tree that was dirty when it
            # started. In check mode the script reports and exits non-zero instead.
            ("Normalise line endings",
             py("fix_line_endings.py") + (["--check"] if args.check else [])),
            ("Lint shell scripts", py("check_shell.py")),
            ("Parse audit output", py("parse_audit.py") + ["--all"]),
            ("Validate inventory", py("validate.py")),
            ("Rebuild documentation",
             py("build_docs.py") + (["--check"] if args.check else [])),
            ("Lint Mermaid diagrams", py("check_mermaid.py")),
            ("Check documentation links", py("check_links.py")),
            ("Scan for secrets", py("check_secrets.py")),
        ]

    failures = []
    for label, command in steps:
        code = run(label, command, quiet=args.quiet)
        if code != 0:
            failures.append((label, code))

    print(f"\n{'=' * 72}")
    if failures:
        print(f"FAILED: {len(failures)} step(s)")
        for label, code in failures:
            print(f"  - {label} (exit {code})")
        return 1
    print(f"ALL {len(steps)} STEP(S) PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
