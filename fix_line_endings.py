"""fix_line_endings.py — keep the collection scripts executable on Linux.

The repository is often edited on Windows and run on a Linux server. If collect.sh
is committed with CRLF line endings, bash fails with a confusing
``/usr/bin/env: 'bash\r': No such file or directory`` — so the endings are
normalised here and verified in the test suite.

Adds an executable bit hint in the report, since a Windows checkout cannot set it.

Usage
-----
    python tools/fix_line_endings.py            # report and fix
    python tools/fix_line_endings.py --check    # report only, non-zero if wrong
"""

from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(HERE, ".."))

# Files that must use LF endings because a POSIX shell or container will read them.
#
# `.sh` is already covered by TEXT_EXTENSIONS below, so listing a file here is
# belt-and-braces today. It is still worth doing: this list states the INTENT —
# "a POSIX shell executes this, so a stray CRLF breaks it with a confusing
# `/usr/bin/env: 'bash\r': No such file or directory`" — and it keeps the file
# protected if TEXT_EXTENSIONS is ever tightened.
#
# A file fetched straight from GitHub by `curl | bash` is the most exposed of all:
# it is never opened by an editor that would normalise the endings first.
LF_FILES = [
    "tools/collect.sh",              # fetched via curl | bash
    "tools/capture_routing.sh",      # called by collect.sh on the host
    "tools/secure_backup.sh",        # runs on the host, uploads backups
    "tools/tests/test_collect.sh",
]

# Everything else uses LF too; only .bat/.ps1 would want CRLF, and there are none.
# Keeping one rule avoids surprises in diffs.
TEXT_EXTENSIONS = {".py", ".md", ".yaml", ".yml", ".json", ".txt", ".mmd", ".sh",
                   ".audit", ".example", ".gitignore"}


def has_crlf(path: str) -> bool:
    with open(path, "rb") as handle:
        return b"\r\n" in handle.read()


def normalize(path: str) -> bool:
    """Rewrite the file with LF endings. Returns True if it changed."""
    with open(path, "rb") as handle:
        data = handle.read()
    fixed = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    if fixed == data:
        return False
    with open(path, "wb") as handle:
        handle.write(fixed)
    return True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Normalise line endings to LF.")
    parser.add_argument("--check", action="store_true",
                        help="report without fixing; non-zero exit if any file is wrong")
    args = parser.parse_args(argv)

    targets: list = []
    for root, dirs, names in os.walk(PROJECT_ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".scratch",
                                                "node_modules", ".venv")]
        for name in names:
            path = os.path.join(root, name)
            relative = os.path.relpath(path, PROJECT_ROOT).replace(os.sep, "/")
            extension = os.path.splitext(name)[1].lower()
            if relative in LF_FILES or extension in TEXT_EXTENSIONS \
                    or name in (".gitignore", ".env.example"):
                targets.append(path)

    wrong = [path for path in targets if has_crlf(path)]

    if not wrong:
        print(f"LINE ENDINGS OK ({len(targets)} text file(s) use LF)")
        return 0

    if args.check:
        print(f"FAILED: {len(wrong)} file(s) use CRLF line endings:")
        for path in wrong:
            print(f"  {os.path.relpath(path, PROJECT_ROOT)}")
        print("\nrun: python tools/fix_line_endings.py")
        return 1

    for path in wrong:
        if normalize(path):
            print(f"fixed: {os.path.relpath(path, PROJECT_ROOT)}")
    print(f"\nnormalised {len(wrong)} file(s) to LF")
    return 0


if __name__ == "__main__":
    sys.exit(main())
