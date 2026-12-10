"""check_links.py — verify that every relative link and image in docs/ resolves.

The documentation is generated with hundreds of cross-references between pages,
anchors and .mmd files. A generator bug that emits a link to a page or anchor that
does not exist produces documentation that looks fine and navigates nowhere.

Checks:
  * relative file links point at an existing file
  * ``#anchor`` targets exist as a heading in the target page
  * links to .mmd files point at real diagrams
  * no link escapes the project root

Usage
-----
    python tools/check_links.py
    python tools/check_links.py --quiet
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(HERE, ".."))

# [text](target) and ![alt](target); skips absolute URLs and mail links.
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$", re.M)
CODE_FENCE_RE = re.compile(r"^```.*?^```", re.M | re.S)


def slugify(text: str) -> str:
    """GitHub-style heading anchor.

    Also imported by build_docs.py so the generator and this checker can never
    disagree about what an anchor is called.
    """
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[*_~]", "", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\s\-/.]", "", text, flags=re.UNICODE)
    text = re.sub(r"[\s]+", "-", text)
    return text


def anchors_of(text: str) -> set:
    """Every anchor a GitHub-rendered Markdown file exposes."""
    # Headings inside code fences are not headings.
    stripped = CODE_FENCE_RE.sub("", text)
    anchors = set()
    counts: dict = {}
    for _, heading in HEADING_RE.findall(stripped):
        base = slugify(heading)
        count = counts.get(base, 0)
        counts[base] = count + 1
        anchors.add(base if count == 0 else f"{base}-{count}")
    # Explicit HTML anchors.
    for match in re.finditer(r'<a\s+(?:name|id)="([^"]+)"', text):
        anchors.add(match.group(1).lower())
    return anchors


def strip_code(text: str) -> str:
    """Remove fenced code blocks so links inside examples are not checked."""
    return CODE_FENCE_RE.sub("", text)


def discover_pages() -> list:
    """Every committed Markdown file whose links must resolve.

    Discovered by walking the project rather than listed by hand, so a new page
    (such as audit-raw/README.md) is covered automatically instead of silently
    escaping the check.
    """
    pages = []
    for root, dirs, names in os.walk(PROJECT_ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".scratch",
                                                ".scratch-build", ".scratch-bash",
                                                "node_modules", ".venv", "vendor",
                                                "tools")]
        for name in names:
            if name.endswith(".md"):
                pages.append(os.path.join(root, name))
    # tools/content/*.md are spliced into generated pages, so their links are
    # relative to docs/ and checked there; exclude them to avoid false positives.
    return sorted(pages)


def check(quiet: bool = False) -> tuple:
    pages = discover_pages()
    if not pages:
        print("no Markdown pages found — run tools/build_docs.py first", file=sys.stderr)
        return [], 0

    contents = {}
    for path in pages:
        with open(path, "r", encoding="utf-8") as handle:
            contents[path] = handle.read()

    anchors = {path: anchors_of(text) for path, text in contents.items()}

    problems: list = []
    checked = 0

    for path in pages:
        body = strip_code(contents[path])
        for match in LINK_RE.finditer(body):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:", "tel:")):
                continue
            checked += 1
            file_part, _, anchor = target.partition("#")
            file_part = file_part.strip()

            if not file_part:
                # Same-page anchor.
                if anchor and anchor.lower() not in anchors[path]:
                    problems.append((path, target, f"anchor #{anchor} not found in this page"))
                continue

            resolved = os.path.normpath(os.path.join(os.path.dirname(path), file_part))
            if not os.path.abspath(resolved).startswith(PROJECT_ROOT):
                problems.append((path, target, "link escapes the project root"))
                continue
            if not os.path.isfile(resolved):
                problems.append((path, target, "target file does not exist"))
                continue
            if anchor:
                if not resolved.endswith(".md"):
                    problems.append((path, target, "anchor used on a non-Markdown file"))
                    continue
                if resolved not in anchors:
                    with open(resolved, "r", encoding="utf-8") as handle:
                        anchors[resolved] = anchors_of(handle.read())
                if anchor.lower() not in anchors[resolved]:
                    problems.append((
                        path, target,
                        f"anchor #{anchor} not found in {os.path.basename(resolved)}"))

    if problems and not quiet:
        print(f"--- broken links ({len(problems)}) ---")
        for path, target, reason in problems:
            print(f"  {os.path.relpath(path, PROJECT_ROOT)}: {target}\n      {reason}")

    return problems, checked


def main(argv=None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    quiet = "--quiet" in args
    problems, checked = check(quiet=quiet)
    if problems:
        print(f"\nFAILED: {len(problems)} broken link(s) out of {checked} checked")
        return 1
    print(f"ALL LINK CHECKS PASSED ({checked} links)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
