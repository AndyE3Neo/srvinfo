"""mdrender.py — minimal Markdown to HTML for the documentation this project writes.

Scope is deliberate: this converts exactly the constructs `build_docs.py` and the
hand-written chapters actually produce, and nothing else. It is not a general
Markdown implementation and does not pretend to be.

Supported
---------
headings (``#``..``####``), paragraphs, tables, bullet and numbered lists,
task lists (``- [ ]``), blockquotes including GitHub callouts (``> [!NOTE]``),
fenced code blocks, horizontal rules, raw ``<a id="...">`` anchors, and the inline
set: ``code``, **bold**, *italic*, [links](url) and ![images](url).

Escaping
--------
HTML in the source is escaped, except for the bare ``<a id="..."></a>`` anchors the
generator emits on purpose. That way a stray ``<`` in a device name cannot break the
page, and the anchors still work.
"""

from __future__ import annotations

import html
import re

# A bare anchor emitted by build_docs.py: `<a id="x"></a>`
ANCHOR_RE = re.compile(r'^<a\s+id="([^"]+)"\s*>\s*</a>\s*$')
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
FENCE_RE = re.compile(r"^\s*(```+|~~~+)\s*(\S*)\s*$")
HR_RE = re.compile(r"^\s*([-*_])(\s*\1){2,}\s*$")
TABLE_SEP_RE = re.compile(r"^\s*\|?[\s:|-]+\|[\s:|-]*$")
CALLOUT_RE = re.compile(r"^\[!(\w+)\]\s*(.*)$")
BULLET_RE = re.compile(r"^(\s*)[-*+]\s+(.*)$")
NUMBER_RE = re.compile(r"^(\s*)(\d+)[.)]\s+(.*)$")
TASK_RE = re.compile(r"^\[([ xX])\]\s*(.*)$")

# GitHub callout types -> (css class, default title)
CALLOUTS = {
    "NOTE": ("note", "Note"),
    "TIP": ("tip", "Tip"),
    "IMPORTANT": ("important", "Important"),
    "WARNING": ("warning", "Warning"),
    "CAUTION": ("caution", "Caution"),
}


def slugify(text: str) -> str:
    """GitHub-style heading anchor."""
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[*_~]", "", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\s\-/.]", "", text, flags=re.UNICODE)
    return re.sub(r"\s+", "-", text)


def _inline(text: str) -> str:
    """Render inline markup, escaping everything that is not markup."""
    # Pull out code spans first so their contents are not processed further.
    code_spans: list = []

    def stash(match):
        code_spans.append(match.group(1))
        return f"\x00{len(code_spans) - 1}\x00"

    text = re.sub(r"`([^`]+)`", stash, text)

    # Preserve deliberate raw anchors and inline HTML tags we generate.
    tags: list = []

    def stash_tag(match):
        tags.append(match.group(0))
        return f"\x01{len(tags) - 1}\x01"

    text = re.sub(r"<a\s+id=\"[^\"]+\"\s*>\s*</a>", stash_tag, text)
    text = re.sub(r"</?(?:br|sub|sup|kbd|small)\s*/?>", stash_tag, text)

    text = html.escape(text, quote=False)

    # Images before links (they share syntax).
    text = re.sub(
        r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)",
        lambda m: (f'<img src="{html.escape(m.group(2), quote=True)}" '
                   f'alt="{html.escape(m.group(1), quote=True)}" loading="lazy">'),
        text)
    text = re.sub(
        r"\[([^\]]+)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)",
        lambda m: (f'<a href="{html.escape(m.group(2), quote=True)}">'
                   f'{m.group(1)}</a>'),
        text)

    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", text)
    text = re.sub(r"~~([^~]+)~~", r"<del>\1</del>", text)

    # Restore code spans and tags.
    text = re.sub(r"\x00(\d+)\x00",
                  lambda m: f"<code>{html.escape(code_spans[int(m.group(1))])}</code>", text)
    text = re.sub(r"\x01(\d+)\x01", lambda m: tags[int(m.group(1))], text)
    return text


def _split_row(line: str) -> list:
    """Split a table row on unescaped pipes."""
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|") and not text.endswith("\\|"):
        text = text[:-1]
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", text)]


def render(markdown_text: str) -> str:
    """Convert Markdown to an HTML fragment."""
    lines = markdown_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list = []
    index = 0
    total = len(lines)

    while index < total:
        line = lines[index]
        stripped = line.strip()

        # --- blank
        if not stripped:
            index += 1
            continue

        # --- raw anchor on its own line
        anchor = ANCHOR_RE.match(stripped)
        if anchor:
            out.append(f'<a id="{html.escape(anchor.group(1), quote=True)}"></a>')
            index += 1
            continue

        # --- fenced code
        fence = FENCE_RE.match(line)
        if fence:
            marker = fence.group(1)[0] * 3
            language = fence.group(2) or ""
            index += 1
            body: list = []
            while index < total and not re.match(rf"^\s*{marker}", lines[index]):
                body.append(lines[index])
                index += 1
            index += 1  # consume closing fence
            lang_attr = f' class="language-{html.escape(language, quote=True)}"' if language else ""
            code = html.escape("\n".join(body))
            if language == "mermaid":
                # Diagrams are rendered separately; keep the source for the viewer.
                out.append(f'<div class="mermaid-source" hidden>{code}</div>')
            else:
                out.append(f"<pre><code{lang_attr}>{code}</code></pre>")
            continue

        # --- horizontal rule
        if HR_RE.match(stripped):
            out.append("<hr>")
            index += 1
            continue

        # --- heading
        heading = HEADING_RE.match(stripped)
        if heading:
            level = len(heading.group(1))
            text = heading.group(2)
            anchor_id = slugify(text)
            out.append(f'<h{level} id="{html.escape(anchor_id, quote=True)}">'
                       f"{_inline(text)}</h{level}>")
            index += 1
            continue

        # --- table
        if "|" in stripped and index + 1 < total and TABLE_SEP_RE.match(lines[index + 1]):
            header = _split_row(lines[index])
            index += 2
            rows: list = []
            while index < total and "|" in lines[index] and lines[index].strip():
                rows.append(_split_row(lines[index]))
                index += 1
            out.append("<table><thead><tr>")
            out.extend(f"<th>{_inline(cell)}</th>" for cell in header)
            out.append("</tr></thead><tbody>")
            for row in rows:
                out.append("<tr>")
                # Pad or trim to the header width so the layout cannot break.
                padded = (row + [""] * len(header))[: len(header)]
                out.extend(f"<td>{_inline(cell)}</td>" for cell in padded)
                out.append("</tr>")
            out.append("</tbody></table>")
            continue

        # --- blockquote / callout
        if stripped.startswith(">"):
            block: list = []
            while index < total and lines[index].strip().startswith(">"):
                block.append(re.sub(r"^\s*>\s?", "", lines[index]))
                index += 1
            callout = CALLOUT_RE.match(block[0].strip()) if block else None
            if callout:
                kind = callout.group(1).upper()
                css, title = CALLOUTS.get(kind, ("note", kind.title()))
                # The body is rendered from `block[1:]` below; a separate flattened
                # copy of it was computed here and never used.
                out.append(
                    f'<div class="callout {css}"><div class="callout-title">'
                    f'{html.escape(title)}</div><div class="callout-body">'
                    f"{render(chr(10).join(block[1:]))}</div></div>")
                continue
            out.append("<blockquote>" + render("\n".join(block)) + "</blockquote>")
            continue

        # --- lists
        bullet = BULLET_RE.match(line)
        number = NUMBER_RE.match(line)
        if bullet or number:
            ordered = bool(number)
            tag = "ol" if ordered else "ul"
            rendered_items: list = []
            while index < total:
                current = lines[index]
                if not current.strip():
                    # A blank line ends the list unless the next line continues it.
                    probe = index + 1
                    while probe < total and not lines[probe].strip():
                        probe += 1
                    if probe >= total:
                        break
                    nxt = lines[probe]
                    if not (BULLET_RE.match(nxt) or NUMBER_RE.match(nxt)):
                        break
                    index = probe
                    continue
                match = BULLET_RE.match(current) or NUMBER_RE.match(current)
                if not match:
                    break
                content = match.group(2) if BULLET_RE.match(current) else match.group(3)
                task = TASK_RE.match(content)
                if task:
                    checked = task.group(1).lower() == "x"
                    rendered_items.append(
                        f'<li class="task"><input type="checkbox" disabled'
                        f'{" checked" if checked else ""}> {_inline(task.group(2))}</li>')
                else:
                    rendered_items.append(f"<li>{_inline(content)}</li>")
                index += 1
                # Absorb continuation lines indented under the item.
                while index < total and lines[index].strip() \
                        and lines[index].startswith(("  ", "\t")) \
                        and not BULLET_RE.match(lines[index]) \
                        and not NUMBER_RE.match(lines[index]):
                    rendered_items[-1] = rendered_items[-1][:-5] + " " \
                        + _inline(lines[index].strip()) + "</li>"
                    index += 1
            out.append(f"<{tag}>" + "".join(rendered_items) + f"</{tag}>")
            continue

        # --- paragraph
        paragraph: list = []
        while index < total and lines[index].strip() \
                and not HEADING_RE.match(lines[index].strip()) \
                and not FENCE_RE.match(lines[index]) \
                and not HR_RE.match(lines[index].strip()) \
                and not lines[index].strip().startswith(">") \
                and not BULLET_RE.match(lines[index]) \
                and not NUMBER_RE.match(lines[index]) \
                and not ANCHOR_RE.match(lines[index].strip()):
            paragraph.append(lines[index].strip())
            index += 1
        if paragraph:
            out.append("<p>" + _inline(" ".join(paragraph)) + "</p>")
        else:
            index += 1  # never loop forever on an unhandled line

    return "\n".join(out)


def title_of(markdown_text: str, fallback: str = "Document") -> str:
    """First H1 of the document, for the window title."""
    for line in markdown_text.split("\n"):
        match = HEADING_RE.match(line.strip())
        if match and len(match.group(1)) == 1:
            return re.sub(r"[*`]", "", match.group(2))
    return fallback
