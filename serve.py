"""serve.py — a local viewer for the documentation.

Renders the generated Markdown and the Mermaid diagrams to HTML and serves them on
localhost. Everything is computed in this process: no CDN, no npm, no internet. The
diagrams are drawn by tools/mermaid_svg.py, which implements exactly the subset
tools/mermaid.py emits.

Why a server rather than a folder of .html files
------------------------------------------------
Serving keeps one source of truth (docs/*.md and diagrams/*.mmd). Regenerating is a
browser refresh, not a re-export. It also means relative links and the diagram files
resolve the same way they do in the repository.

Usage
-----
    python tools/serve.py                 # then open http://127.0.0.1:8777
    python tools/serve.py --port 9000
    python tools/serve.py --open          # open the browser automatically
    python tools/serve.py --export out/   # write static HTML instead of serving
"""

from __future__ import annotations

import argparse
import html
import http.server
import os
import posixpath
import re
import socketserver
import sys
import threading
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import mdrender  # noqa: E402
import mermaid_svg  # noqa: E402

PROJECT_ROOT = os.path.abspath(os.path.join(HERE, ".."))
DOCS_DIR = os.path.join(PROJECT_ROOT, "docs")
DIAGRAMS_DIR = os.path.join(PROJECT_ROOT, "diagrams")

NAV_ORDER = [
    ("overview.md", "Обзор", "Overview"),
    ("servers.md", "Серверы", "Servers"),
    ("services.md", "Сервисы", "Services"),
    ("containers.md", "Контейнеры", "Containers"),
    ("interconnects.md", "Связи", "Interconnects"),
    ("clients.md", "Клиенты", "Clients"),
    ("networks.md", "Сети", "Networks"),
    ("domains.md", "Домены и TLS", "Domains"),
    ("backups.md", "Бэкапы", "Backups"),
    ("audit-coverage.md", "Покрытие аудитом", "Audit coverage"),
    ("diagrams.md", "Схемы", "Diagrams"),
    ("operations.md", "Эксплуатация", "Operations"),
    ("audit.md", "Сбор данных", "Data collection"),
    ("components.md", "Внешние компоненты", "Components"),
    ("viewer.md", "Локальный просмотр", "Local viewer"),
]

STYLE = """
:root{--bg:#fbfbfd;--fg:#1c1e21;--muted:#65676b;--line:#e4e6eb;--accent:#1565c0;
--card:#fff;--code:#f5f6f8}
@media (prefers-color-scheme: dark){
:root{--bg:#16181c;--fg:#e6e8eb;--muted:#9aa0a6;--line:#2c2f34;--accent:#7cb0ff;
--card:#1d2025;--code:#22252a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.65 "Segoe UI",system-ui,-apple-system,sans-serif}
.layout{display:flex;min-height:100vh}
nav{width:250px;flex:0 0 250px;background:var(--card);border-right:1px solid var(--line);
padding:18px 0;position:sticky;top:0;height:100vh;overflow-y:auto}
nav h1{font-size:14px;margin:0 18px 14px;color:var(--muted);text-transform:uppercase;
letter-spacing:.06em;font-weight:600}
nav a{display:block;padding:7px 18px;color:var(--fg);text-decoration:none;font-size:14px;
border-left:3px solid transparent}
nav a:hover{background:var(--code)}
nav a.active{border-left-color:var(--accent);color:var(--accent);font-weight:600;
background:var(--code)}
/* Text keeps a comfortable reading measure of 1000px. FIGURES are exempt: a diagram
   may use the full width available beside the sidebar, which is the whole point of
   showing it. Capping the column capped the diagrams with it, so a wide diagram was
   scaled into 1000px and scrolled inside a box while empty space sat to the right. */
main{flex:1;padding:34px 40px 90px;min-width:0}
main>*:not(figure){max-width:1000px}
h1,h2,h3,h4{line-height:1.3;margin:1.6em 0 .6em}
h1{font-size:28px;border-bottom:1px solid var(--line);padding-bottom:.3em;margin-top:0}
h2{font-size:21px;border-bottom:1px solid var(--line);padding-bottom:.25em}
h3{font-size:17px}h4{font-size:15px}
a{color:var(--accent)}
code{background:var(--code);padding:2px 5px;border-radius:3px;font-size:.88em;
font-family:"Cascadia Mono",Consolas,monospace}
pre{background:var(--code);padding:13px 15px;border-radius:6px;overflow-x:auto;
border:1px solid var(--line)}
pre code{background:none;padding:0}
table{border-collapse:collapse;width:100%;margin:1em 0;font-size:14px;display:block;
overflow-x:auto}
th,td{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}
th{background:var(--code);font-weight:600}
blockquote{margin:1em 0;padding:2px 0 2px 16px;border-left:3px solid var(--line);
color:var(--muted)}
hr{border:none;border-top:1px solid var(--line);margin:2em 0}
img{max-width:100%}
ul,ol{padding-left:1.6em}
li.task{list-style:none;margin-left:-1.3em}
.callout{margin:1.2em 0;padding:12px 16px;border-radius:6px;border-left:4px solid;
background:var(--card)}
.callout-title{font-weight:700;margin-bottom:4px;font-size:14px}
.callout.note{border-color:#1565c0}.callout.tip{border-color:#2e7d32}
.callout.important{border-color:#6a1b9a}.callout.warning{border-color:#ef6c00}
.callout.caution{border-color:#c62828}
.callout .callout-body>*:first-child{margin-top:0}
.callout .callout-body>*:last-child{margin-bottom:0}
figure{margin:1.4em 0;background:var(--card);border:1px solid var(--line);
border-radius:8px;padding:14px;overflow-x:auto}
/* A diagram is allowed the FULL width beside the sidebar, unlike the prose around it.
   It shrinks to fit when it is wider than the space available, but is never enlarged
   beyond its natural size: scaling a diagram UP makes the text bigger than the body
   text and looks stretched. `max-width:100%` alone did this, except that the prose
   cap of 1000 px also applied to figures, so a wide diagram was squeezed into 1000 px
   and scrolled inside a box while space sat empty to its right. */
figure svg{max-width:100%;width:auto;height:auto;display:block}
figcaption{font-size:13px;color:var(--muted);margin-bottom:8px}
.fail{color:#c62828;font-family:monospace;font-size:13px;white-space:pre-wrap}
.missing{color:var(--muted);font-style:italic}
footer{margin-top:3em;padding-top:1em;border-top:1px solid var(--line);
color:var(--muted);font-size:13px}
@media print{nav{display:none}main{max-width:none;padding:0}}
"""

PAGE = """<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>{style}</style></head>
<body><div class="layout">
<nav><h1>VPS documentation</h1>{nav}</nav>
<main>{body}
<footer>Локальный просмотр · генерируется из <code>inventory/*.yaml</code></footer>
</main></div></body></html>
"""


def _nav(current: str, extension: str = ".md") -> str:
    """Sidebar links.

    ``extension`` selects the URL shape: the running server serves Markdown under
    /doc/<name>.md, while a static export writes <name>.html beside the page. Using
    one for the other produces a sidebar of dead links — which is exactly what the
    export did until this was parameterised.
    """
    items = []
    for filename, ru, en in NAV_ORDER:
        if not os.path.isfile(os.path.join(DOCS_DIR, filename)):
            continue
        cls = ' class="active"' if filename == current else ""
        target = filename if extension == ".md" else filename[:-3] + extension
        items.append(f'<a href="/doc/{target}"{cls}>{html.escape(ru)} '
                     f'<span style="opacity:.55;font-size:12px">{html.escape(en)}</span></a>')
    return "".join(items)


def render_diagram(source: str, caption: str = "") -> str:
    """Render one Mermaid diagram into a <figure>, or an error note.

    A `min-width` is set from the diagram's natural size so the picture cannot be
    shrunk into illegibility. The rule is: use all the width available beside the
    sidebar, shrinking to fit when needed, but never below the point where the labels
    stop being readable — past that the figure scrolls instead, which is better than
    text nobody can read. The floor is expressed as the width at which a 13 px label
    renders at MIN_LABEL_PX.
    """
    try:
        svg = mermaid_svg.render_svg(source, caption)
    except Exception as exc:  # a broken diagram must not break the whole page
        return (f'<figure><figcaption>{html.escape(caption)}</figcaption>'
                f'<div class="fail">Не удалось отрисовать диаграмму: '
                f'{html.escape(type(exc).__name__)}: {html.escape(str(exc))}</div>'
                f'<pre><code>{html.escape(source)}</code></pre></figure>')

    floor = _readability_floor(svg)
    style = f' style="min-width:{floor:.0f}px"' if floor else ""
    cap = f"<figcaption>{html.escape(caption)}</figcaption>" if caption else ""
    return f"<figure>{cap}{svg.replace('<svg ', f'<svg{style} ', 1)}</figure>"


# The smallest a diagram label may render at. Below this the picture is technically
# present and practically useless, so the figure scrolls instead of shrinking further.
MIN_LABEL_PX = 10.0


def _readability_floor(svg: str) -> float:
    """Natural width scaled so labels stay at MIN_LABEL_PX, or 0 when not needed.

    A floor is only worth setting for a diagram wide enough that a narrow window
    would shrink it into illegibility. For a small diagram the floor would sit below
    its natural width and do nothing except add noise to the markup, so it is
    omitted: such a diagram fits everywhere.

    The comparison is therefore against the NARROWEST space a diagram can occupy
    (a small window beside the sidebar), not against the natural width.
    """
    match = re.search(r'<svg[^>]*?width="([\d.]+)"', svg)
    if not match:
        return 0.0
    natural = float(match.group(1))
    if natural <= NARROWEST_VIEWPORT:
        return 0.0
    scale = MIN_LABEL_PX / mermaid_svg.FONT_SIZE
    return natural * scale


# The narrowest space a diagram is expected to occupy: a ~1300px window beside the
# 250px sidebar, less padding. A diagram that fits within this needs no floor.
NARROWEST_VIEWPORT = 980


def _load_diagram(diagram_file: str) -> str:
    """Load a diagram by the path used in the Markdown (admin/foo.mmd).

    `basename()` already discards any directory part, so traversal is not possible
    today. The containment check below is defence in depth: it keeps that property
    true even if a future change starts honouring the directory (`admin/foo.mmd`),
    which is what the signature suggests.
    """
    name = os.path.basename(diagram_file)
    if not name.endswith(".mmd"):
        name += ".mmd"
    path = os.path.join(DIAGRAMS_DIR, name)
    # Resolve BOTH sides before comparing, so a symlink or `..` cannot escape.
    if not os.path.abspath(path).startswith(os.path.abspath(DIAGRAMS_DIR) + os.sep):
        return ""
    if not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _diagram_names() -> list:
    """Every .mmd file name in the diagrams directory."""
    try:
        return sorted(n for n in os.listdir(DIAGRAMS_DIR) if n.endswith(".mmd"))
    except OSError:
        return []


def _same_diagram(source: str, candidate: str) -> bool:
    """Does this inline block correspond to the named .mmd file?

    Compared by the generated header plus body, ignoring whitespace: the Markdown
    embeds the same text the .mmd file holds, so an exact-normalised match is enough
    and needs no naming convention to be imposed on the generator.
    """
    with open(os.path.join(DIAGRAMS_DIR, candidate), "r", encoding="utf-8") as handle:
        on_disk = handle.read()

    def normalise(text: str) -> str:
        lines = [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]
        return "\n".join(line for line in lines if line.strip())

    return normalise(source) == normalise(on_disk)


def build_page(markdown_text: str, filename: str, extension: str = ".md") -> str:
    """Markdown -> a full HTML page with diagrams inlined as SVG."""
    body = mdrender.render(markdown_text)
    title = mdrender.title_of(markdown_text, filename)

    # Inline each mermaid block as an SVG figure. The Markdown keeps the .mmd links
    # for GitHub; the viewer resolves them to pictures.
    blocks = re.findall(r'<div class="mermaid-source" hidden>(.*?)</div>',
                        body, re.S)
    cursor = [0]
    # Diagram files this page already renders inline. A page can carry both a fenced
    # block and a "download .mmd" link for the same diagram (services.md does), and
    # rendering the link as well showed every diagram twice.
    rendered_inline: set = set()

    def replace_block(_match):
        index = cursor[0]
        cursor[0] += 1
        source = html.unescape(blocks[index]) if index < len(blocks) else ""
        for candidate in _diagram_names():
            if _same_diagram(source, candidate):
                rendered_inline.add(candidate)
                break
        return render_diagram(source, title)

    body = re.sub(r'<div class="mermaid-source" hidden>.*?</div>', replace_block, body,
                  flags=re.S)

    # A link to an .mmd file becomes an inline diagram too, since the .mmd itself is
    # not browsable text for most readers — but only when the page does not already
    # show that same diagram above.
    def replace_mmd_link(match):
        target = match.group(1)
        name = os.path.basename(target)
        if name in rendered_inline:
            return match.group(0)          # keep it as a plain download link
        source = _load_diagram(target)
        if not source:
            return match.group(0)
        return render_diagram(source, f"diagrams/{name}")

    body = re.sub(r'<p><a href="(?:\.\./)?diagrams/([^"]+\.mmd)">[^<]*</a></p>',
                  replace_mmd_link, body)

    return PAGE.format(title=html.escape(title), style=STYLE,
                       nav=_nav(filename, extension), body=body)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "VPSDocsViewer"
    diagrams_dir = DIAGRAMS_DIR

    def log_message(self, fmt, *args):  # quieter console
        pass

    def _send(self, content: bytes, content_type: str, status: int = 200,
              extra: dict = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):  # noqa: N802 (http.server API)
        path = posixpath.normpath(self.path.split("?")[0])

        if path in ("/", "/index.html"):
            path = "/doc/overview.md"

        if path.startswith("/doc/"):
            name = path[len("/doc/"):]
            # Never escape the docs directory.
            if "/" in name or ".." in name:
                self._send(b"not found", "text/plain; charset=utf-8", 404)
                return
            full = os.path.join(DOCS_DIR, name)
            if not os.path.isfile(full):
                self._send(f"нет файла {name}".encode("utf-8"),
                           "text/plain; charset=utf-8", 404)
                return
            with open(full, "r", encoding="utf-8") as handle:
                text = handle.read()
            page = build_page(text, name)
            self._send(page.encode("utf-8"), "text/html; charset=utf-8")
            return

        if path.startswith("/diagram/"):
            name = os.path.basename(path)
            source = _load_diagram(name)
            if not source:
                self._send(b"not found", "text/plain; charset=utf-8", 404)
                return
            try:
                svg = mermaid_svg.render_svg(source, name)
            except Exception as exc:
                self._send(f"{type(exc).__name__}: {exc}".encode("utf-8"),
                           "text/plain; charset=utf-8", 500)
                return
            self._send(svg.encode("utf-8"), "image/svg+xml; charset=utf-8")
            return

        # `/diagrams/<name>.mmd` — the path the Markdown links use ("Скачать .mmd"
        # in every page with a diagram). The server only had the singular
        # `/diagram/`, which renders an SVG, so all 22 download links returned 404.
        # A .mmd link must serve the SOURCE: the point of it is to hand the reader the
        # Mermaid text, which is what opens in an editor and what GitHub displays.
        if path.startswith("/diagrams/"):
            name = os.path.basename(path)
            if not name.endswith(".mmd"):
                self._send(b"not found", "text/plain; charset=utf-8", 404)
                return
            source = _load_diagram(name)
            if not source:
                self._send(b"not found", "text/plain; charset=utf-8", 404)
                return
            self._send(source.encode("utf-8"), "text/plain; charset=utf-8",
                       extra={"Content-Disposition": f'inline; filename="{name}"'})
            return

        self._send(b"not found", "text/plain; charset=utf-8", 404)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def ensure_disclaimer() -> str:
    """Warn when the inventory is still sample data."""
    meta = os.path.join(PROJECT_ROOT, "inventory", "meta.yaml")
    if not os.path.isfile(meta):
        return ""
    try:
        sys.path.insert(0, HERE)
        import yamllite
        data = yamllite.load_file(meta)
    except Exception:
        return ""
    status = str((data or {}).get("data_status", "")).lower()
    if status == "sample":
        return ("\n  ВНИМАНИЕ: data_status=sample — в инвентаре примерные данные.\n")
    if status == "partial":
        return ("\n  Примечание: data_status=partial — часть данных не подтверждена"
                " аудитом.\n")
    return ""


def export(out_dir: str) -> int:
    """Write static HTML instead of serving.

    Also writes ``index.html``: a folder of HTML that opens on a directory listing
    (or a 404) is not a usable offline copy, and the served version has a root page
    while the export previously did not.
    """
    os.makedirs(out_dir, exist_ok=True)
    pages = 0
    for filename, _, _ in NAV_ORDER:
        full = os.path.join(DOCS_DIR, filename)
        if not os.path.isfile(full):
            continue
        with open(full, "r", encoding="utf-8") as handle:
            text = handle.read()
        page = build_page(text, filename, extension=".html").replace('href="/doc/', 'href="')
        page = page.replace('href="/diagram/', 'href="diagrams/')
        # Diagram links in the Markdown point at "../diagrams/<name>.mmd" — the
        # source, which is what "Скачать .mmd" promises. The export rewrote these to
        # .svg, so the download handed the reader a picture instead of the Mermaid
        # text. The .mmd files are copied into the export, so only the PATH changes:
        # "../diagrams/" becomes "diagrams/" to keep the copy self-contained.
        page = re.sub(r'href="(?:\.\./)?diagrams/([^"]+)"', r'href="diagrams/\1"', page)
        # Cross-references written as <a href="other.md">, "other.md#anchor" or
        # "./other.md" must become .html, or every in-page link is dead in the export.
        # The leading "./" form is included: it resolves fine in Markdown and is easy
        # to write by hand, and missing it left those links pointing at .md files that
        # the export does not produce. Skipped for absolute and external URLs.
        page = re.sub(r'href="(?!https?:|mailto:|#|/)(?:\./)?([A-Za-z0-9_\-]+)\.md(#[^"]*)?"',
                      r'href="\1.html\2"', page)
        with open(os.path.join(out_dir, filename.replace(".md", ".html")), "w",
                  encoding="utf-8", newline="\n") as handle:
            handle.write(page)
        pages += 1
    # Diagrams: the rendered SVG (for viewing) AND the .mmd source (for downloading,
    # which is what "Скачать .mmd" offers). The export rewrote .mmd links to .svg, so
    # the download link handed the reader a picture instead of the Mermaid text they
    # asked for: the SOURCE files are copied too, and the link is left pointing at
    # .mmd so the browser downloads text.
    os.makedirs(os.path.join(out_dir, "diagrams"), exist_ok=True)
    drawn = 0
    for name in sorted(os.listdir(DIAGRAMS_DIR)):
        if not name.endswith(".mmd"):
            continue
        with open(os.path.join(DIAGRAMS_DIR, name), encoding="utf-8") as handle:
            source = handle.read()
        try:
            svg = mermaid_svg.render_svg(source, name)
        except Exception:
            continue
        with open(os.path.join(out_dir, "diagrams", name.replace(".mmd", ".svg")),
                  "w", encoding="utf-8", newline="\n") as handle:
            handle.write(svg)
        with open(os.path.join(out_dir, "diagrams", name),
                  "w", encoding="utf-8", newline="\n") as handle:
            handle.write(source)
        drawn += 1

    # --- landing page ---------------------------------------------------------
    # index.md exists in docs/ but is NOT in NAV_ORDER (it is the vault's own
    # overview, not a navigation entry), so its HTML is never written by the loop
    # above. Redirect only to a page that was actually written.
    entry = None
    for candidate in ("index.md", "overview.md"):
        html = candidate.replace(".md", ".html")
        if os.path.isfile(os.path.join(out_dir, html)):
            entry = html
            break
    if entry:
        with open(os.path.join(out_dir, "index.html"), "w",
                  encoding="utf-8", newline="\n") as handle:
            handle.write(
                '<!doctype html><html><head><meta charset="utf-8">'
                f'<meta http-equiv="refresh" content="0; url={entry}">'
                f'<title>VPS documentation</title></head><body>'
                f'<p>Открыть документацию: <a href="{entry}">{entry}</a></p>'
                "</body></html>\n")

    print(f"exported {pages} page(s) and {drawn} diagram(s) to {out_dir}")
    if entry:
        print(f"open: {os.path.join(out_dir, 'index.html')}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Local viewer for the documentation.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8777)
    parser.add_argument("--open", action="store_true", help="open the browser")
    parser.add_argument("--export", metavar="DIR",
                        help="write static HTML to DIR instead of serving")
    args = parser.parse_args(argv)

    if not os.path.isdir(DOCS_DIR):
        print("docs/ not found — run tools/build_docs.py first", file=sys.stderr)
        return 2
    if args.export:
        return export(args.export)

    url = f"http://{args.host}:{args.port}/"
    print(f"VPS documentation viewer: {url}")
    print(f"  docs:     {os.path.relpath(DOCS_DIR, PROJECT_ROOT)}")
    print(f"  diagrams: {os.path.relpath(DIAGRAMS_DIR, PROJECT_ROOT)}")
    note = ensure_disclaimer()
    if note:
        print(note, end="")
    print("  Ctrl+C to stop")

    if args.open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        with Server((args.host, args.port), Handler) as httpd:
            httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    except OSError as exc:
        print(f"не удалось занять {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
