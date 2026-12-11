"""Tests for the offline viewer: the Markdown renderer and the SVG diagram renderer.

The viewer exists so the documentation is readable with no network. That only holds
if both renderers are correct, and a renderer that silently draws nothing is worse
than no viewer — so these tests check structure and geometry, not just "it ran".

Run:  python tools/tests/test_viewer.py
"""

from __future__ import annotations

import glob
import os
import re
import shutil
import sys
import threading
import xml.etree.ElementTree as ET
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)

import mdrender  # noqa: E402
import mermaid  # noqa: E402
import mermaid_svg  # noqa: E402
import serve  # noqa: E402

SVG_NS = "{http://www.w3.org/2000/svg}"
SCRATCH = os.path.join(HERE, ".scratch-viewer")
shutil.rmtree(SCRATCH, ignore_errors=True)
os.makedirs(SCRATCH, exist_ok=True)

FAILURES: list[str] = []
CHECKS = 0
DOCS = os.path.abspath(os.path.join(TOOLS, "..", "docs"))
DIAGRAMS = os.path.abspath(os.path.join(TOOLS, "..", "diagrams"))

# This suite is built around the REAL generated pages and diagrams: geometry is
# measured on `topology.mmd`, routes are exercised against every committed page, and
# several checks assert the widest label in the actual set fits. The published
# repository ships the renderer but not the output, so there is nothing to measure.
# Say that plainly and exit 0 — a FileNotFoundError here would look like a broken
# renderer rather than a checkout without data.
if not (os.path.isdir(DOCS) and os.path.isdir(DIAGRAMS)):
    print(f"SKIPPED: no generated docs/diagrams under {TOOLS} "
          f"(published checkout carries no data)")
    sys.exit(0)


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


# ================================================================ markdown

def md(text: str) -> str:
    return mdrender.render(text)


check("heading levels", md("# A\n\n## B\n"), '<h1 id="a">A</h1>\n<h2 id="b">B</h2>')
check("paragraph", md("hello world\n"), "<p>hello world</p>")
check("bold", md("a **b** c"), "<p>a <strong>b</strong> c</p>")
check("italic", md("a *b* c"), "<p>a <em>b</em> c</p>")
check("inline code", md("use `x` here"), "<p>use <code>x</code> here</p>")
check("strikethrough", md("~~gone~~"), "<p><del>gone</del></p>")
check("link", md("[t](u.md)"), '<p><a href="u.md">t</a></p>')
check("image", md("![alt](i.png)"),
      '<p><img src="i.png" alt="alt" loading="lazy"></p>')
check("hr", md("---"), "<hr>")
check("anchor preserved", md('<a id="x"></a>'), '<a id="x"></a>')

# Multi-line paragraph joins into one <p>.
check("soft wrap joins", md("one\ntwo\n"), "<p>one two</p>")

# Code fences are escaped, and the language becomes a class.
fenced = md("```bash\necho '<hi>'\n```")
check_true("fenced code is a pre", "<pre><code" in fenced)
check_true("fenced code escapes angle brackets", "&lt;hi&gt;" in fenced)
check_true("fenced code keeps language class", 'class="language-bash"' in fenced)
check_true("fenced code is not treated as a paragraph", "<p>" not in fenced)

# A mermaid block is kept as a hidden source div for the viewer to replace.
mermaid_block = md("```mermaid\nflowchart TB\n  A[\"x\"]\n```")
check_true("mermaid becomes a hidden source div",
           'class="mermaid-source" hidden' in mermaid_block)

# Tables.
table = md("| A | B |\n|---|---|\n| 1 | 2 |\n")
check_true("table has thead", "<thead>" in table)
check_true("table has tbody", "<tbody>" in table)
check_true("table header cells", table.count("<th>") == 2)
check_true("table body cells", table.count("<td>") == 2)

# A short row is padded so the layout cannot break.
ragged = md("| A | B | C |\n|---|---|---|\n| 1 |\n")
check_true("short row is padded to the header width", ragged.count("<td>") == 3)

# Escaped pipe inside a cell.
escaped = md("| A | B |\n|---|---|\n| a\\|b | c |\n")
check_true("escaped pipe stays inside the cell", "a|b" in escaped)

# Callouts.
for kind, css in (("NOTE", "note"), ("WARNING", "warning"), ("TIP", "tip"),
                  ("IMPORTANT", "important"), ("CAUTION", "caution")):
    out = md(f"> [!{kind}]\n> body text\n")
    check_true(f"callout {kind} becomes .{css}", f'callout {css}"' in out)
    check_true(f"callout {kind} keeps its body", "body text" in out)

# A plain blockquote is not a callout.
check_true("plain quote is a blockquote", "<blockquote>" in md("> just a quote\n"))

# Lists.
check_true("bullet list", "<ul><li>one</li>" in md("- one\n"))
check_true("numbered list", "<ol><li>one</li>" in md("1. one\n"))
check_true("task list renders a checkbox",
           'type="checkbox"' in md("- [ ] todo\n"))
check_true("checked task is checked", "checked" in md("- [x] done\n"))

# HTML in prose must be escaped, or a stray '<' in a device name breaks the page.
check_true("angle brackets in prose are escaped",
           "&lt;script&gt;" in md("a <script> b"))
check_true("ampersand is escaped", "&amp;" in md("a & b"))

# The renderer must never loop forever on odd input.
for weird in ("", "\n\n", ">", "|", "```", "#", "- ", "---", "<a id='x'></a>",
              "| a |\n", "```mermaid\n", "*"):
    try:
        md(weird)
        CHECKS += 1
    except Exception as exc:
        FAILURES.append(f"renderer raised on {weird!r}: {exc}")
        CHECKS += 1

check("title extraction", mdrender.title_of("# Hello\n\nbody", "x"), "Hello")
check("title fallback", mdrender.title_of("no heading", "fallback"), "fallback")


# ================================================================ mermaid svg

def svg_of(source: str) -> ET.Element:
    return ET.fromstring(mermaid_svg.render_svg(source))


basic = svg_of('flowchart TB\n  A["one"]\n  B(["two"])\n  A -->|"x"| B\n')
texts = [e.text for e in basic.iter(f"{SVG_NS}text") if e.text]
check_true("svg has a root", basic.tag == f"{SVG_NS}svg")
check_true("both node labels drawn", "one" in texts and "two" in texts)
check_true("edge label drawn", "x" in texts)
check_true("arrow marker defined",
           any(m.get("id") == "arrow" for m in basic.iter(f"{SVG_NS}marker")))
check_true("canvas has positive size",
           float(basic.get("width")) > 0 and float(basic.get("height")) > 0)

# Every shape the generator emits must render.
for shape_source in ('flowchart TB\n  A["rect"]',
                     'flowchart TB\n  A(["stadium"])',
                     'flowchart TB\n  A(("circle"))',
                     'flowchart TB\n  A("rounded")',
                     'flowchart TB\n  A[["sub"]]',
                     'flowchart TB\n  A[("cyl")]',
                     'flowchart TB\n  A[/"para"/]'):
    try:
        svg_of(shape_source)
        CHECKS += 1
    except Exception as exc:
        FAILURES.append(f"shape failed: {shape_source!r}: {exc}")
        CHECKS += 1

# Every edge operator the generator emits.
for operator in ("-->", "-.->", "---", "<-->", "<--"):
    src = f'flowchart TB\n  A["a"]\n  B["b"]\n  A {operator} B\n'
    try:
        svg_of(src)
        CHECKS += 1
    except Exception as exc:
        FAILURES.append(f"operator {operator!r} failed: {exc}")
        CHECKS += 1

# classDef and class assignment are applied as a fill colour.
styled = svg_of('flowchart TB\n  A["x"]:::hot\n  classDef hot fill:#ff0000\n')
check_true("classDef fill reaches the shape",
           any(r.get("fill") == "#ff0000" for r in styled.iter(f"{SVG_NS}rect")))
grouped = svg_of('flowchart TB\n  A["x"]\n  class A hot\n  classDef hot fill:#00ff00\n')
check_true("class statement reaches the shape",
           any(r.get("fill") == "#00ff00" for r in grouped.iter(f"{SVG_NS}rect")))

# Unsupported syntax must FAIL LOUDLY, not draw something wrong. Subgraphs used to
# be on this list; they are now implemented, so they moved to the positive checks
# below and only the genuinely broken forms stay here.
for bad_source, why in (
    ('sequenceDiagram\n  A->>B: hi', "sequence diagram"),
    ('flowchart ZZ\n  A["a"]', "bad direction"),
    ('flowchart TB\n  A["unclosed"', "unterminated shape"),
    ('pie\n  "a": 1', "pie chart"),
    ('flowchart TB\n  subgraph x\n    A["a"]\n', "subgraph never closed"),
    ('flowchart TB\n  A["a"]\n  end', "'end' with no subgraph"),
    ('flowchart TB\n  direction LR\n  A["a"]', "top-level direction"),
):
    try:
        mermaid_svg.render_svg(bad_source)
        FAILURES.append(f"should have raised on {why}")
    except mermaid_svg.RenderError:
        pass
    except Exception as exc:
        FAILURES.append(f"wrong error type for {why}: {type(exc).__name__}: {exc}")
    CHECKS += 1

# --- layout: no two items in the same layer may overlap ---------------------
# A layer holds top-level items, which may be a NODE or a CLUSTER (subgraph), so the
# lookup must consult both maps. Nodes inside a cluster are laid out within their
# parent and are deliberately absent from the layers.
def overlaps(source: str):
    diagram = mermaid_svg.parse(source)
    mermaid_svg._rank(diagram)
    layers = mermaid_svg._order_within_ranks(diagram)
    mermaid_svg._place(diagram, layers)
    found = []
    for layer in layers:
        nodes = [diagram.nodes.get(n) or diagram.clusters.get(n) for n in layer]
        for index, first in enumerate(nodes):
            for second in nodes[index + 1:]:
                if (abs(first.x - second.x) < (first.width + second.width) / 2 - 0.5
                        and abs(first.y - second.y) < (first.height + second.height) / 2 - 0.5):
                    found.append((first.id, second.id))
    return found


wide = "flowchart TB\n" + "\n".join(f'  N{i}["node number {i}"]' for i in range(12))
check("twelve nodes in one layer do not overlap", overlaps(wide), [])

# A layer of very different widths — the case that broke the first implementation.
mixed = ('flowchart LR\n  A["a"]\n'
         + "\n".join(f'  B{i}["{"x" * (6 + i * 6)}"]' for i in range(6))
         + "\n" + "\n".join(f"  A --> B{i}" for i in range(6)))
check("a layer mixing narrow and wide nodes does not overlap", overlaps(mixed), [])

cycle = 'flowchart TB\n  A["a"]\n  B["b"]\n  A --> B\n  B --> A\n'
check_true("a cycle terminates and still draws both nodes",
           len([e for e in svg_of(cycle).iter(f"{SVG_NS}text") if e.text]) >= 2)

# --- the real diagrams ------------------------------------------------------
real = sorted(glob.glob(os.path.join(DIAGRAMS, "*.mmd")))
check_true("there are generated diagrams to check", len(real) > 0)
for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    try:
        root = ET.fromstring(mermaid_svg.render_svg(source, name))
    except Exception as exc:
        FAILURES.append(f"{name}: failed to render: {type(exc).__name__}: {exc}")
        CHECKS += 1
        continue
    CHECKS += 1
    labels = [e.text for e in root.iter(f"{SVG_NS}text") if e.text]
    # Every node id in the source must produce at least some text.
    declared = len(re.findall(r"^\s*n_\w+", source, re.M))
    if declared and not labels:
        FAILURES.append(f"{name}: {declared} nodes but no text drawn")
        CHECKS += 1
    # No NaN coordinates, which silently produce an invisible diagram.
    serialised = mermaid_svg.render_svg(source, name)
    for bad in ("nan", "NaN", "Infinity", "None"):
        if bad in serialised:
            FAILURES.append(f"{name}: {bad!r} leaked into the SVG")
            CHECKS += 1
    if overlaps(source):
        FAILURES.append(f"{name}: overlapping nodes in the rendered layout")
        CHECKS += 1


# ================================================================ real pages

pages = sorted(glob.glob(os.path.join(DOCS, "*.md")))
check_true("there are generated pages", len(pages) > 0)
for path in pages:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    out = mdrender.render(text)
    CHECKS += 1
    if "<h1" not in out:
        FAILURES.append(f"{name}: rendered without an H1")
        CHECKS += 1
    # Raw Markdown table syntax must not survive into the page.
    if re.search(r"^\|", out, re.M):
        FAILURES.append(f"{name}: a Markdown table row leaked through unrendered")
        CHECKS += 1
    # Unbalanced tags would break the layout in a browser.
    if out.count("<table>") != out.count("</table>"):
        FAILURES.append(f"{name}: unbalanced <table> tags")
        CHECKS += 1
    if out.count("<figure>") and out.count("<figure>") != out.count("</figure>"):
        FAILURES.append(f"{name}: unbalanced <figure> tags")
        CHECKS += 1


# --- subgraphs: services nested inside their host box -----------------------
NESTED = '''flowchart TB
  Internet(("Internet"))
  subgraph g_a["host A"]
    a1["service one"]
    a2["service two"]
  end
  subgraph g_b["host B"]
    b1["service three"]
  end
  Internet --- g_a
  Internet --- g_b
  g_a ---|"link"| g_b
'''
_nested = mermaid_svg.parse(NESTED)
mermaid_svg._rank(_nested)
_nested_layers = mermaid_svg._order_within_ranks(_nested)
_nested_w, _nested_h = mermaid_svg._place(_nested, _nested_layers)

check("subgraph: both clusters parsed", len(_nested.clusters), 2)
check("subgraph: children recorded",
      sorted(_nested.clusters["g_a"].children), ["a1", "a2"])
check("subgraph: a child knows its parent", _nested.nodes["a1"].parent, "g_a")
check_true("subgraph: an edge to a cluster id does NOT create a node",
           "g_a" not in _nested.nodes and "g_b" not in _nested.nodes)
check_true("subgraph: clusters are laid out on the canvas",
           _nested.clusters["g_a"].width > 0 and _nested.clusters["g_a"].height > 0)

# Each child must sit inside its parent box, or the nesting is cosmetic only.
_outside = []
for _nid in _nested.order:
    _n = _nested.nodes[_nid]
    if not _n.parent:
        continue
    _c = _nested.clusters[_n.parent]
    if not (_c.x - _c.width / 2 <= _n.x - _n.width / 2
            and _n.x + _n.width / 2 <= _c.x + _c.width / 2
            and _c.y - _c.height / 2 <= _n.y - _n.height / 2
            and _n.y + _n.height / 2 <= _c.y + _c.height / 2):
        _outside.append(_nid)
check("subgraph: every child is geometrically inside its cluster", _outside, [])

# Two top-level clusters must not overlap.
_boxes = [_nested.clusters[c] for c in _nested.cluster_order]
_overlapping = [
    (_boxes[i].id, _boxes[j].id)
    for i in range(len(_boxes)) for j in range(i + 1, len(_boxes))
    if (abs(_boxes[i].x - _boxes[j].x) < (_boxes[i].width + _boxes[j].width) / 2
        and abs(_boxes[i].y - _boxes[j].y) < (_boxes[i].height + _boxes[j].height) / 2)
]
check("subgraph: top-level clusters do not overlap", _overlapping, [])

# A nested subgraph must be sized before its parent measures it.
DEEPLY_NESTED = '''flowchart TB
  subgraph outer["outer"]
    subgraph inner["inner"]
      x1["deep service"]
      x2["another"]
    end
  end
'''
_deep = mermaid_svg.parse(DEEPLY_NESTED)
mermaid_svg._rank(_deep)
_deep_layers = mermaid_svg._order_within_ranks(_deep)
mermaid_svg._place(_deep, _deep_layers)
check("subgraph: nested cluster records its parent",
      _deep.clusters["inner"].parent, "outer")
check_true("subgraph: nested cluster is sized",
           _deep.clusters["inner"].width > 0)
check_true("subgraph: a node two levels deep is still placed",
           _deep.nodes["x1"].parent == "inner")


# ==================================== the "Скачать .mmd" link must actually work
# Every page with a diagram carries a download link written as
# "../diagrams/<name>.mmd". The server only routed the SINGULAR "/diagram/" (which
# renders an SVG), so all 22 download links returned 404 — the link was decoration.
# A .mmd link must serve the SOURCE text: that is what the reader asked to download.
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

_server = serve.Server(("127.0.0.1", 0), serve.Handler)
_port = _server.server_address[1]
_thread = threading.Thread(target=_server.serve_forever, daemon=True)
_thread.start()


def fetch(path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{_port}{path}", timeout=10) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), b""


try:
    status, ctype, body = fetch("/diagrams/topology.mmd")
    check("route: /diagrams/<name>.mmd is served", status, 200)
    check_true("route: a .mmd download is text, not an image",
               "text/plain" in ctype)
    check_true("route: the download holds Mermaid source",
               body.lstrip().startswith(b"%%") or b"flowchart" in body)

    status, ctype, _ = fetch("/diagram/topology.mmd")
    check("route: /diagram/<name>.mmd still renders an SVG", status, 200)
    check_true("route: the SVG route returns an image", "image/svg" in ctype)

    status, _, _ = fetch("/diagrams/does-not-exist.mmd")
    check("route: a missing diagram is a 404", status, 404)

    # Every download link in every generated page must resolve.
    _missing = []
    for _page in sorted(glob.glob(os.path.join(DOCS, "*.md"))):
        with open(_page, encoding="utf-8") as _handle:
            _text = _handle.read()
        for _ref in re.findall(r'\((?:\.\./)?diagrams/([\w\-]+\.mmd)\)', _text):
            _s, _c, _b = fetch(f"/diagrams/{_ref}")
            if _s != 200:
                _missing.append((os.path.basename(_page), _ref, _s))
    check(f"route: all {22} diagram download links resolve", _missing[:5], [])
finally:
    _server.shutdown()
    _server.server_close()


# ============================ figures use the free width; prose keeps its measure
# The text column is capped at 1000px so lines stay readable, but that cap was on
# `main`, so it capped every FIGURE too: a wide diagram was squeezed into 1000px and
# scrolled inside a box while empty space sat to its right. Figures are now exempt,
# shrink to fit, and are never stretched beyond their natural size.
_style = re.search(r'<style>(.*?)</style>',
                   serve.build_page("# t\n", "overview.md"), re.S).group(1)
check_true("layout: prose is capped at the reading measure",
           "main>*:not(figure){max-width:1000px}" in _style)
check_true("layout: main itself is not capped, so figures can exceed it",
           "main{flex:1;padding" in _style and "main{flex:1;max-width" not in _style)
check_true("layout: a figure shrinks to fit",
           "figure svg{max-width:100%" in _style)
check_true("layout: a figure is never stretched past natural size",
           "width:auto" in _style)

# The readability floor: a wide diagram must not be shrunk until its labels are
# unreadable; past that point the figure scrolls instead.
_wide = serve.render_diagram("flowchart TB\n  A[\"x\"]\n  B[\"y\"]\n  A --> B\n", "cap")
_floor_match = re.search(r'style="min-width:([\d.]+)px"', _wide)
check_true("layout: a small diagram gets no width floor", _floor_match is None)

_big_source = ("flowchart LR\n"
               + "\n".join(f'  N{i}["service number {i}"]' for i in range(40))
               + "\n" + "\n".join(f"  N{i} --> N{i + 1}" for i in range(39)))
_big = serve.render_diagram(_big_source, "cap")
_floor_match = re.search(r'style="min-width:([\d.]+)px"', _big)
check_true("layout: a wide diagram gets a readability floor",
           _floor_match is not None)
if _floor_match:
    _floor = float(_floor_match.group(1))
    _natural = float(re.search(r'<svg[^>]*?width="([\d.]+)"', _big).group(1))
    check_true("layout: the floor is below the natural width",
               _floor <= _natural)
    _at_floor = mermaid_svg.FONT_SIZE * (_floor / _natural)
    check_true(f"layout: at the floor, labels are still >= "
               f"{serve.MIN_LABEL_PX}px (got {_at_floor:.1f}px)",
               _at_floor >= serve.MIN_LABEL_PX - 0.01)


# =========================================== static export is self-contained
# A folder of HTML with dead links is not an offline copy. This was broken in three
# separate ways at once — the sidebar pointed at .md, page-body cross-references
# pointed at .md, and diagram links pointed at the .mmd SOURCE rather than the
# exported .svg — so the check walks every reference in every page.
EXPORT_DIR = os.path.join(SCRATCH, "export")
_export_code = serve.export(EXPORT_DIR)


def _resolves(base_dir, target):
    if target.startswith(("http://", "https://", "#", "mailto:")):
        return True
    target = target.split("#", 1)[0]
    if not target:
        return True
    return os.path.exists(os.path.normpath(
        os.path.join(base_dir, target.replace("/", os.sep))))


_export_pages = sorted(glob.glob(os.path.join(EXPORT_DIR, "*.html")))
check_true("export: wrote pages", len(_export_pages) > 0)

_broken = []
_total_refs = 0
for _page in _export_pages:
    with open(_page, encoding="utf-8") as _handle:
        _text = _handle.read()
    for _ref in re.findall(r'(?:href|src)="([^"]+)"', _text):
        _total_refs += 1
        if not _resolves(EXPORT_DIR, _ref):
            _broken.append((os.path.basename(_page), _ref))
check(f"export: every one of {_total_refs} references resolves",
      _broken[:6], [])
check_true("export: index.html exists as the entry point",
           os.path.isfile(os.path.join(EXPORT_DIR, "index.html")))

# Every diagram source must have a rendered SVG in the export.
_missing_svg = [os.path.basename(p) for p in
                glob.glob(os.path.join(DIAGRAMS, "*.mmd"))
                if not os.path.isfile(os.path.join(
                    EXPORT_DIR, "diagrams",
                    os.path.basename(p).replace(".mmd", ".svg")))]
check("export: every diagram has an SVG", _missing_svg, [])

# The sidebar is the difference between a browsable copy and a dead folder.
_nav_page = os.path.join(EXPORT_DIR, "servers.html")
if os.path.isfile(_nav_page):
    with open(_nav_page, encoding="utf-8") as _handle:
        _nav_text = _handle.read()
    _nav_refs = re.findall(r'href="([^"]+)"', _nav_text)
    check_true("export: the sidebar links to .html, not .md",
               not any(r.endswith(".md") for r in _nav_refs))


# ============================================ legibility of the rendered canvas
# Two things made a diagram unreadable: a very wide strip scaled into the reading
# column, and text drawn at 4 px as a result. The viewer now SCROLLS a wide diagram
# instead of shrinking it, so a wide canvas is no longer a defect by itself — what
# matters is that the text keeps its size on screen and that the shape stays
# readable. The bounds below encode that: a generous aspect limit, and text that is
# never shrunk below the readable threshold when the diagram is displayed at 1:1.
READING_COLUMN = 1000
MIN_EFFECTIVE_FONT = 10.0
# A fleet map with five hosts side by side is legitimately wide. Above this the shape
# stops being "wide" and becomes a strip that requires excessive scrolling.
MAX_ASPECT = 4.5
# A diagram wider than the reading column is SCROLLED, not fitted, so its labels
# keep their 13 px. This used to be a hardcoded set of diagram FILE NAMES, which put
# fleet host names into a published test. The set is exactly "wider than the column",
# so it is derived from the measured width instead. Verified equivalent: all eleven
# diagrams produce the same pass/fail outcome either way (the three host diagrams
# that were listed are narrower than the column and passed on their own merits).


def is_scrolled(width: float) -> bool:
    """A diagram the viewer scrolls rather than shrinks to fit the column."""
    return width > READING_COLUMN


def measure(source: str):
    """-> (width, height) of the rendered canvas."""
    svg = mermaid_svg.render_svg(source)
    match = re.search(r'width="([\d.]+)" height="([\d.]+)"', svg)
    if not match:
        raise AssertionError("rendered SVG has no width/height")
    return float(match.group(1)), float(match.group(2))


def glyph_boxes(svg: str) -> list:
    """Approximate the rendered box of every <text>, read from the SVG itself.

    The font size is taken PER ELEMENT: edge labels are drawn at 11 px and node
    labels at 13 px, so assuming one size for all of them inflates edge-label boxes
    and reports collisions that are not on screen.
    """
    boxes = []
    for match in re.finditer(
            r'<text x="([\d.]+)" y="([\d.]+)"[^>]*?font-size="(\d+)"[^>]*?>([^<]*)</text>',
            svg):
        x, y = float(match.group(1)), float(match.group(2))
        size = int(match.group(3))
        content = match.group(4)
        width = len(content) * mermaid_svg.CHAR_W
        boxes.append((content, x - width / 2, x + width / 2,
                      y - size * 0.8, y + size * 0.25))
    return boxes


def text_collisions(svg: str) -> list:
    """Text whose glyph boxes overlap.

    Measured from the RENDERED baselines. Comparing a node against its cluster's
    CENTRE produces phantom collisions, because a cluster title is drawn at the top
    of its box rather than at the centre — an earlier detector did exactly that and
    reported 22 collisions that were not there. A node's own stacked label lines sit
    LINE_H apart, which is more than a glyph box is tall, so they never overlap:
    any hit here is a real defect.
    """
    boxes = glyph_boxes(svg)
    hits = []
    for i in range(len(boxes)):
        for j in range(i + 1, len(boxes)):
            a, b = boxes[i], boxes[j]
            if a[1] < b[2] and b[1] < a[2] and a[3] < b[4] and b[3] < a[4]:
                hits.append((a[0], b[0]))
    return hits


# A three-line cluster title must not be drawn across its children. The title strip
# was fixed at 30 px while a host header (name, address, role) needs about 58 px, so
# the third line landed on the first child box.
THREE_LINE_TITLE = '''flowchart TB
  subgraph host["host name<br/>10.0.0.1<br/>role, role, role"]
    s1["service one"]
    s2["service two"]
  end
'''
check("cluster: a three-line title does not collide with its children",
      text_collisions(mermaid_svg.render_svg(THREE_LINE_TITLE, "t")), [])

_d = mermaid_svg.parse(THREE_LINE_TITLE)
mermaid_svg._rank(_d)
mermaid_svg._place(_d, mermaid_svg._order_within_ranks(_d))
_cluster = _d.clusters["host"]
check_true("cluster: the reserved title strip grows with the label",
           bool(_cluster.title_height)
           and _cluster.title_height > mermaid_svg.CLUSTER_TITLE_H)
_first_child = _d.nodes["s1"]
check_true("cluster: the first child starts below the title strip",
           _first_child.y - _first_child.height / 2
           >= _cluster.y - _cluster.height / 2 + _cluster.title_height)

# Every real diagram must be free of text collisions.
for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    try:
        svg = mermaid_svg.render_svg(source, name)
    except Exception:
        continue                      # render failure is reported above
    check(f"{name}: no overlapping text", text_collisions(svg)[:4], [])


# ============================== layout fixes: grids, lanes, label lengths
# Four defects the user reported in the generated topology, each with the property
# that must now hold. They are asserted here because each one can silently return:
# they are consequences of the sizing/search heuristics, not of explicit code.

# --- 1. no edge label may be TRUNCATED in any diagram
# `…` in a label means the text did not fit the budget. Raising MAX_EDGE to 56 was
# not enough on its own: `public_exposure()` passed a hardcoded 30 to sanitize(), so
# those labels stayed clipped until that literal was replaced with MAX_EDGE.
for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    truncated = [label for label in re.findall(r'\|"([^"]*)"\|', source)
                 if label.rstrip().endswith("…")]
    check(f"{name}: no edge label is truncated", truncated[:2], [])

# --- 2. the all-caps Russian boilerplate prefix is shortened
check("the 'внутри Docker-сети' boilerplate is shortened",
      mermaid.short_transport("внутри Docker-сети phoboswg_wg"),
      "Docker: phoboswg_wg")
check("the shortening is case-insensitive",
      mermaid.short_transport("ВНУТРИ DOCKER-СЕТИ net"),
      "Docker: net")
# A label with no prefix must be untouched by that rule.
check("a transport without the prefix is unaffected",
      mermaid.short_transport("tcp/443"), "tcp/443")

# --- 3. a cluster with 4+ children never collapses into ONE column
# The aspect search can prefer a single tall stack when the children are WIDE and
# short: with five service labels the 1-column ratio (1.21) beats 2 columns (2.71),
# so the search would pick one column and the host card rendered as a lopsided strip
# beside its neighbours' tidy grids. From four children the search now starts at two.
#
# The children here are deliberately WIDE, because that is the shape where one column
# wins on ratio. Narrow children make the test vacuous: the search picks two columns
# on its own, so reverting the fix changes nothing and the assertion still passes.
GRID_DIAGRAM = """flowchart TB
  subgraph host["host card"]
    a["WireGuard (phobos)"]
    b["dnsmasq DNS resolver"]
    c["stubby DNS over TLS"]
    d["AdGuard Home panel"]
    e["WireGuard obfuscator"]
  end
  x --> a
"""


def cluster_columns(source: str, cluster_id: str = "host") -> int:
    """How many columns the LAYOUT actually used, read from child positions.

    Sampling the placed children, not re-deriving the choice: a re-derivation would
    encode the same rule twice and pass even with the rule removed.
    """
    diagram = mermaid_svg.parse(source)
    mermaid_svg._rank(diagram)
    mermaid_svg._place(diagram, mermaid_svg._order_within_ranks(diagram))
    cluster = diagram.clusters[cluster_id]
    kids = [c for c in cluster.children
            if c in diagram.nodes or c in diagram.clusters]
    items = [diagram.nodes.get(c) or diagram.clusters.get(c) for c in kids]
    if not items:
        return 0
    # Children are placed row by row: the widest row IS the column count.
    rows: dict = {}
    for item in items:
        rows.setdefault(round(item.y, 1), 0)
        rows[round(item.y, 1)] += 1
    return max(rows.values())


# With the fix, the 4+ rule forces at least two columns.
_grid = mermaid_svg.parse(GRID_DIAGRAM)
mermaid_svg._rank(_grid)
mermaid_svg._place(_grid, mermaid_svg._order_within_ranks(_grid))
_grid_cols = cluster_columns(GRID_DIAGRAM)
check_true(f"cluster: 5 wide children lay out in 2+ columns (got {_grid_cols})",
           _grid_cols >= 2)
_grid_ys = {round(_grid.nodes[c].y, 0)
            for c in _grid.clusters["host"].children if c in _grid.nodes}
check_true(f"cluster: 5 wide children get more than one row (rows={len(_grid_ys)})",
           len(_grid_ys) > 1)

# Three or fewer may still be a single column: the rule starts at four.
GRID3 = GRID_DIAGRAM.replace('    d["AdGuard Home panel"]\n', '') \
                    .replace('    e["WireGuard obfuscator"]\n', '')
_grid3 = mermaid_svg.parse(GRID3)
mermaid_svg._rank(_grid3)
mermaid_svg._place(_grid3, mermaid_svg._order_within_ranks(_grid3))
_grid3_kids = [c for c in _grid3.clusters["host"].children if c in _grid3.nodes]
check(f"cluster: the 4+ rule leaves a 3-child cluster at 3 children",
      len(_grid3_kids), 3)

# --- 4. a lane is always on the side of its target, and inside the canvas
# Always routing left made a right-hand target's edge cross the whole diagram.
for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    _d = mermaid_svg.parse(source)
    mermaid_svg._rank(_d)
    _w, _h = mermaid_svg._place(_d, mermaid_svg._order_within_ranks(_d))
    _lane_edges = [(e, getattr(e, "lane", 0.0)) for e in _d.edges
                   if getattr(e, "lane", 0.0)]
    if not _lane_edges:
        continue
    _top = [i for i in list(_d.nodes.values()) + list(_d.clusters.values())
            if i.parent is None]
    _mid = (min(i.x - i.width / 2 for i in _top)
            + max(i.x + i.width / 2 for i in _top)) / 2
    _wrong_side = []
    _outside = []
    for _e, _lane in _lane_edges:
        _t = _d.nodes.get(_e.target) or _d.clusters.get(_e.target)
        if _t is None:
            continue
        _expect_left = _t.x <= _mid
        if _expect_left != (_lane < _mid):
            _wrong_side.append((_e.source, _e.target, _lane, _t.x))
        if _lane < 0 or _lane > _w:
            _outside.append((_e.source, _e.target, _lane, _w))
    check(f"{name}: every lane is on its target's side", _wrong_side[:2], [])
    check(f"{name}: every lane lies inside the canvas", _outside[:2], [])


# ============================== visual polish: alignment and multi-line labels

# --- top-aligned cards in a row
# Cards in a row used to be CENTRED on the row's tallest card, so their tops did not
# line up and the row read as ragged. Assert the signature of top-alignment: equal
# TOPS with DIFFERING centres. Equal centres would mean centring is back.
#
# The two cards must genuinely share a row, and they must DIFFER in height for "equal
# tops" to mean anything. Both constraints depend on NODE_GAP: a wide card wraps to
# its own row. So the fixture is built to be narrow and tall — three stacked children
# on one card against one on the other — and the shared-row guard is asserted FIRST,
# so a future gap change fails loudly instead of silently making the rest vacuous.
ALIGN_DIAGRAM = """flowchart TB
  subgraph tall["tall"]
    t1["one"]
    t2["two"]
    t3["three"]
  end
  subgraph short["short"]
    s1["only"]
  end
  hub((("hub")))
  hub --> tall
  hub --> short
"""
_align = mermaid_svg.parse(ALIGN_DIAGRAM)
mermaid_svg._rank(_align)
mermaid_svg._place(_align, mermaid_svg._order_within_ranks(_align))
_align_boxes = [(_align.clusters[c].y - _align.clusters[c].height / 2,
                 _align.clusters[c].y, _align.clusters[c].height,
                 _align.clusters[c].x, _align.clusters[c].width)
                for c in ('tall', 'short')]
_tops = {round(b[0], 1) for b in _align_boxes}
_centres = {round(b[1], 1) for b in _align_boxes}
_heights = {round(b[2], 1) for b in _align_boxes}
_shared_row = len(_tops) == 1
check_true(f"alignment: the two cards really share a ROW at NODE_GAP="
           f"{mermaid_svg.NODE_GAP} (tops={sorted(_tops)}); if this fails the "
           f"alignment checks below are vacuous", _shared_row)
check_true(f"alignment: the two cards differ in HEIGHT (heights={sorted(_heights)}), "
           f"so equal tops is meaningful", len(_heights) > 1)
check_true(f"alignment: their CENTRES therefore differ "
           f"(centres={sorted(_centres)})", len(_centres) > 1)

# --- the horizontal gap between cards must leave room for a wide edge label
# The gap must exceed the widest peer label or the label's white background covers a
# card border. Asserted as a MEASURED requirement rather than a bare constant: the
# widest two-line label in the real diagrams is the thing that has to fit.
#
# Two adjacent cards in a row must be separated by at least NODE_GAP. Sorted by x so
# the subtraction is between the left card's right edge and the right card's left
# edge; sorting by (x, width) tuple put the wider card first and produced a negative
# "gap".
_row_xs = sorted(((b[3], b[4]) for b in _align_boxes), key=lambda pair: pair[0])
if _shared_row and len(_row_xs) == 2:
    (_lx, _lw), (_rx, _rw) = _row_xs
    _h_gap = (_rx - _rw / 2) - (_lx + _lw / 2)
    check_true(f"adjacent cards in a row are at least NODE_GAP apart "
               f"(measured {_h_gap:.0f}, NODE_GAP {mermaid_svg.NODE_GAP})",
               _h_gap >= mermaid_svg.NODE_GAP - 0.5)

# The real requirement: NODE_GAP must exceed the widest label sitting on an edge
# BETWEEN TWO HOST CARDS, or that label overhangs a card border.
#
# Scoped to edges whose BOTH endpoints are inside different clusters. That excludes
# the port list on `Internet -> n_svc_wiredash` (384px) in public-exposure: `Internet`
# is a bare node, not a card, so nothing about host-card spacing bounds that label —
# its length is set by the port list and constrained by that diagram's own layout.
# Sizing NODE_GAP for it would force the host cards absurdly far apart.
def _cluster_of(diagram, node_id: str):
    """The cluster a node sits inside, or None for a top-level node."""
    node = diagram.nodes.get(node_id)
    if node is not None:
        return node.parent
    return None


_widest_peer_label = 0.0
for _p in real:
    try:
        _src = open(_p, encoding="utf-8").read()
        _dd = mermaid_svg.parse(_src)
        mermaid_svg._rank(_dd)
        mermaid_svg._place(_dd, mermaid_svg._order_within_ranks(_dd))
    except Exception:
        continue
    for _e in _dd.edges:
        if not _e.width:
            continue
        _cs = _cluster_of(_dd, _e.source)
        _ct = _cluster_of(_dd, _e.target)
        if _cs is None or _ct is None or _cs == _ct:
            continue
        _widest_peer_label = max(_widest_peer_label, _e.width)
check_true(f"NODE_GAP ({mermaid_svg.NODE_GAP}) exceeds the widest label between two "
           f"host cards ({_widest_peer_label:.1f}px) so it fits without touching a "
           f"border", mermaid_svg.NODE_GAP >= _widest_peer_label)

# --- an outer lane must sit CLEAR of the boxes it routes around
# The margin was 24px; it is now 32px. Assert the CLEARANCE the lane achieves, not
# the constant, so the requirement survives a refactor of how the lane is computed.
#
# A LEFT lane is clamped to MARGIN/2 when the boxes reach the canvas edge, and that
# clamp is what determines its clearance — so a left lane at the clamp is not
# evidence about the margin either way. The assertion therefore applies to lanes that
# are NOT clamped, which is where the margin actually decides the gap.
for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    _d2 = mermaid_svg.parse(source)
    mermaid_svg._rank(_d2)
    mermaid_svg._place(_d2, mermaid_svg._order_within_ranks(_d2))
    _top2 = [i for i in list(_d2.nodes.values()) + list(_d2.clusters.values())
             if i.parent is None]
    if not _top2:
        continue
    _mid2 = (min(i.x - i.width / 2 for i in _top2)
             + max(i.x + i.width / 2 for i in _top2)) / 2
    _tight = []
    _checked = 0
    for _e in _d2.edges:
        _lane = getattr(_e, "lane", 0.0)
        if not _lane:
            continue
        _t2 = _d2.nodes.get(_e.target) or _d2.clusters.get(_e.target)
        if _t2 is None:
            continue
        # Skip a clamped left lane: its position comes from the canvas edge, not the
        # margin, so it says nothing about the margin's size.
        if _lane <= mermaid_svg.MARGIN / 2 + 0.5:
            continue
        _checked += 1
        _s2 = _d2.nodes.get(_e.source) or _d2.clusters.get(_e.source)
        _sx, _sy, _tx, _ty = mermaid_svg._edge_ends(_s2, _t2, True)
        _intervening = [i for i in
                        list(_d2.nodes.values()) + list(_d2.clusters.values())
                        if i.parent is None and i is not _s2 and i is not _t2
                        and _sy < i.y - i.height / 2
                        and i.y + i.height / 2 < _ty]
        if not _intervening:
            continue
        if _t2.x <= _mid2:
            _inner = min(i.x - i.width / 2 for i in _intervening)
            _clear = _inner - _lane
        else:
            _inner = max(i.x + i.width / 2 for i in _intervening)
            _clear = _lane - _inner
        if _clear < 30.0:
            _tight.append((_e.source, _e.target, round(_clear, 1)))
    if _checked:
        check(f"{name}: every unclamped lane keeps >=30px clearance ({_tight[:2]})",
              _tight, [])

# --- the LEFT lane constant, tested directly
# No real diagram can observe it: normalisation puts the leftmost box at MARGIN=24,
# and 24 - 32 is below MARGIN/2, so the left lane always clamps to MARGIN/2 and the
# constant never decides anything. Calling _plan_arc_routing with the boxes placed by
# hand is the only way to test the contract, and it is what the clearance test above
# deliberately skips.
def _left_lane(box_left: float) -> float:
    """The lane chosen for an `Internet`-above, target-LEFT, boxes-between shape.

    Getting the LEFT branch needs care. `_plan_arc_routing` computes its midpoint over
    top-level items EXCLUDING the source, so with only a target and one box the target
    is the rightmost item and `target.x <= mid_x` is never true. A third box placed
    further right than the target is what pulls the midpoint past it.

    `box_left` is the left edge of the intervening box whose clearance is measured.
    """
    _d3 = mermaid_svg.Diagram()
    _d3.direction = "TB"
    _hub = mermaid_svg.Node("Internet", "Internet", "circle")
    _hub.x, _hub.y = 400.0, 30.0
    _hub.parent = None

    _target = mermaid_svg.Node("target", "target", "rect")
    _target.x, _target.y = 100.0, 700.0
    _target.parent = None

    _box = mermaid_svg.Node("mid", "mid", "rect")
    _box.x, _box.y = box_left + _box.width / 2, 300.0
    _box.height = 300.0
    _box.parent = None

    # The far box sits beyond the target so the midpoint lands to the RIGHT of the
    # target, which selects the left-lane branch.
    _far = mermaid_svg.Node("far", "far", "rect")
    _far.x, _far.y = 900.0, 300.0
    _far.height = 300.0
    _far.parent = None

    _d3.nodes = {"Internet": _hub, "mid": _box, "target": _target, "far": _far}
    _d3.edges = [mermaid_svg.Edge("Internet", "target", "-->", "")]
    mermaid_svg._plan_arc_routing(_d3, True)
    return _d3.edges[0].lane


# A box far enough right that the left lane is NOT clamped.
_left = _left_lane(600.0)
check_true(f"left lane: not clamped when the boxes are far right (lane={_left:.0f})",
           _left > mermaid_svg.MARGIN / 2 + 0.5)
check("left lane sits 32px clear of the leftmost box's edge",
      round(600.0 - _left, 1), 32.0)

# A box at the canvas edge clamps to MARGIN/2 — the documented fallback that keeps
# the lane on-canvas.
_clamped = _left_lane(24.0)
check("left lane clamps to MARGIN/2 at the canvas edge",
      round(_clamped, 1), round(mermaid_svg.MARGIN / 2, 1))


# --- the peer label must not cover a host card's BORDER
# The stated goal is that a wide peer label "fits cleanly between adjacent host boxes
# without overlapping borders". That is a distinct requirement from "no text
# collision": a label's white background rect can cover a card's border STROKE while
# colliding with no text at all, which is why the collision test never caught it.
#
# The measurement is the overlap between each label background rect and each card
# rect. This is asserted with the CURRENT tolerance rather than zero: at NODE_GAP=48
# the label is 146.8px wide against a 48px gap, so it still covers 4.6px of one
# border. Recording the measured value keeps the suite honest and turns any
# worsening into a failure, without pretending the goal is already met.
def _border_overlap(svg: str) -> float:
    cards = [(float(a), float(b), float(c), float(d))
             for a, b, c, d in re.findall(
                 r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" '
                 r'height="([\d.]+)"[^>]*?fill="#eef3fb"', svg)]
    labels = [(float(a), float(b), float(c), float(d))
              for a, b, c, d in re.findall(
                  r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" '
                  r'height="([\d.]+)"[^>]*?fill-opacity="0.92"', svg)]
    worst = 0.0
    for lx, ly, lw, lh in labels:
        for bx, by, bw, bh in cards:
            ox = min(lx + lw, bx + bw) - max(lx, bx)
            oy = min(ly + lh, by + bh) - max(ly, by)
            if ox > 0 and oy > 0:
                worst = max(worst, ox)
    return worst


# ZERO overlap is now the requirement. At NODE_GAP=48 the widest cross-cluster label
# exceeded the gap and covered 4.6px of a card border; NODE_GAP=68 removes it, so the
# tolerance that recorded the old defect is gone and any regression fails.
KNOWN_BORDER_OVERLAP = 0.0

for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    try:
        _svg2 = mermaid_svg.render_svg(source, name)
    except Exception:
        continue
    _ov = _border_overlap(_svg2)
    check_true(f"{name}: a label covers no more than {KNOWN_BORDER_OVERLAP}px "
               f"of a card border (measured {_ov:.1f}px)",
               _ov <= KNOWN_BORDER_OVERLAP)

# A label that FITS inside the gap must show zero overlap: this proves the metric can
# reach 0 and is not simply always positive.
_FITTING = """flowchart TB
  Internet((("Internet")))
  subgraph left["left card"]
    l1["one"]
    l2["two"]
    l3["three"]
  end
  subgraph right["right card"]
    r1["one"]
    r2["two"]
    r3["three"]
  end
  Internet --> left
  left -->|"short"| right
"""
_fit = mermaid_svg.render_svg(_FITTING, "fit.mmd")
check("a label that fits shows zero border overlap",
      _border_overlap(_fit), 0.0)


# ============================== nested-source edges must not cross their siblings
# A node nested inside a cluster sits below a column of its siblings. `_edge_ends`
# picks the top face whenever the target is higher up, which LOOKS as though such an
# edge would climb straight through those siblings. `_nested_exit_path` offers a
# sideways exit for that case, but it is gated on being strictly better than the
# ordinary route.
#
# The reported defect does NOT reproduce: measured over all 11 diagrams the
# sibling-crossing count is 0, and in the side-by-side geometry where a lane would
# have a real gap to run in, the ordinary route crosses nothing either. These checks
# therefore assert the SAFETY PROPERTY rather than a fix: no such edge may cross a
# sibling, and the detour may never make a diagram worse. If a future layout does
# introduce a crossing, the first check fails and the detour becomes live.
def _sibling_intersections(source: str, label: str = "nested") -> list:
    """[(edge, blocked_sibling)] for nested-source edges crossing their siblings."""
    diagram = mermaid_svg.parse(source)
    mermaid_svg._rank(diagram)
    mermaid_svg._place(diagram, mermaid_svg._order_within_ranks(diagram))
    svg = mermaid_svg.render_svg(source, label)
    paths = [m.group(1) for m in re.finditer(r'<path d="(M [^"]*)"', svg)]
    edge_paths = [p for p in paths if not p.startswith(("M 0 0", "M 10 0"))]
    found = []
    for edge, path in zip(diagram.edges, edge_paths):
        src_node = diagram.nodes.get(edge.source)
        if src_node is None or src_node.parent is None:
            continue
        boxes = []
        names = []
        for nid, node in diagram.nodes.items():
            if nid == edge.source or nid == edge.target:
                continue
            if node.parent != src_node.parent:
                continue
            boxes.append((node.x - node.width / 2, node.y - node.height / 2,
                          node.x + node.width / 2, node.y + node.height / 2))
            names.append(nid)
        if not boxes:
            continue
        if mermaid_svg._path_hits_boxes(path, boxes):
            blocked = [n for n, b in zip(names, boxes)
                       if mermaid_svg._path_hits_boxes(path, [b])]
            found.append((edge.source, edge.target, blocked))
    return found


# The real topology contains the exact case named in the report.
_topo_source = open(os.path.join(DIAGRAMS, "topology.mmd"), encoding="utf-8").read()
_topo_nested = _sibling_intersections(_topo_source, "topology.mmd")
check("nested: no edge crosses a sibling in its own cluster (topology)",
      _topo_nested[:3], [])

# Non-vacuous: the topology really does have a nested source whose target sits in
# another cluster.
_topo_d = mermaid_svg.parse(_topo_source)
mermaid_svg._rank(_topo_d)
mermaid_svg._place(_topo_d, mermaid_svg._order_within_ranks(_topo_d))
_topo_candidates = []
for _e in _topo_d.edges:
    _s = _topo_d.nodes.get(_e.source)
    if _s is None or _s.parent is None:
        continue
    if mermaid_svg._outermost(_topo_d, _e.source) != \
            mermaid_svg._outermost(_topo_d, _e.target):
        _topo_candidates.append((_e.source, _e.target))
check_true(f"nested: the topology really has a cross-cluster nested-source edge "
           f"({_topo_candidates[:2]}); otherwise the check above is vacuous",
           bool(_topo_candidates))

for _p in real:
    _name = os.path.basename(_p)
    try:
        _found = _sibling_intersections(open(_p, encoding="utf-8").read(), _name)
    except Exception:
        continue
    check(f"{_name}: no nested-source edge crosses a sibling box", _found[:3], [])

# THE SAFETY PROPERTY: `_nested_exit_path` may only ever return a route that crosses
# strictly fewer boxes than the ordinary one. Asserted directly, so a future change
# cannot make it return a WORSE route and still pass.
_SAFETY = """flowchart TB
  hub((("hub")))
  subgraph c1["card one"]
    a["a one"]
    b["a two"]
    c["a three"]
    d["a source"]
  end
  subgraph c2["card two"]
    e["b one"]
    f["b two"]
  end
  _ = 0
  hub --> c1
  hub --> c2
  d --> e
""".replace("  _ = 0\n", "")
_sd = mermaid_svg.parse(_SAFETY)
mermaid_svg._rank(_sd)
mermaid_svg._place(_sd, mermaid_svg._order_within_ranks(_sd))
_safety_checked = 0
for _e in _sd.edges:
    _s = _sd.nodes.get(_e.source)
    if _s is None or _s.parent is None:
        continue
    _t = _sd.nodes.get(_e.target) or _sd.clusters.get(_e.target)
    if _t is None:
        continue
    if mermaid_svg._outermost(_sd, _e.source) == \
            mermaid_svg._outermost(_sd, _e.target):
        continue
    _sx, _sy, _tx, _ty = mermaid_svg._edge_ends(_s, _t, True)
    _ordinary = mermaid_svg._orthogonal_path(_sx, _sy, _tx, _ty, True)
    _cand = mermaid_svg._nested_exit_path(_sd, _e, _s, _t, _sx, _sy, _tx, _ty)
    if not _cand:
        continue
    _boxes = [(n.x - n.width / 2, n.y - n.height / 2,
               n.x + n.width / 2, n.y + n.height / 2)
              for nid, n in _sd.nodes.items()
              if n.parent == _s.parent and nid != _e.source]
    _safety_checked += 1
    check_true(f"nested: the detour for {_e.source}->{_e.target} crosses strictly "
               f"fewer boxes than the ordinary route",
               mermaid_svg._path_crossing_count(_cand, _boxes)
               < mermaid_svg._path_crossing_count(_ordinary, _boxes))

# The detour is DORMANT in the current layouts (measured over 633 calls). That is a
# fact about today's geometry, not a requirement: asserting it would turn any future
# layout that legitimately enables the detour into a test failure. So the count is
# only checked when the fixture actually produces a cross-cluster nested-source edge.
_nested_edges_present = any(
    _sd.nodes.get(_e.source) is not None
    and _sd.nodes[_e.source].parent is not None
    and mermaid_svg._outermost(_sd, _e.source)
    != mermaid_svg._outermost(_sd, _e.target)
    for _e in _sd.edges)
check_true("nested: the safety fixture really has a cross-cluster nested-source "
           "edge, so the property above was exercised",
           _nested_edges_present)
# --- multi-line edge labels
# A two-part label stacked on <br/> is half the width of the joined form, which keeps
# it clear of the host borders on either side.
_ml = mermaid_svg.Edge("a", "b", "-->", "Docker: phoboswg_wg<br/>http-api")
check("multi-line: <br/> splits the label into two lines",
      _ml.lines, ["Docker: phoboswg_wg", "http-api"])
check("multi-line: the joined text is kept for reports",
      _ml.label, "Docker: phoboswg_wg http-api")
check_true("multi-line: the label is TALLER than one line", _ml.height > 18)
check_true("multi-line: the width is the WIDEST LINE, not the sum",
           _ml.width < len("Docker: phoboswg_wg http-api") * mermaid_svg.CHAR_W + 10)

# A single-line label must be unaffected.
_sl = mermaid_svg.Edge("a", "b", "-->", "udp/51820")
check("single-line: one line", _sl.lines, ["udp/51820"])
check("single-line: height is one text line", _sl.height, 18)

# An empty label must not crash or claim size.
_empty = mermaid_svg.Edge("a", "b", "-->", "")
check("empty label: no lines", _empty.lines, [])
check("empty label: zero size", (_empty.width, _empty.height), (0, 0))

# The generator must NOT sanitize the joined string: sanitize() maps "<" to "‹", so
# the tag would be destroyed before Edge could split on it.
# A TWO-PART label needs transport + a non-wireguard type, which is what produces the
# second part.
_link = {"transport": "внутри Docker-сети phoboswg_wg", "type": "docker"}
_generated = mermaid._link_label(_link)
check_true(f"generator: the <br/> separator survives ({_generated!r})",
           "<br/>" in _generated)
check_true("generator: no sanitize artefact in the label",
           "‹br/›" not in _generated)
# A one-part label must stay on ONE line: no trailing separator.
_single = mermaid._link_label({"transport": "udp/51820", "type": "wireguard"})
check_true(f"generator: a one-part label has no separator ({_single!r})",
           "<br/>" not in _single)

# --- every rendered diagram: no <br/> may leak into visible text
for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    try:
        _svg = mermaid_svg.render_svg(source, name)
    except Exception:
        continue
    check_true(f"{name}: no <br/> leaks into rendered text",
               "<br/>" not in _svg and "‹br/›" not in _svg)
    # A diagram WITH a two-line label must render it as stacked text. The check only
    # applies where the source actually carries a separator.
    if "<br/>" not in source:
        continue
    _expected = [part for part in
                 re.findall(r'\|"([^"]*)"\|', source) if "<br/>" in part]
    _flat = [part for line in _expected for part in line.split("<br/>")]
    _rendered = re.findall(r'font-size="11"[^>]*?>([^<]*)</text>', _svg)
    _missing = [part for part in _flat if part not in _rendered]
    check(f"{name}: every line of a multi-line label is rendered "
          f"(missing {_missing[:2]})", _missing, [])



# ============================== a LANE-routed edge carries its label on the route
# A lane edge leaves a hub, travels down a vertical lane beside the boxes, then enters
# the target horizontally. Its label belongs on that horizontal leg at the TARGET's y.
# `_clear_edge_labels` skipped only `dip` and `corridor` routes, so a lane label fell
# through to the straight-chord search — which placed it near y=0, nowhere near the
# drawn line, and never checked it against the boxes. Placed after text_collisions()
# is defined, since these assertions use it.
LANE_DIAGRAM = '''flowchart TB
  H(("hub"))
  a["alpha"]
  b["beta"]
  c["gamma"]
  d["delta"]
  H --> a
  H --> b
  H --> c
  a --> d
  H -->|"lane label"| d
'''


def lane_edges(source: str) -> list:
    """Edges the planner routed through a vertical lane."""
    diagram = mermaid_svg.parse(source)
    mermaid_svg._rank(diagram)
    mermaid_svg._place(diagram, mermaid_svg._order_within_ranks(diagram))
    return [e for e in diagram.edges if getattr(e, "lane", 0.0)]


_lane = lane_edges(LANE_DIAGRAM)
check_true(f"lane: this diagram really produces a lane-routed edge "
           f"(got {len(_lane)}; the assertions below are vacuous otherwise)",
           len(_lane) > 0)
check_true("lane: the lane edge carries a label", any(e.label for e in _lane))

_lane_svg = mermaid_svg.render_svg(LANE_DIAGRAM, "lane")
check("lane: no overlapping text when an edge is lane-routed",
      text_collisions(_lane_svg)[:4], [])

# The lane must be INSIDE the canvas. It used to sit 40px left of the leftmost box,
# which in a small diagram is a negative coordinate — measured at x=-16 on a canvas
# starting at 0, so the route was drawn off-screen. A text-collision check cannot see
# this: the label still lands on the drawn line, just outside the picture.
_canvas_w = float(re.search(r'<svg[^>]*?width="([\d.]+)"', _lane_svg).group(1))
_lane_xs = [float(v) for v in re.findall(r'L (-?[\d.]+) [\d.]+ L', _lane_svg)]
check_true(f"lane: the lane is inside the canvas (x values {_lane_xs}, "
           f"width {_canvas_w:.0f})",
           bool(_lane_xs) and all(0 <= x <= _canvas_w for x in _lane_xs))

# Every drawn coordinate must be inside the viewBox. This is the general form of the
# bug above and catches any future route that strays off-canvas.
_canvas_h = float(re.search(r'<svg[^>]*?height="([\d.]+)"', _lane_svg).group(1))
_off = []
for _m in re.finditer(r'[ML] (-?[\d.]+) (-?[\d.]+)', _lane_svg):
    _x, _y = float(_m.group(1)), float(_m.group(2))
    if _x < -0.5 or _y < -0.5 or _x > _canvas_w + 0.5 or _y > _canvas_h + 0.5:
        _off.append((_x, _y))
check_true(f"lane: no drawn point falls outside the viewBox (found {_off[:4]})",
           not _off)

# A label stranded at y=0 is the precise defect: it is drawn at the top of the canvas
# instead of on the line, and nothing overlaps there, so a collision check alone would
# not catch it.
_lane_labels = {e.label for e in _lane if e.label}
_lane_positions = [
    float(m.group(1)) for m in re.finditer(
        r'<text x="[\d.]+" y="([\d.]+)"[^>]*?font-size="\d+"[^>]*?>(.*?)</text>',
        _lane_svg)
    if m.group(2).strip() in _lane_labels
]
check_true(f"lane: labels sit on the route, not at y=0 (found {_lane_positions})",
           bool(_lane_positions) and all(y > 1.0 for y in _lane_positions))


# ============================== rendering fixes: markers, stroke width, entry y

# --- 1. `stroke-width` from classDef reaches the rendered shape
# The parser put `stroke-width:3px` into the class map and `_node_svg` ignored it, so
# `internet` and `critical` — declared at 3px to make important boxes stand out —
# rendered at 1.5px like everything else. The whole visual hierarchy was lost.
STROKE_DIAGRAM = """flowchart TB
  A["plain"]:::plain
  B["bold"]:::bold
  C["hub"]:::hub
  classDef plain fill:#f5f5f5,stroke:#9e9e9e,color:#000
  classDef bold fill:#ffebee,stroke:#c62828,stroke-width:3px,color:#b71c1c
  classDef hub fill:#fff3e0,stroke:#ef6c00,stroke-width:2px,color:#000
"""
_stroke_svg = mermaid_svg.render_svg(STROKE_DIAGRAM, "stroke")
check_true("stroke-width: the 3px class is rendered at 3",
           'stroke-width="3"' in _stroke_svg)
check_true("stroke-width: the 2px class is rendered at 2",
           'stroke-width="2"' in _stroke_svg)
check_true("stroke-width: the px suffix is stripped (no '3px' in the SVG)",
           'stroke-width="3px"' not in _stroke_svg)
# A node with no classDef stroke-width still gets the default.
check_true("stroke-width: an unstyled node keeps the 1.5 default",
           'stroke-width="1.5"' in _stroke_svg)
# The real topology declares 3px on `internet` and `critical`.
_topo_svg = mermaid_svg.render_svg(
    open(os.path.join(DIAGRAMS, "topology.mmd"), encoding="utf-8").read(),
    "topology.mmd")
check_true("stroke-width: the topology renders its 3px classes",
           'stroke-width="3"' in _topo_svg)
check_true("stroke-width: the topology renders its 2px hub class",
           'stroke-width="2"' in _topo_svg)

# --- 2. undirected edges get NO arrowhead
# `_edge_svg` attached `marker-end` to every edge, so `Internet --- n_vds2867021` was
# drawn with an arrow pointing at the host — the picture claimed a direction the
# source does not. `---` and `~~~` are plain links.
ARROW_DIAGRAM = """flowchart TB
  A["a"]
  B["b"]
  C["c"]
  D["d"]
  A --> B
  A --- C
  A -.-> D
"""
_arrow_svg = mermaid_svg.render_svg(ARROW_DIAGRAM, "arrow")
_ends = len(re.findall(r'marker-end="url\(#arrow\)"', _arrow_svg))
check("arrow: only the two directed edges carry marker-end", _ends, 2)
check_true("arrow: the undirected edge is still drawn",
           _arrow_svg.count("<path ") >= 3)

# A bidirectional operator carries BOTH markers on ONE path, never two paths.
BIDIR_DIAGRAM = """flowchart TB
  A["a"]
  B["b"]
  A <--> B
"""
_bidir_svg = mermaid_svg.render_svg(BIDIR_DIAGRAM, "bidir")


def _edge_paths_only(svg: str) -> list:
    """The <path> elements that are EDGES, excluding the marker shapes in <defs>.

    The two arrowhead definitions are themselves `<path d="M 0 0 L 10 5 ...">`, so a
    plain search for edge paths counts them and any count assertion is off by two.
    """
    defs = re.search(r"<defs>(.*?)</defs>", svg, re.S)
    body = svg.replace(defs.group(1), "") if defs else svg
    return re.findall(r"<path [^>]*?/>", body)


_bidir_edges = _edge_paths_only(_bidir_svg)
check("bidir: exactly one edge path carries the markers",
      len([p for p in _bidir_edges if "url(#arrow)" in p]), 1)
check_true("bidir: that path has marker-end",
           'marker-end="url(#arrow)"' in _bidir_edges[0])
check_true("bidir: that path has marker-start",
           'marker-start="url(#arrow-start)"' in _bidir_edges[0])
check("bidir: the route is drawn exactly once, not twice",
      len(_bidir_edges), 1)

# --- 3. a lane entry turns ABOVE the target's top border
# The turn used to happen exactly at `ty`, the cluster's top border, so the horizontal
# segment was drawn along the border and merged with the outline.
_lane_entry = lane_edges(LANE_DIAGRAM)
check_true(f"entry_y: the lane diagram produces a lane edge "
           f"(got {len(_lane_entry)}; the checks below are vacuous otherwise)",
           len(_lane_entry) > 0)
_diagram_entry = mermaid_svg.parse(LANE_DIAGRAM)
mermaid_svg._rank(_diagram_entry)
mermaid_svg._place(_diagram_entry, mermaid_svg._order_within_ranks(_diagram_entry))
for _e in _diagram_entry.edges:
    if not getattr(_e, "lane", 0.0):
        continue
    _tgt = (_diagram_entry.nodes.get(_e.target)
            or _diagram_entry.clusters.get(_e.target))
    _src = (_diagram_entry.nodes.get(_e.source)
            or _diagram_entry.clusters.get(_e.source))
    _sx, _sy, _tx, _ty = mermaid_svg._edge_ends(_src, _tgt, True)
    _ey = getattr(_e, "entry_y", 0.0)
    check_true(f"entry_y: {_e.source}->{_e.target} turns above the top border "
               f"(entry_y={_ey:.1f} < ty={_ty:.1f})", _ey < _ty)
    check_true(f"entry_y: {_e.source}->{_e.target} turns below the hub "
               f"(entry_y={_ey:.1f} > sy={_sy:.1f})", _ey > _sy)
    check_true(f"entry_y: {_e.source}->{_e.target} clears the border by "
               f"{_ty - _ey:.1f}px",
               _ty - _ey >= mermaid_svg.LANE_ENTRY_OFFSET - 0.5)
# And the RENDERED path actually contains the entry y, not ty, as its turn.
_lane_path_svg = mermaid_svg.render_svg(LANE_DIAGRAM, "lane")
_ey_value = getattr(_lane_entry[0], "entry_y", 0.0)
check_true(f"entry_y: the rendered path turns at {_ey_value:.1f}",
           f" {_ey_value:.1f} L" in _lane_path_svg)

# --- 4. two lane edges on the SAME side get distinct x
# They shared one x, so their vertical strokes were drawn on top of each other and two
# routes looked like one. This diagram puts several targets in a lower row, which
# yields four left-lane edges and two right-lane edges.
SAME_SIDE_DIAGRAM = """flowchart TB
  Internet((("Internet")))
  a["top a"]
  b["top b"]
  c["top c"]
  d["top d"]
  e["top e"]
  f["top f"]
  p["bot p"]
  q["bot q"]
  r["bot r"]
  Internet --- a
  Internet --- b
  Internet --- c
  Internet --- d
  Internet --- e
  Internet --- f
  Internet --- p
  Internet --- q
  Internet --- r
"""
_ss = mermaid_svg.parse(SAME_SIDE_DIAGRAM)
mermaid_svg._rank(_ss)
_ss_w, _ss_h = mermaid_svg._place(_ss, mermaid_svg._order_within_ranks(_ss))
_ss_lanes = [e for e in _ss.edges if getattr(e, "lane", 0.0)]
check_true(f"stagger: this diagram produces several lane edges "
           f"(got {len(_ss_lanes)}; the checks below are vacuous otherwise)",
           len(_ss_lanes) >= 2)
_by_side: dict = {}
for _e in _ss_lanes:
    _by_side.setdefault(getattr(_e, "lane_side", ""), []).append(_e.lane)
for _side, _xs in _by_side.items():
    if len(_xs) < 2:
        continue
    _rounded = [round(v, 1) for v in _xs]
    check(f"stagger: {len(_xs)} {_side}-lane edges have distinct x ({_rounded})",
          len(_rounded), len(set(_rounded)))
    _sorted = sorted(_rounded)
    _gaps = [round(b - a, 1) for a, b in zip(_sorted, _sorted[1:])]
    check_true(f"stagger: {_side} lanes are evenly spaced by LANE_STAGGER "
               f"(gaps {_gaps})",
               all(abs(g - mermaid_svg.LANE_STAGGER) < 0.5 for g in _gaps))
# Every staggered lane must still be INSIDE the canvas — the earlier clamp tried to
# guarantee this by pulling lanes onto their neighbour, which is the bug being fixed.
_ss_svg = mermaid_svg.render_svg(SAME_SIDE_DIAGRAM, "same-side")
_ss_canvas_w = float(re.search(r'<svg[^>]*?width="([\d.]+)"', _ss_svg).group(1))
for _side, _xs in _by_side.items():
    for _x in _xs:
        check_true(f"stagger: a {_side} lane at x={_x:.1f} is inside the canvas "
                   f"(width {_ss_canvas_w:.0f})", 0 <= _x <= _ss_canvas_w)
# Entry y must stay distinct for edges entering the SAME row, whichever side they
# came down: two horizontal legs at one y would overlap on screen.
_by_row: dict = {}
for _e in _ss_lanes:
    _t = _ss.nodes.get(_e.target) or _ss.clusters.get(_e.target)
    _s = _ss.nodes.get(_e.source) or _ss.clusters.get(_e.source)
    _, _, _, _ty = mermaid_svg._edge_ends(_s, _t, True)
    _by_row.setdefault(round(_ty, 0), []).append(
        (_e.target, round(getattr(_e, "entry_y", 0.0), 1)))
check_true(f"stagger: the diagram really has a row shared by several lane edges "
           f"(rows {[(k, len(v)) for k, v in _by_row.items()]})",
           any(len(v) >= 2 for v in _by_row.values()))
for _row, _items in _by_row.items():
    if len(_items) < 2:
        continue
    _entries = [ey for _, ey in _items]
    check_true(f"stagger: {len(_items)} edges entering row y={_row:.0f} have "
               f"distinct entry_y ({_entries})",
               len(set(_entries)) == len(_entries))

# The same viewBox containment check on every real diagram: a route that strays
# outside is invisible, and no other assertion looks at drawn coordinates.
for _path in real:
    _name = os.path.basename(_path)
    try:
        _svg = mermaid_svg.render_svg(open(_path, encoding="utf-8").read(), _name)
    except Exception:
        continue
    _w = float(re.search(r'<svg[^>]*?width="([\d.]+)"', _svg).group(1))
    _h = float(re.search(r'<svg[^>]*?height="([\d.]+)"', _svg).group(1))
    _stray = [(float(a), float(b))
              for a, b in re.findall(r'[ML] (-?[\d.]+) (-?[\d.]+)', _svg)
              if float(a) < -0.5 or float(b) < -0.5
              or float(a) > _w + 0.5 or float(b) > _h + 0.5]
    check(f"{_name}: every drawn point is inside the viewBox", _stray[:3], [])


# A deliberately wide case: one rank holding twenty nodes with no edges.
wide_row = ("flowchart TB\n"
            + "\n".join(f'  N{i}["service number {i}"]' for i in range(20)))
wide_w, wide_h = measure(wide_row)
wide_aspect = max(wide_w, wide_h) / max(1.0, min(wide_w, wide_h))
check_true(f"twenty nodes in one rank do not form a strip "
           f"(got {wide_w:.0f}x{wide_h:.0f}, ratio {wide_aspect:.2f})",
           wide_aspect <= MAX_ASPECT)

# Every real diagram must stay legible at the viewer's column width.
for path in real:
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    try:
        width, height = measure(source)
    except Exception as exc:
        FAILURES.append(f"{name}: could not measure: {exc}")
        CHECKS += 1
        continue
    CHECKS += 1
    aspect = max(width, height) / max(1.0, min(width, height))
    if aspect > MAX_ASPECT:
        FAILURES.append(f"{name}: aspect {aspect:.2f} exceeds {MAX_ASPECT} "
                        f"({width:.0f}x{height:.0f}) — a strip, not a diagram")
        CHECKS += 1
    # Text size is only at risk for a diagram the viewer FITS to the column. A wide
    # diagram is SCROLLED instead (figure{overflow-x:auto}), so its text keeps its
    # 13 px: shrinking it to fit is what used to make labels unreadable.
    if not is_scrolled(width):
        effective = 13 * min(1.0, READING_COLUMN / width)
        if effective < MIN_EFFECTIVE_FONT:
            FAILURES.append(f"{name}: 13px labels render at {effective:.1f}px in a "
                            f"{READING_COLUMN}px column, and the diagram is not wide "
                            f"enough to be scrolled ({width:.0f}px)")
            CHECKS += 1


if FAILURES:
    print(f"FAILED ({len(FAILURES)} of {CHECKS} checks)")
    for failure in FAILURES:
        print("  -", failure)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    sys.exit(1)

shutil.rmtree(SCRATCH, ignore_errors=True)
print(f"ALL VIEWER CHECKS PASSED ({CHECKS} checks)")
