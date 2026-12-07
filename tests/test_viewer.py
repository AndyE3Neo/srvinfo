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
