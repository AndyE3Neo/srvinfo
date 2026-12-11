"""mermaid_svg.py — offline renderer for the Mermaid subset this project generates.

Why this exists
---------------
The viewer must work with no network. `mermaid.js` cannot be fetched and is not
installed, and a CDN link would make the documentation depend on the internet, which
defeats the point of a local viewer.

Rather than ship a partial re-implementation of Mermaid, this renders exactly the
constructs `tools/mermaid.py` emits, and raises on anything else. If the generator
starts using a new shape, this fails loudly instead of drawing something wrong.

Supported
---------
``flowchart TB|TD|BT|LR|RL``; node shapes ``id["x"]``, ``id(["x"])``, ``id(("x"))``,
``id("x")``; edges ``-->``, ``-.->``, ``---``, ``<-->`` and ``<--``; edge labels
``|"text"|``; ``classDef``, inline ``:::class`` and ``class a,b className``;
``%%`` comments; ``<br/>`` inside labels.

Layout is a layered (Sugiyama-style) arrangement: rank by longest path, order within
a rank by the barycentre of neighbours, then place. Good enough for topology and
service maps, which is all this project draws.
"""

from __future__ import annotations

import html
import math
import re

# ------------------------------------------------------------------ geometry

FONT_SIZE = 13
CHAR_W = 7.2          # average glyph advance at FONT_SIZE, for width estimation
LINE_H = 16
PAD_X = 14            # horizontal padding inside a node
PAD_Y = 10
RANK_GAP = 74         # space between layers, along the flow direction
# Space between siblings in a layer. Raised from 48 to 76 because the widest label on
# an edge BETWEEN two host cards is 74.8px ("udp/51822" on the nested
# `n_net_phobos_host_uplink -> n_net_phobos` link), and at 48 the two-line peer label
# beside it was wider than the gap — its white background covered the neighbouring
# card's border by 4.6px. The test asserts NODE_GAP >= that measured label width, so
# this value is not arbitrary: lowering it below 75 fails.
NODE_GAP = 76
# A layer wider than this is WRAPPED into several rows. Without a cap, a host
# with twenty services renders as one ~3000 px strip; fitted into a ~1000 px
# reading column that shrinks 13 px labels to about 4 px — legible in the file,
# unreadable on screen.
MAX_ROW_SPAN = 1100
# A cluster's children wrap within this span; the same reasoning as MAX_ROW_SPAN.
CLUSTER_ROW_SPAN = 900
# Widest a host box may become. Width is the scarce resource in a row of hosts,
# so children are packed to stay under this and height is minimised inside it.
CLUSTER_MAX_WIDTH = 430
CLUSTER_CHILD_GAP = 26
CLUSTER_PAD_X = 18
CLUSTER_PAD_Y = 16
# The title strip is measured per cluster from its label's line count; a fixed
# height drew a three-line host header across the child boxes.
CLUSTER_TITLE_PAD_TOP = 22
CLUSTER_TITLE_PAD_BOTTOM = 8
CLUSTER_TITLE_H = 30          # kept for the no-title fallback path
# Floor for the dynamic cap: a diagram must not be squeezed into an unreadable
# column of two nodes just to hit a ratio.
MIN_ROW_SPAN = 420
MARGIN = 24

# A lane-routed edge travels down a vertical lane, then turns horizontally INTO the
# target. Turning exactly at the target's top border (`ty`) drew that horizontal
# segment along the border itself, so the line merged with the cluster outline and the
# two became one thick stroke. The turn happens this far ABOVE the border instead, and
# a short final segment drops into the target.
LANE_ENTRY_OFFSET = 24.0

# Two edges routed down the SAME outer lane shared one x coordinate, so their vertical
# strokes were drawn on top of each other. Each further edge on a side is offset by
# this much, further from the boxes, so the routes stay visually separate.
LANE_STAGGER = 14.0

# A lane edge enters its target from above, so several edges reaching targets in the
# same row would share one entry y. Each is raised by this much per row-mate.
LANE_ENTRY_STAGGER = 10.0

# Lower bound for a left lane: the lane must stay this far inside the canvas edge.
LANE_MIN_X = 8.0

# An edge leaving a node nested inside a cluster for a box in ANOTHER cluster exits
# sideways into the inter-cluster gap rather than upward through its own host card.
# Routing up meant travelling through the column of sibling nodes stacked above the
# source inside the same card. This is the clearance kept from the cluster's side
# boundary when the exit lane is placed.
NESTED_EXIT_GAP = 24.0

# Longest label line before wrapping. A box is as wide as its longest line, so
# wrapping is what keeps one verbose label from stretching a whole host box.
LABEL_WRAP_CHARS = 26
# A hub circle is drawn with this much extra diameter beyond its label, so the
# edges leaving it can anchor at distinct points on the rim instead of one.
HUB_EXTRA = 58
# Minimum angular separation between two edges leaving the same hub, in degrees.
MIN_FAN_GAP_DEG = 14.0
# A diagonal shorter than this crosses nothing worth routing around, so it stays
# straight. Routing every diagonal through the corridor created five text
# collisions in diagrams that previously had none.
CORRIDOR_MIN_SPAN = 420
# A horizontal span above this is treated as a long LR connection, whose bend is
# moved next to the source instead of sitting at the midpoint of the span.
LR_LONG_SPAN = 500

DEFAULT_STYLE = {"fill": "#f5f5f5", "stroke": "#9e9e9e", "color": "#000000"}
# Subgraph boxes: a light tint so nested nodes stay readable against them.
CLUSTER_STYLE = {"fill": "#eef3fb", "stroke": "#5b7fbf", "color": "#1a3c6e"}

NODE_RE = re.compile(
    r'^(?P<id>[A-Za-z_][A-Za-z0-9_]*)\s*'
    r'(?P<open>\[\[|\[\(|\[/|\[|\(\(|\(\[|\()'
    r'(?P<body>.*)$'
)
CLASSDEF_RE = re.compile(r"^classDef\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.*)$")
CLASS_INLINE_RE = re.compile(r":::([A-Za-z_][A-Za-z0-9_]*)")
CLASS_LINE_RE = re.compile(r"^class\s+(.+)$")
EDGE_OPS = ("<-->", "<--", "-.->", "==>", "-->", "---", "~~~")

SHAPE_CLOSE = {
    "[": "]", "[[": "]]", "[(": ")]", "[/": "/]",
    "((": "))", "([": "])", "(": ")",
}


class RenderError(Exception):
    """The diagram uses a construct this renderer does not implement."""


def _text_width(text: str) -> float:
    return len(text) * CHAR_W


def _wrap_line(text: str, limit: int = LABEL_WRAP_CHARS) -> list:
    """Break one long label line into several shorter ones, at word boundaries.

    A node box is as wide as its LONGEST line, so a single 45-character label made a
    324px box and stretched the whole host around it — the reason the right-hand host
    looked far wider than its contents. Wrapping turns one long line into two or three
    narrow ones, which shortens the box without dropping any text.

    Words longer than the limit are not split: breaking a hostname or an IP in half is
    worse than a slightly wide box.
    """
    words = text.split()
    if len(words) < 2 or len(text) <= limit:
        return [text]
    lines = []
    current = words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= limit:
            current = f"{current} {word}"
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def _split_label(label: str) -> list:
    """Split a node label on <br/>, strip markup, and wrap anything still too long."""
    parts = re.split(r"<br\s*/?>", label, flags=re.I)
    cleaned = []
    for part in parts:
        stripped = re.sub(r"<[^>]+>", "", part).strip()
        if stripped:
            cleaned.extend(_wrap_line(stripped))
    return cleaned or [""]


def _shape_of(opening: str) -> str:
    return {
        "[": "rect", "[[": "subroutine", "[(": "cylinder", "[/": "parallelogram",
        "((": "circle", "([": "stadium", "(": "rounded",
    }.get(opening, "rect")


# ------------------------------------------------------------------ parsing

class Node:
    def __init__(self, node_id: str, label: str, shape: str):
        self.id = node_id
        self.label = label
        self.shape = shape
        self.classes: list = []
        self.lines = _split_label(label)
        self.width = max(_text_width(line) for line in self.lines) + PAD_X * 2
        self.height = len(self.lines) * LINE_H + PAD_Y * 2
        if shape == "circle":
            # A circle is a HUB in these diagrams — the single origin many edges leave
            # from. Drawn at label size it read as one more box in the row, and every
            # edge crowded into a single point on its rim. The extra diameter gives the
            # anchors room to separate.
            diameter = max(self.width, self.height) + HUB_EXTRA
            self.width = self.height = diameter
        self.x = 0.0
        self.y = 0.0
        self.rank = 0
        # Enclosing subgraph, or None. A node with a parent is laid out inside the
        # cluster box and does not take part in the top-level ranking.
        self.parent = None


class Cluster:
    """A Mermaid ``subgraph``: a labelled box that CONTAINS other nodes.

    Deliberately exposes the same geometry attributes as :class:`Node` (``x``,
    ``y``, ``width``, ``height``, ``rank``) so the existing ranking and placement
    code can treat a cluster as a single item without special cases.
    """

    def __init__(self, cluster_id: str, label: str):
        self.id = cluster_id
        self.label = label
        self.children: list = []
        self.classes: list = []
        self.x = 0.0
        self.y = 0.0
        self.width = 0.0
        self.height = 0.0
        self.rank = 0
        self.parent = None
        # Height of the title strip, set during layout from the label's own line
        # count so the renderer and the layout agree.
        self.title_height = None

    @property
    def lines(self) -> list:
        return _split_label(self.label)


class Edge:
    def __init__(self, source: str, target: str, operator: str, label: str = ""):
        self.source = source
        self.target = target
        self.operator = operator
        # A label may carry `<br/>` separators from the generator, which stack the
        # parts on separate lines instead of widening the label. Splitting here keeps
        # ONE label per edge — `label` stays the joined text for collision reporting
        # and for anything that only needs the characters, while `lines` drives the
        # rendering and the measured size.
        raw_parts = re.split(r"<br\s*/?>", label, flags=re.I)
        self.lines = [re.sub(r"<[^>]+>", "", part).strip() for part in raw_parts]
        self.lines = [line for line in self.lines if line]
        self.label = " ".join(self.lines)
        if self.lines:
            self.width = max(_text_width(line) for line in self.lines) + 10
            self.height = len(self.lines) * 14 + 4
        else:
            self.width = 0
            self.height = 0


class Diagram:
    def __init__(self):
        self.direction = "TB"
        self.nodes: dict = {}
        self.edges: list = []
        self.classes: dict = {"default": dict(DEFAULT_STYLE)}
        self.order: list = []
        self.clusters: dict = {}
        self.cluster_order: list = []
        # Direct children of a star hub; kept on one row by _place.
        self.fanout_children: set = set()

    # -- helpers used while parsing
    def node(self, node_id: str, label: str = None, shape: str = "rect") -> Node:
        existing = self.nodes.get(node_id)
        if existing is None:
            existing = Node(node_id, label if label is not None else node_id, shape)
            self.nodes[node_id] = existing
            self.order.append(node_id)
        elif label is not None:
            existing.label = label
            existing.lines = _split_label(label)
            existing.width = max(_text_width(l) for l in existing.lines) + PAD_X * 2
            existing.height = len(existing.lines) * LINE_H + PAD_Y * 2
        return existing

    def cluster(self, cluster_id: str, label: str = None) -> Cluster:
        existing = self.clusters.get(cluster_id)
        if existing is None:
            existing = Cluster(cluster_id, label if label is not None else cluster_id)
            self.clusters[cluster_id] = existing
            self.cluster_order.append(cluster_id)
        elif label is not None:
            existing.label = label
        return existing


def parse(source: str) -> Diagram:
    """Parse Mermaid source into a Diagram, raising on unsupported syntax."""
    diagram = Diagram()
    header_seen = False
    stack: list = []          # enclosing clusters, innermost last

    for raw_line in source.split("\n"):
        line = raw_line.strip()
        if not line or line.startswith("%%"):
            continue

        if not header_seen:
            word = line.split()[0]
            if word not in ("flowchart", "graph"):
                raise RenderError(f"only flowchart/graph is supported, got {word!r}")
            rest = line[len(word):].strip()
            if rest:
                direction = rest.split()[0]
                if direction not in ("TB", "TD", "BT", "LR", "RL"):
                    raise RenderError(f"unsupported direction {direction!r}")
                diagram.direction = direction
            header_seen = True
            continue

        class_def = CLASSDEF_RE.match(line)
        if class_def:
            name = class_def.group(1)
            style = {}
            for chunk in class_def.group(2).split(","):
                if ":" in chunk:
                    key, _, value = chunk.partition(":")
                    style[key.strip()] = value.strip()
            merged = dict(DEFAULT_STYLE)
            merged.update(style)
            diagram.classes[name] = merged
            continue

        class_line = CLASS_LINE_RE.match(line)
        if class_line and not line.startswith("classDef"):
            parts = class_line.group(1).split()
            if len(parts) >= 2:
                css = parts[-1]
                for node_id in " ".join(parts[:-1]).split(","):
                    node_id = node_id.strip()
                    # A `class` statement may target a subgraph id, so clusters are
                    # accepted here as well as nodes.
                    if node_id in diagram.nodes:
                        diagram.nodes[node_id].classes.append(css)
                    elif node_id in diagram.clusters:
                        diagram.clusters[node_id].classes.append(css)
            continue

        if line.startswith(("style ", "linkStyle ", "click ")):
            raise RenderError(f"unsupported statement: {line!r}")

        # `direction X` inside a subgraph is legal Mermaid and does not change what
        # the diagram MEANS, only how the children are arranged; this renderer
        # chooses the arrangement itself, so it is accepted and ignored there. At
        # the top level it would silently reorient the whole diagram, which is a
        # different picture rather than a different arrangement, so it is rejected.
        if line.startswith("direction"):
            if not stack:
                raise RenderError(
                    "top-level 'direction' is not supported; set it in the "
                    "'flowchart' header instead")
            continue

        # --- subgraph open / close -------------------------------------------
        if line == "end":
            if not stack:
                raise RenderError("'end' without a matching 'subgraph'")
            stack.pop()
            continue

        subgraph = re.match(r'^subgraph\s+(?P<rest>.+)$', line)
        if subgraph:
            rest = subgraph.group("rest").strip()
            # Forms: `subgraph id`, `subgraph id["Label"]`, `subgraph "Label"`.
            declared = _parse_node(rest)
            if declared:
                cluster_id, label = declared[0], declared[1]
            elif rest.startswith('"') and rest.endswith('"'):
                cluster_id = label = rest[1:-1]
            else:
                cluster_id = label = rest
            cluster = diagram.cluster(cluster_id, label)
            if stack:
                cluster.parent = stack[-1].id
                stack[-1].children.append(cluster_id)
            stack.append(cluster)
            continue

        # --- anything else: remember the enclosing cluster ---------------------
        before_nodes = set(diagram.nodes)
        before_clusters = set(diagram.clusters)

        edge = _parse_edge(line)
        if edge:
            source_id, operator, target_id, label, src_decl, tgt_decl = edge
            if src_decl:
                diagram.node(source_id, src_decl[0], src_decl[1])
            if tgt_decl:
                diagram.node(target_id, tgt_decl[0], tgt_decl[1])
            # An endpoint naming a CLUSTER means the whole box: bind the edge to the
            # cluster rather than inventing a stub node with the same id, which would
            # be drawn as a stray empty box beside the cluster.
            for endpoint in (source_id, target_id):
                if endpoint in diagram.clusters and endpoint not in diagram.nodes:
                    continue
                diagram.node(endpoint)
            _record_membership(diagram, stack, before_nodes, before_clusters)
            diagram.edges.append(Edge(source_id, target_id, operator, label))
            continue

        declaration = _parse_node(line)
        if declaration:
            node_id, label, shape, classes = declaration
            node = diagram.node(node_id, label, shape)
            node.classes.extend(classes)
            _adopt(diagram, stack, node)
            _record_membership(diagram, stack, before_nodes, before_clusters)
            continue

        raise RenderError(f"unrecognised line: {line!r}")

    if stack:
        raise RenderError(f"subgraph {stack[-1].id!r} is never closed with 'end'")
    if not header_seen:
        raise RenderError("no flowchart header")
    return diagram


def _adopt(diagram: "Diagram", stack: list, node: "Node") -> None:
    """Put a node inside the innermost enclosing cluster, if any."""
    if not stack:
        return
    node.parent = stack[-1].id
    if node.id not in stack[-1].children:
        stack[-1].children.append(node.id)


def _record_membership(diagram: "Diagram", stack: list, before_nodes: set,
                       before_clusters: set) -> None:
    """Adopt anything a single statement created while a subgraph is open.

    An edge line can declare both endpoints, and a nested `subgraph` line creates a
    cluster; both must land inside the enclosing cluster without touching the parse
    loop for every statement shape.
    """
    if not stack:
        return
    for node_id in set(diagram.nodes) - before_nodes:
        _adopt(diagram, stack, diagram.nodes[node_id])
    for cluster_id in set(diagram.clusters) - before_clusters:
        cluster = diagram.clusters[cluster_id]
        if cluster is stack[-1]:
            continue
        cluster.parent = stack[-1].id
        if cluster_id not in stack[-1].children:
            stack[-1].children.append(cluster_id)


def _parse_node(text: str):
    match = NODE_RE.match(text)
    if not match:
        return None
    node_id = match.group("id")
    opening = match.group("open")
    closing = SHAPE_CLOSE.get(opening)
    if closing is None:
        return None
    body = match.group("body")
    if closing not in body:
        raise RenderError(f"node {node_id!r} opened with {opening!r} lacks {closing!r}")
    end = body.rindex(closing)
    inner = body[:end]
    tail = body[end + len(closing):].strip()
    classes = CLASS_INLINE_RE.findall(tail)
    label = inner.strip()
    if label.startswith('"') and label.endswith('"') and len(label) >= 2:
        label = label[1:-1]
    return node_id, label, _shape_of(opening), classes


def _parse_edge(line: str):
    """-> (source, operator, target, label, source_decl, target_decl) or None."""
    for operator in EDGE_OPS:
        index = line.find(operator)
        if index < 0:
            continue
        left = line[:index].strip()
        right = line[index + len(operator):].strip()
        label = ""
        if right.startswith("|"):
            end = right.find("|", 1)
            if end > 0:
                label = right[1:end]
                right = right[end + 1:].strip()
        # Mermaid wraps edge labels in quotes: |"text"|. Strip them, or the quotes
        # are drawn on the diagram.
        label = label.strip()
        if len(label) >= 2 and label.startswith('"') and label.endswith('"'):
            label = label[1:-1]
        if not left or not right:
            return None

        source_id = left.split()[-1]
        src_decl = None
        left_match = NODE_RE.match(left)
        if left_match and left_match.group("open"):
            parsed = _parse_node(left)
            if parsed:
                source_id, src_decl = parsed[0], (parsed[1], parsed[2])

        target_id = right.split()[0].split(":::")[0]
        tgt_decl = None
        right_match = NODE_RE.match(right)
        if right_match and right_match.group("open"):
            parsed = _parse_node(right)
            if parsed:
                target_id, tgt_decl = parsed[0], (parsed[1], parsed[2])
        return source_id, operator, target_id, label, src_decl, tgt_decl
    return None


# ------------------------------------------------------------------ layout

def _rank(diagram: Diagram) -> None:
    """Assign each item to a layer by longest path from its sources.

    Items are the top-level things only: a node inside a cluster is positioned
    within that cluster instead of taking part in the outer ranking, so the cluster
    moves as one box.

    Edges leaving a STAR HUB (a node with no incoming edges and several outgoing
    ones — "Internet" above a set of hosts) are EXCLUDED from ranking, and the hub is
    then placed one row above everything. Ranking them normally let a host-to-host
    tunnel push one host an extra rank down, so the hub's edges to the other hosts
    had to pass through the intervening row: measured at two crossings in the
    topology. Excluding them puts every host on one row with the hub above it, so
    those edges fan out cleanly.
    """
    items = _top_level_ids(diagram)
    incoming_count = {item: 0 for item in items}
    outgoing: dict = {item: set() for item in items}
    for edge in diagram.edges:
        source = _outermost(diagram, edge.source)
        target = _outermost(diagram, edge.target)
        if source == target:
            continue
        outgoing.setdefault(source, set()).add(target)
        incoming_count[target] = incoming_count.get(target, 0) + 1

    star_hubs = {item for item in items
                 if incoming_count.get(item, 0) == 0 and len(outgoing.get(item, ())) > 1}
    # Remember the hub's direct children so _place can keep them on one row.
    diagram.fanout_children = set()
    for hub in star_hubs:
        diagram.fanout_children |= outgoing.get(hub, set())

    incoming: dict = {item: 0 for item in items}
    adjacency: dict = {item: [] for item in items}
    for edge in diagram.edges:
        source = _outermost(diagram, edge.source)
        target = _outermost(diagram, edge.target)
        # An edge entirely inside one cluster says nothing about the outer layout.
        if source == target:
            continue
        if source in star_hubs:
            continue
        # A BIDIRECTIONAL edge is a PEER link, not a hierarchy: neither end is the
        # parent, so it must not push one end a rank below the other. The tunnel
        # between two hosts is exactly this, and ranking it as hierarchy dropped the
        # receiving host a full row below its peers, which is what forced the star
        # hub's edge to it to cross the intervening row.
        if edge.operator in ("<-->", "<--"):
            continue
        if target in adjacency.get(source, []):
            continue
        adjacency.setdefault(source, []).append(target)
        incoming[target] = incoming.get(target, 0) + 1

    rankable = [item for item in items if item not in star_hubs]
    queue = [item for item in rankable if incoming.get(item, 0) == 0]
    if not queue:  # pure cycle: fall back to declaration order
        queue = list(rankable)
        for item in queue:
            incoming[item] = 0

    rank = {item: 0 for item in rankable}
    processed = 0
    while queue:
        item = queue.pop(0)
        processed += 1
        if processed > len(rankable) * 4:
            break  # guard against a pathological cycle
        for target in adjacency.get(item, []):
            rank[target] = max(rank.get(target, 0), rank[item] + 1)
            incoming[target] -= 1
            if incoming[target] <= 0:
                queue.append(target)

    if rankable:
        # Hub(s) go one row above the highest ranked item.
        hub_rank = min(rank.values()) - 1
    else:
        hub_rank = 0
    for item in items:
        _item(diagram, item).rank = hub_rank if item in star_hubs \
            else rank.get(item, 0)


def _item(diagram: Diagram, item_id: str):
    """A top-level item: a cluster if one has that id, else the node."""
    if item_id in diagram.clusters:
        return diagram.clusters[item_id]
    return diagram.nodes[item_id]


def _top_level_ids(diagram: Diagram) -> list:
    """Clusters and nodes that are not inside another cluster, in declaration order."""
    items = []
    for node_id in diagram.order:
        node = diagram.nodes[node_id]
        if node.parent is None:
            items.append(node_id)
    for cluster_id in diagram.cluster_order:
        if diagram.clusters[cluster_id].parent is None:
            items.append(cluster_id)
    return items


def _outermost(diagram: Diagram, node_id: str) -> str:
    """Walk up to the top-level item that contains this node.

    The walk consults NODES and CLUSTERS. The previous version followed
    `diagram.nodes[current].parent` and stopped as soon as the current id was not a
    node — so a subgraph nested inside another subgraph was never climbed past, and
    an edge from inside it was attributed to the inner cluster instead of the outer
    one. That mis-attributed edge is then excluded from ranking and from the
    crossing checks.
    """
    seen = set()
    current = node_id
    while True:
        if current in seen:
            break
        seen.add(current)
        item = diagram.nodes.get(current) or diagram.clusters.get(current)
        if item is None or not item.parent:
            break
        current = item.parent
    return current


def _order_within_ranks(diagram: Diagram) -> list:
    """Group top-level items by rank, ordering each rank to reduce edge crossings."""
    layers: dict = {}
    for item_id in _top_level_ids(diagram):
        layers.setdefault(_item(diagram, item_id).rank, []).append(item_id)

    neighbours: dict = {item_id: [] for item_id in _top_level_ids(diagram)}
    for edge in diagram.edges:
        source = _outermost(diagram, edge.source)
        target = _outermost(diagram, edge.target)
        if source == target:
            continue
        neighbours.setdefault(source, []).append(target)
        neighbours.setdefault(target, []).append(source)

    position = {}
    for rank in sorted(layers):
        for index, item_id in enumerate(layers[rank]):
            position[item_id] = index

    # A few barycentre sweeps are enough for diagrams of this size.
    for _ in range(4):
        for rank in sorted(layers):
            if rank == 0:
                continue
            def barycentre(item_id):
                previous = [position[n] for n in neighbours[item_id]
                            if _item(diagram, n).rank < rank]
                return sum(previous) / len(previous) if previous else position[item_id]
            layers[rank].sort(key=barycentre)
            for index, item_id in enumerate(layers[rank]):
                position[item_id] = index
    return [layers[rank] for rank in sorted(layers)]


def _size_cluster(diagram: Diagram, cluster: "Cluster") -> None:
    """Lay a cluster's children out inside it and set the box size.

    Children are packed into rows chosen to make the box closest to square, with a
    title strip reserved at the top. Nested clusters are sized first, depth-first,
    so a parent measures against final child sizes. Child coordinates are relative
    to the cluster centre until the cluster itself is placed.

    The title strip is measured from the label's own line count, not fixed: a host
    header carries name, address and role, which is three lines, and a fixed strip
    drew the third line on top of the children.
    """
    child_items = []
    for child_id in cluster.children:
        if child_id in diagram.nodes:
            child_items.append(diagram.nodes[child_id])
        elif child_id in diagram.clusters:
            nested = diagram.clusters[child_id]
            _size_cluster(diagram, nested)
            child_items.append(nested)

    title_height = _cluster_title_height(cluster)

    if not child_items:
        cluster.width = max(_text_width(cluster.label) + PAD_X * 2, 140.0)
        cluster.height = title_height + CLUSTER_PAD_Y * 2
        return

    gap = CLUSTER_CHILD_GAP
    # Choose the arrangement whose SHAPE IS CLOSEST TO SQUARE.
    #
    # Two earlier rules failed in opposite directions. Minimising the longer side
    # favoured a wide flat box (611px for 15 children). A fixed width cap then forced a
    # host with 30 children into one column 2394px tall — a strip, the same failure
    # rotated. Minimising the aspect RATIO asks the question directly: which
    # arrangement looks least like a strip?
    #
    # A very wide cluster is limited anyway, because the host row wraps.
    #
    # 4+ children never collapse into ONE column. The aspect search can prefer a
    # single tall column because a host card is much wider than it is tall — with
    # five short children the ratio of a 1x5 stack beats a 2x3 block. On screen that
    # reads as an uneven, lopsided card next to a neighbouring host's tidy grid, so
    # from four children upward the search starts at two columns.
    min_cols = 2 if len(child_items) >= 4 else 1
    best = None
    for columns in range(min_cols, len(child_items) + 1):
        rows = [child_items[i:i + columns]
                for i in range(0, len(child_items), columns)]
        row_width = max(sum(c.width for c in row) + gap * (len(row) - 1)
                        for row in rows)
        col_height = (sum(max(c.height for c in row) for row in rows)
                      + gap * (len(rows) - 1))
        ratio = max(row_width, col_height) / max(1.0, min(row_width, col_height))
        # Ties break toward the WIDER box: with equal ratios the wide one leaves the
        # children fewer rows, which keeps the cluster's own title readable.
        if best is None or ratio < best[0] - 0.02:
            best = (ratio, rows, row_width, col_height)
    if best is None:
        rows = [[c] for c in child_items]
        row_width = max(c.width for c in child_items)
        col_height = (sum(c.height for c in child_items) + gap * (len(rows) - 1))
        best = (9.9, rows, row_width, col_height)

    _, rows, row_width, col_height = best
    title_width = _text_width(cluster.label) + PAD_X * 2
    cluster.width = max(row_width, title_width) + CLUSTER_PAD_X * 2
    cluster.height = col_height + title_height + CLUSTER_PAD_Y * 2
    # Remember the strip actually used, so the renderer draws the rule and the text
    # at the same heights the layout reserved.
    cluster.title_height = title_height

    inner_top = -cluster.height / 2 + title_height + CLUSTER_PAD_Y
    y = inner_top
    for row in rows:
        row_height = max(c.height for c in row)
        row_actual = sum(c.width for c in row) + gap * (len(row) - 1)
        x = -row_actual / 2
        for child in row:
            child.x = x + child.width / 2
            child.y = y + row_height / 2
            x += child.width + gap
        y += row_height + gap


def _cluster_title_height(cluster: "Cluster") -> float:
    """Height of the title strip for this cluster's label.

    Sized from the label's line count: a fixed value truncated multi-line headers
    and drew the overflow across the child boxes.
    """
    return CLUSTER_TITLE_PAD_TOP + len(cluster.lines) * LINE_H + CLUSTER_TITLE_PAD_BOTTOM


def _reposition_children(diagram: Diagram, cluster: "Cluster") -> None:
    """Translate a cluster's children by the cluster's final absolute position."""
    for child_id in cluster.children:
        child = diagram.nodes.get(child_id) or diagram.clusters.get(child_id)
        if child is None:
            continue
        child.x += cluster.x
        child.y += cluster.y
        if isinstance(child, Cluster):
            _reposition_children(diagram, child)


def _place(diagram: Diagram, layers: list) -> tuple:
    """Give every node coordinates. Returns (width, height).

    Rows, not layers, are the placement unit. A layer with many nodes is WRAPPED
    into several rows bounded by MAX_ROW_SPAN, so the canvas keeps an aspect ratio
    close to the reading column and labels stay legible. Centring each layer
    independently is also avoided: it makes a wide layer overlap a narrow one.
    """
    vertical = diagram.direction in ("TB", "TD", "BT")
    if diagram.direction in ("BT", "RL"):
        layers = list(reversed(layers))

    # Size every cluster (depth-first) before the outer layout measures them.
    for cluster_id in diagram.cluster_order:
        if diagram.clusters[cluster_id].parent is None:
            _size_cluster(diagram, diagram.clusters[cluster_id])

    def node_of(item_id):
        return _item(diagram, item_id)

    # --- wrap each layer into rows ------------------------------------------
    total_area = sum(node_of(i).width * node_of(i).height
                     for layer in layers for i in layer)
    if len(layers) <= 2 and total_area > 0:
        target = max(MIN_ROW_SPAN, (total_area ** 0.5) * 2.2)
        effective_span = min(MAX_ROW_SPAN, target)
    else:
        effective_span = MAX_ROW_SPAN

    rows: list = []
    for layer in layers:
        gap = NODE_GAP
        # A FAN-OUT ROW now WRAPS. Keeping five hosts on one line produced a 2436px
        # canvas whose text had to be scaled down to fit a normal window, and the user
        # asked for a cleaner layout even if it means two rows. The crossings that the
        # one-row rule was avoiding are handled by the orthogonal routing and the
        # fan-spread angles, so wrapping no longer costs legibility.
        is_fanout = (len(layer) > 1
                     and all(item in getattr(diagram, "fanout_children", set())
                             for item in layer))
        if is_fanout:
            # Balanced block: pick the column count whose longest side is smallest.
            best = None
            for columns in range(1, len(layer) + 1):
                chunk_rows = [layer[i:i + columns]
                              for i in range(0, len(layer), columns)]
                wide = max(sum(node_of(i).width if vertical else node_of(i).height
                               for i in row) + NODE_GAP * (len(row) - 1)
                           for row in chunk_rows)
                tall = sum(max(node_of(i).height if vertical else node_of(i).width
                               for i in row) for row in chunk_rows) \
                    + RANK_GAP * (len(chunk_rows) - 1)
                score = max(wide, tall)
                if best is None or score < best[0]:
                    best = (score, chunk_rows)
            rows.extend(best[1])
            continue

        span = effective_span
        current: list = []
        used = 0.0
        for item_id in layer:
            size = node_of(item_id).width if vertical else node_of(item_id).height
            # Keep at least one node per row even if it alone exceeds the cap.
            if current and used + gap + size > span:
                rows.append(current)
                current = [item_id]
                used = size
            else:
                used += (gap if current else 0) + size
                current.append(item_id)
        if current:
            rows.append(current)
    rows = [row for row in rows if row]

    # --- along-flow offsets --------------------------------------------------
    if vertical:
        along = 0.0
        for row in rows:
            row_height = max(node_of(i).height for i in row)
            for item_id in row:
                # TOP-ALIGNED within the row, not centred on it.
                #
                # Centring put a short card in the middle of the row's tallest card,
                # so the tops of adjacent host boxes did not line up and the row read
                # as ragged. Each card now starts at the row's top edge.
                node_of(item_id).y = along + node_of(item_id).height / 2
            along += row_height + RANK_GAP
    else:
        along = 0.0
        for row in rows:
            row_width = max(node_of(i).width for i in row)
            for item_id in row:
                node_of(item_id).x = along + row_width / 2
            along += row_width + RANK_GAP

    # --- across-flow packing, centred on one axis ----------------------------
    for row in rows:
        total = sum(node_of(i).width if vertical else node_of(i).height
                    for i in row) + NODE_GAP * max(0, len(row) - 1)
        cursor = -total / 2
        for item_id in row:
            item = node_of(item_id)
            size = item.width if vertical else item.height
            if vertical:
                item.x = cursor + size / 2
            else:
                item.y = cursor + size / 2
            cursor += size + NODE_GAP

    # --- push apart anything still overlapping within its row -----------------
    for _ in range(12):
        moved = False
        for row in rows:
            ordered = sorted(row, key=lambda n: (node_of(n).x if vertical
                                                 else node_of(n).y))
            for index in range(len(ordered) - 1):
                first = node_of(ordered[index])
                second = node_of(ordered[index + 1])
                if vertical:
                    need = (first.width + second.width) / 2 + NODE_GAP
                    gap = second.x - first.x
                    if gap < need - 0.01:
                        shift = (need - gap) / 2
                        first.x -= shift
                        second.x += shift
                        moved = True
                else:
                    need = (first.height + second.height) / 2 + NODE_GAP
                    gap = second.y - first.y
                    if gap < need - 0.01:
                        shift = (need - gap) / 2
                        first.y -= shift
                        second.y += shift
                        moved = True
        if not moved:
            break

    # --- normalise into positive coordinates ---------------------------------
    all_items = [node_of(i) for layer in layers for i in layer]
    if vertical:
        min_across = min(i.x - i.width / 2 for i in all_items)
        for item in all_items:
            item.x += MARGIN - min_across
        width = max(i.x + i.width / 2 for i in all_items) + MARGIN
        height = max(i.y + i.height / 2 for i in all_items) + MARGIN
    else:
        min_across = min(i.y - i.height / 2 for i in all_items)
        for item in all_items:
            item.y += MARGIN - min_across
        height = max(i.y + i.height / 2 for i in all_items) + MARGIN
        width = max(i.x + i.width / 2 for i in all_items) + MARGIN

    # Children were positioned relative to their cluster centre; translate them by
    # the cluster's final position so they land inside the box on screen.
    for cluster_id in diagram.cluster_order:
        cluster = diagram.clusters[cluster_id]
        if cluster.parent is None:
            _reposition_children(diagram, cluster)

    # An arc routed AROUND the row dips below every box, so the canvas must grow or
    # the curve is sliced off. _edge_overflow records how far each such arc reaches
    # past the normal bottom.
    _plan_arc_routing(diagram, vertical)
    _plan_fan_spread(diagram, vertical)

    # Staggering the left lanes can push the outermost one past the canvas edge, so
    # the whole drawing is translated right by exactly that much. Boxes and lanes move
    # TOGETHER, which preserves every clearance the planner computed — clamping a lane
    # on its own would instead slide it onto its neighbour.
    lane_shift = getattr(diagram, "lane_shift_x", 0.0)
    if lane_shift:
        _shift_diagram(diagram, lane_shift)
        width += lane_shift

    # A lane routed down the RIGHT edge reaches past the rightmost box, so the canvas
    # must grow or the route is clipped at the viewBox. A LEFT lane needs no growth
    # (it sits at a positive x by construction); a RIGHT lane does.
    for edge in diagram.edges:
        lane = getattr(edge, "lane", 0.0)
        if lane and vertical:
            width = max(width, lane + MARGIN)
    overflow = _edge_overflow(diagram)
    if overflow:
        if vertical:
            height += overflow
        else:
            width += overflow
    # --- nudge edge labels off any node box they would cover -------------------
    # An edge label is drawn at its edge's midpoint, and for a short edge that point
    # can land inside a node, so the label is painted over the node text. Slide the
    # label along its own edge until it clears every box (an earlier version ignored
    # this and produced up to 100x5 px of overlap).
    _clear_edge_labels(diagram, vertical)

    return width, height

def _edge_ends(source, target, vertical: bool, spread: float = 0.0) -> tuple:
    """The two points an edge is drawn between: (sx, sy, tx, ty).

    A SINGLE definition, used by both the renderer and the label placer. They
    previously computed this independently and disagreed: the renderer switched to a
    side-to-side route when two boxes sit at the same height, while the placer still
    assumed a bottom-to-top route, so labels were positioned along a line that was
    never drawn.

    Each endpoint attaches to the SIDE OF THE BOX FACING THE OTHER END. Always
    attaching at the top centre made edges leave from a corner and cut diagonally
    across neighbouring cluster boxes — measured at seven crossings in the topology
    alone. Anchoring on the facing side keeps an edge in the corridor between the
    two boxes.
    """
    def anchor(item, toward_x, toward_y, spread: float = 0.0):
        """Point on `item`'s boundary in the direction of (toward_x, toward_y).

        A CIRCLE is clipped against its circumference, not its bounding rectangle: the
        hub is drawn round, so a rectangle anchor put the arrowhead at a corner that is
        outside the visible shape — the line appeared to start in empty space beside
        the circle. `spread` slides the anchor along the rim, which separates a hub's
        outgoing edges instead of letting them all leave the same point.
        """
        dx = toward_x - item.x
        dy = toward_y - item.y
        if dx == 0 and dy == 0:
            return item.x, item.y

        if getattr(item, "shape", None) == "circle":
            radius = item.width / 2
            length = (dx * dx + dy * dy) ** 0.5
            ux, uy = dx / length, dy / length
            # Rotate the direction by `spread` radians, so several edges aimed the
            # same way leave at distinct points on the rim.
            if spread:
                cos_a, sin_a = math.cos(spread), math.sin(spread)
                ux, uy = ux * cos_a - uy * sin_a, ux * sin_a + uy * cos_a
            return item.x + ux * radius, item.y + uy * radius

        half_w, half_h = item.width / 2, item.height / 2
        # Scale the direction until it meets the rectangle boundary.
        scale_x = half_w / abs(dx) if dx else float("inf")
        scale_y = half_h / abs(dy) if dy else float("inf")
        scale = min(scale_x, scale_y)
        return item.x + dx * scale, item.y + dy * scale

    # Aim at the other box's centre, then clip to each boundary. A hub applies the
    # edge's pre-computed fan offset so its outgoing lines spread across the rim.
    sx, sy = anchor(source, target.x, target.y, spread=spread)
    tx, ty = anchor(target, source.x, source.y, spread=-spread * 0.4)

    # A TITLE STRIP sits inside the top of a cluster, so an anchor landing on the top
    # edge would put the arrowhead on the host name. Nudge it just outside the strip.
    if isinstance(target, Cluster) and abs(tx - target.x) < target.width / 2 - 2:
        top = target.y - target.height / 2
        if abs(ty - top) < 1.0:
            ty = top
    if isinstance(source, Cluster) and abs(sx - source.x) < source.width / 2 - 2:
        bottom = source.y + source.height / 2
        if abs(sy - bottom) < 1.0:
            sy = bottom
    return sx, sy, tx, ty


def _clear_edge_labels(diagram: Diagram, vertical: bool) -> None:
    """Move edge labels off node boxes and off each other.

    Labels sit at the edge midpoint by default. For two nodes at similar positions
    that point is inside a box, and the label is painted across the node text; two
    edges whose midpoints nearly coincide also stack their labels. Each label is
    therefore placed in turn and then treated as an obstacle for the ones after it,
    sliding along its own edge until it clears everything.
    """
    # OBSTACLES INCLUDE CHILD NODES, not just top-level boxes.
    #
    # An earlier version listed only boxes with `parent is None`, on the reasoning that
    # a child sits INSIDE its cluster so the cluster box already covers it. That is
    # true for the area, but not for the LABEL: a host card has wide empty margins
    # around its children, and a long edge label can sit in that margin while still
    # overlapping a child badge that occupies part of it. Only the cluster rectangle
    # was consulted, so the badge was invisible to the search and the label was left
    # on top of it.
    #
    # This became visible when MAX_EDGE grew from 40 to 56: the label
    # "Docker: phoboswg_wg · http-api" is 226px wide and reached the criticality badge
    # inside n_cdn. Listing children as obstacles lets the existing search slide the
    # label clear.
    boxes = []
    for node in diagram.nodes.values():
        boxes.append((node.x - node.width / 2, node.x + node.width / 2,
                      node.y - node.height / 2, node.y + node.height / 2))
    for cluster in diagram.clusters.values():
        boxes.append((cluster.x - cluster.width / 2, cluster.x + cluster.width / 2,
                      cluster.y - cluster.height / 2, cluster.y + cluster.height / 2))
    if not boxes:
        return

    placed: list = []          # label boxes already positioned

    for edge in diagram.edges:
        if not edge.label:
            continue
        # A ROUTED edge (an arc below the row, or a corridor above it) does not run
        # along its chord, so sliding the label along the chord optimises a line that
        # is not drawn. Its label is placed from the route instead — but the ROUTE
        # still has to be checked against the boxes, or the label simply lands
        # wherever the detour happens to pass and can sit on a node. Here the label
        # slides ALONG THE DETOUR'S CROSSING LEG, which is the only part with room.
        dip = getattr(edge, "dip", 0.0)
        corridor = getattr(edge, "corridor", 0.0)
        lane = getattr(edge, "lane", 0.0)
        if dip or corridor or lane:
            edge.label_t = 0.5
            edge.label_offset = 0.0
            source = diagram.nodes.get(edge.source) or diagram.clusters.get(edge.source)
            target = diagram.nodes.get(edge.target) or diagram.clusters.get(edge.target)
            if source is None or target is None:
                continue
            sx, sy, tx, ty = _edge_ends(source, target, vertical)
            # A LANE edge runs down a vertical lane and then sideways INTO the target,
            # so its label sits on that horizontal leg at the target's y — not on the
            # band the other two use. Leaving it out placed the label at y=0, nowhere
            # near the line, and it was never checked against the boxes at all.
            if lane:
                # The label rides the horizontal leg at `entry_y`, which is now above
                # the target's top border. Using `ty` here put the label on the border
                # and under the cluster's title strip.
                band = getattr(edge, "entry_y", 0.0) or (ty - LANE_ENTRY_OFFSET)
            else:
                band = dip if dip else corridor
            half_w = edge.width / 2
            # Same reason as the straight-edge branch below: the reserved strip must
            # match the label's real height, or a two-line label is under-measured
            # against the boxes it has to clear.
            label_h = edge.height or 18
            best_t, best_cost = 0.5, None
            for step in range(0, 41):
                for candidate in ((0.5,) if step == 0
                                  else (0.5 - step * 0.02, 0.5 + step * 0.02)):
                    if not 0.05 <= candidate <= 0.95:
                        continue
                    lx = sx + (tx - sx) * candidate
                    box = (lx - half_w, lx + half_w,
                           band - label_h - 3, band - 3)
                    cost = 0.0
                    for ox0, ox1, oy0, oy1 in boxes + placed:
                        ox = min(box[1], ox1) - max(box[0], ox0)
                        oy = min(box[3], oy1) - max(box[2], oy0)
                        if ox > 0 and oy > 0:
                            cost += ox * oy
                    if best_cost is None or cost < best_cost:
                        best_t, best_cost = candidate, cost
                    if cost == 0:
                        break
                if best_cost == 0:
                    break
            edge.label_t = best_t
            lx = sx + (tx - sx) * best_t
            placed.append((lx - half_w, lx + half_w,
                           band - label_h - 3, band - 3))
            continue
        source = diagram.nodes.get(edge.source) or diagram.clusters.get(edge.source)
        target = diagram.nodes.get(edge.target) or diagram.clusters.get(edge.target)
        if source is None or target is None:
            continue

        sx, sy, tx, ty = _edge_ends(source, target, vertical)

        half_w = edge.width / 2
        # The label's REAL half-height. A single-line label is 18px tall, but a label
        # split on `<br/>` is 32px, and reserving 9 either way made the search
        # under-estimate the taller one — it could settle on a position that overlaps
        # a box, because the obstacle it tested against was half the true size.
        half_h = (edge.height or 18) / 2
        # When the two endpoints share the flow axis (a "vertical" layout edge whose
        # nodes sit at the same y), sliding along the edge cannot move the label at
        # all: sy == ty, so every t yields the same point.
        degenerate = abs(ty - sy) < 1.0 if vertical else abs(tx - sx) < 1.0

        # Perpendicular to the EDGE, computed from the edge's own vector.
        #
        # The offset used to be applied along the layout axis (y for TB, x for LR),
        # which in the ordinary case is the same direction the label already slides
        # along — so it added no new dimension and could never clear a label wider
        # than the free space on its line. Only when the edge happened to be
        # degenerate did that coincide with the true perpendicular.
        edge_dx, edge_dy = tx - sx, ty - sy
        edge_len = (edge_dx ** 2 + edge_dy ** 2) ** 0.5
        if edge_len < 1e-6:
            perp_x, perp_y = 0.0, 1.0
        else:
            perp_x, perp_y = -edge_dy / edge_len, edge_dx / edge_len

        def box_at(t: float, offset: float = 0.0):
            lx = sx + edge_dx * t + perp_x * offset
            ly = sy + edge_dy * t + perp_y * offset
            return (lx - half_w, lx + half_w, ly - half_h, ly + half_h)

        def cost_at(t: float, offset: float = 0.0) -> float:
            bx0, bx1, by0, by1 = box_at(t, offset)
            total = 0.0
            for ox0, ox1, oy0, oy1 in boxes + placed:
                ox = min(bx1, ox1) - max(bx0, ox0)
                oy = min(by1, oy1) - max(by0, oy0)
                if ox > 0 and oy > 0:
                    total += ox * oy
            return total

        # A TWO-DIMENSIONAL search: along the edge AND perpendicular to it.
        # Sliding only along the edge is not enough — a wide label (a long port list
        # is 200 px across) can be wider than the clear space on that line, so no
        # position on it fits. Searching perpendicular as well finds a clear lane
        # above or below. Perpendicular offsets are tried first because a label
        # displaced sideways stays visually attached to its edge.
        best_t, best_off = 0.5, 0.0
        best_cost = cost_at(0.5, 0.0)
        if best_cost > 0:
            OFFSETS = [0.0]
            for step in range(1, 9):
                OFFSETS.extend((sign * step * 13.0 for sign in (-1, 1)))
            done = False
            for offset in OFFSETS:
                if done:
                    break
                for step in range(0, 41):
                    if done:
                        break
                    # step 0 tries the exact midpoint; later steps fan out.
                    for t in ((0.5,) if step == 0
                              else (0.5 - step * 0.025, 0.5 + step * 0.025)):
                        if not 0.02 <= t <= 0.98:
                            continue
                        cost = cost_at(t, offset)
                        if cost < best_cost:
                            best_t, best_off, best_cost = t, offset, cost
                            if cost == 0:
                                done = True
                                break
        # The degenerate case has only one point along the edge, so the offset sweep
        # above is the whole search; nothing more is needed.
        _ = degenerate
        edge.label_t = best_t
        edge.label_offset = best_off
        placed.append(box_at(best_t, best_off))


def _plan_fan_spread(diagram: Diagram, vertical: bool) -> None:
    """Keep a hub's outgoing edges at least MIN_FAN_GAP apart in ANGLE.

    Every edge aims at its target's centre. When a hub sits above a row of boxes the
    targets are far apart, so the base angles are already well separated and nothing
    needs doing. The problem case is targets that happen to line up: those edges leave
    the rim almost on top of each other and read as one thick line.

    An earlier version added a fixed offset per edge, ordered by target x. That made
    things WORSE, because the base angles are themselves ordered by target x — so the
    offset compressed the two closest edges (13 degrees apart became 4) instead of
    separating them. This enforces a minimum gap and leaves everything else alone.
    """
    for edge in diagram.edges:
        edge.source_spread = 0.0

    hubs: dict = {}
    for edge in diagram.edges:
        source = diagram.nodes.get(edge.source) or diagram.clusters.get(edge.source)
        if getattr(source, "shape", None) == "circle":
            hubs.setdefault(edge.source, []).append(edge)

    for hub_id, edges in hubs.items():
        if len(edges) < 2:
            continue
        hub = diagram.nodes[hub_id]

        def target_angle(edge):
            target = (diagram.nodes.get(edge.target)
                      or diagram.clusters.get(edge.target))
            return math.atan2(target.y - hub.y, target.x - hub.x)

        # Sort on the ANGLE ALONE. `sorted` on (angle, edge) tuples falls through to
        # comparing the Edge objects when two angles are equal, which raises
        # TypeError: '<' not supported between instances of 'Edge' and 'Edge'.
        # Ties are broken by the edge's position in the list instead.
        angles = sorted(((target_angle(e), index, e) for index, e in enumerate(edges)),
                        key=lambda item: (item[0], item[1]))
        angles = [(angle, edge) for angle, _, edge in angles]

        # Walk the sorted angles and push apart any pair closer than the gap. One
        # pass is enough at these sizes; a second would only matter for a hub with
        # a dozen edges crammed into a narrow arc.
        minimum = math.radians(MIN_FAN_GAP_DEG)
        for index in range(len(angles) - 1):
            current, edge_a = angles[index]
            following, edge_b = angles[index + 1]
            if following - current < minimum:
                shift = (minimum - (following - current)) / 2
                edge_a.source_spread -= shift
                edge_b.source_spread += shift


def _plan_arc_routing(diagram: Diagram, vertical: bool) -> None:
    """Decide which edges route AROUND the row, and how far they dip.

    Done BEFORE the canvas is sized, because an arc that dips below every box needs
    the canvas to grow or it is clipped. Computing this during rendering — which runs
    after sizing — is what left the arc outside the viewBox.
    """
    # Edges assigned to an outer lane, kept per side so they can be STAGGERED. Two
    # edges routed down the same side shared one x and drew their vertical strokes on
    # top of each other; one line appeared where there should have been two.
    lane_sides: dict = {"left": [], "right": []}

    for edge in diagram.edges:
        edge.dip = 0.0
        edge.corridor = 0.0
        edge.lane = 0.0
        edge.lane_side = ""
        edge.entry_y = 0.0
        edge.source_spread = 0.0
        if not vertical:
            continue
        source = diagram.nodes.get(edge.source) or diagram.clusters.get(edge.source)
        target = diagram.nodes.get(edge.target) or diagram.clusters.get(edge.target)
        if source is None or target is None:
            continue
        sx, sy, tx, ty = _edge_ends(source, target, vertical)
        dx, dy = abs(tx - sx), abs(ty - sy)
        if dy < 30 and dx > 400:
            row_height = 0.0
            for item in list(diagram.nodes.values()) + list(diagram.clusters.values()):
                if item.parent is None and abs(item.y - source.y) < max(item.height, 40):
                    row_height = max(row_height, item.height)
            edge.dip = max(sy, ty) + (row_height / 2 if row_height else 160) + 40
        elif source.y < target.y:
            # A hub edge reaching DOWN past an intervening row of boxes has to cross
            # them: `Internet` sits above the top row, and its edges to hosts in the
            # second row passed straight through the first row. Route it along a
            # vertical lane at the far side and then in horizontally, so it travels
            # where nothing is drawn.
            intervening = []
            for item in list(diagram.nodes.values()) + list(diagram.clusters.values()):
                if item.parent is not None or item is source or item is target:
                    continue
                top = item.y - item.height / 2
                if sy < top and item.y + item.height / 2 < ty:
                    intervening.append(item)
            if intervening:
                # The lane runs OUTSIDE the intervening boxes, on whichever side is
                # nearer the target: left of everything for a target in the left half,
                # right of everything for one in the right half.
                #
                # Always going left was the earlier rule, and it made the route far
                # longer than necessary for a target on the right — the edge travelled
                # back across the whole diagram to reach a lane on the far side, which
                # is the crossing this routing exists to avoid.
                #
                # `MARGIN / 2` keeps a left lane just inside the canvas: placing it a
                # flat 40px left of the leftmost box gave a NEGATIVE coordinate in a
                # small diagram (measured at x=-16, outside a canvas starting at 0), so
                # the route was drawn off-screen.
                all_top = [i for i in list(diagram.nodes.values())
                           + list(diagram.clusters.values())
                           if i.parent is None and i is not source]
                if all_top:
                    mid_x = (min(i.x - i.width / 2 for i in all_top)
                             + max(i.x + i.width / 2 for i in all_top)) / 2
                else:
                    mid_x = 0.0
                if target.x <= mid_x:
                    leftmost = min(i.x - i.width / 2 for i in intervening)
                    edge.lane = max(MARGIN / 2, leftmost - 32.0)
                    edge.lane_side = "left"
                else:
                    rightmost = max(i.x + i.width / 2 for i in intervening)
                    edge.lane = rightmost + 32.0
                    edge.lane_side = "right"
                if edge.lane_side:
                    lane_sides[edge.lane_side].append(edge)
        # CORRIDOR ROUTING IS NOT USED. Routing a long diagonal along a horizontal
        # band above the lower row was meant to stop it crossing boxes that sit
        # between the rows, and it does — but the detour's corners then cut across
        # DIFFERENT boxes, and the label landed on whatever sat beside the band.
        # Measured: corridors left two text collisions in the `host-*` cluster
        # nodes; with them disabled every check passed. The straight
        # diagonal is the better route at these sizes, so `corridor` stays 0 and the
        # renderer's corridor branch is dead but harmless.

    # --- stagger the edges sharing each side ---------------------------------
    # Sorted by target position so the ordering is stable and readable: the edge to
    # the topmost target takes the innermost lane, and each further target steps
    # outwards. Left lanes step LEFT (away from the boxes); right lanes step RIGHT.
    #
    # The left lanes are placed WITHOUT clamping here, because clamping each one
    # independently to LANE_MIN_X made them collide: three edges pushed past the canvas
    # edge all landed on exactly x=8 and their vertical strokes were drawn on top of
    # each other — the very defect the stagger exists to fix. Whatever space they need
    # is reserved afterwards by shifting the whole diagram right.
    # The horizontal entry legs are what must not collide, and two edges entering the
    # SAME row run at the same y regardless of which side they came down. So this
    # counter is shared across both sides: a shared counter per side let a left-lane
    # and a right-lane edge entering one row both take the first step.
    row_seen: dict = {}

    for side, edges in lane_sides.items():
        if not edges:
            continue
        by_target = sorted(
            edges,
            key=lambda e: (
                (diagram.nodes.get(e.target) or diagram.clusters.get(e.target)).y,
                (diagram.nodes.get(e.target) or diagram.clusters.get(e.target)).x,
            ))
        for index, edge in enumerate(by_target):
            if side == "left":
                edge.lane = edge.lane - index * LANE_STAGGER
            else:
                edge.lane = edge.lane + index * LANE_STAGGER

        # entry_y: where the route turns from the vertical lane into the target. It
        # sits ABOVE the target's top border so the horizontal segment does not run
        # along that border. Edges entering the same row are raised by a further step
        # each, so their horizontal segments stay visibly distinct.
        for edge in by_target:
            target = diagram.nodes.get(edge.target) or diagram.clusters.get(edge.target)
            source = diagram.nodes.get(edge.source) or diagram.clusters.get(edge.source)
            _, sy, _, ty = _edge_ends(source, target, vertical)
            row_key = round(ty, 0)
            index_in_row = row_seen.get(row_key, 0)
            row_seen[row_key] = index_in_row + 1
            entry = ty - LANE_ENTRY_OFFSET - index_in_row * LANE_ENTRY_STAGGER
            # Never place the turn ABOVE the hub: the vertical leg must travel
            # downwards, so the turn has to stay below where the edge starts.
            if entry <= sy:
                entry = ty - LANE_ENTRY_OFFSET
            edge.entry_y = entry

    # --- reserve room for the leftmost staggered lane -------------------------
    # A lane must not be drawn off-canvas, but it must also not be clamped ONTO its
    # neighbour. The whole diagram is translated right by however much the leftmost
    # lane needs, which keeps every clearance intact because the boxes move with it.
    left_lanes = [e.lane for e in diagram.edges if getattr(e, "lane_side", "") == "left"]
    shift = 0.0
    if left_lanes:
        leftmost_lane = min(left_lanes)
        if leftmost_lane < LANE_MIN_X:
            shift = LANE_MIN_X - leftmost_lane
    diagram.lane_shift_x = shift


def _orthogonal_path(sx: float, sy: float, tx: float, ty: float,
                     vertical: bool, radius: float = 12.0) -> str:
    """An orthogonal route with rounded corners: right angles, softened.

    A straight diagonal between two boxes reads as a web and crosses whatever sits
    between them. An orthogonal route leaves the source along the flow axis, turns
    once in the open corridor between the rows, and enters the target from the facing
    side — the style of a wiring diagram, and the easiest thing for a reader to
    follow from one box to another.

    Rounded corners are used rather than hard right angles because a sharp turn on a
    thin dashed line reads as a break in the line.

    A route with no bend (the endpoints already share an axis) is drawn as a plain
    straight segment: emitting a zero-length corner would put a stray arc in the path.
    """
    if vertical:
        bend_y = (sy + ty) / 2
        if abs(tx - sx) < 0.5:
            return f"M {sx:.1f} {sy:.1f} L {tx:.1f} {ty:.1f}"
        direction = 1 if ty > sy else -1
        r = min(radius, abs(tx - sx) / 2, abs(bend_y - sy), abs(ty - bend_y))
        if r < 1.0:
            return (f"M {sx:.1f} {sy:.1f} L {sx:.1f} {bend_y:.1f} "
                    f"L {tx:.1f} {bend_y:.1f} L {tx:.1f} {ty:.1f}")
        return (f"M {sx:.1f} {sy:.1f} "
                f"L {sx:.1f} {bend_y - direction * r:.1f} "
                f"Q {sx:.1f} {bend_y:.1f} {sx + (1 if tx > sx else -1) * r:.1f} {bend_y:.1f} "
                f"L {tx - (1 if tx > sx else -1) * r:.1f} {bend_y:.1f} "
                f"Q {tx:.1f} {bend_y:.1f} {tx:.1f} {bend_y + direction * r:.1f} "
                f"L {tx:.1f} {ty:.1f}")
    bend_x = (sx + tx) / 2
    # In LR the vertical leg is what crosses things. Two rules, because the right
    # answer depends on how far the span actually is:
    #
    #   * a LONG span (the source and target are ranks apart, or many boxes sit
    #     between them) crosses whatever lies at the midpoint, so the bend is moved
    #     next to the source, where the column is empty;
    #   * a SHORT span between adjacent ranks has its midpoint in the gap between the
    #     columns, which is exactly where the bend belongs.
    #
    # Using the "long" rule for a short span put the vertical leg back inside the
    # source column and multiplied crossings in `public-exposure` from 12 to 264.
    if abs(sx - tx) > LR_LONG_SPAN:
        bend_x = sx + (60.0 if tx > sx else -60.0)
    if abs(ty - sy) < 0.5:
        return f"M {sx:.1f} {sy:.1f} L {tx:.1f} {ty:.1f}"
    direction = 1 if tx > sx else -1
    r = min(radius, abs(ty - sy) / 2, abs(bend_x - sx), abs(tx - bend_x))
    if r < 1.0:
        return (f"M {sx:.1f} {sy:.1f} L {bend_x:.1f} {sy:.1f} "
                f"L {bend_x:.1f} {ty:.1f} L {tx:.1f} {ty:.1f}")
    return (f"M {sx:.1f} {sy:.1f} "
            f"L {bend_x - direction * r:.1f} {sy:.1f} "
            f"Q {bend_x:.1f} {sy:.1f} {bend_x:.1f} {sy + (1 if ty > sy else -1) * r:.1f} "
            f"L {bend_x:.1f} {ty - (1 if ty > sy else -1) * r:.1f} "
            f"Q {bend_x:.1f} {ty:.1f} {bend_x + direction * r:.1f} {ty:.1f} "
            f"L {tx:.1f} {ty:.1f}")


def _shift_diagram(diagram: Diagram, dx: float) -> None:
    """Translate every placed item and routed lane horizontally by `dx`.

    Used to make room for staggered left lanes: the boxes keep their relative
    positions, so a clearance measured before the shift is still correct after it.
    """
    if not dx:
        return
    for item in list(diagram.nodes.values()) + list(diagram.clusters.values()):
        item.x += dx
    for edge in diagram.edges:
        if getattr(edge, "lane", 0.0):
            edge.lane += dx


def _edge_overflow(diagram: Diagram) -> float:
    """How far an arc routed around the row extends past the boxes below it.

    A peer-tunnel arc dips under the whole row; without this the canvas ended at the
    boxes and the arc was clipped. Returns 0 when no edge routes around.
    """
    bottom = 0.0
    for item in diagram.nodes.values():
        if item.parent is None:
            bottom = max(bottom, item.y + item.height / 2)
    for cluster in diagram.clusters.values():
        if cluster.parent is None:
            bottom = max(bottom, cluster.y + cluster.height / 2)
    deepest = 0.0
    for edge in diagram.edges:
        deepest = max(deepest, getattr(edge, "dip", 0.0))
    if deepest <= bottom:
        return 0.0
    # Leave room for the curve's thickness and a small margin.
    return deepest - bottom + 20.0


def _escape(text: str) -> str:
    return html.escape(text, quote=True)


def _node_svg(node: Node, style: dict) -> str:
    fill = style.get("fill", DEFAULT_STYLE["fill"])
    stroke = style.get("stroke", DEFAULT_STYLE["stroke"])
    colour = style.get("color", DEFAULT_STYLE["color"])
    # `stroke-width` from the classDef is honoured. It was parsed into the style map
    # and then ignored, so `internet` and `critical` — both declared at 3px to make the
    # important boxes stand out — rendered at the same 1.5px as everything else, and
    # the visual hierarchy the classes exist to express was lost. The CSS value carries
    # a "px" suffix that SVG does not accept as a number, so it is stripped.
    stroke_width = str(style.get("stroke-width", "1.5")).strip()
    if stroke_width.lower().endswith("px"):
        stroke_width = stroke_width[:-2].strip()
    if not stroke_width:
        stroke_width = "1.5"
    x, y = node.x, node.y
    w, h = node.width, node.height
    left, top = x - w / 2, y - h / 2
    parts = []

    if node.shape == "circle":
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{w / 2:.1f}" '
                     f'fill="{_escape(fill)}" stroke="{_escape(stroke)}" '
                     f'stroke-width="{_escape(stroke_width)}"/>')
    elif node.shape == "stadium":
        parts.append(f'<rect x="{left:.1f}" y="{top:.1f}" width="{w:.1f}" height="{h:.1f}" '
                     f'rx="{h / 2:.1f}" ry="{h / 2:.1f}" fill="{_escape(fill)}" '
                     f'stroke="{_escape(stroke)}" '
                     f'stroke-width="{_escape(stroke_width)}"/>')
    elif node.shape == "rounded":
        parts.append(f'<rect x="{left:.1f}" y="{top:.1f}" width="{w:.1f}" height="{h:.1f}" '
                     f'rx="8" ry="8" fill="{_escape(fill)}" stroke="{_escape(stroke)}" '
                     f'stroke-width="{_escape(stroke_width)}"/>')
    else:
        parts.append(f'<rect x="{left:.1f}" y="{top:.1f}" width="{w:.1f}" height="{h:.1f}" '
                     f'rx="4" ry="4" fill="{_escape(fill)}" stroke="{_escape(stroke)}" '
                     f'stroke-width="{_escape(stroke_width)}"/>')

    # Text, vertically centred.
    start_y = y - (len(node.lines) - 1) * LINE_H / 2 + FONT_SIZE * 0.35
    for index, line in enumerate(node.lines):
        parts.append(
            f'<text x="{x:.1f}" y="{start_y + index * LINE_H:.1f}" text-anchor="middle" '
            f'font-size="{FONT_SIZE}" fill="{_escape(colour)}" '
            f'font-family="Segoe UI, system-ui, sans-serif">{_escape(line)}</text>')
    return "".join(parts)


def _segment_hits_rect(p, q, rect) -> bool:
    """Does the segment p-q intersect the axis-aligned rect (x0, y0, x1, y1)?

    Liang-Barsky clipping. Used to test a candidate route against the boxes it must
    not cross, rather than guessing from the geometry.
    """
    x0, y0, x1, y1 = rect
    dx, dy = q[0] - p[0], q[1] - p[1]
    t0, t1 = 0.0, 1.0
    for pp, qq in ((-dx, p[0] - x0), (dx, x1 - p[0]),
                   (-dy, p[1] - y0), (dy, y1 - p[1])):
        if pp == 0:
            if qq < 0:
                return False
        else:
            r = qq / pp
            if pp < 0:
                if r > t1:
                    return False
                if r > t0:
                    t0 = r
            else:
                if r < t0:
                    return False
                if r < t1:
                    t1 = r
    return True


def _path_crossing_count(path: str, boxes: list, tolerance: float = 0.5) -> int:
    """How many of the given rectangles a rendered path crosses.

    Used to COMPARE two candidate routes rather than to accept or reject one: the
    route that crosses fewer boxes wins.
    """
    pts = [(m.group(1), float(m.group(2)), float(m.group(3)))
           for m in re.finditer(r"([MLQ])\s*(-?[\d.]+)\s+(-?[\d.]+)", path)]
    segments = []
    current = None
    index = 0
    while index < len(pts):
        cmd, x, y = pts[index]
        if cmd == "M":
            current = (x, y)
        elif cmd == "L":
            segments.append((current, (x, y)))
            current = (x, y)
        elif cmd == "Q":
            cx, cy = x, y
            index += 1
            if index < len(pts):
                ex, ey = pts[index][1], pts[index][2]
                previous = current
                for step in range(1, 9):
                    t = step / 8.0
                    bx = ((1 - t) ** 2 * previous[0] + 2 * (1 - t) * t * cx
                          + t * t * ex)
                    by = ((1 - t) ** 2 * previous[1] + 2 * (1 - t) * t * cy
                          + t * t * ey)
                    segments.append((current, (bx, by)))
                    current = (bx, by)
        index += 1
    count = 0
    for x0, y0, x1, y1 in boxes:
        rect = (x0 + tolerance, y0 + tolerance, x1 - tolerance, y1 - tolerance)
        if rect[0] >= rect[2] or rect[1] >= rect[3]:
            continue
        for p, q in segments:
            if p is None or q is None:
                continue
            if _segment_hits_rect(p, q, rect):
                count += 1
                break
    return count


def _path_hits_boxes(path: str, boxes: list, tolerance: float = 0.5) -> bool:
    """Does a rendered path (M/L/Q) cross any of the given rectangles?"""
    return _path_crossing_count(path, boxes, tolerance) > 0


def _nested_exit_path(diagram: Diagram, edge: Edge, source, target,
                      sx: float, sy: float, tx: float, ty: float) -> str:
    """Route an edge that LEAVES a nested node into the inter-cluster gap.

    A node nested inside a cluster sits below a column of its siblings. Connecting it
    to a box in ANOTHER cluster might be expected to send the edge straight up through
    those siblings, because `_edge_ends` picks the top face whenever the target is
    higher up. This function offers the sideways exit for that case: out through the
    left or right face, down the gap between the cards, then across into the target.

    IT IS A SAFETY NET THAT CURRENTLY NEVER FIRES, and that is a measured result, not
    an assumption. The reported failure was reproduced as a geometric test — does the
    drawn path intersect a sibling rectangle? — and it does NOT occur:

      * `topology`, the diagram named in the report, has exactly one such edge
        (`n_net_phobos_host_uplink -> n_net_phobos`) and its ordinary route clears the
        nearest sibling by 6.2px at NODE_GAP=48 and 8.3px at 68;
      * across every real diagram the sibling-crossing count is 0, before and after;
      * when the cards sit side by side — the only geometry where a lane has a real gap
        to run in — the ordinary route crosses 0 siblings, so there is nothing to fix;
      * when the cards OVERLAP horizontally (the common wide-layout case) there is no
        gap at all, and every candidate this function can build crosses at least as
        much as the route it would replace.

    So the candidate is compared against the ordinary route and returned only when it
    crosses STRICTLY fewer boxes, which makes the function incapable of making a
    diagram worse. Over 633 calls spanning NODE_GAP 40..110 and every diagram it
    declined every time. It is kept as a guard for future layouts whose geometry does
    leave a gap, and the noise it can add is bounded to zero.

    Returns "" whenever the detour is not strictly better, so the caller falls back.
    """
    src_owner = _outermost(diagram, edge.source)
    tgt_owner = _outermost(diagram, edge.target)
    if src_owner == tgt_owner:
        return ""
    parent_id = getattr(source, "parent", None)
    src_cluster = diagram.clusters.get(parent_id)
    if src_cluster is None:
        return ""

    # The siblings this route exists to avoid: leaves in the same cluster, excluding
    # the source, and excluding boxes the edge legitimately attaches to.
    sibling_boxes = []
    for nid, node in diagram.nodes.items():
        if nid == edge.source or nid == edge.target:
            continue
        if getattr(node, "parent", None) != parent_id:
            continue
        sibling_boxes.append((node.x - node.width / 2, node.y - node.height / 2,
                              node.x + node.width / 2, node.y + node.height / 2))
    if not sibling_boxes:
        return ""

    ordinary = _orthogonal_path(sx, sy, tx, ty,
                                diagram.direction in ("TB", "TD", "BT"))

    # The exit face: whichever side of the source faces the target.
    going_right = target.x >= source.x
    exit_x = (source.x + source.width / 2) if going_right \
        else (source.x - source.width / 2)

    # The vertical leg runs in the gap OUTSIDE the source cluster's side boundary, so
    # it clears the card and every sibling in it.
    tgt_cluster = diagram.clusters.get(tgt_owner)
    src_right = src_cluster.x + src_cluster.width / 2
    src_left = src_cluster.x - src_cluster.width / 2
    if going_right:
        lane_x = src_right + NESTED_EXIT_GAP
        # The lane must stay in the GAP BETWEEN the clusters. If the target's card
        # starts before the lane does, the lane would run inside the target's card and
        # its horizontal leg would cross that card's own children — measured clipping
        # `n_ctr_cdn_tgbridge` in the topology. So the lane is pulled back into the
        # gap, and the entry becomes a short horizontal leg into the target's near
        # side at the middle of the gap.
        if tgt_cluster is not None:
            tgt_left = tgt_cluster.x - tgt_cluster.width / 2
            if lane_x > tgt_left - 8.0:
                lane_x = (src_right + tgt_left) / 2
    else:
        lane_x = src_left - NESTED_EXIT_GAP
        if tgt_cluster is not None:
            tgt_right = tgt_cluster.x + tgt_cluster.width / 2
            if lane_x < tgt_right + 8.0:
                lane_x = (src_left + tgt_right) / 2

    # The horizontal leg runs at the source's y, NOT the target's. Running it at `ty`
    # put the leg level with the target's own row of siblings, so entering the target
    # meant crossing them. Travelling across at the source's y — below the target's
    # row — and only then rising vertically keeps the leg in clear space.
    candidate = (f"M {exit_x:.1f} {sy:.1f} L {lane_x:.1f} {sy:.1f} "
                 f"L {lane_x:.1f} {ty:.1f} L {tx:.1f} {ty:.1f}")

    # THE DETOUR IS CHOSEN BY COMPARISON, NOT BY A HARD GATE.
    #
    # An earlier version required the ordinary route to cross a sibling AND the
    # candidate to cross nothing. Measured over 633 calls across gap values 40..110
    # and every real diagram, that pair of conditions was NEVER satisfied together:
    # whenever the ordinary route crossed a sibling, the candidate crossed something
    # too, so the function was dead code. Comparing CROSSING COUNTS instead lets it
    # fire where it genuinely helps and stay out of the way otherwise.
    #
    # The candidate is scored against every box it must not cross: the source
    # cluster's siblings, other clusters' nodes, and the other top-level clusters. The
    # ordinary route is scored against the same set, so the two are directly
    # comparable. It is used only when it is STRICTLY BETTER, which means it can never
    # make a diagram worse than it was.
    obstacles = list(sibling_boxes)
    for nid, node in diagram.nodes.items():
        if nid in (edge.source, edge.target):
            continue
        outer = _outermost(diagram, nid)
        if outer in (src_owner, tgt_owner):
            continue
        obstacles.append((node.x - node.width / 2, node.y - node.height / 2,
                          node.x + node.width / 2, node.y + node.height / 2))
    for cid, cluster in diagram.clusters.items():
        if cid in (src_owner, tgt_owner) or cluster.parent is not None:
            continue
        obstacles.append((cluster.x - cluster.width / 2,
                          cluster.y - cluster.height / 2,
                          cluster.x + cluster.width / 2,
                          cluster.y + cluster.height / 2))
    if not obstacles:
        return ""
    if _path_crossing_count(candidate, obstacles) >= \
            _path_crossing_count(ordinary, obstacles):
        return ""

    return candidate


def _edge_svg(edge: Edge, diagram: Diagram) -> str:
    # An endpoint may name a cluster, meaning the whole box.
    source = diagram.nodes.get(edge.source) or diagram.clusters.get(edge.source)
    target = diagram.nodes.get(edge.target) or diagram.clusters.get(edge.target)
    if source is None or target is None:
        return ""
    vertical = diagram.direction in ("TB", "TD", "BT")
    sx, sy, tx, ty = _edge_ends(source, target, vertical,
                               spread=getattr(edge, "source_spread", 0.0))

    dotted = edge.operator == "-.->"
    dashed = edge.operator == "---"
    stroke = "#607d8b"
    dash = ' stroke-dasharray="5,4"' if (dotted or dashed) else ""

    # A gentle curve reads better than a straight line on a SHORT, well-separated
    # edge. On a wide shallow edge the curve bows below the chord and dips into
    # whatever box sits beside the target, and on a short steep edge it bows
    # sideways into the neighbouring box. Both were measured clipping hosts. A
    # straight line is the highest route between two points and never leaves the
    # corridor, so it is used whenever the endpoints are not nearly stacked.
    dx, dy = abs(tx - sx), abs(ty - sy)
    nearly_stacked = dx < 30
    # A HORIZONTAL edge between two boxes on the SAME row runs straight through
    # every box between them — a peer tunnel spanning the row cut across three
    # hosts. Such an edge is routed as an arc that dips below the row, which is
    # both out of the way and visually distinct from the fan-out above.
    dip = getattr(edge, "dip", 0.0)
    corridor = getattr(edge, "corridor", 0.0)
    lane = getattr(edge, "lane", 0.0)
    # A NESTED source connecting to another cluster exits sideways. Checked before the
    # generic branches, because those route out of the top face and would climb
    # through the sibling boxes stacked above the source inside its own card.
    #
    # `_nested_exit_path` compares its candidate against the ordinary route and returns
    # "" unless the detour is STRICTLY better, so this can never make a diagram worse.
    # In the current layouts it always declines — see that function's docstring — and
    # the call is kept because it is the guard that keeps it honest.
    nested_path = ""
    if not dip and not lane:
        nested_path = _nested_exit_path(diagram, edge, source, target,
                                        sx, sy, tx, ty)
    if nested_path:
        path = nested_path
    elif dip:
        # Routed BELOW the row as a rectangular detour, not a shallow curve: a curve
        # whose control points reach `dip` only travels about 75% of that distance, so
        # it still passed through the ~470 px tall boxes. Down, across, up.
        path = (f"M {sx:.1f} {sy:.1f} L {sx:.1f} {dip:.1f} "
                f"L {tx:.1f} {dip:.1f} L {tx:.1f} {ty:.1f}")
    elif lane:
        # Down a clear vertical lane beside the intervening boxes, then across and in.
        #
        # The turn happens at `entry_y`, ABOVE the target's top border, not at `ty`.
        # Turning at `ty` put the horizontal segment exactly along the cluster's top
        # border, so the arrow merged into the outline and the two read as one stroke.
        # The final leg drops into the target from `entry_y`.
        entry_y = getattr(edge, "entry_y", 0.0) or (ty - LANE_ENTRY_OFFSET)
        if entry_y <= sy:
            entry_y = ty - LANE_ENTRY_OFFSET
        if entry_y >= ty:
            entry_y = ty - LANE_ENTRY_OFFSET
        path = (f"M {sx:.1f} {sy:.1f} L {lane:.1f} {sy:.1f} "
                f"L {lane:.1f} {entry_y:.1f} L {tx:.1f} {entry_y:.1f} "
                f"L {tx:.1f} {ty:.1f}")
    elif corridor:
        # Routed through the CORRIDOR above the row: down to the corridor, across,
        # then straight down into the target. A diagonal from a centred hub to a host
        # at the end of a wide row has to cross every box between them; travelling in
        # the empty band above the row cannot.
        path = (f"M {sx:.1f} {sy:.1f} L {sx:.1f} {corridor:.1f} "
                f"L {tx:.1f} {corridor:.1f} L {tx:.1f} {ty:.1f}")
    elif nearly_stacked and vertical:
        # Straight down, with a small smooth corner: the style the reader asked for.
        # An orthogonal route (right angles, rounded corners) reads as wiring rather
        # than as a web of diagonals, and it is what makes a topology legible.
        path = _orthogonal_path(sx, sy, tx, ty, vertical)
    elif not vertical and dy < 30:
        mid_x = (sx + tx) / 2
        path = f"M {sx:.1f} {sy:.1f} C {mid_x:.1f} {sy:.1f}, {mid_x:.1f} {ty:.1f}, {tx:.1f} {ty:.1f}"
    else:
        path = _orthogonal_path(sx, sy, tx, ty, vertical)

    # ARROWHEADS ONLY ON DIRECTED OPERATORS. The marker used to be attached to every
    # edge, so an undirected `Internet --- n_vds2867021` link was drawn with an
    # arrowhead pointing at the host — the diagram claimed a direction the source does
    # not. `---` and `~~~` are plain links; `<--` and `<-->` point the other way or
    # both ways.
    directed_end = edge.operator in ("-->", "-.->", "==>", "<-->")
    directed_start = edge.operator in ("<--", "<-->")
    markers = ""
    if directed_end:
        markers += ' marker-end="url(#arrow)"'
    if directed_start:
        markers += ' marker-start="url(#arrow-start)"'
    # ONE path carries both markers: drawing a second path for the start marker drew
    # the whole route twice, which doubled the stroke opacity on bidirectional edges.
    parts = [f'<path d="{path}" fill="none" stroke="{stroke}" stroke-width="1.4"{dash}'
             f'{markers}/>']
    if edge.label:
        # The label follows whatever route was DRAWN. A routed edge is a rectangular
        # detour (down, across, up), so placing its label on the straight chord put it
        # in the middle of the diagram where it landed on other boxes — the chord is
        # not the line the reader sees.
        t = getattr(edge, "label_t", 0.5)
        offset = getattr(edge, "label_offset", 0.0)
        dip = getattr(edge, "dip", 0.0)
        corridor = getattr(edge, "corridor", 0.0)
        lane = getattr(edge, "lane", 0.0)
        if dip:
            # The detour runs BELOW the row; its horizontal leg carries the label.
            lx = sx + (tx - sx) * t
            ly = dip - 12
        elif lane:
            # The label rides the horizontal leg at `entry_y`, which sits ABOVE the
            # target's top border. `ty - 12` put it on the border and inside the
            # cluster's title strip, where the host name is drawn.
            entry_y = getattr(edge, "entry_y", 0.0) or (ty - LANE_ENTRY_OFFSET)
            lx = lane + (tx - lane) * t
            ly = entry_y - 12
        elif corridor:
            lx = sx + (tx - sx) * t
            ly = corridor - 12
        else:
            dx, dy = tx - sx, ty - sy
            length = (dx ** 2 + dy ** 2) ** 0.5
            if length < 1e-6:
                perp_x, perp_y = 0.0, 1.0
            else:
                perp_x, perp_y = -dy / length, dx / length
            lx = sx + dx * t + perp_x * offset
            ly = sy + dy * t + perp_y * offset
        box_w = edge.width
        box_h = edge.height or 18
        lines = edge.lines or [edge.label]
        top = ly - box_h / 2
        parts.append(f'<rect x="{lx - box_w / 2:.1f}" y="{top:.1f}" '
                     f'width="{box_w:.1f}" height="{box_h:.1f}" rx="3" '
                     f'fill="#ffffff" fill-opacity="0.92"/>')
        # Lines are stacked from the top of the box. The first baseline sits one
        # text-line down so the block is vertically centred in the rect.
        line_h = 14.0
        text_h = len(lines) * line_h
        first = ly - text_h / 2 + line_h * 0.75
        for index, line in enumerate(lines):
            parts.append(
                f'<text x="{lx:.1f}" y="{first + index * line_h:.1f}" '
                f'text-anchor="middle" font-size="11" fill="#455a64" '
                f'font-family="Segoe UI, system-ui, sans-serif">'
                f'{_escape(line)}</text>')
    return "".join(parts)


def _style_for(node: Node, diagram: Diagram) -> dict:
    style = dict(DEFAULT_STYLE)
    for name in node.classes:
        if name in diagram.classes:
            style.update({k: v for k, v in diagram.classes[name].items() if v})
    return style


def _cluster_svg(cluster: Cluster, diagram: Diagram) -> str:
    """The box and title of a subgraph, drawn BEHIND its children."""
    style = dict(CLUSTER_STYLE)
    for name in cluster.classes:
        if name in diagram.classes:
            style.update({k: v for k, v in diagram.classes[name].items() if v})
    left = cluster.x - cluster.width / 2
    top = cluster.y - cluster.height / 2
    # Use the strip height the layout reserved. Falling back to the label's own
    # measurement keeps this correct if a cluster is rendered without layout.
    title_height = cluster.title_height or _cluster_title_height(cluster)
    parts = [
        f'<rect x="{left:.1f}" y="{top:.1f}" width="{cluster.width:.1f}" '
        f'height="{cluster.height:.1f}" rx="10" ry="10" '
        f'fill="{_escape(style["fill"])}" stroke="{_escape(style["stroke"])}" '
        f'stroke-width="2" fill-opacity="0.5"/>',
        # Title strip: a rule under the label reads as a header inside the box.
        f'<line x1="{left:.1f}" y1="{top + title_height:.1f}" '
        f'x2="{left + cluster.width:.1f}" y2="{top + title_height:.1f}" '
        f'stroke="{_escape(style["stroke"])}" stroke-width="1" opacity="0.45"/>',
    ]
    # Centre the title lines vertically within the strip, so a one-line and a
    # three-line header both sit correctly.
    block_height = len(cluster.lines) * LINE_H
    first_baseline = top + (title_height - block_height) / 2 + FONT_SIZE * 0.9
    for index, line in enumerate(cluster.lines):
        parts.append(
            f'<text x="{cluster.x:.1f}" '
            f'y="{first_baseline + index * LINE_H:.1f}" text-anchor="middle" '
            f'font-size="{FONT_SIZE}" font-weight="600" '
            f'fill="{_escape(style["color"])}" '
            f'font-family="Segoe UI, system-ui, sans-serif">{_escape(line)}</text>')
    return "".join(parts)


def render_svg(source: str, title: str = "") -> str:
    """Render Mermaid source to a standalone SVG string."""
    diagram = parse(source)
    if not diagram.nodes:
        return '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="40"></svg>'
    _rank(diagram)
    layers = _order_within_ranks(diagram)
    width, height = _place(diagram, layers)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0f}" height="{height:.0f}" '
        f'viewBox="0 0 {width:.0f} {height:.0f}" role="img"'
        + (f' aria-label="{_escape(title)}"' if title else "") + ">",
        "<defs>",
        '<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
        'markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#607d8b"/></marker>',
        '<marker id="arrow-start" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" '
        'markerHeight="7" orient="auto">'
        '<path d="M 10 0 L 0 5 L 10 10 z" fill="#607d8b"/></marker>',
        "</defs>",
    ]
    # Layering, bottom to top: cluster boxes, then edges, then nodes. A cluster box
    # must be behind its children or it would hide them; edges go above the boxes so
    # a line crossing a cluster boundary stays visible.
    for cluster_id in diagram.cluster_order:
        cluster = diagram.clusters[cluster_id]
        if cluster.parent is None:
            parts.append(_cluster_svg(cluster, diagram))
    for cluster_id in diagram.cluster_order:
        cluster = diagram.clusters[cluster_id]
        if cluster.parent is not None:
            parts.append(_cluster_svg(cluster, diagram))
    for edge in diagram.edges:
        parts.append(_edge_svg(edge, diagram))
    for node_id in diagram.order:
        node = diagram.nodes[node_id]
        parts.append(_node_svg(node, _style_for(node, diagram)))
    parts.append("</svg>")
    return "".join(parts)
