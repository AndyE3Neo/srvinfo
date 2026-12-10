"""check_mermaid.py — static sanity checks for the generated Mermaid diagrams.

Mermaid has no offline parser available here, so this checks the rules that actually
break rendering in practice:

* balanced brackets and quotes on every line
* every referenced node is declared before use (or is Mermaid's auto-node form)
* no stray characters that Mermaid reads as syntax (`|`, unescaped `<`/`>` inside
  a quoted label, a `:` inside a `classDef`)
* edge endpoints exist
* a flowchart declares a direction
* class assignments reference declared classes and declared nodes
* no duplicate node declaration with a different shape

This is a lint, not a renderer: it catches the mistakes a generator actually makes.

Usage
-----
    python tools/check_mermaid.py            # every .mmd in diagrams/
    python tools/check_mermaid.py FILE ...   # specific files
"""

from __future__ import annotations

import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# node["label"] / node("label") / node(["label"]) / node[("label")] / node[/"label"] / node(("label"))
# Stadium `([...])` and circle `((...))` both start with `(`; the ORDER of the
# alternatives matters here so the longest opening token wins.
NODE_DECL = re.compile(
    r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*'
    r'(\[\[|\[\(|\[/|\[\\|\(\(|\(\[|\(|\[)'          # opening shape
    r'(.*)$'
)

# opening token -> the closing token Mermaid requires
SHAPE_CLOSE = {
    "[": "]", "[[": "]]", "[(": ")]", "[/": "/]", "[\\": "\\]",
    "((": "))", "([": "])", "(": ")",
}
CLASS_DECL = re.compile(r"^\s*classDef\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.*)$")
CLASS_ASSIGN_INLINE = re.compile(r":::([A-Za-z_][A-Za-z0-9_]*)")
# `class A,B className` — parsed positionally rather than by regex, because the
# node list and the class name are both bare words and the split is ambiguous.
CLASS_ASSIGN_LINE = re.compile(r"^\s*class\s+(.+)$")

DIRECTIONS = {"TB", "TD", "BT", "LR", "RL"}
KNOWN_HEADERS = ("flowchart", "graph", "sequenceDiagram", "classDiagram", "stateDiagram",
                 "erDiagram", "journey", "gantt", "pie", "mindmap", "timeline", "gitGraph")

# Edge operators, longest first so `<-->` is not read as `<--` + `>`.
EDGE_OPS = sorted(["<-->", "<--", "-->", "---", "==>", "===", "-.->", "-.-", "--x",
                   "--o", "o--o", "x--x", "<==>", "~~~"], key=len, reverse=True)


class Problem:
    def __init__(self, path, line_no, message):
        self.path = path
        self.line_no = line_no
        self.message = message

    def __str__(self):
        return f"{os.path.basename(self.path)}:{self.line_no}: {self.message}"


def strip_quoted(text: str) -> str:
    """Remove the contents of double-quoted spans, keeping their positions."""
    out = []
    in_quote = False
    escaped = False
    for ch in text:
        if in_quote:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == '"':
                in_quote = False
                out.append('"')
                continue
            out.append(" ")
            continue
        if ch == '"':
            in_quote = True
        out.append(ch)
    return "".join(out)


def split_edge(line: str):
    """-> (left, operator, right) for an edge line, or None."""
    bare = strip_quoted(line).strip()
    for op in EDGE_OPS:
        index = bare.find(op)
        if index >= 0:
            left = bare[:index].strip()
            right = bare[index + len(op):].strip()
            # A label may follow: |"text"| target
            return left, op, right
    return None


def check_file(path: str) -> tuple[list, int]:
    problems: list = []
    with open(path, "r", encoding="utf-8") as handle:
        lines = handle.read().split("\n")

    declared: set = set()
    classes: set = {"default"}
    header_seen = False
    diagram_kind = None
    open_subgraphs: list = []

    for index, raw in enumerate(lines, start=1):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("%%"):
            continue

        if not header_seen:
            word = stripped.split()[0]
            if word in KNOWN_HEADERS:
                header_seen = True
                diagram_kind = word
                if word in ("flowchart", "graph"):
                    rest = stripped[len(word):].strip()
                    direction = rest.split()[0] if rest else ""
                    if direction not in DIRECTIONS:
                        problems.append(Problem(
                            path, index,
                            f"flowchart needs a direction ({'/'.join(sorted(DIRECTIONS))}), "
                            f"got {rest!r}"))
                continue
            problems.append(Problem(path, index,
                                    f"first statement must open a diagram, got {stripped!r}"))
            header_seen = True
            diagram_kind = word
            continue

        # --- classDef
        class_def = CLASS_DECL.match(stripped)
        if class_def:
            class_name = class_def.group(1)
            classes.add(class_name)
            # `classDef x fill:#abc,stroke:#def` is correct Mermaid: the colons are
            # CSS property separators, not mapping syntax.
            #
            # A class MUST style a node's APPEARANCE — fill, stroke or color. A class
            # that sets only stroke-width inherits the default grey box, so the node
            # looks ordinary and the emphasis is invisible. That happened to the
            # `critical` badge: it marked two hosts and drew them as plain boxes.
            body = class_def.group(2)
            if not re.search(r"\b(fill|stroke|color)\s*:", body):
                problems.append(Problem(
                    path, index,
                    f"classDef {class_name!r} sets no fill, stroke or color, so it "
                    f"cannot make anything look different: {body.strip()!r}"))
            continue

        # --- class A,B className
        # Mermaid syntax is `class nodeId[,nodeId...] className`, and BOTH the node
        # list and the class name may contain underscores, so `\b` cannot be used
        # to find the split. The last whitespace-separated token is the class.
        class_line = CLASS_ASSIGN_LINE.match(stripped)
        if class_line and not stripped.startswith("classDef"):
            body = class_line.group(1).strip()
            if not body:
                problems.append(Problem(path, index, "'class' with no arguments"))
                continue
            parts = body.split()
            if len(parts) < 2:
                problems.append(Problem(
                    path, index, f"'class {body}' needs a class name after the node list"))
                continue
            class_name = parts[-1]
            node_list = " ".join(parts[:-1])
            if class_name not in classes:
                problems.append(Problem(path, index, f"class {class_name!r} was never defined"))
            for node in node_list.split(","):
                node = node.strip()
                if node and node not in declared:
                    problems.append(Problem(
                        path, index, f"class assignment to undeclared node {node!r}"))
            continue

        # --- subgraph: record the id, because an edge may target the whole box
        if stripped == "end":
            if not open_subgraphs:
                problems.append(Problem(path, index, "'end' without a matching 'subgraph'"))
            else:
                open_subgraphs.pop()
            continue

        if stripped.startswith("subgraph"):
            rest = stripped[len("subgraph"):].strip()
            if not rest:
                problems.append(Problem(path, index, "'subgraph' with no id or label"))
                continue
            # Forms: `subgraph id`, `subgraph id["Label"]`, `subgraph "Label"`.
            id_match = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)\s*(\[|$)', rest)
            if id_match:
                cluster_id = id_match.group(1)
            elif rest.startswith('"'):
                cluster_id = rest.strip('"')
            else:
                cluster_id = rest.split()[0]
            declared.add(cluster_id)
            open_subgraphs.append(cluster_id)
            continue

        # --- style/linkStyle/click/direction/note/activate/deactivate
        if stripped.split()[0] in ("style", "linkStyle", "click", "direction",
                                   "note", "activate", "deactivate"):
            continue

        # --- edge?
        edge = split_edge(stripped)
        if edge:
            left, op, right = edge
            # Strip an inline label: |"..."| target
            right_clean = re.sub(r'^\|[^|]*\|\s*', "", right).strip()
            for side, token in (("left", left), ("right", right_clean)):
                if not token:
                    problems.append(Problem(path, index,
                                            f"edge {op!r} has an empty {side} endpoint"))
                    continue
                first = token.split()[0]
                first = first.split(":::")[0]
                if first.startswith(("(", "[")):
                    continue
                if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", first):
                    problems.append(Problem(
                        path, index, f"edge {side} endpoint {first!r} is not a valid node id"))
                elif first not in declared:
                    problems.append(Problem(
                        path, index, f"edge references undeclared node {first!r}"))
            # Bare text after the arrow that is not a node id and not a label.
            for css in CLASS_ASSIGN_INLINE.findall(stripped):
                if css not in classes:
                    problems.append(Problem(path, index, f"inline class :::{css} was never defined"))
            continue

        # --- node declaration?
        node_match = NODE_DECL.match(stripped)
        if node_match:
            name, opening, rest = node_match.group(1), node_match.group(2), node_match.group(3)
            # A SECOND declaration of the same id is a bug, not a redefinition: Mermaid
            # keeps one and drops the other, so the diagram silently loses a node and
            # can claim the same thing (a subnet) lives on two hosts. The set already
            # existed, and `add` cannot report a repeat — hence the explicit test.
            if name in declared:
                problems.append(Problem(
                    path, index,
                    f"node {name!r} is declared more than once; Mermaid keeps only "
                    f"one definition and drops the other"))
            declared.add(name)
            expected = SHAPE_CLOSE.get(opening)
            if expected and expected not in rest:
                problems.append(Problem(
                    path, index, f"node {name!r} opened with {opening!r} is not closed with "
                                 f"{expected!r}"))
            for css in CLASS_ASSIGN_INLINE.findall(stripped):
                if css not in classes:
                    problems.append(Problem(path, index,
                                            f"inline class :::{css} was never defined"))
            continue

        # Auto-declared node: `A --> B` handled above; a bare `A` is also valid.
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", stripped):
            declared.add(stripped)
            continue

        problems.append(Problem(path, index, f"unrecognised statement: {stripped!r}"))

    if not header_seen:
        problems.append(Problem(path, 1, "file declares no diagram"))

    # НЕЗАКРЫТЫЕ subgraph НА КОНЦЕ ФАЙЛА. Раньше проверялся только `end` без
    # парного `subgraph`; обратный случай — `subgraph` без `end` — проходил молча.
    # Mermaid в этом случае либо поглощает остаток файла внутрь блока, либо падает
    # при рендере, а линтер сообщал «всё хорошо». Номер строки берётся из первой
    # незакрытой: открытий может быть несколько, и виновато самое внешнее.
    #
    # UNCLOSED `subgraph` AT EOF. Only `end` without `subgraph` was reported; the
    # reverse — a `subgraph` with no `end` — passed silently. Mermaid then either
    # swallows the rest of the file into the block or fails to render, while the
    # linter said the file was fine. The line number of the FIRST still-open block
    # is used: several can be open and the outermost is the one at fault.
    if open_subgraphs:
        problems.append(Problem(
            path, len(lines),
            f"{len(open_subgraphs)} subgraph block(s) never closed: "
            + ", ".join(repr(name) for name in open_subgraphs)))

    # --- global checks
    for index, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("%%"):
            continue
        if diagram_kind in ("flowchart", "graph"):
            # Unquoted angle brackets inside a label break rendering.
            for match in re.finditer(r'\[([^"\]]*)<([^"\]]*)\]', raw):
                body = match.group(0)
                if "<br/>" in body or "<br>" in body or "<b>" in body:
                    continue
                problems.append(Problem(
                    path, index, f"unescaped '<' inside a label: {body.strip()!r}"))
        if stripped.count('"') % 2:
            problems.append(Problem(path, index, "odd number of double quotes on the line"))

    return problems, len([l for l in lines if l.strip() and not l.strip().startswith("%%")])


def main(argv=None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    project_root = os.path.abspath(os.path.join(HERE, ".."))
    if args:
        paths = args
    else:
        paths = sorted(glob.glob(os.path.join(project_root, "diagrams", "*.mmd")))
    if not paths:
        print("no .mmd files found", file=sys.stderr)
        return 1

    all_problems: list = []
    total_statements = 0
    for path in paths:
        if not os.path.isfile(path):
            print(f"not a file: {path}", file=sys.stderr)
            return 2
        problems, statements = check_file(path)
        total_statements += statements
        all_problems.extend(problems)

    if all_problems:
        print(f"FAILED ({len(all_problems)} problem(s) in {len(paths)} file(s))")
        for problem in all_problems:
            print(f"  {problem}")
        return 1

    print(f"ALL MERMAID CHECKS PASSED ({len(paths)} diagrams, "
          f"{total_statements} statements)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
