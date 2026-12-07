"""yamllite — a dependency-free YAML subset loader for the VPS documentation toolkit.

Supports exactly what the inventory uses:

* block mappings and block sequences, nested by indentation
* flow sequences ``[a, b]`` and flow mappings ``{k: v, k2: v2}``
* plain / single-quoted / double-quoted scalars
* literal ``|`` and folded ``>`` block scalars, with ``-`` chomping
* comments, blank lines, ``null``/``~``/empty -> ``None``, ``true``/``false`` -> bool,
  integers -> int, dates and everything else -> str

Deliberately NOT supported (and rejected loudly rather than mis-parsed):
anchors/aliases, tags, multiple documents, complex keys.

The point is that the toolkit runs on a stock Python with no pip access.
"""

from __future__ import annotations

import re

__all__ = ["load", "load_file", "YamlError"]


class YamlError(Exception):
    """Raised for malformed YAML, with the offending line number."""

    def __init__(self, message: str, line_no: int | None = None):
        self.line_no = line_no
        super().__init__(f"line {line_no}: {message}" if line_no else message)


_INT_RE = re.compile(r"^[-+]?\d+$")
_FLOAT_RE = re.compile(r"^[-+]?(\d+\.\d*|\.\d+|\d+)([eE][-+]?\d+)?$")
# Anchors, aliases, tags and merge keys are real YAML features we refuse to guess at.
# The patterns are narrow so that ordinary values such as "*.example.com" still load.
_UNSUPPORTED = (
    (re.compile(r"^&[A-Za-z0-9_-]+"), "anchor"),
    (re.compile(r"^\*[A-Za-z0-9_-]+$"), "alias"),
    (re.compile(r"^!!?"), "tag"),
    (re.compile(r"^<<\s*:"), "merge key"),
    (re.compile(r"^%YAML"), "directive"),
)


def _strip_comment(text: str) -> str:
    """Remove a trailing ``#`` comment, honouring quotes."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            out.append(ch)
            if quote == '"' and ch == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t"):
            break
        out.append(ch)
        i += 1
    return "".join(out).rstrip()


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split ``text`` on ``sep`` at nesting depth 0, honouring quotes."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if quote == '"' and ch == "\\" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth -= 1
            buf.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _find_colon(text: str) -> int:
    """Index of the mapping colon at depth 0, or -1."""
    depth = 0
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            # A colon starts a mapping only when followed by space/EOL,
            # otherwise it is part of a value such as "2001:db8::10".
            nxt = text[i + 1] if i + 1 < len(text) else " "
            if nxt in " \t":
                return i
        i += 1
    return -1


_SIMPLE_ESCAPES = {
    "0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n",
    "v": "\v", "f": "\f", "r": "\r", "e": "\x1b", " ": " ", '"': '"',
    "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": "\u2028", "P": "\u2029",
}


def _unescape_double(body: str, line_no: int) -> str:
    """Resolve YAML escapes in a double-quoted scalar.

    ``codecs.decode(..., 'unicode_escape')`` is NOT usable here: it decodes the
    string as Latin-1 first, which destroys any non-ASCII text (Cyrillic notes, for
    example). This walks the string and only interprets real YAML escapes.
    """
    out: list[str] = []
    i = 0
    length = len(body)
    while i < length:
        char = body[i]
        if char != "\\":
            out.append(char)
            i += 1
            continue
        i += 1
        if i >= length:
            raise YamlError("string ends with a lone backslash", line_no)
        escape = body[i]
        if escape in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[escape])
            i += 1
            continue
        # \xXX, \uXXXX, \UXXXXXXXX
        widths = {"x": 2, "u": 4, "U": 8}
        if escape in widths:
            width = widths[escape]
            digits = body[i + 1: i + 1 + width]
            if len(digits) != width or not re.fullmatch(r"[0-9A-Fa-f]+", digits):
                raise YamlError(f"bad \\{escape} escape: {digits!r}", line_no)
            out.append(chr(int(digits, 16)))
            i += 1 + width
            continue
        raise YamlError(f"unknown escape sequence \\{escape}", line_no)
    return "".join(out)


def _scalar(text: str, line_no: int):
    """Convert a scalar token into a Python value."""
    text = text.strip()
    if text == "":
        return None
    if text[0] == '"':
        if not text.endswith('"') or len(text) < 2:
            raise YamlError(f"unterminated double-quoted scalar: {text!r}", line_no)
        return _unescape_double(text[1:-1], line_no)
    if text[0] == "'":
        if not text.endswith("'") or len(text) < 2:
            raise YamlError(f"unterminated single-quoted scalar: {text!r}", line_no)
        return text[1:-1].replace("''", "'")
    if text[0] == "[":
        if not text.endswith("]"):
            raise YamlError(f"unterminated flow sequence: {text!r}", line_no)
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_scalar(p, line_no) for p in _split_top_level(inner) if p.strip() != ""]
    if text[0] == "{":
        if not text.endswith("}"):
            raise YamlError(f"unterminated flow mapping: {text!r}", line_no)
        inner = text[1:-1].strip()
        if not inner:
            return {}
        result = {}
        for part in _split_top_level(inner):
            if part.strip() == "":
                continue
            idx = _find_colon(part)
            if idx < 0:
                raise YamlError(f"flow mapping entry without ':': {part!r}", line_no)
            key = _key(part[:idx], line_no)
            result[key] = _scalar(part[idx + 1:], line_no)
        return result

    for pattern, feature in _UNSUPPORTED:
        if pattern.match(text):
            raise YamlError(
                f"unsupported YAML feature ({feature}) — yamllite handles a deliberate subset",
                line_no,
            )

    low = text.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT_RE.match(text):
        return int(text)
    if _FLOAT_RE.match(text) and not re.match(r"^\d+\.\d+\.\d+", text):
        try:
            return float(text)
        except ValueError:
            pass
    return text


def _key(text: str, line_no: int) -> str:
    text = text.strip()
    if text[:1] in "\"'" and text[-1:] == text[:1] and len(text) >= 2:
        return _scalar(text, line_no)
    return text


class _Parser:
    def __init__(self, text: str):
        self.raw = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if self.raw and self.raw[0].startswith("\ufeff"):
            self.raw[0] = self.raw[0][1:]

    # -- line helpers -------------------------------------------------------
    def _indent(self, idx: int) -> int:
        line = self.raw[idx]
        n = 0
        for ch in line:
            if ch == " ":
                n += 1
            elif ch == "\t":
                raise YamlError("tab character used for indentation", idx + 1)
            else:
                break
        return n

    def _is_blank(self, idx: int) -> bool:
        stripped = _strip_comment(self.raw[idx].strip())
        return stripped == ""

    def _next_content(self, idx: int) -> int:
        n = len(self.raw)
        while idx < n and self._is_blank(idx):
            idx += 1
        return idx

    def _content(self, idx: int) -> str:
        return _strip_comment(self.raw[idx].strip())

    # -- block scalar -------------------------------------------------------
    def _block_scalar(self, idx: int, parent_indent: int, style: str, chomp: str):
        start = idx
        lines: list[str] = []
        block_indent: int | None = None
        n = len(self.raw)
        while idx < n:
            line = self.raw[idx]
            if line.strip() == "":
                lines.append("")
                idx += 1
                continue
            ind = self._indent(idx)
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            lines.append(line[block_indent:] if len(line) >= block_indent else "")
            idx += 1
        # Отсечение (chomping) по YAML:
        #   `-` strip  — ни одного завершающего перевода строки;
        #   (нет) clip — ровно один завершающий перевод строки;
        #   `+` keep   — сохраняются ВСЕ завершающие переводы строк.
        # Раньше хвостовые пустые строки срезались всегда, поэтому `+` терял
        # данные. Для `-` и clip поведение прежнее.
        #
        # Chomping per YAML: `-` strips every trailing newline, the default clip
        # keeps exactly one, and `+` keeps ALL of them. Trailing blank lines used to
        # be dropped unconditionally, so `+` lost data.
        # Хвостовые пустые строки срезаются ВСЕГДА, как при clip: `"\n".join(kept)`
        # плюс ровно один завершающий перевод даёт корректный результат и для `|`,
        # и для `>`.
        #
        # ВАЖНО: одна из срезанных пустых строк — не пустая строка содержимого, а
        # следствие того, что исходный текст заканчивается переводом строки:
        # `"...a\n".split("\n")` даёт последним элементом `""`. Поэтому при `+`
        # возвращается не всё срезанное, а на единицу меньше, когда источник
        # заканчивается переводом строки.
        #
        # Trailing blanks are ALWAYS dropped, exactly as clip does: joining plus one
        # final newline is correct for both `|` and `>`. NOTE that one of the dropped
        # entries is not a blank content line but the artifact of the source ending
        # with a newline (`"...a\n".split("\n")` ends with `""`), so `+` restores one
        # FEWER newline than were dropped when the source ends with a newline.
        popped = 0
        while lines and lines[-1] == "":
            lines.pop()
            popped += 1
        source_ends_with_newline = bool(self.raw) and self.raw[-1] == ""
        real_blanks = max(0, popped - (1 if source_ends_with_newline else 0))
        kept = lines
        blanks = real_blanks if chomp == "+" else 0
        if style == "|":
            value = "\n".join(kept)
        else:  # folded
            folded: list[str] = []
            for line in kept:
                if line == "":
                    folded.append("\n")
                elif folded and not folded[-1].endswith("\n") and folded[-1] != "":
                    folded.append(" " + line)
                else:
                    folded.append(line)
            value = "".join(folded)
        if chomp == "-":
            pass                      # strip: no trailing newline at all
        elif chomp == "+":
            value += "\n" * (blanks + 1)
        else:
            value += "\n"
        return value, idx

    # -- node ---------------------------------------------------------------
    def parse_node(self, idx: int, indent: int):
        idx = self._next_content(idx)
        if idx >= len(self.raw):
            return None, idx
        line_indent = self._indent(idx)
        if line_indent < indent:
            return None, idx
        content = self._content(idx)

        if content.startswith("- "):
            return self._parse_sequence(idx, line_indent)
        if content == "-":
            return self._parse_sequence(idx, line_indent)
        if _find_colon(content) >= 0:
            return self._parse_mapping(idx, line_indent)
        return _scalar(content, idx + 1), idx + 1

    def _parse_sequence(self, idx: int, indent: int):
        items: list = []
        n = len(self.raw)
        while True:
            idx = self._next_content(idx)
            if idx >= n:
                break
            if self._indent(idx) != indent:
                break
            content = self._content(idx)
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            if rest == "":
                value, idx = self.parse_node(idx + 1, indent + 1)
                items.append(value)
                continue
            # Inline content after the dash: could be a nested mapping,
            # a flow value, or a plain scalar.
            if _find_colon(rest) >= 0 and not rest.startswith(("{", "[")):
                # mapping starting on the dash line; its keys are indented
                # to the column where `rest` begins.
                child_indent = indent + (len(content) - len(rest))
                value, idx = self._parse_inline_mapping(idx, rest, child_indent)
                items.append(value)
                continue
            items.append(_scalar(rest, idx + 1))
            idx += 1
        return items, idx

    def _parse_inline_mapping(self, idx: int, first: str, key_indent: int):
        """A mapping whose first key sits on the ``- `` line itself."""
        mapping: dict = {}
        next_idx = self._consume_entry(mapping, first, key_indent, idx)
        n = len(self.raw)
        while True:
            probe = self._next_content(next_idx)
            if probe >= n:
                next_idx = probe
                break
            ind = self._indent(probe)
            if ind < key_indent:
                next_idx = probe
                break
            if ind > key_indent:
                raise YamlError(
                    "unexpected indentation in mapping (check for a missing parent key)",
                    probe + 1,
                )
            content = self._content(probe)
            if content.startswith("- ") or content == "-":
                next_idx = probe
                break
            if _find_colon(content) < 0:
                raise YamlError(f"expected 'key: value', got {content!r}", probe + 1)
            next_idx = self._consume_entry(mapping, content, key_indent, probe)
        return mapping, next_idx

    def _consume_entry(self, mapping: dict, content: str, indent: int, idx: int) -> int:
        """Store one ``key: value`` entry; return the index of the next line to read."""
        colon = _find_colon(content)
        key = _key(content[:colon], idx + 1)
        # ДУБЛИКАТ КЛЮЧА — ОШИБКА, А НЕ ПЕРЕЗАПИСЬ. YAML запрещает повтор ключа в
        # одном отображении. Раньше второе значение молча затирало первое: опечатка
        # в inventory/ приводила к тому, что часть данных просто исчезала, и
        # документация строилась по неполному описанию. Лучше упасть здесь.
        #
        # A DUPLICATE KEY IS AN ERROR, not an overwrite. YAML forbids repeating a key
        # in one mapping. Previously the second value silently replaced the first, so
        # a typo in inventory/ made data vanish and the docs were built from a partial
        # description. Failing here is the safer outcome.
        if key in mapping:
            raise YamlError(f"duplicate key {key!r}", idx + 1)
        remainder = content[colon + 1:].strip()
        # Индикатор блока — это стиль (`|` или `>`) плюс НЕОБЯЗАТЕЛЬНЫЙ признак
        # отсечения (`-` strip или `+` keep). Раньше принимались только `|`, `|-`,
        # `>` и `>-`, поэтому `>+` и `|+` падали с «unexpected indentation»: строка
        # индикатора не распознавалась как блок, и следующая строка с отступом
        # выглядела как ошибка. Проверено тестом: `>+` был единственным
        # расхождением с YAML в поведении блочных скаляров.
        #
        # A block indicator is the style (`|` or `>`) plus an OPTIONAL chomping hint
        # (`-` strip or `+` keep). Only `|`, `|-`, `>` and `>-` were accepted, so
        # `>+` and `|+` failed with "unexpected indentation": the indicator line was
        # not recognised as a block and the indented content after it looked like an
        # error. Testing showed this was the ONLY block-scalar divergence from YAML.
        if len(remainder) in (1, 2) and remainder[0] in "|>" \
                and (len(remainder) == 1 or remainder[1] in "-+"):
            style = remainder[0]
            chomp = remainder[1] if len(remainder) == 2 else ""
            value, next_idx = self._block_scalar(idx + 1, indent, style, chomp)
            mapping[key] = value
            return next_idx
        if remainder == "":
            value, next_idx = self.parse_node(idx + 1, indent + 1)
            mapping[key] = value
            return next_idx
        mapping[key] = _scalar(remainder, idx + 1)
        return idx + 1

    def _parse_mapping(self, idx: int, indent: int):
        mapping: dict = {}
        n = len(self.raw)
        while True:
            idx = self._next_content(idx)
            if idx >= n:
                break
            ind = self._indent(idx)
            if ind < indent:
                break
            if ind > indent:
                raise YamlError(
                    "unexpected indentation (check for a stray key or a missing list dash)",
                    idx + 1,
                )
            content = self._content(idx)
            if content.startswith("- ") or content == "-":
                break
            if _find_colon(content) < 0:
                raise YamlError(f"expected 'key: value', got {content!r}", idx + 1)
            idx = self._consume_entry(mapping, content, indent, idx)
        return mapping, idx


def load(text: str):
    """Parse a YAML document from ``text``."""
    parser = _Parser(text)
    idx = parser._next_content(0)
    if idx >= len(parser.raw):
        return None
    indent = parser._indent(idx)
    value, _ = parser.parse_node(idx, indent)
    return value


def load_file(path):
    """Parse a YAML document from ``path`` (UTF-8)."""
    with open(path, "r", encoding="utf-8") as handle:
        return load(handle.read())
