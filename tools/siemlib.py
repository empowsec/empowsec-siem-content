"""Shared helpers for the tools in this repository (Python standard library only).

- read_schema(): reads the machine-readable tables of docs/event-schema.md.
- load_yaml(): a small YAML reader for the subset used by the files in this repository
  (block mappings, block sequences, literal blocks, flow lists of scalars, quoted scalars).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DOC = REPO_ROOT / "docs" / "event-schema.md"

_MARKER = re.compile(r"^<!--\s*([a-z_\-]+)(?::([^>]*?))?\s*-->\s*$")
_FIRST_CODE = re.compile(r"`([^`]+)`")


@dataclass
class Schema:
    canonical: set[str] = field(default_factory=set)
    splunk_hec: set[str] = field(default_factory=set)
    sentinel_body: set[str] = field(default_factory=set)
    sentinel_table: dict[str, str] = field(default_factory=dict)
    elastic_ecs: set[str] = field(default_factory=set)
    event_types: list[str] = field(default_factory=list)
    payload: dict[str, set[str]] = field(default_factory=dict)
    attributes: dict[str, set[str]] = field(default_factory=dict)
    strict_renames: dict[str, str] = field(default_factory=dict)

    def payload_keys(self) -> set[str]:
        keys: set[str] = set()
        for value in self.payload.values():
            keys |= value
        return keys | set(self.strict_renames)

    def attribute_keys(self) -> set[str]:
        keys: set[str] = set()
        for value in self.attributes.values():
            keys |= value
        return keys | set(self.strict_renames)

    def canonical_path_exists(self, path: str) -> bool:
        """True when a dotted envelope path (for example evidence.payload.user_id) is documented."""
        path = path.replace("{}", "")
        if path in self.canonical:
            return True
        for prefix, keys in (("evidence.payload.", self.payload_keys()), ("resource.attributes.", self.attribute_keys())):
            if path.startswith(prefix):
                return path[len(prefix):].split(".")[0] in keys
        return False


def _table_rows(lines: list[str], start: int) -> list[list[str]]:
    rows: list[list[str]] = []
    i = start
    while i < len(lines) and not lines[i].startswith("|"):
        i += 1
    header_seen = False
    while i < len(lines) and lines[i].startswith("|"):
        cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
        if not header_seen:
            header_seen = True
        elif not set(lines[i].replace("|", "").strip()) <= set("-: "):
            rows.append(cells)
        i += 1
    return rows


def _first_code(cell: str) -> str:
    match = _FIRST_CODE.search(cell)
    if not match:
        raise ValueError(f"table cell without a `code` value: {cell!r}")
    return match.group(1)


def read_schema(path: Path = SCHEMA_DOC) -> Schema:
    schema = Schema()
    lines = path.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        match = _MARKER.match(line.strip())
        if not match:
            continue
        kind, arg = match.group(1), (match.group(2) or "").strip()
        rows = _table_rows(lines, index + 1)
        if not rows:
            raise ValueError(f"marker {line.strip()} is not followed by a table")
        names = [_first_code(row[0]) for row in rows]
        if kind == "fields":
            if arg == "sentinel_table":
                for row in rows:
                    schema.sentinel_table[_first_code(row[0])] = row[1].strip()
            elif arg in ("canonical", "splunk_hec", "sentinel_body", "elastic_ecs"):
                getattr(schema, arg).update(names)
            else:
                raise ValueError(f"unknown fields table: {arg}")
        elif kind == "event-types":
            schema.event_types.extend(names)
        elif kind in ("payload", "attributes"):
            target = schema.payload if kind == "payload" else schema.attributes
            for event_type in [e.strip() for e in arg.split(",") if e.strip()]:
                target.setdefault(event_type, set()).update(names)
        elif kind == "strict_renames":
            for row in rows:
                schema.strict_renames[_first_code(row[0])] = _first_code(row[1])
        else:
            raise ValueError(f"unknown marker: {kind}")
    return schema


# --------------------------------------------------------------------------------------------
# Minimal YAML reader
# --------------------------------------------------------------------------------------------

class YamlError(ValueError):
    pass


def _strip_comment(line: str) -> str:
    in_single = in_double = False
    for i, char in enumerate(line):
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _scalar(text: str):
    text = text.strip()
    if text == "":
        return None
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in _split_flow(inner)]
    if text.startswith("{") and text.endswith("}") and text[1:-1].strip() == "":
        return {}
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return bytes(text[1:-1], "utf-8").decode("unicode_escape")
    if text[0] in "'\"[{":
        raise YamlError(f"unterminated value: {text}")
    lowered = text.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _split_flow(text: str) -> list[str]:
    parts, current, quote = [], "", None
    for char in text:
        if quote:
            current += char
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
            current += char
        elif char == ",":
            parts.append(current)
            current = ""
        else:
            current += char
    if quote:
        raise YamlError(f"unterminated quote in flow list: {text}")
    parts.append(current)
    return [p.strip() for p in parts]


def load_yaml(text: str):
    raw = text.replace("\t", "    ").splitlines()
    lines: list[tuple[int, str, str]] = []  # (indent, content, raw line)
    for line in raw:
        lines.append((len(line) - len(line.lstrip(" ")), _strip_comment(line).strip(), line))
    position = 0

    def skip_blank() -> None:
        nonlocal position
        while position < len(lines) and lines[position][1] == "":
            position += 1

    def literal_block(parent_indent: int, folded: bool) -> str:
        nonlocal position
        block: list[str] = []
        block_indent = None
        while position < len(lines):
            indent, content, rawline = lines[position]
            if rawline.strip() == "":
                block.append("")
                position += 1
                continue
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            block.append(rawline[block_indent:])
            position += 1
        while block and block[-1] == "":
            block.pop()
        joined = (" ".join(block) if folded else "\n".join(block))
        return joined + "\n"

    def parse_value(rest: str, indent: int):
        nonlocal position
        if rest in ("|", "|-", "|+", ">", ">-"):
            value = literal_block(indent, rest.startswith(">"))
            return value.rstrip("\n") if rest.endswith("-") else value
        if rest == "":
            skip_blank()
            if position < len(lines) and lines[position][0] > indent:
                return parse_block(lines[position][0])
            if position < len(lines) and lines[position][0] == indent and lines[position][1].startswith("- "):
                return parse_block(indent)
            return None
        return _scalar(rest)

    def split_key(content: str) -> tuple[str, str]:
        match = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:]+?):(\s+|$)(.*)$", content)
        if not match:
            raise YamlError(f"expected 'key: value', got: {content}")
        key = match.group(1)
        if key[0] in "'\"":
            key = key[1:-1]
        return key, match.group(3).strip()

    def parse_block(indent: int):
        nonlocal position
        skip_blank()
        if position >= len(lines):
            return None
        if lines[position][1].startswith("- ") or lines[position][1] == "-":
            items = []
            while True:
                skip_blank()
                if position >= len(lines) or lines[position][0] != indent or not lines[position][1].startswith("-"):
                    break
                content = lines[position][1][1:].strip()
                item_indent = indent + 2
                if content == "":
                    position += 1
                    items.append(parse_value("", indent))
                elif re.match(r"^(\"[^\"]*\"|'[^']*'|[A-Za-z0-9_\-]+):(\s|$)", content):
                    # a mapping that starts on the dash line
                    lines[position] = (item_indent, content, " " * item_indent + content)
                    items.append(parse_block(item_indent))
                else:
                    position += 1
                    items.append(_scalar(content))
            return items
        mapping: dict = {}
        while True:
            skip_blank()
            if position >= len(lines):
                break
            line_indent, content, _ = lines[position]
            if line_indent < indent:
                break
            if line_indent > indent:
                raise YamlError(f"unexpected indentation at: {content}")
            if content.startswith("-"):
                break
            key, rest = split_key(content)
            if key in mapping:
                raise YamlError(f"duplicate key: {key}")
            position += 1
            mapping[key] = parse_value(rest, indent)
        return mapping

    result = parse_block(0)
    skip_blank()
    if position < len(lines):
        raise YamlError(f"could not parse line: {lines[position][2]}")
    return result
