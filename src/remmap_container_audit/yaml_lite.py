"""Minimal, zero-dependency YAML subset parser for docker-compose / compose files."""

from __future__ import annotations

from typing import Any


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if i == 0 or line[i - 1] != "\\":
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_cu = 0
    in_single = False
    in_double = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if i == 0 or text[i - 1] != "\\":
                in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_cu += 1
            elif ch == "}":
                depth_cu -= 1
            elif ch == sep and depth_sq == 0 and depth_cu == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"') and len(s) >= 2) or (
        s.startswith("'") and s.endswith("'") and len(s) >= 2
    ):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(p) for p in _split_top_level(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_top_level(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_scalar(k))] = _parse_scalar(v)
        return out
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    try:
        if s.isdigit() or (s.startswith("-") and s[1:].isdigit()):
            return int(s)
        return float(s)
    except ValueError:
        return s


def _split_kv(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if i == 0 or text[i - 1] != "\\":
                in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if i + 1 == len(text) or text[i + 1].isspace():
                key = text[:i].strip()
                val = text[i + 1 :].strip()
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = key[1:-1]
                return key, val
    return None


def parse_yaml_with_lines(text: str) -> tuple[dict[str, Any], dict[str, int]]:
    """Parse a YAML document into (data, line_map) mapping dotted paths to 1-based line numbers."""
    raw_lines = text.splitlines()
    entries: list[tuple[int, int, str]] = []
    for idx, raw in enumerate(raw_lines, start=1):
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        entries.append((idx, indent, cleaned.strip()))

    line_map: dict[str, int] = {}

    def parse_block(pos: int, min_indent: int, prefix: str) -> tuple[Any, int]:
        if pos >= len(entries):
            return {}, pos
        _, first_indent, first_content = entries[pos]
        if first_content.startswith("- ") or first_content == "-":
            return parse_seq(pos, first_indent, prefix)
        return parse_map(pos, first_indent, prefix)

    def parse_seq(pos: int, seq_indent: int, prefix: str) -> tuple[list[Any], int]:
        items: list[Any] = []
        while pos < len(entries):
            line_no, indent, content = entries[pos]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                pos += 1
                continue
            if not (content.startswith("- ") or content == "-"):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            item_path = f"{prefix}[{len(items)}]"
            line_map[item_path] = line_no
            pos += 1
            if not rest:
                if pos < len(entries) and entries[pos][1] > seq_indent:
                    child, pos = parse_block(pos, entries[pos][1], item_path)
                    items.append(child)
                else:
                    items.append(None)
            else:
                kv = _split_kv(rest)
                if kv is not None and not (
                    (rest.startswith('"') and rest.endswith('"'))
                    or (rest.startswith("'") and rest.endswith("'"))
                ):
                    k, v = kv
                    obj: dict[str, Any] = {}
                    kpath = f"{item_path}.{k}"
                    line_map[kpath] = line_no
                    if v:
                        obj[k] = _parse_scalar(v)
                    elif pos < len(entries) and entries[pos][1] > seq_indent + 2:
                        child, pos = parse_block(pos, entries[pos][1], kpath)
                        obj[k] = child
                    else:
                        obj[k] = None
                    while pos < len(entries) and entries[pos][1] > seq_indent:
                        sub_line, sub_ind, sub_content = entries[pos]
                        sub_kv = _split_kv(sub_content)
                        if sub_kv is None:
                            pos += 1
                            continue
                        sk, sv = sub_kv
                        skpath = f"{item_path}.{sk}"
                        line_map[skpath] = sub_line
                        pos += 1
                        if sv:
                            obj[sk] = _parse_scalar(sv)
                        elif pos < len(entries) and entries[pos][1] > sub_ind:
                            child, pos = parse_block(pos, entries[pos][1], skpath)
                            obj[sk] = child
                        else:
                            obj[sk] = None
                    items.append(obj)
                else:
                    items.append(_parse_scalar(rest))
        return items, pos

    def parse_map(pos: int, map_indent: int, prefix: str) -> tuple[dict[str, Any], int]:
        out: dict[str, Any] = {}
        while pos < len(entries):
            line_no, indent, content = entries[pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                pos += 1
                continue
            if content.startswith("- ") or content == "-":
                break
            kv = _split_kv(content)
            if kv is None:
                pos += 1
                continue
            k, v = kv
            kpath = f"{prefix}.{k}" if prefix else k
            line_map[kpath] = line_no
            pos += 1
            if v in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                while pos < len(entries) and entries[pos][1] > map_indent:
                    block_lines.append(entries[pos][2])
                    pos += 1
                out[k] = "\n".join(block_lines)
            elif v:
                out[k] = _parse_scalar(v)
            elif pos < len(entries) and entries[pos][1] > map_indent:
                child, pos = parse_block(pos, entries[pos][1], kpath)
                out[k] = child
            elif (
                pos < len(entries)
                and entries[pos][1] == map_indent
                and (entries[pos][2].startswith("- ") or entries[pos][2] == "-")
            ):
                child, pos = parse_seq(pos, map_indent, kpath)
                out[k] = child
            else:
                out[k] = None
        return out, pos

    if not entries:
        return {}, line_map
    data, _ = parse_block(0, entries[0][1], "")
    if not isinstance(data, dict):
        return {}, line_map
    return data, line_map
