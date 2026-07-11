"""Pure formatting/parsing helpers with no Tk or app-state dependency."""

from __future__ import annotations

import json


def parse_drop_paths(data):
    paths = []
    cur = ""
    in_brace = False

    for ch in data:
        if ch == "{":
            in_brace = True
            cur = ""
            continue
        if ch == "}":
            in_brace = False
            paths.append(cur)
            cur = ""
            continue
        if in_brace:
            cur += ch
        elif ch.isspace():
            if cur:
                paths.append(cur)
                cur = ""
        else:
            cur += ch

    if cur:
        paths.append(cur)
    return [path for path in paths if path]


def format_bytes(size):
    try:
        size = int(size)
    except (TypeError, ValueError):
        return str(size or "")

    units = ["Б", "КБ", "МБ", "ГБ"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "Б" else f"{int(value)} {unit}"
        value /= 1024
    return str(size)


def stringify(value, limit=500):
    if value is None:
        return ""
    text = json.dumps(value, ensure_ascii=False, indent=2) if isinstance(value, dict | list) else str(value)
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def int_value(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
