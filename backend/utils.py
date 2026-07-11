"""Small stateless helpers shared across handlers: value coercion, row-to-dict
projections, indicator parsing, and the dictionary/link-table upsert helpers.
"""

from __future__ import annotations

import json
from datetime import datetime
from decimal import Decimal

from backend.config import DICTIONARY_TABLES, LINK_TABLES
from backend.db import execute_insert_returning_id, use_postgres


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def to_json_value(value):
    if isinstance(value, Decimal):
        return float(value)
    return value


def row_to_plain_dict(row):
    # NOTE: `for key in row.keys()`, not `for key in row` - sqlite3.Row
    # iterates its *values* when iterated directly, not column names.
    return {key: to_json_value(row[key]) for key in row.keys()}  # noqa: SIM118


def row_value(row, key, default=None):
    """Read ``row[key]`` if that column is present, else ``default``.

    Row objects from both backends expose ``.keys()`` and ``[]`` indexing,
    but only the PostgreSQL one (RealDictRow, a dict subclass) supports
    ``.get()`` - ``sqlite3.Row`` does not. Likewise, ``key in row`` is
    *not* a safe substitute for ``key in row.keys()``: for ``sqlite3.Row``,
    ``in`` tests the row's *values*, not its column names, since the type
    behaves like a sequence there. This helper is correct for both.
    """
    return row[key] if key in row.keys() else default  # noqa: SIM118


def number_or_zero(value):
    if value is None:
        return 0
    if isinstance(value, Decimal):
        return float(value)
    return value


def row_to_user(row):
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
        "created_at": row["created_at"],
    }


def row_to_scan(row, include_json=False):
    scan = {
        "id": row["id"],
        "user_id": row["user_id"],
        "username": row_value(row, "username", ""),
        "filename": row["filename"],
        "extension": row["extension"],
        "size_bytes": row["size_bytes"],
        "mime_type": row["mime_type"],
        "file_type": row["file_type"],
        "md5": row["md5"],
        "sha1": row["sha1"],
        "sha256": row["sha256"],
        "entropy": to_json_value(row["entropy"]),
        "risk_level": row["risk_level"],
        "risk_score": row["risk_score"],
        "created_at": row["created_at"],
    }
    if include_json:
        scan["signals"] = json.loads(row["signals_json"] or "[]")
        scan["metadata"] = json.loads(row["metadata_json"] or "{}")
    return scan


def text_value(value):
    return str(value or "").strip()


def optional_text(value):
    value = text_value(value)
    return value or None


def normalize_support_status(value):
    value = text_value(value).lower().replace("_", " ")
    aliases = {
        "очікування": "очікування",
        "очікує": "очікування",
        "waiting": "очікування",
        "pending": "очікування",
        "в обробці": "в роботі",
        "в роботі": "в роботі",
        "обробка": "в роботі",
        "processing": "в роботі",
        "in progress": "в роботі",
        "вирішено": "вирішено",
        "виконано": "вирішено",
        "resolved": "вирішено",
        "done": "вирішено",
        "completed": "вирішено",
        "закрито": "закрито",
        "closed": "закрито",
    }
    return aliases.get(value, "")


def normalize_support_priority(value):
    value = text_value(value).lower().replace("_", " ")
    aliases = {
        "низький": "низький",
        "low": "низький",
        "середній": "середній",
        "medium": "середній",
        "високий": "високий",
        "high": "високий",
        "критичний": "критичний",
        "critical": "критичний",
    }
    return aliases.get(value, "")


def int_value(value):
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def query_limit(query, default=100, maximum=500):
    try:
        value = int((query.get("limit") or [str(default)])[0])
    except (TypeError, ValueError):
        value = default
    return max(1, min(value, maximum))


def get_or_create_named(conn, table, name, extra=None):
    name = text_value(name)
    if not name:
        return None
    if table not in DICTIONARY_TABLES:
        raise ValueError("Unsupported dictionary table")

    row = conn.execute(f"SELECT id FROM {table} WHERE LOWER(name)=LOWER(?)", (name,)).fetchone()
    if row:
        return row["id"]

    extra = extra or {}
    columns = ["name", "created_at"]
    params = [name, now_iso()]
    for key, value in extra.items():
        if value not in (None, ""):
            columns.append(key)
            params.append(value)

    placeholders = ", ".join("?" for _ in columns)
    sql = f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})"
    return execute_insert_returning_id(conn, sql, params)


def infer_indicator_type(value):
    value = text_value(value)
    lowered = value.lower()
    if len(value) == 32 and all(char in "0123456789abcdefABCDEF" for char in value):
        return "md5"
    if len(value) == 40 and all(char in "0123456789abcdefABCDEF" for char in value):
        return "sha1"
    if len(value) == 64 and all(char in "0123456789abcdefABCDEF" for char in value):
        return "sha256"
    if lowered.startswith(("http://", "https://")):
        return "url"
    if "@" in value and "." in value:
        return "email"
    parts = value.split(".")
    if len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
        return "ip"
    if "." in value:
        return "domain"
    return "custom"


def parse_indicator_lines(raw):
    if isinstance(raw, list):
        items = raw
    else:
        text = text_value(raw)
        for separator in (",", ";"):
            text = text.replace(separator, "\n")
        items = [line.strip() for line in text.splitlines()]

    parsed = []
    for item in items:
        if isinstance(item, dict):
            value = text_value(item.get("value"))
            indicator_type = text_value(
                item.get("indicator_type") or item.get("type")
            ) or infer_indicator_type(value)
        else:
            value = text_value(item)
            indicator_type = ""
            if ":" in value and not value.lower().startswith(("http://", "https://")):
                maybe_type, maybe_value = value.split(":", 1)
                if 1 <= len(maybe_type.strip()) <= 24 and maybe_value.strip():
                    indicator_type = maybe_type.strip().lower()
                    value = maybe_value.strip()
            indicator_type = indicator_type or infer_indicator_type(value)

        if value:
            parsed.append({"indicator_type": indicator_type, "value": value})
    return parsed


def insert_link(conn, table, first_column, second_column, first_id, second_id):
    if not first_id or not second_id:
        return
    if table not in LINK_TABLES:
        raise ValueError("Unsupported link table")
    if use_postgres():
        sql = f"INSERT INTO {table} ({first_column}, {second_column}) " "VALUES (?, ?) ON CONFLICT DO NOTHING"
    else:
        sql = f"INSERT OR IGNORE INTO {table} ({first_column}, {second_column}) VALUES (?, ?)"
    conn.execute(sql, (first_id, second_id))


def get_or_create_indicator(conn, indicator_type, value, source_id=None, user_id=None, description=""):
    indicator_type = text_value(indicator_type).lower() or infer_indicator_type(value)
    value = text_value(value)
    if not value:
        return None

    row = conn.execute(
        "SELECT id FROM indicators WHERE LOWER(indicator_type)=LOWER(?) AND value=?",
        (indicator_type, value),
    ).fetchone()
    if row:
        return row["id"]

    return execute_insert_returning_id(
        conn,
        """
        INSERT INTO indicators (
            indicator_type, value, description, source_id, first_seen, last_seen,
            confidence, created_by, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            indicator_type,
            value,
            description,
            source_id,
            now_iso(),
            now_iso(),
            "medium",
            user_id,
            now_iso(),
        ),
    )


def row_to_malware_sample(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "alt_name": row["alt_name"],
        "family": row["family_name"],
        "threat_type": row["threat_type_name"],
        "description": row["description"],
        "platform": row["platform"],
        "file_format": row["file_format"],
        "size_bytes": row["size_bytes"],
        "md5": row["md5"],
        "sha1": row["sha1"],
        "sha256": row["sha256"],
        "discovered_at": row["discovered_at"],
        "source": row["source_name"],
        "danger_level": row["danger_level"],
        "status": row["status"],
        "analyst_comment": row["analyst_comment"],
        "created_by": row["created_by_username"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "ioc_count": row["ioc_count"],
    }


def row_to_indicator(row):
    return {
        "id": row["id"],
        "indicator_type": row["indicator_type"],
        "value": row["value"],
        "description": row["description"],
        "source": row["source_name"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "confidence": row["confidence"],
        "created_by": row["created_by_username"],
        "created_at": row["created_at"],
    }


def row_to_incident(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "incident_code": row["incident_code"],
        "incident_date": row["incident_date"],
        "description": row["description"],
        "severity": row["severity"],
        "status": row["status"],
        "affected_assets": row["affected_assets"],
        "impact": row["impact"],
        "responsible": row["responsible"],
        "conclusion": row["conclusion"],
        "created_by": row["created_by_username"],
        "created_at": row["created_at"],
        "sample_count": row["sample_count"],
        "ioc_count": row["ioc_count"],
    }


def row_to_asset(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "asset_type": row["asset_type"],
        "owner": row["owner"],
        "notes": row["notes"],
        "created_at": row["created_at"],
    }


def row_to_report(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "report_type": row["report_type"],
        "url": row["url"],
        "source": row["source_name"],
        "summary": row["summary"],
        "created_by": row["created_by_username"],
        "created_at": row["created_at"],
    }


def row_to_dictionary_item(row):
    return row_to_plain_dict(row)


def row_to_support_ticket(row):
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "username": row_value(row, "username", ""),
        "subject": row["subject"],
        "category": row_value(row, "category", ""),
        "priority": row_value(row, "priority", ""),
        "description": row_value(row, "description", ""),
        "status": row["status"],
        "is_deleted": bool(row_value(row, "is_deleted", False)),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "closed_at": row["closed_at"],
        "message_count": row_value(row, "message_count", 0),
        "last_message_at": row_value(row, "last_message_at", ""),
        "last_message": row_value(row, "last_message", ""),
    }


def row_to_support_message(row):
    return {
        "id": row["id"],
        "ticket_id": row["ticket_id"],
        "user_id": row["user_id"],
        "username": row_value(row, "username", ""),
        "role": row_value(row, "role", ""),
        "message": row["message"],
        "created_at": row["created_at"],
        "message_type": row_value(row, "message_type", "user"),
        "is_deleted": bool(row_value(row, "is_deleted", False)),
    }


def row_to_support_audit(row):
    return {
        "id": row["id"],
        "ticket_id": row["ticket_id"],
        "actor_user_id": row["actor_user_id"],
        "actor_username": row_value(row, "actor_username", ""),
        "actor_role": row_value(row, "actor_role", ""),
        "ticket_subject": row_value(row, "ticket_subject", ""),
        "ticket_owner": row_value(row, "ticket_owner", ""),
        "action": row["action"],
        "old_status": row["old_status"],
        "new_status": row["new_status"],
        "details": json.loads(row["details"] or "{}"),
        "created_at": row["created_at"],
    }
