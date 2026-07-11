"""Audit-log writers: generic action log and the support-ticket-specific log."""

from __future__ import annotations

import json

from backend.db import get_connection
from backend.utils import now_iso


def write_audit(conn, user_id, action, details=None):
    conn.execute(
        """
        INSERT INTO audit_logs (user_id, action, details, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (user_id, action, json.dumps(details or {}, ensure_ascii=False), now_iso()),
    )


def audit(user_id, action, details=None):
    conn = get_connection()
    try:
        write_audit(conn, user_id, action, details)
        conn.commit()
    finally:
        conn.close()


def write_support_audit(
    conn, ticket_id, actor_user_id, action, old_status=None, new_status=None, details=None
):
    conn.execute(
        """
        INSERT INTO support_audit (
            ticket_id, actor_user_id, action, old_status, new_status, details, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ticket_id,
            actor_user_id,
            action,
            old_status,
            new_status,
            json.dumps(details or {}, ensure_ascii=False),
            now_iso(),
        ),
    )
