"""Threat-intel report endpoints (list/create)."""

from __future__ import annotations

from backend.audit import audit
from backend.db import execute_insert_returning_id, get_connection
from backend.utils import get_or_create_named, int_value, now_iso, query_limit, row_to_report, text_value


class ReportHandlersMixin:
    def handle_reports(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = """
                WHERE LOWER(reports.title) LIKE ?
                   OR LOWER(COALESCE(reports.report_type, '')) LIKE ?
                   OR LOWER(COALESCE(sources.name, '')) LIKE ?
                   OR LOWER(COALESCE(reports.summary, '')) LIKE ?
            """
            params = [pattern, pattern, pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT reports.*, sources.name AS source_name, users.username AS created_by_username
                FROM reports
                LEFT JOIN sources ON sources.id = reports.source_id
                LEFT JOIN users ON users.id = reports.created_by
                {where}
                ORDER BY reports.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"reports": [row_to_report(row) for row in rows]})

    def handle_create_report(self, payload):
        user = self._require_user()
        if not user:
            return

        title = text_value(payload.get("title"))
        if not title:
            self._error("Назва звіту обов'язкова")
            return

        source_name = text_value(payload.get("source") or payload.get("source_name"))
        conn = get_connection()
        try:
            source_id = int_value(payload.get("source_id"))
            if not source_id and source_name:
                source_id = get_or_create_named(conn, "sources", source_name)
            report_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO reports (
                    title, report_type, url, source_id, summary, created_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    title,
                    text_value(payload.get("report_type")),
                    text_value(payload.get("url")),
                    source_id,
                    text_value(payload.get("summary")),
                    user["id"],
                    now_iso(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_report", {"report_id": report_id, "title": title})
        self._send_json({"ok": True, "id": report_id})
