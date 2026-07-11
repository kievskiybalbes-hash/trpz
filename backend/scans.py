"""File-scan endpoints: analyze-file, scan history, manager statistics."""

from __future__ import annotations

import base64
import json
import os
from http import HTTPStatus

from backend.audit import audit
from backend.config import MAX_UPLOAD_BYTES, MAX_UPLOAD_MB
from backend.db import execute_insert_returning_id, get_connection
from backend.utils import now_iso, number_or_zero, query_limit, row_to_plain_dict, row_to_scan
from file_parser import analyze_file_bytes


class ScanHandlersMixin:
    def handle_analyze_file(self, payload):
        user = self._require_user()
        if not user:
            return

        filename = os.path.basename(payload.get("filename") or "uploaded.bin")
        encoded = payload.get("content_base64") or ""
        if "," in encoded and encoded[:80].lower().startswith("data:"):
            encoded = encoded.split(",", 1)[1]

        if not encoded:
            self._error("Вміст файлу обов'язковий")
            return

        if len(encoded) > int(MAX_UPLOAD_BYTES * 1.37):
            self._error(
                f"Файл завеликий. Максимальний розмір: {MAX_UPLOAD_MB} MB",
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return

        try:
            data = base64.b64decode(encoded, validate=True)
        except ValueError:
            self._error("Некоректний вміст файлу")
            return

        if len(data) > MAX_UPLOAD_BYTES:
            self._error(
                f"Файл завеликий. Максимальний розмір: {MAX_UPLOAD_MB} MB",
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return

        report = analyze_file_bytes(data, filename)
        conn = get_connection()
        try:
            scan_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO file_scans (
                    user_id, filename, extension, size_bytes, mime_type, file_type,
                    md5, sha1, sha256, entropy, risk_level, risk_score,
                    signals_json, metadata_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user["id"],
                    report["filename"],
                    report["extension"],
                    report["size_bytes"],
                    report["mime_type"],
                    report["file_type"],
                    report["md5"],
                    report["sha1"],
                    report["sha256"],
                    report["entropy"],
                    report["risk_level"],
                    report["risk_score"],
                    json.dumps(report["signals"], ensure_ascii=False),
                    json.dumps(report["metadata"], ensure_ascii=False),
                    now_iso(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        audit(
            user["id"],
            "analyze_file",
            {"scan_id": scan_id, "filename": filename, "risk_score": report["risk_score"]},
        )
        report["scan_id"] = scan_id
        self._send_json({"scan": report})

    def handle_scans(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        include_json = (query.get("include_json") or ["0"])[0] == "1"

        if user["role"] == "manager":
            where = ""
            params = []
        else:
            where = "WHERE file_scans.user_id=?"
            params = [user["id"]]

        params.append(limit)
        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT file_scans.*, users.username
                FROM file_scans
                JOIN users ON users.id = file_scans.user_id
                {where}
                ORDER BY file_scans.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"scans": [row_to_scan(row, include_json) for row in rows]})

    def handle_stats(self):
        user = self._require_roles({"manager"})
        if not user:
            return

        conn = get_connection()
        try:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN risk_level='Високий ризик' THEN 1 ELSE 0 END) AS high,
                    SUM(CASE WHEN risk_level='Середній ризик' THEN 1 ELSE 0 END) AS medium,
                    SUM(CASE WHEN risk_level='Низький ризик' THEN 1 ELSE 0 END) AS low,
                    AVG(risk_score) AS avg_score
                FROM file_scans
                """
            ).fetchone()

            by_extension = conn.execute(
                """
                SELECT COALESCE(NULLIF(extension, ''), '(без розширення)') AS label,
                       COUNT(*) AS count,
                       ROUND(AVG(risk_score), 1) AS avg_score
                FROM file_scans
                GROUP BY COALESCE(NULLIF(extension, ''), '(без розширення)')
                ORDER BY count DESC, avg_score DESC
                LIMIT 10
                """
            ).fetchall()

            by_day = conn.execute(
                """
                SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS count
                FROM file_scans
                GROUP BY day
                ORDER BY day DESC
                LIMIT 14
                """
            ).fetchall()

            high_risk = conn.execute(
                """
                SELECT file_scans.*, users.username
                FROM file_scans
                JOIN users ON users.id = file_scans.user_id
                ORDER BY risk_score DESC, created_at DESC
                LIMIT 10
                """
            ).fetchall()

            by_user = conn.execute(
                """
                SELECT users.username,
                       COUNT(file_scans.id) AS count,
                       MAX(file_scans.risk_score) AS max_score,
                       ROUND(AVG(file_scans.risk_score), 1) AS avg_score
                FROM file_scans
                JOIN users ON users.id = file_scans.user_id
                GROUP BY users.id
                ORDER BY count DESC, max_score DESC
                LIMIT 10
                """
            ).fetchall()
        finally:
            conn.close()

        self._send_json(
            {
                "totals": {
                    "total": totals["total"] or 0,
                    "high": totals["high"] or 0,
                    "medium": totals["medium"] or 0,
                    "low": totals["low"] or 0,
                    "avg_score": round(number_or_zero(totals["avg_score"]), 1),
                },
                "by_extension": [row_to_plain_dict(row) for row in by_extension],
                "by_day": [row_to_plain_dict(row) for row in by_day],
                "by_user": [row_to_plain_dict(row) for row in by_user],
                "high_risk": [row_to_scan(row) for row in high_risk],
            }
        )
