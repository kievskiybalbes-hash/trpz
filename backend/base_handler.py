"""Base HTTP request handler: JSON I/O, oversized-body draining, auth
helpers. Every domain-specific handler mixin (backend/auth.py,
backend/scans.py, ...) assumes these methods are available via ``self``.
"""

from __future__ import annotations

import json
import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

from backend.config import (
    DEFAULT_JSON_BODY_LIMIT_BYTES,
    MAX_DRAINABLE_OVERSIZED_BODY_BYTES,
    MAX_UPLOAD_MB,
    REQUEST_DRAIN_CHUNK_BYTES,
    REQUEST_SOCKET_TIMEOUT_SECONDS,
    encoded_upload_limit_bytes,
)
from backend.db import get_connection
from backend.utils import now_iso, row_to_user
from version import APP_NAME, APP_VERSION

logger = logging.getLogger(__name__)


class BaseAPIHandler(BaseHTTPRequestHandler):
    """Shared plumbing: no route dispatch here (see backend.middleware)."""

    server_version = f"{APP_NAME}-Server/{APP_VERSION}"
    # Per-socket-operation timeout (see REQUEST_SOCKET_TIMEOUT_SECONDS docstring).
    timeout = REQUEST_SOCKET_TIMEOUT_SECONDS

    def log_message(self, format, *args):
        logger.info("%s %s", self.address_string(), format % args)

    def _send_json(self, payload, status=HTTPStatus.OK):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, message, status=HTTPStatus.BAD_REQUEST):
        self._send_json({"error": message}, status)

    def _drain_request_body(self, length):
        """Read and discard up to length bytes so a client that already
        started (or is still) sending an oversized body gets to complete its
        write and receive our error response, instead of the connection
        being abruptly reset. See MAX_DRAINABLE_OVERSIZED_BODY_BYTES.
        """
        if length > MAX_DRAINABLE_OVERSIZED_BODY_BYTES:
            self.close_connection = True
            return
        remaining = length
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(REQUEST_DRAIN_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            self.close_connection = True

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        path = urlparse(self.path).path
        if path == "/api/analyze-file":
            if length > encoded_upload_limit_bytes():
                self._drain_request_body(length)
                raise ValueError(f"Файл завеликий. Максимальний розмір: {MAX_UPLOAD_MB} MB")
        elif length > DEFAULT_JSON_BODY_LIMIT_BYTES:
            self._drain_request_body(length)
            raise ValueError("Тіло запиту завелике")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON: {exc}") from exc

    def _auth_user(self):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        token = header.split(" ", 1)[1].strip()
        conn = get_connection()
        try:
            row = conn.execute(
                """
                SELECT users.*
                FROM sessions
                JOIN users ON users.id = sessions.user_id
                WHERE sessions.token=? AND sessions.expires_at > ? AND users.is_active=1
                """,
                (token, now_iso()),
            ).fetchone()
            return row_to_user(row) if row else None
        finally:
            conn.close()

    def _require_user(self):
        user = self._auth_user()
        if not user:
            self._error("Authentication required", HTTPStatus.UNAUTHORIZED)
            return None
        return user

    def _require_roles(self, roles):
        user = self._require_user()
        if not user:
            return None
        if user["role"] not in roles:
            self._error("Forbidden", HTTPStatus.FORBIDDEN)
            return None
        return user

    def do_OPTIONS(self):
        self._send_json({"ok": True})
