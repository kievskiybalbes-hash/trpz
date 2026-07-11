"""Admin user-management endpoints: list, create, activate/deactivate, change role."""

from __future__ import annotations

from http import HTTPStatus

from backend.audit import audit
from backend.config import ROLES, UserAlreadyExistsError
from backend.db import get_connection
from backend.security import create_user
from backend.utils import int_value, row_to_user


class UserHandlersMixin:
    def handle_users(self):
        user = self._require_roles({"admin"})
        if not user:
            return

        conn = get_connection()
        try:
            rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
        finally:
            conn.close()

        self._send_json({"users": [row_to_user(row) for row in rows]})

    def handle_create_user(self, payload):
        admin = self._require_roles({"admin"})
        if not admin:
            return

        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        role = payload.get("role") or "user"
        if not username or not password:
            self._error("Username and password are required")
            return
        if role not in ROLES:
            self._error("Invalid role")
            return

        try:
            created_id = create_user(username, password, role)
        except UserAlreadyExistsError:
            self._error("User already exists")
            return

        audit(admin["id"], "create_user", {"user_id": created_id, "username": username, "role": role})
        self._send_json({"ok": True})

    def handle_set_user_active(self, payload):
        admin = self._require_roles({"admin"})
        if not admin:
            return

        user_id = int_value(payload.get("user_id"))
        if user_id is None:
            self._error("user_id is required")
            return
        is_active = 1 if payload.get("is_active") else 0
        if user_id == admin["id"] and not is_active:
            self._error("Admin cannot deactivate own account")
            return

        conn = get_connection()
        try:
            cursor = conn.execute("UPDATE users SET is_active=? WHERE id=?", (is_active, user_id))
            if cursor.rowcount == 0:
                conn.rollback()
                self._error("User not found", HTTPStatus.NOT_FOUND)
                return
            conn.commit()
        finally:
            conn.close()

        audit(admin["id"], "set_user_active", {"user_id": user_id, "is_active": is_active})
        self._send_json({"ok": True})

    def handle_change_user_role(self, payload):
        admin = self._require_roles({"admin"})
        if not admin:
            return

        user_id = int_value(payload.get("user_id"))
        if user_id is None:
            self._error("user_id is required")
            return
        role = payload.get("role") or ""
        if role not in ROLES:
            self._error("Invalid role")
            return
        if user_id == admin["id"] and role != admin["role"]:
            self._error("Admin cannot change own role")
            return

        conn = get_connection()
        try:
            cursor = conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
            if cursor.rowcount == 0:
                conn.rollback()
                self._error("User not found", HTTPStatus.NOT_FOUND)
                return
            conn.commit()
        finally:
            conn.close()

        audit(admin["id"], "change_user_role", {"user_id": user_id, "role": role})
        self._send_json({"ok": True})
