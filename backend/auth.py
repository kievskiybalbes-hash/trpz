"""Auth endpoints: login (with lockout + PBKDF2 migrate-on-login), register,
change password.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from http import HTTPStatus

from backend.audit import audit, write_audit
from backend.config import (
    LOGIN_LOCKOUT_MINUTES,
    PASSWORD_HASH_ITERATIONS_CURRENT,
    PASSWORD_HASH_ITERATIONS_LEGACY,
    PUBLIC_REGISTRATION_ROLE,
    SESSION_HOURS,
    UserAlreadyExistsError,
)
from backend.db import get_connection
from backend.security import (
    create_user,
    is_account_locked,
    maybe_upgrade_password_hash,
    password_hash,
    register_failed_login,
    reset_failed_login,
    verify_password,
)
from backend.utils import now_iso, row_to_user, row_value


class AuthHandlersMixin:
    def handle_login(self, payload):
        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        if not username or not password:
            self._error("Username and password are required")
            return

        conn = get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE username=? AND is_active=1",
                (username,),
            ).fetchone()

            if row and is_account_locked(row):
                self._error(
                    "Обліковий запис тимчасово заблоковано через занадто багато невдалих спроб "
                    f"входу. Спробуйте ще раз через {LOGIN_LOCKOUT_MINUTES} хв.",
                    HTTPStatus.TOO_MANY_REQUESTS,
                )
                return

            iterations = (
                row_value(row, "password_hash_iterations", PASSWORD_HASH_ITERATIONS_LEGACY)
                if row
                else PASSWORD_HASH_ITERATIONS_CURRENT
            )
            if not row or not verify_password(
                password, row["password_salt"], row["password_hash"], iterations
            ):
                if row:
                    register_failed_login(conn, row)
                    conn.commit()
                self._error("Invalid credentials", HTTPStatus.UNAUTHORIZED)
                return

            reset_failed_login(conn, row["id"])
            maybe_upgrade_password_hash(conn, row["id"], password, iterations)

            token = secrets.token_urlsafe(32)
            expires_at = (datetime.now() + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds")
            conn.execute(
                """
                INSERT INTO sessions (token, user_id, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (token, row["id"], now_iso(), expires_at),
            )
            conn.commit()
            user = row_to_user(row)
        finally:
            conn.close()

        audit(user["id"], "login")
        self._send_json({"token": token, "user": user, "expires_at": expires_at})

    def handle_register(self, payload):
        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        if not username or not password:
            self._error("Логін і пароль обов'язкові")
            return
        if len(username) < 3:
            self._error("Логін має містити щонайменше 3 символи")
            return
        if len(password) < 6:
            self._error("Пароль має містити щонайменше 6 символів")
            return

        try:
            user_id = create_user(username, password, PUBLIC_REGISTRATION_ROLE)
        except UserAlreadyExistsError:
            self._error("Користувач з таким логіном вже існує")
            return

        audit(user_id, "register_user", {"username": username, "role": PUBLIC_REGISTRATION_ROLE})
        self._send_json({"ok": True, "role": PUBLIC_REGISTRATION_ROLE})

    def handle_change_password(self, payload):
        user = self._require_user()
        if not user:
            return

        current_password = payload.get("current_password") or ""
        new_password = payload.get("new_password") or ""
        if not current_password or not new_password:
            self._error("Поточний і новий пароль обов'язкові")
            return
        if len(new_password) < 6:
            self._error("Новий пароль має містити щонайменше 6 символів")
            return

        conn = get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE id=? AND is_active=1",
                (user["id"],),
            ).fetchone()
            iterations = (
                row_value(row, "password_hash_iterations", PASSWORD_HASH_ITERATIONS_LEGACY)
                if row
                else PASSWORD_HASH_ITERATIONS_CURRENT
            )
            if not row or not verify_password(
                current_password, row["password_salt"], row["password_hash"], iterations
            ):
                self._error("Поточний пароль неправильний", HTTPStatus.UNAUTHORIZED)
                return

            salt, digest = password_hash(new_password, iterations=PASSWORD_HASH_ITERATIONS_CURRENT)
            conn.execute(
                "UPDATE users SET password_salt=?, password_hash=?, password_hash_iterations=? WHERE id=?",
                (salt, digest, PASSWORD_HASH_ITERATIONS_CURRENT, user["id"]),
            )
            write_audit(conn, user["id"], "change_password")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True})
