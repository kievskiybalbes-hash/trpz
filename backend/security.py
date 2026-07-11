"""Password hashing/verification (with transparent PBKDF2 iteration
migration), login-lockout bookkeeping, and request rate limiting.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta

from backend.config import (
    LOGIN_LOCKOUT_MINUTES,
    MAX_FAILED_LOGIN_ATTEMPTS,
    PASSWORD_HASH_ITERATIONS_CURRENT,
    PASSWORD_HASH_ITERATIONS_LEGACY,
    RATE_LIMIT_MAX_REQUESTS,
    RATE_LIMIT_WINDOW_SECONDS,
    ROLES,
    UserAlreadyExistsError,
)
from backend.db import execute_insert_returning_id, get_connection, is_unique_error
from backend.utils import now_iso, row_value


def password_hash(password, salt=None, iterations=PASSWORD_HASH_ITERATIONS_CURRENT):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        iterations,
    ).hex()
    return salt, digest


def create_user(username, password, role="user", is_active=1):
    if role not in ROLES:
        raise ValueError("Unknown role")
    salt, digest = password_hash(password, iterations=PASSWORD_HASH_ITERATIONS_CURRENT)
    conn = get_connection()
    try:
        created_id = execute_insert_returning_id(
            conn,
            """
            INSERT INTO users (
                username, password_salt, password_hash, password_hash_iterations,
                role, is_active, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (username, salt, digest, PASSWORD_HASH_ITERATIONS_CURRENT, role, is_active, now_iso()),
        )
        conn.commit()
        return created_id
    except Exception as exc:
        conn.rollback()
        if is_unique_error(exc):
            raise UserAlreadyExistsError from exc
        raise
    finally:
        conn.close()


def verify_password(password, salt, expected, iterations=PASSWORD_HASH_ITERATIONS_LEGACY):
    _salt, digest = password_hash(password, salt, iterations=iterations)
    return secrets.compare_digest(digest, expected)


def maybe_upgrade_password_hash(conn, user_id, password, current_iterations):
    """Transparently re-hash a just-verified password with the current,
    higher PBKDF2 iteration count if the stored row still uses an older one.

    Called only right after a successful login, so we know ``password`` is
    correct; this never changes what a user's password *is*, only how many
    iterations protect it at rest.
    """
    if current_iterations >= PASSWORD_HASH_ITERATIONS_CURRENT:
        return
    salt, digest = password_hash(password, iterations=PASSWORD_HASH_ITERATIONS_CURRENT)
    conn.execute(
        "UPDATE users SET password_salt=?, password_hash=?, password_hash_iterations=? WHERE id=?",
        (salt, digest, PASSWORD_HASH_ITERATIONS_CURRENT, user_id),
    )


def is_account_locked(row):
    """True if this users row is currently within its login-lockout window.

    ``locked_until`` only exists on a row once the login-lockout schema
    migration (schema.migrate_users_schema) has run against that database.
    Use row_value() rather than row["locked_until"] so a row read before/
    without that migration (e.g. the very first request against a database
    that predates this feature) degrades to "not locked" instead of raising
    KeyError/IndexError and turning into an HTTP 500.
    """
    locked_until = row_value(row, "locked_until")
    if not locked_until:
        return False
    try:
        return datetime.fromisoformat(locked_until) > datetime.now()
    except ValueError:
        return False


def register_failed_login(conn, row):
    """Increment the failed-attempt counter for ``row`` and lock the account
    for LOGIN_LOCKOUT_MINUTES once MAX_FAILED_LOGIN_ATTEMPTS is reached.
    """
    attempts = (row_value(row, "failed_login_attempts", 0) or 0) + 1
    locked_until = None
    if attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
        locked_until = (datetime.now() + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)).isoformat(
            timespec="seconds"
        )
    conn.execute(
        "UPDATE users SET failed_login_attempts=?, locked_until=? WHERE id=?",
        (attempts, locked_until, row["id"]),
    )


def reset_failed_login(conn, user_id):
    conn.execute(
        "UPDATE users SET failed_login_attempts=0, locked_until=NULL WHERE id=?",
        (user_id,),
    )


_rate_limit_lock = threading.Lock()
_rate_limit_hits = defaultdict(deque)


def check_rate_limit(client_key):
    """Sliding-window rate limit shared by /api/login and /api/register.

    Returns True if the request is allowed, False if ``client_key`` has
    exceeded RATE_LIMIT_MAX_REQUESTS within RATE_LIMIT_WINDOW_SECONDS.
    Process-local and reset on restart by design (see the constants'
    docstring) - the durable protection is the DB-backed account lockout.
    """
    now = time.monotonic()
    window_start = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_limit_lock:
        hits = _rate_limit_hits[client_key]
        while hits and hits[0] < window_start:
            hits.popleft()
        if len(hits) >= RATE_LIMIT_MAX_REQUESTS:
            return False
        hits.append(now)
        return True
