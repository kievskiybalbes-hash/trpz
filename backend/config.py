"""Server configuration: environment loading and every tunable constant.

Loads DATABASE_URL (and any other setting) from a per-user .env file - see
:func:`load_environment_config` for exactly where that file lives and why
there is deliberately no fallback to a file sitting next to the script or
bundled executable.
"""

from __future__ import annotations

import logging
import os
import sys

from dotenv import load_dotenv

from app_paths import (
    ENV_FILE_PATH,
    LEGACY_DATABASE_URL_FILE_PATH,
    SERVER_DATA_DIR,
    SERVER_DB_PATH,
    ensure_app_data_dirs,
)

logger = logging.getLogger(__name__)


HOST = os.environ.get("SERVER_HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT") or os.environ.get("SERVER_PORT") or "8080")
DATA_DIR = SERVER_DATA_DIR
DB_FILE = SERVER_DB_PATH
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB") or "512")
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
SESSION_HOURS = 12
DATABASE_URL_ENV = "DATABASE_URL"

# How long (seconds) a request handler will block on a single socket
# read/write before giving up. Without this, a client that opens a
# connection and trickles bytes in very slowly (or not at all) can tie up a
# handler thread indefinitely (Slowloris-style DoS).
REQUEST_SOCKET_TIMEOUT_SECONDS = 60

# Upper bound on the JSON request body for every endpoint EXCEPT
# /api/analyze-file (which has its own, much larger, encoded_upload_limit_bytes()).
# Keeps a malicious/broken client from forcing the server to buffer an
# unbounded body into memory on a plain login/CRUD request.
DEFAULT_JSON_BODY_LIMIT_BYTES = 2 * 1024 * 1024

# When a request body is rejected for being too large, its bytes are still
# sitting unread in the socket's receive buffer. Responding without reading
# them first can make the OS reset the TCP connection (Windows in particular
# sends a hard RST instead of a graceful close when unread data remains),
# so the client never even sees the error response - it just sees a broken
# connection. Draining bounded oversized bodies avoids that; bodies beyond
# this cap are rejected without draining (a rare/abusive case where a clean
# error response is a lesser concern than reading many extra megabytes).
MAX_DRAINABLE_OVERSIZED_BODY_BYTES = 16 * 1024 * 1024
REQUEST_DRAIN_CHUNK_BYTES = 64 * 1024

# base64 inflates payload size by ~4/3; this ratio (with headroom) is the
# single source of truth for "is this encoded upload too big" checks.
BASE64_SIZE_OVERHEAD_RATIO = 1.38
BASE64_SIZE_OVERHEAD_MARGIN_BYTES = 64 * 1024

# PBKDF2-HMAC-SHA256 iteration counts for password hashing. The iteration
# count that was used for a given row is now stored alongside its hash
# (users.password_hash_iterations, see schema.migrate_users_schema()), so it
# is safe to raise PASSWORD_HASH_ITERATIONS_CURRENT going forward: existing
# rows keep validating against their own stored count, and get transparently
# re-hashed with the current, higher count on their next successful login
# (see security.maybe_upgrade_password_hash()). PASSWORD_HASH_ITERATIONS_LEGACY
# is only the historical value baked into rows created before this migration
# existed.
PASSWORD_HASH_ITERATIONS_LEGACY = 120_000
PASSWORD_HASH_ITERATIONS_CURRENT = 600_000

# Login brute-force protection: after this many consecutive failed attempts
# for an account, further logins are rejected for LOGIN_LOCKOUT_MINUTES,
# regardless of whether the password is now correct. A successful login
# resets the counter.
MAX_FAILED_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_MINUTES = 15

# Coarse in-memory rate limiting for /api/login and /api/register: at most
# this many requests per source IP within the rolling window. This is a
# best-effort, process-local guard against scripted abuse (resets on
# restart); the DB-backed account lockout above is the durable protection.
RATE_LIMIT_MAX_REQUESTS = 10
RATE_LIMIT_WINDOW_SECONDS = 60

ROLES = {"user", "manager", "admin"}
PUBLIC_REGISTRATION_ROLE = "user"
SUPPORT_STATUSES = {"очікування", "в роботі", "вирішено", "закрито"}
SUPPORT_STATUS_WAITING = "очікування"
SUPPORT_PRIORITIES = {"низький", "середній", "високий", "критичний"}

# Allowlists for the table/column names that are ever interpolated into SQL
# via f-strings below. Never derived from request input - kept as explicit
# constants so that stays true by construction, not just by convention.
DICTIONARY_TABLES = frozenset({"malware_families", "threat_types", "sources"})
LINK_TABLES = frozenset({"sample_indicator_links", "incident_sample_links", "incident_indicator_links"})

# --- Connection resilience (shared by SQLite and PostgreSQL) ---------------
DB_CONNECT_MAX_RETRIES = 3
DB_CONNECT_RETRY_BACKOFF_SECONDS = 0.5

# SQLite: WAL mode lets readers and a writer proceed concurrently instead of
# blocking each other outright; busy_timeout makes SQLite itself retry a
# blocked write for up to this long (ms) before raising "database is locked",
# instead of failing immediately.
SQLITE_BUSY_TIMEOUT_MS = 5000

# PostgreSQL: a small connection pool avoids opening/tearing down a TCP+TLS
# connection on every single request; connect_timeout bounds how long a
# connection attempt can hang if the database is unreachable.
POSTGRES_POOL_MIN_CONN = 1
POSTGRES_POOL_MAX_CONN = int(os.environ.get("DATABASE_POOL_MAX") or "10")
POSTGRES_CONNECT_TIMEOUT_SECONDS = 10


class UserAlreadyExistsError(RuntimeError):
    """Raised by security.create_user() on a duplicate username."""


def app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def load_environment_config() -> None:
    """Load DATABASE_URL (and any other config) from a per-user .env file.

    Deliberately does NOT look next to the script/executable (app_dir()) or
    inside the PyInstaller bundle (sys._MEIPASS): that pattern is what used
    to let a leftover database_url.txt in the source tree get picked up
    silently by any local `python server.py` run, including pointing a dev
    machine at a production database by accident. The only file-based source
    now is the per-user, writable app-data directory; a real process
    environment variable always takes precedence over the .env file's value
    (python-dotenv's default: it never overrides an already-set variable).
    """
    ensure_app_data_dirs()
    load_dotenv(ENV_FILE_PATH)
    if os.path.exists(LEGACY_DATABASE_URL_FILE_PATH):
        logger.warning(
            "Знайдено застарілий %s - він більше НЕ використовується для читання DATABASE_URL. "
            "Перенесіть рядок підключення у %s у форматі DATABASE_URL=... "
            "або задайте змінну середовища DATABASE_URL.",
            LEGACY_DATABASE_URL_FILE_PATH,
            ENV_FILE_PATH,
        )


def database_url() -> str:
    """DATABASE_URL from the process environment only (populated either by a
    real system/CI environment variable, or by load_environment_config()
    reading the per-user .env file - see that function's docstring for why
    there is no file lookup here directly).
    """
    return os.environ.get(DATABASE_URL_ENV, "").strip()


def encoded_upload_limit_bytes() -> int:
    """Max size (bytes) of a base64-encoded upload, including its JSON envelope."""
    return int(MAX_UPLOAD_BYTES * BASE64_SIZE_OVERHEAD_RATIO) + BASE64_SIZE_OVERHEAD_MARGIN_BYTES
