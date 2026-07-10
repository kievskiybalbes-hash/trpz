"""HTTP API server: auth, file-scan storage, threat-intel knowledge base, support desk.

Runs either embedded (spawned by desktop_app.py on a background thread) or
standalone (``python server.py``). Storage is SQLite by default, or
PostgreSQL when a ``DATABASE_URL`` is configured (see :func:`database_url`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta
from decimal import Decimal
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from app_paths import DATABASE_URL_PATH, SERVER_DATA_DIR, SERVER_DB_PATH, ensure_app_data_dirs
from file_parser import analyze_file_bytes
from logging_config import setup_logging
from version import APP_NAME, APP_VERSION
from vt_api import VirusTotalClient, VirusTotalError, extract_attributes, extract_stats, has_api_key

logger = logging.getLogger(__name__)


HOST = os.environ.get("SERVER_HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT") or os.environ.get("SERVER_PORT") or "8080")
DATA_DIR = SERVER_DATA_DIR
DB_FILE = SERVER_DB_PATH
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB") or "512")
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
SESSION_HOURS = 12
DATABASE_URL_ENV = "DATABASE_URL"
DATABASE_URL_FILE = "database_url.txt"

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

# PBKDF2-HMAC-SHA256 iteration count for password hashing. NOTE: this value
# is baked into every already-stored password hash (the iteration count is
# not stored per-row), so it cannot be raised without a migration that
# re-hashes existing users on their next successful login. Left at the
# original value intentionally; raising it is a follow-up task, not a
# drop-in constant change.
PASSWORD_HASH_ITERATIONS = 120_000

ROLES = {"user", "manager", "admin"}
PUBLIC_REGISTRATION_ROLE = "user"
SUPPORT_STATUSES = {"очікування", "в роботі", "вирішено", "закрито"}
SUPPORT_STATUS_WAITING = "очікування"
SUPPORT_PRIORITIES = {"низький", "середній", "високий", "критичний"}

# Allowlists for the table/column names that are ever interpolated into SQL
# via f-strings below. Never derived from request input - kept as explicit
# constants so that stays true by construction, not just by convention.
DICTIONARY_TABLES = frozenset({"malware_families", "threat_types", "sources"})
LINK_TABLES = frozenset(
    {"sample_indicator_links", "incident_sample_links", "incident_indicator_links"}
)


class UserAlreadyExistsError(RuntimeError):
    pass


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def database_url():
    paths = [DATABASE_URL_PATH, os.path.join(app_dir(), DATABASE_URL_FILE)]
    bundle_dir = getattr(sys, "_MEIPASS", "")
    if bundle_dir:
        paths.append(os.path.join(bundle_dir, DATABASE_URL_FILE))

    value = ""
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8") as file_obj:
                value = file_obj.read().strip()
        except OSError:
            continue
        if value:
            break

    if value:
        os.environ[DATABASE_URL_ENV] = value
        return value

    return os.environ.get(DATABASE_URL_ENV, "").strip()


def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def use_postgres():
    return bool(database_url())


def load_psycopg2():
    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor
    except ImportError as exc:
        raise RuntimeError(
            f"{DATABASE_URL_ENV} заданий, але пакет psycopg2-binary не встановлений. "
            "Виконайте: pip install -r requirements.txt"
        ) from exc
    return psycopg2, RealDictCursor


def convert_placeholders(sql):
    return sql.replace("?", "%s")


class PostgresConnection:
    def __init__(self, dsn):
        psycopg2, real_dict_cursor = load_psycopg2()
        self._psycopg2 = psycopg2
        self._conn = psycopg2.connect(dsn, cursor_factory=real_dict_cursor)

    def execute(self, sql, params=None):
        cursor = self._conn.cursor()
        cursor.execute(convert_placeholders(sql), params or ())
        return cursor

    def executescript(self, script):
        cursor = self._conn.cursor()
        cursor.execute(script)
        return cursor

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


def get_connection():
    if use_postgres():
        return PostgresConnection(database_url())

    try:
        conn = sqlite3.connect(DB_FILE)
    except OSError as exc:
        raise RuntimeError(f"Не вдалося відкрити файл бази даних: {DB_FILE}") from exc
    conn.row_factory = sqlite3.Row
    # SQLite does not enforce FOREIGN KEY constraints unless this is set on
    # every connection - without it the FOREIGN KEY(...) declarations in the
    # schema below are documentation only.
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def database_label():
    if use_postgres():
        return f"PostgreSQL через {DATABASE_URL_ENV}"
    return f"SQLite: {DB_FILE}"


def is_unique_error(exc):
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    return getattr(exc, "pgcode", None) == "23505"


def execute_insert_returning_id(conn, sql, params):
    if use_postgres():
        cursor = conn.execute(f"{sql} RETURNING id", params)
        return cursor.fetchone()["id"]

    cursor = conn.execute(sql, params)
    return cursor.lastrowid


def to_json_value(value):
    if isinstance(value, Decimal):
        return float(value)
    return value


def row_to_plain_dict(row):
    return {key: to_json_value(row[key]) for key in row.keys()}


def number_or_zero(value):
    if value is None:
        return 0
    if isinstance(value, Decimal):
        return float(value)
    return value


def encoded_upload_limit_bytes():
    """Max size (bytes) of a base64-encoded upload, including its JSON envelope."""
    return int(MAX_UPLOAD_BYTES * BASE64_SIZE_OVERHEAD_RATIO) + BASE64_SIZE_OVERHEAD_MARGIN_BYTES


def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PASSWORD_HASH_ITERATIONS,
    ).hex()
    return salt, digest


def create_user(username, password, role="user", is_active=1):
    if role not in ROLES:
        raise ValueError("Unknown role")
    salt, digest = password_hash(password)
    conn = get_connection()
    try:
        created_id = execute_insert_returning_id(
            conn,
            """
            INSERT INTO users (username, password_salt, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (username, salt, digest, role, is_active, now_iso()),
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


def verify_password(password, salt, expected):
    _salt, digest = password_hash(password, salt)
    return secrets.compare_digest(digest, expected)


def knowledge_schema(id_type):
    return f"""
            CREATE TABLE IF NOT EXISTS threat_types (
                id {id_type} PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                description TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS malware_families (
                id {id_type} PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                aliases TEXT,
                description TEXT,
                threat_type TEXT,
                behavior TEXT,
                vectors TEXT,
                known_iocs TEXT,
                external_links TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS family_aliases (
                id {id_type} PRIMARY KEY,
                family_id INTEGER NOT NULL,
                alias TEXT NOT NULL,
                FOREIGN KEY(family_id) REFERENCES malware_families(id)
            );

            CREATE TABLE IF NOT EXISTS sources (
                id {id_type} PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                source_type TEXT,
                url TEXT,
                trust_level TEXT,
                contact TEXT,
                notes TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS malware_samples (
                id {id_type} PRIMARY KEY,
                name TEXT NOT NULL,
                alt_name TEXT,
                family_id INTEGER,
                threat_type_id INTEGER,
                description TEXT,
                platform TEXT,
                file_format TEXT,
                size_bytes INTEGER,
                md5 TEXT,
                sha1 TEXT,
                sha256 TEXT UNIQUE,
                discovered_at TEXT,
                source_id INTEGER,
                danger_level TEXT,
                status TEXT,
                analyst_comment TEXT,
                behavior_json TEXT,
                created_by INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(family_id) REFERENCES malware_families(id),
                FOREIGN KEY(threat_type_id) REFERENCES threat_types(id),
                FOREIGN KEY(source_id) REFERENCES sources(id),
                FOREIGN KEY(created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS indicators (
                id {id_type} PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                value TEXT NOT NULL,
                description TEXT,
                source_id INTEGER,
                first_seen TEXT,
                last_seen TEXT,
                confidence TEXT,
                created_by INTEGER,
                created_at TEXT NOT NULL,
                UNIQUE(indicator_type, value),
                FOREIGN KEY(source_id) REFERENCES sources(id),
                FOREIGN KEY(created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id {id_type} PRIMARY KEY,
                title TEXT NOT NULL,
                incident_code TEXT,
                incident_date TEXT,
                description TEXT,
                severity TEXT,
                status TEXT,
                affected_assets TEXT,
                impact TEXT,
                responsible TEXT,
                conclusion TEXT,
                created_by INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY(created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS assets (
                id {id_type} PRIMARY KEY,
                name TEXT NOT NULL,
                asset_type TEXT,
                owner TEXT,
                notes TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS reports (
                id {id_type} PRIMARY KEY,
                title TEXT NOT NULL,
                report_type TEXT,
                url TEXT,
                source_id INTEGER,
                summary TEXT,
                created_by INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY(source_id) REFERENCES sources(id),
                FOREIGN KEY(created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS sample_indicator_links (
                sample_id INTEGER NOT NULL,
                indicator_id INTEGER NOT NULL,
                PRIMARY KEY(sample_id, indicator_id),
                FOREIGN KEY(sample_id) REFERENCES malware_samples(id),
                FOREIGN KEY(indicator_id) REFERENCES indicators(id)
            );

            CREATE TABLE IF NOT EXISTS incident_sample_links (
                incident_id INTEGER NOT NULL,
                sample_id INTEGER NOT NULL,
                PRIMARY KEY(incident_id, sample_id),
                FOREIGN KEY(incident_id) REFERENCES incidents(id),
                FOREIGN KEY(sample_id) REFERENCES malware_samples(id)
            );

            CREATE TABLE IF NOT EXISTS incident_indicator_links (
                incident_id INTEGER NOT NULL,
                indicator_id INTEGER NOT NULL,
                PRIMARY KEY(incident_id, indicator_id),
                FOREIGN KEY(incident_id) REFERENCES incidents(id),
                FOREIGN KEY(indicator_id) REFERENCES indicators(id)
            );
            """


def support_schema(id_type):
    return f"""
            CREATE TABLE IF NOT EXISTS support_tickets (
                id {id_type} PRIMARY KEY,
                user_id INTEGER NOT NULL,
                subject TEXT NOT NULL,
                category TEXT,
                priority TEXT,
                description TEXT,
                status TEXT NOT NULL,
                is_deleted INTEGER NOT NULL DEFAULT 0,
                deleted_at TEXT,
                deleted_by INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                closed_at TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS support_messages (
                id {id_type} PRIMARY KEY,
                ticket_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_deleted INTEGER NOT NULL DEFAULT 0,
                deleted_at TEXT,
                deleted_by INTEGER,
                FOREIGN KEY(ticket_id) REFERENCES support_tickets(id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS support_audit (
                id {id_type} PRIMARY KEY,
                ticket_id INTEGER,
                actor_user_id INTEGER,
                action TEXT NOT NULL,
                old_status TEXT,
                new_status TEXT,
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(ticket_id) REFERENCES support_tickets(id),
                FOREIGN KEY(actor_user_id) REFERENCES users(id)
            );
            """


def column_exists(conn, table, column):
    if use_postgres():
        row = conn.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_name=? AND column_name=?
            """,
            (table, column),
        ).fetchone()
        return bool(row)

    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(row["name"] == column for row in rows)


def ensure_column(conn, table, column, definition):
    if not column_exists(conn, table, column):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def migrate_support_schema(conn):
    ensure_column(conn, "support_tickets", "category", "TEXT")
    ensure_column(conn, "support_tickets", "priority", "TEXT")
    ensure_column(conn, "support_tickets", "description", "TEXT")
    ensure_column(conn, "support_tickets", "is_deleted", "INTEGER NOT NULL DEFAULT 0")
    ensure_column(conn, "support_tickets", "deleted_at", "TEXT")
    ensure_column(conn, "support_tickets", "deleted_by", "INTEGER")
    ensure_column(conn, "support_messages", "is_deleted", "INTEGER NOT NULL DEFAULT 0")
    ensure_column(conn, "support_messages", "deleted_at", "TEXT")
    ensure_column(conn, "support_messages", "deleted_by", "INTEGER")


# Indexes for the columns that every list/filter/join endpoint above actually
# queries on. CREATE INDEX IF NOT EXISTS is safe to re-run on every startup
# and syntax-compatible between SQLite and PostgreSQL.
INDEX_DEFINITIONS = """
CREATE INDEX IF NOT EXISTS idx_file_scans_user_id ON file_scans(user_id);
CREATE INDEX IF NOT EXISTS idx_file_scans_created_at ON file_scans(created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_support_tickets_user_id ON support_tickets(user_id);
CREATE INDEX IF NOT EXISTS idx_support_messages_ticket_id ON support_messages(ticket_id);
CREATE INDEX IF NOT EXISTS idx_incidents_created_by ON incidents(created_by);
CREATE INDEX IF NOT EXISTS idx_malware_samples_family_id ON malware_samples(family_id);
CREATE INDEX IF NOT EXISTS idx_indicators_source_id ON indicators(source_id);
"""


def init_db():
    ensure_app_data_dirs()

    conn = get_connection()
    try:
        if use_postgres():
            conn.executescript(
                """
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS file_scans (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                extension TEXT,
                size_bytes INTEGER,
                mime_type TEXT,
                file_type TEXT,
                md5 TEXT,
                sha1 TEXT,
                sha256 TEXT,
                entropy REAL,
                risk_level TEXT,
                risk_score INTEGER,
                signals_json TEXT,
                metadata_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id SERIAL PRIMARY KEY,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            """
            )
            conn.executescript(knowledge_schema("SERIAL"))
            conn.executescript(support_schema("SERIAL"))
            migrate_support_schema(conn)
        else:
            conn.executescript(
                """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS file_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                extension TEXT,
                size_bytes INTEGER,
                mime_type TEXT,
                file_type TEXT,
                md5 TEXT,
                sha1 TEXT,
                sha256 TEXT,
                entropy REAL,
                risk_level TEXT,
                risk_score INTEGER,
                signals_json TEXT,
                metadata_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            """
            )
            conn.executescript(knowledge_schema("INTEGER"))
            conn.executescript(support_schema("INTEGER"))
            migrate_support_schema(conn)

        conn.executescript(INDEX_DEFINITIONS)
        count = conn.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"]
        conn.commit()
    finally:
        conn.close()

    if count == 0:
        seed_default_users()

    seed_knowledge_base()


# (username, role) pairs bootstrapped on first run when the users table is
# empty. Passwords are generated fresh each time (see seed_default_users) -
# never hardcoded - so a well-known default credential can't ship in the app.
DEFAULT_ACCOUNT_SPECS = (
    ("admin", "admin"),
    ("manager", "manager"),
    ("user", "user"),
)


def seed_default_users():
    """Create the initial admin/manager/user accounts with random one-time passwords.

    The generated passwords are logged once (WARNING level, server log +
    console) so whoever runs the server for the first time can retrieve
    them; they are not persisted anywhere else in plain text.
    """
    for username, role in DEFAULT_ACCOUNT_SPECS:
        password = secrets.token_urlsafe(12)
        create_user(username, password, role)
        logger.warning(
            "Створено обліковий запис за замовчуванням '%s' (роль: %s) "
            "з одноразовим паролем: %s -- змініть цей пароль одразу після першого входу.",
            username,
            role,
            password,
        )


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
        "username": row["username"] if "username" in row.keys() else "",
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
            indicator_type = text_value(item.get("indicator_type") or item.get("type")) or infer_indicator_type(value)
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
        sql = (
            f"INSERT INTO {table} ({first_column}, {second_column}) "
            "VALUES (?, ?) ON CONFLICT DO NOTHING"
        )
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


def vt_threat_label(attrs):
    classification = attrs.get("popular_threat_classification") or {}
    suggested = text_value(classification.get("suggested_threat_label"))
    if suggested:
        return suggested

    names = classification.get("popular_threat_name") or []
    if names and isinstance(names[0], dict):
        return text_value(names[0].get("value"))
    return ""


def vt_threat_category(attrs):
    classification = attrs.get("popular_threat_classification") or {}
    categories = classification.get("popular_threat_category") or []
    if categories and isinstance(categories[0], dict):
        return text_value(categories[0].get("value"))
    return ""


def vt_sample_name(attrs, sha256):
    names = attrs.get("names") or []
    return (
        text_value(attrs.get("meaningful_name"))
        or (text_value(names[0]) if names else "")
        or f"VT-{sha256[:12]}"
    )


def vt_danger_level(stats):
    if int(stats.get("malicious", 0) or 0) > 0:
        return "high"
    if int(stats.get("suspicious", 0) or 0) > 0:
        return "medium"
    return "low"


def default_seed_user_id(conn):
    row = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()
    if row:
        return row["id"]
    row = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
    return row["id"] if row else None


def insert_seed_sample(conn, user_id, payload):
    existing = conn.execute("SELECT id FROM malware_samples WHERE sha256=?", (payload["sha256"],)).fetchone()
    if existing:
        return existing["id"]

    source_id = get_or_create_named(
        conn,
        "sources",
        payload["source"],
        payload.get("source_extra") or {},
    )
    threat_type_id = get_or_create_named(
        conn,
        "threat_types",
        payload["threat_type"],
        {"description": payload.get("threat_description", "")},
    )
    family_id = get_or_create_named(
        conn,
        "malware_families",
        payload["family"],
        {
            "aliases": payload.get("aliases", ""),
            "description": payload.get("family_description", ""),
            "threat_type": payload["threat_type"],
            "behavior": payload.get("behavior", ""),
            "vectors": payload.get("vectors", ""),
            "known_iocs": payload.get("iocs", ""),
            "external_links": payload.get("external_links", ""),
        },
    )

    created_at = now_iso()
    sample_id = execute_insert_returning_id(
        conn,
        """
        INSERT INTO malware_samples (
            name, alt_name, family_id, threat_type_id, description, platform,
            file_format, size_bytes, md5, sha1, sha256, discovered_at,
            source_id, danger_level, status, analyst_comment, behavior_json,
            created_by, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            payload["name"],
            payload.get("alt_name", ""),
            family_id,
            threat_type_id,
            payload.get("description", ""),
            payload.get("platform", "Windows"),
            payload.get("file_format", ""),
            payload.get("size_bytes"),
            payload.get("md5"),
            payload.get("sha1"),
            payload["sha256"],
            payload.get("discovered_at", created_at[:10]),
            source_id,
            payload.get("danger_level", "medium"),
            payload.get("status", "verified"),
            payload.get("analyst_comment", ""),
            json.dumps(payload.get("behavior_json") or {}, ensure_ascii=False),
            user_id,
            created_at,
            created_at,
        ),
    )

    for indicator in parse_indicator_lines(payload.get("iocs", "")):
        indicator_id = get_or_create_indicator(
            conn,
            indicator["indicator_type"],
            indicator["value"],
            source_id=source_id,
            user_id=user_id,
            description=f"Навчальний IOC для {payload['family']}",
        )
        insert_link(conn, "sample_indicator_links", "sample_id", "indicator_id", sample_id, indicator_id)
    return sample_id


def seed_knowledge_base():
    conn = get_connection()
    try:
        existing = conn.execute("SELECT COUNT(*) AS count FROM malware_samples").fetchone()["count"]
        if existing:
            return

        user_id = default_seed_user_id(conn)
        source_extras = {
            "VirusTotal": {
                "source_type": "API",
                "url": "https://www.virustotal.com/",
                "trust_level": "high",
            },
            "MISP": {
                "source_type": "Threat intelligence platform",
                "url": "https://www.misp-project.org/",
                "trust_level": "high",
            },
            "CERT-UA": {
                "source_type": "CERT/CSIRT advisory",
                "url": "https://cert.gov.ua/",
                "trust_level": "high",
            },
            "Microsoft Threat Intelligence": {
                "source_type": "Vendor report",
                "url": "https://www.microsoft.com/security/blog/",
                "trust_level": "high",
            },
            "Manual analyst input": {
                "source_type": "manual",
                "trust_level": "medium",
            },
        }

        for threat_type, description in (
            ("ransomware", "Шифрує файли або блокує доступ до системи з вимогою викупу."),
            ("spyware", "Збирає дані користувача або організації без дозволу."),
            ("trojan", "Маскується під легітимне ПЗ і виконує приховані дії."),
            ("worm", "Самостійно поширюється мережею або через вразливості."),
            ("backdoor", "Створює прихований канал віддаленого доступу."),
            ("downloader", "Завантажує додаткові шкідливі компоненти."),
            ("bot", "Підключає систему до керованої бот-мережі."),
            ("adware", "Показує небажану рекламу та може збирати телеметрію."),
            ("rootkit", "Приховує присутність шкідливого коду в системі."),
        ):
            get_or_create_named(conn, "threat_types", threat_type, {"description": description})

        for source, extra in source_extras.items():
            get_or_create_named(conn, "sources", source, extra)

        samples = [
            {
                "name": "WannaCry reference case",
                "family": "WannaCry",
                "aliases": "WanaCrypt0r, WCry",
                "threat_type": "ransomware",
                "source": "Microsoft Threat Intelligence",
                "source_extra": source_extras["Microsoft Threat Intelligence"],
                "description": "Навчальна картка ransomware-кампанії з фокусом на шифрування файлів і мережеве поширення.",
                "family_description": "Відоме ransomware-сімейство, пов'язане з масовими інцидентами шифрування файлів.",
                "behavior": "Шифрування файлів, спроби поширення мережею, створення служб.",
                "vectors": "Експлуатація мережевих вразливостей, незахищені системи.",
                "file_format": "exe",
                "size_bytes": 3514368,
                "md5": "11aa11aa11aa11aa11aa11aa11aa11aa",
                "sha1": "11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa",
                "sha256": "1111111111111111111111111111111111111111111111111111111111111111",
                "danger_level": "high",
                "status": "verified",
                "iocs": "domain:payment.example\nip:192.0.2.10\nmutex:Global\\WanaCrypt0r",
            },
            {
                "name": "Emotet loader observation",
                "family": "Emotet",
                "aliases": "Geodo, Heodo",
                "threat_type": "downloader",
                "source": "CERT-UA",
                "source_extra": source_extras["CERT-UA"],
                "description": "Навчальний запис про завантажувач, який може доставляти додаткові модулі.",
                "family_description": "Сімейство, відоме як loader і платформа доставки інших загроз.",
                "behavior": "Завантаження модулів, C2-комунікація, розсилання фішингових листів.",
                "vectors": "Фішингові вкладення, макродокументи, посилання.",
                "file_format": "docm",
                "size_bytes": 524288,
                "md5": "22bb22bb22bb22bb22bb22bb22bb22bb",
                "sha1": "22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb",
                "sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "danger_level": "high",
                "status": "verified",
                "iocs": "domain:loader.example\nurl:https://loader.example/update\nip:198.51.100.23",
            },
            {
                "name": "AgentTesla credential theft sample",
                "family": "AgentTesla",
                "aliases": "Agent Tesla",
                "threat_type": "spyware",
                "source": "VirusTotal",
                "source_extra": source_extras["VirusTotal"],
                "description": "Навчальна картка spyware-зразка з ознаками викрадення облікових даних.",
                "family_description": "Spyware/stealer, який використовується для збору паролів, поштових даних і телеметрії.",
                "behavior": "Збір облікових даних, знімки екрана, відправлення даних на C2.",
                "vectors": "Фішингові листи, вкладення, архіви.",
                "file_format": "exe",
                "size_bytes": 849920,
                "md5": "33cc33cc33cc33cc33cc33cc33cc33cc",
                "sha1": "33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc",
                "sha256": "3333333333333333333333333333333333333333333333333333333333333333",
                "danger_level": "medium",
                "status": "new",
                "iocs": "domain:telemetry.example\nemail:operator@example.com\nprocess:updater.exe",
            },
            {
                "name": "TrickBot botnet artifact",
                "family": "TrickBot",
                "aliases": "TheTrick",
                "threat_type": "bot",
                "source": "MISP",
                "source_extra": source_extras["MISP"],
                "description": "Навчальний запис про ботнет-артефакт із мережевими IOC.",
                "family_description": "Модульне сімейство, пов'язане з ботнет-активністю та крадіжкою даних.",
                "behavior": "C2-комунікація, завантаження модулів, збір системної інформації.",
                "vectors": "Фішинг, вторинне завантаження іншими loader-ами.",
                "file_format": "dll",
                "size_bytes": 1048576,
                "md5": "44dd44dd44dd44dd44dd44dd44dd44dd",
                "sha1": "44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd",
                "sha256": "4444444444444444444444444444444444444444444444444444444444444444",
                "danger_level": "high",
                "status": "archived",
                "iocs": "domain:c2.example\nip:203.0.113.45\nmutex:trickbot-demo",
            },
            {
                "name": "Unknown phishing dropper",
                "family": "Unknown",
                "aliases": "",
                "threat_type": "trojan",
                "source": "Manual analyst input",
                "source_extra": source_extras["Manual analyst input"],
                "description": "Приклад ручного внесення зразка, коли сімейство ще не визначене.",
                "family_description": "Тимчасова категорія для зразків без підтвердженої класифікації.",
                "behavior": "Запуск вкладеного payload, створення тимчасових файлів.",
                "vectors": "Фішингові листи, архіви з паролем.",
                "file_format": "js",
                "size_bytes": 74231,
                "md5": "55ee55ee55ee55ee55ee55ee55ee55ee",
                "sha1": "55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee",
                "sha256": "5555555555555555555555555555555555555555555555555555555555555555",
                "danger_level": "medium",
                "status": "new",
                "iocs": "url:https://download.example/payload\nfile_path:%TEMP%\\payload.tmp",
            },
        ]

        sample_ids = [insert_seed_sample(conn, user_id, sample) for sample in samples]

        assets = [
            ("SOC-WKS-01", "workstation", "SOC", "Навчальний актив для перевірки підозрілих вкладень."),
            ("FIN-FILESRV-01", "server", "Finance", "Файловий сервер, потенційно уражений ransomware."),
            ("MAIL-GW-01", "gateway", "IT", "Поштовий шлюз, через який зафіксовано фішингову кампанію."),
        ]
        for name, asset_type, owner, notes in assets:
            conn.execute(
                """
                INSERT INTO assets (name, asset_type, owner, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, asset_type, owner, notes, now_iso()),
            )

        incidents = [
            {
                "title": "Фішинговий лист із loader-вкладенням",
                "incident_code": "INC-2026-001",
                "severity": "high",
                "status": "in_progress",
                "affected_assets": "MAIL-GW-01, SOC-WKS-01",
                "description": "Зафіксовано фішинговий лист, пов'язаний із loader-активністю.",
                "sample_id": sample_ids[1],
            },
            {
                "title": "Підозра на викрадення облікових даних",
                "incident_code": "INC-2026-002",
                "severity": "medium",
                "status": "new",
                "affected_assets": "SOC-WKS-01",
                "description": "Аналітик вніс інцидент після виявлення spyware IOC.",
                "sample_id": sample_ids[2],
            },
            {
                "title": "Навчальний сценарій ransomware",
                "incident_code": "INC-2026-003",
                "severity": "critical",
                "status": "closed",
                "affected_assets": "FIN-FILESRV-01",
                "description": "Сценарій для демонстрації зв'язку інциденту зі зразком ransomware.",
                "sample_id": sample_ids[0],
            },
        ]
        for incident in incidents:
            incident_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO incidents (
                    title, incident_code, incident_date, description, severity, status,
                    affected_assets, impact, responsible, conclusion, created_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident["title"],
                    incident["incident_code"],
                    now_iso()[:10],
                    incident["description"],
                    incident["severity"],
                    incident["status"],
                    incident["affected_assets"],
                    "Навчальний запис без реального впливу.",
                    "Аналітик SOC",
                    "Дані внесено для демонстрації роботи інформаційної системи.",
                    user_id,
                    now_iso(),
                ),
            )
            insert_link(conn, "incident_sample_links", "incident_id", "sample_id", incident_id, incident["sample_id"])

        report_source_id = get_or_create_named(conn, "sources", "Manual analyst input", source_extras["Manual analyst input"])
        for title, report_type, summary in (
            ("Огляд ransomware-індикаторів", "internal", "Навчальний звіт про зв'язок зразків ransomware, IOC та інцидентів."),
            ("Зведення IOC за фішинговою кампанією", "internal", "Перелік доменів, URL та IP, внесених у реєстр знань."),
            ("Довідка про сімейства ШПЗ", "training", "Короткий опис сімейств, типів загроз і джерел інформації."),
        ):
            execute_insert_returning_id(
                conn,
                """
                INSERT INTO reports (title, report_type, url, source_id, summary, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (title, report_type, "", report_source_id, summary, user_id, now_iso()),
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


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


def write_support_audit(conn, ticket_id, actor_user_id, action, old_status=None, new_status=None, details=None):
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


def row_to_support_ticket(row):
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "username": row["username"] if "username" in row.keys() else "",
        "subject": row["subject"],
        "category": row["category"] if "category" in row.keys() else "",
        "priority": row["priority"] if "priority" in row.keys() else "",
        "description": row["description"] if "description" in row.keys() else "",
        "status": row["status"],
        "is_deleted": bool(row["is_deleted"]) if "is_deleted" in row.keys() else False,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "closed_at": row["closed_at"],
        "message_count": row["message_count"] if "message_count" in row.keys() else 0,
        "last_message_at": row["last_message_at"] if "last_message_at" in row.keys() else "",
        "last_message": row["last_message"] if "last_message" in row.keys() else "",
    }


def row_to_support_message(row):
    return {
        "id": row["id"],
        "ticket_id": row["ticket_id"],
        "user_id": row["user_id"],
        "username": row["username"] if "username" in row.keys() else "",
        "role": row["role"] if "role" in row.keys() else "",
        "message": row["message"],
        "created_at": row["created_at"],
        "message_type": row["message_type"] if "message_type" in row.keys() else "user",
        "is_deleted": bool(row["is_deleted"]) if "is_deleted" in row.keys() else False,
    }


def row_to_support_audit(row):
    return {
        "id": row["id"],
        "ticket_id": row["ticket_id"],
        "actor_user_id": row["actor_user_id"],
        "actor_username": row["actor_username"] if "actor_username" in row.keys() else "",
        "actor_role": row["actor_role"] if "actor_role" in row.keys() else "",
        "ticket_subject": row["ticket_subject"] if "ticket_subject" in row.keys() else "",
        "ticket_owner": row["ticket_owner"] if "ticket_owner" in row.keys() else "",
        "action": row["action"],
        "old_status": row["old_status"],
        "new_status": row["new_status"],
        "details": json.loads(row["details"] or "{}"),
        "created_at": row["created_at"],
    }


class ParserRequestHandler(BaseHTTPRequestHandler):
    """Routes /api/* requests to handle_* methods; JSON in, JSON out."""

    server_version = f"{APP_NAME}-Server/{APP_VERSION}"
    # Per-socket-operation timeout (see REQUEST_SOCKET_TIMEOUT_SECONDS docstring above).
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

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        try:
            if path == "/api/health":
                self._send_json(
                    {
                        "ok": True,
                        "service": "file-parser-server",
                        "features": {"virustotal": has_api_key()},
                        "limits": {
                            "max_upload_bytes": MAX_UPLOAD_BYTES,
                            "max_upload_mb": MAX_UPLOAD_MB,
                        },
                    }
                )
            elif path == "/api/me":
                user = self._require_user()
                if user:
                    self._send_json({"user": user})
            elif path == "/api/scans":
                self.handle_scans(query)
            elif path == "/api/stats":
                self.handle_stats()
            elif path == "/api/knowledge/options":
                self.handle_knowledge_options()
            elif path == "/api/knowledge/stats":
                self.handle_knowledge_stats()
            elif path == "/api/malware-samples":
                self.handle_malware_samples(query)
            elif path == "/api/indicators":
                self.handle_indicators(query)
            elif path == "/api/incidents":
                self.handle_incidents(query)
            elif path == "/api/malware-families":
                self.handle_malware_families(query)
            elif path == "/api/threat-types":
                self.handle_threat_types(query)
            elif path == "/api/sources":
                self.handle_sources(query)
            elif path == "/api/assets":
                self.handle_assets(query)
            elif path == "/api/reports":
                self.handle_reports(query)
            elif path == "/api/support/tickets":
                self.handle_support_tickets(query)
            elif path == "/api/support/audit":
                self.handle_support_audit(query)
            elif path == "/api/users":
                self.handle_users()
            else:
                self._error("Not found", HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._error(str(exc), HTTPStatus.BAD_REQUEST)
        except Exception:
            logger.exception("Unhandled error while handling GET %s", path)
            self._error("Внутрішня помилка сервера", HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            payload = self._read_json()
            if path == "/api/register":
                self.handle_register(payload)
            elif path == "/api/login":
                self.handle_login(payload)
            elif path == "/api/analyze-file":
                self.handle_analyze_file(payload)
            elif path == "/api/malware-samples":
                self.handle_create_malware_sample(payload)
            elif path == "/api/indicators":
                self.handle_create_indicator(payload)
            elif path == "/api/incidents":
                self.handle_create_incident(payload)
            elif path == "/api/malware-families":
                self.handle_create_malware_family(payload)
            elif path == "/api/threat-types":
                self.handle_create_threat_type(payload)
            elif path == "/api/sources":
                self.handle_create_source(payload)
            elif path == "/api/assets":
                self.handle_create_asset(payload)
            elif path == "/api/reports":
                self.handle_create_report(payload)
            elif path == "/api/import/virustotal":
                self.handle_import_virustotal(payload)
            elif path == "/api/support/tickets":
                self.handle_create_support_ticket(payload)
            elif path == "/api/support/messages":
                self.handle_create_support_message(payload)
            elif path == "/api/support/messages/delete":
                self.handle_delete_support_message(payload)
            elif path == "/api/support/tickets/delete":
                self.handle_delete_support_ticket(payload)
            elif path == "/api/support/status":
                self.handle_update_support_status(payload)
            elif path == "/api/account/password":
                self.handle_change_password(payload)
            elif path == "/api/users":
                self.handle_create_user(payload)
            elif path == "/api/users/set-active":
                self.handle_set_user_active(payload)
            elif path == "/api/users/change-role":
                self.handle_change_user_role(payload)
            else:
                self._error("Not found", HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if "завелик" in str(exc).lower() else HTTPStatus.BAD_REQUEST
            self._error(str(exc), status)
        except Exception:
            logger.exception("Unhandled error while handling POST %s", path)
            self._error("Внутрішня помилка сервера", HTTPStatus.INTERNAL_SERVER_ERROR)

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
            if not row or not verify_password(password, row["password_salt"], row["password_hash"]):
                self._error("Invalid credentials", HTTPStatus.UNAUTHORIZED)
                return

            token = secrets.token_urlsafe(32)
            expires_at = (datetime.now() + timedelta(hours=SESSION_HOURS)).isoformat(
                timespec="seconds"
            )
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
            if not row or not verify_password(current_password, row["password_salt"], row["password_hash"]):
                self._error("Поточний пароль неправильний", HTTPStatus.UNAUTHORIZED)
                return

            salt, digest = password_hash(new_password)
            conn.execute(
                "UPDATE users SET password_salt=?, password_hash=? WHERE id=?",
                (salt, digest, user["id"]),
            )
            write_audit(conn, user["id"], "change_password")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True})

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
            self._error(f"Файл завеликий. Максимальний розмір: {MAX_UPLOAD_MB} MB", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return

        try:
            data = base64.b64decode(encoded, validate=True)
        except ValueError:
            self._error("Некоректний вміст файлу")
            return

        if len(data) > MAX_UPLOAD_BYTES:
            self._error(f"Файл завеликий. Максимальний розмір: {MAX_UPLOAD_MB} MB", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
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

    def handle_knowledge_options(self):
        user = self._require_user()
        if not user:
            return

        conn = get_connection()
        try:
            families = conn.execute("SELECT id, name FROM malware_families ORDER BY name").fetchall()
            threat_types = conn.execute("SELECT id, name FROM threat_types ORDER BY name").fetchall()
            sources = conn.execute("SELECT id, name FROM sources ORDER BY name").fetchall()
        finally:
            conn.close()

        self._send_json(
            {
                "families": [row_to_plain_dict(row) for row in families],
                "threat_types": [row_to_plain_dict(row) for row in threat_types],
                "sources": [row_to_plain_dict(row) for row in sources],
            }
        )

    def handle_knowledge_stats(self):
        user = self._require_roles({"manager"})
        if not user:
            return

        conn = get_connection()
        try:
            totals = {
                "samples": conn.execute("SELECT COUNT(*) AS count FROM malware_samples").fetchone()["count"],
                "indicators": conn.execute("SELECT COUNT(*) AS count FROM indicators").fetchone()["count"],
                "incidents": conn.execute("SELECT COUNT(*) AS count FROM incidents").fetchone()["count"],
                "families": conn.execute("SELECT COUNT(*) AS count FROM malware_families").fetchone()["count"],
                "sources": conn.execute("SELECT COUNT(*) AS count FROM sources").fetchone()["count"],
                "assets": conn.execute("SELECT COUNT(*) AS count FROM assets").fetchone()["count"],
                "reports": conn.execute("SELECT COUNT(*) AS count FROM reports").fetchone()["count"],
            }
            by_threat = conn.execute(
                """
                SELECT COALESCE(threat_types.name, 'Unknown') AS label, COUNT(malware_samples.id) AS count
                FROM malware_samples
                LEFT JOIN threat_types ON threat_types.id = malware_samples.threat_type_id
                GROUP BY COALESCE(threat_types.name, 'Unknown')
                ORDER BY count DESC, label
                LIMIT 10
                """
            ).fetchall()
            by_source = conn.execute(
                """
                SELECT COALESCE(sources.name, 'Unknown') AS label, COUNT(malware_samples.id) AS count
                FROM malware_samples
                LEFT JOIN sources ON sources.id = malware_samples.source_id
                GROUP BY COALESCE(sources.name, 'Unknown')
                ORDER BY count DESC, label
                LIMIT 10
                """
            ).fetchall()
            by_indicator_type = conn.execute(
                """
                SELECT indicator_type AS label, COUNT(*) AS count
                FROM indicators
                GROUP BY indicator_type
                ORDER BY count DESC, label
                LIMIT 10
                """
            ).fetchall()
            recent_samples = conn.execute(
                """
                SELECT malware_samples.*, malware_families.name AS family_name,
                       threat_types.name AS threat_type_name, sources.name AS source_name,
                       users.username AS created_by_username,
                       (SELECT COUNT(*) FROM sample_indicator_links
                        WHERE sample_indicator_links.sample_id = malware_samples.id) AS ioc_count
                FROM malware_samples
                LEFT JOIN malware_families ON malware_families.id = malware_samples.family_id
                LEFT JOIN threat_types ON threat_types.id = malware_samples.threat_type_id
                LEFT JOIN sources ON sources.id = malware_samples.source_id
                LEFT JOIN users ON users.id = malware_samples.created_by
                ORDER BY malware_samples.created_at DESC
                LIMIT 10
                """
            ).fetchall()
            recent_incidents = conn.execute(
                """
                SELECT incidents.*, users.username AS created_by_username,
                       (SELECT COUNT(*) FROM incident_sample_links
                        WHERE incident_sample_links.incident_id = incidents.id) AS sample_count,
                       (SELECT COUNT(*) FROM incident_indicator_links
                        WHERE incident_indicator_links.incident_id = incidents.id) AS ioc_count
                FROM incidents
                LEFT JOIN users ON users.id = incidents.created_by
                ORDER BY incidents.created_at DESC
                LIMIT 10
                """
            ).fetchall()
        finally:
            conn.close()

        self._send_json(
            {
                "totals": totals,
                "by_threat": [row_to_plain_dict(row) for row in by_threat],
                "by_source": [row_to_plain_dict(row) for row in by_source],
                "by_indicator_type": [row_to_plain_dict(row) for row in by_indicator_type],
                "recent_samples": [row_to_malware_sample(row) for row in recent_samples],
                "recent_incidents": [row_to_incident(row) for row in recent_incidents],
            }
        )

    def handle_malware_samples(self, query):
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
                WHERE LOWER(malware_samples.name) LIKE ?
                   OR LOWER(COALESCE(malware_samples.sha256, '')) LIKE ?
                   OR LOWER(COALESCE(malware_samples.md5, '')) LIKE ?
                   OR LOWER(COALESCE(malware_samples.sha1, '')) LIKE ?
                   OR LOWER(COALESCE(malware_families.name, '')) LIKE ?
                   OR LOWER(COALESCE(threat_types.name, '')) LIKE ?
                   OR LOWER(COALESCE(sources.name, '')) LIKE ?
            """
            params = [pattern] * 7

        params.append(limit)
        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT malware_samples.*, malware_families.name AS family_name,
                       threat_types.name AS threat_type_name, sources.name AS source_name,
                       users.username AS created_by_username,
                       (SELECT COUNT(*) FROM sample_indicator_links
                        WHERE sample_indicator_links.sample_id = malware_samples.id) AS ioc_count
                FROM malware_samples
                LEFT JOIN malware_families ON malware_families.id = malware_samples.family_id
                LEFT JOIN threat_types ON threat_types.id = malware_samples.threat_type_id
                LEFT JOIN sources ON sources.id = malware_samples.source_id
                LEFT JOIN users ON users.id = malware_samples.created_by
                {where}
                ORDER BY malware_samples.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"samples": [row_to_malware_sample(row) for row in rows]})

    def handle_indicators(self, query):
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
                WHERE LOWER(indicators.value) LIKE ?
                   OR LOWER(indicators.indicator_type) LIKE ?
                   OR LOWER(COALESCE(sources.name, '')) LIKE ?
            """
            params = [pattern] * 3

        params.append(limit)
        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT indicators.*, sources.name AS source_name, users.username AS created_by_username
                FROM indicators
                LEFT JOIN sources ON sources.id = indicators.source_id
                LEFT JOIN users ON users.id = indicators.created_by
                {where}
                ORDER BY indicators.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"indicators": [row_to_indicator(row) for row in rows]})

    def handle_incidents(self, query):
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
                WHERE LOWER(incidents.title) LIKE ?
                   OR LOWER(COALESCE(incidents.incident_code, '')) LIKE ?
                   OR LOWER(COALESCE(incidents.severity, '')) LIKE ?
                   OR LOWER(COALESCE(incidents.status, '')) LIKE ?
                   OR LOWER(COALESCE(incidents.affected_assets, '')) LIKE ?
            """
            params = [pattern] * 5

        params.append(limit)
        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT incidents.*, users.username AS created_by_username,
                       (SELECT COUNT(*) FROM incident_sample_links
                        WHERE incident_sample_links.incident_id = incidents.id) AS sample_count,
                       (SELECT COUNT(*) FROM incident_indicator_links
                        WHERE incident_indicator_links.incident_id = incidents.id) AS ioc_count
                FROM incidents
                LEFT JOIN users ON users.id = incidents.created_by
                {where}
                ORDER BY incidents.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"incidents": [row_to_incident(row) for row in rows]})

    def handle_malware_families(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = "WHERE LOWER(name) LIKE ? OR LOWER(COALESCE(aliases, '')) LIKE ?"
            params = [pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM malware_families {where} ORDER BY name LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"families": [row_to_dictionary_item(row) for row in rows]})

    def handle_threat_types(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = "WHERE LOWER(name) LIKE ? OR LOWER(COALESCE(description, '')) LIKE ?"
            params = [pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM threat_types {where} ORDER BY name LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"threat_types": [row_to_dictionary_item(row) for row in rows]})

    def handle_sources(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = "WHERE LOWER(name) LIKE ? OR LOWER(COALESCE(source_type, '')) LIKE ?"
            params = [pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM sources {where} ORDER BY name LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"sources": [row_to_dictionary_item(row) for row in rows]})

    def handle_assets(self, query):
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
                WHERE LOWER(name) LIKE ?
                   OR LOWER(COALESCE(asset_type, '')) LIKE ?
                   OR LOWER(COALESCE(owner, '')) LIKE ?
            """
            params = [pattern, pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM assets {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"assets": [row_to_asset(row) for row in rows]})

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

    def handle_create_malware_sample(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва зразка обов'язкова")
            return

        family_name = text_value(payload.get("family") or payload.get("family_name"))
        threat_type_name = text_value(payload.get("threat_type") or payload.get("threat_type_name"))
        source_name = text_value(payload.get("source") or payload.get("source_name"))

        conn = get_connection()
        try:
            family_id = get_or_create_named(conn, "malware_families", family_name) if family_name else None
            threat_type_id = get_or_create_named(conn, "threat_types", threat_type_name) if threat_type_name else None
            source_id = int_value(payload.get("source_id"))
            if not source_id and source_name:
                source_id = get_or_create_named(conn, "sources", source_name)

            created_at = now_iso()
            sample_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO malware_samples (
                    name, alt_name, family_id, threat_type_id, description, platform,
                    file_format, size_bytes, md5, sha1, sha256, discovered_at,
                    source_id, danger_level, status, analyst_comment, behavior_json,
                    created_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    text_value(payload.get("alt_name")),
                    family_id,
                    threat_type_id,
                    text_value(payload.get("description")),
                    text_value(payload.get("platform")),
                    text_value(payload.get("file_format")),
                    int_value(payload.get("size_bytes")),
                    optional_text(payload.get("md5")),
                    optional_text(payload.get("sha1")),
                    optional_text(payload.get("sha256")),
                    text_value(payload.get("discovered_at")) or created_at[:10],
                    source_id,
                    text_value(payload.get("danger_level")) or "medium",
                    text_value(payload.get("status")) or "new",
                    text_value(payload.get("analyst_comment")),
                    json.dumps(payload.get("behavior") or {}, ensure_ascii=False),
                    user["id"],
                    created_at,
                    created_at,
                ),
            )

            for indicator in parse_indicator_lines(payload.get("iocs") or payload.get("indicators")):
                indicator_id = get_or_create_indicator(
                    conn,
                    indicator["indicator_type"],
                    indicator["value"],
                    source_id=source_id,
                    user_id=user["id"],
                )
                insert_link(
                    conn,
                    "sample_indicator_links",
                    "sample_id",
                    "indicator_id",
                    sample_id,
                    indicator_id,
                )

            conn.commit()
        except Exception as exc:
            conn.rollback()
            if is_unique_error(exc):
                self._error("Зразок з таким SHA-256 або IOC вже існує")
                return
            raise
        finally:
            conn.close()

        audit(user["id"], "create_malware_sample", {"sample_id": sample_id, "name": name})
        self._send_json({"ok": True, "id": sample_id})

    def handle_create_indicator(self, payload):
        user = self._require_user()
        if not user:
            return

        value = text_value(payload.get("value"))
        indicator_type = text_value(payload.get("indicator_type") or payload.get("type")) or infer_indicator_type(value)
        if not value:
            self._error("Значення IOC обов'язкове")
            return

        source_name = text_value(payload.get("source") or payload.get("source_name"))
        conn = get_connection()
        try:
            source_id = int_value(payload.get("source_id"))
            if not source_id and source_name:
                source_id = get_or_create_named(conn, "sources", source_name)
            indicator_id = get_or_create_indicator(
                conn,
                indicator_type,
                value,
                source_id=source_id,
                user_id=user["id"],
                description=text_value(payload.get("description")),
            )
            conn.execute(
                """
                UPDATE indicators
                SET description=COALESCE(NULLIF(?, ''), description),
                    confidence=COALESCE(NULLIF(?, ''), confidence),
                    last_seen=COALESCE(NULLIF(?, ''), last_seen)
                WHERE id=?
                """,
                (
                    text_value(payload.get("description")),
                    text_value(payload.get("confidence")),
                    text_value(payload.get("last_seen")) or now_iso(),
                    indicator_id,
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        audit(user["id"], "create_indicator", {"indicator_id": indicator_id, "type": indicator_type})
        self._send_json({"ok": True, "id": indicator_id})

    def handle_create_incident(self, payload):
        user = self._require_user()
        if not user:
            return

        title = text_value(payload.get("title"))
        if not title:
            self._error("Назва інциденту обов'язкова")
            return

        conn = get_connection()
        try:
            incident_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO incidents (
                    title, incident_code, incident_date, description, severity, status,
                    affected_assets, impact, responsible, conclusion, created_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    title,
                    text_value(payload.get("incident_code")),
                    text_value(payload.get("incident_date")) or now_iso()[:10],
                    text_value(payload.get("description")),
                    text_value(payload.get("severity")) or "medium",
                    text_value(payload.get("status")) or "new",
                    text_value(payload.get("affected_assets")),
                    text_value(payload.get("impact")),
                    text_value(payload.get("responsible")),
                    text_value(payload.get("conclusion")),
                    user["id"],
                    now_iso(),
                ),
            )

            for sample_id in payload.get("sample_ids") or []:
                insert_link(conn, "incident_sample_links", "incident_id", "sample_id", incident_id, int_value(sample_id))
            for indicator_id in payload.get("indicator_ids") or []:
                insert_link(
                    conn,
                    "incident_indicator_links",
                    "incident_id",
                    "indicator_id",
                    incident_id,
                    int_value(indicator_id),
                )

            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_incident", {"incident_id": incident_id, "title": title})
        self._send_json({"ok": True, "id": incident_id})

    def handle_create_malware_family(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва сімейства обов'язкова")
            return

        conn = get_connection()
        try:
            family_id = get_or_create_named(
                conn,
                "malware_families",
                name,
                {
                    "aliases": text_value(payload.get("aliases")),
                    "description": text_value(payload.get("description")),
                    "threat_type": text_value(payload.get("threat_type")),
                    "behavior": text_value(payload.get("behavior")),
                    "vectors": text_value(payload.get("vectors")),
                    "known_iocs": text_value(payload.get("known_iocs")),
                    "external_links": text_value(payload.get("external_links")),
                },
            )
            for alias in parse_indicator_lines(text_value(payload.get("aliases")).replace(",", "\n")):
                alias_value = alias["value"]
                exists = conn.execute(
                    "SELECT 1 FROM family_aliases WHERE family_id=? AND LOWER(alias)=LOWER(?)",
                    (family_id, alias_value),
                ).fetchone()
                if not exists:
                    conn.execute(
                        "INSERT INTO family_aliases (family_id, alias) VALUES (?, ?)",
                        (family_id, alias_value),
                    )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_malware_family", {"family_id": family_id, "name": name})
        self._send_json({"ok": True, "id": family_id})

    def handle_create_threat_type(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва типу загрози обов'язкова")
            return

        conn = get_connection()
        try:
            threat_type_id = get_or_create_named(
                conn,
                "threat_types",
                name,
                {"description": text_value(payload.get("description"))},
            )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_threat_type", {"threat_type_id": threat_type_id, "name": name})
        self._send_json({"ok": True, "id": threat_type_id})

    def handle_create_source(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва джерела обов'язкова")
            return

        conn = get_connection()
        try:
            source_id = get_or_create_named(
                conn,
                "sources",
                name,
                {
                    "source_type": text_value(payload.get("source_type")),
                    "url": text_value(payload.get("url")),
                    "trust_level": text_value(payload.get("trust_level")),
                    "contact": text_value(payload.get("contact")),
                    "notes": text_value(payload.get("notes")),
                },
            )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_source", {"source_id": source_id, "name": name})
        self._send_json({"ok": True, "id": source_id})

    def handle_create_asset(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва активу обов'язкова")
            return

        conn = get_connection()
        try:
            asset_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO assets (name, asset_type, owner, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    name,
                    text_value(payload.get("asset_type")),
                    text_value(payload.get("owner")),
                    text_value(payload.get("notes")),
                    now_iso(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_asset", {"asset_id": asset_id, "name": name})
        self._send_json({"ok": True, "id": asset_id})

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

    def handle_import_virustotal(self, payload):
        user = self._require_user()
        if not user:
            return

        file_hash = text_value(payload.get("sha256") or payload.get("hash"))
        if not file_hash:
            self._error("Вкажіть SHA-256 або інший хеш для імпорту")
            return

        try:
            report = VirusTotalClient().get_file_report(file_hash)
        except VirusTotalError as exc:
            self._error(str(exc))
            return

        if not report:
            self._error("VirusTotal не знайшов файл за цим хешем", HTTPStatus.NOT_FOUND)
            return

        attrs = extract_attributes(report)
        sha256 = text_value(attrs.get("sha256")) or file_hash
        md5 = text_value(attrs.get("md5"))
        sha1 = text_value(attrs.get("sha1"))
        stats = extract_stats(report)
        threat_type = vt_threat_category(attrs)
        family = vt_threat_label(attrs)
        source_name = "VirusTotal"
        name = vt_sample_name(attrs, sha256)
        summary = (
            f"VirusTotal detections: malicious={stats['malicious']}, "
            f"suspicious={stats['suspicious']}, harmless={stats['harmless']}, "
            f"undetected={stats['undetected']}."
        )

        conn = get_connection()
        try:
            existing = conn.execute("SELECT id FROM malware_samples WHERE sha256=?", (sha256,)).fetchone()
            source_id = get_or_create_named(
                conn,
                "sources",
                source_name,
                {"source_type": "API", "url": "https://www.virustotal.com/", "trust_level": "high"},
            )
            threat_type_id = get_or_create_named(conn, "threat_types", threat_type) if threat_type else None
            family_id = get_or_create_named(conn, "malware_families", family) if family else None

            if existing:
                sample_id = existing["id"]
                conn.execute(
                    """
                    UPDATE malware_samples
                    SET source_id=COALESCE(source_id, ?),
                        family_id=COALESCE(family_id, ?),
                        threat_type_id=COALESCE(threat_type_id, ?),
                        danger_level=?,
                        analyst_comment=COALESCE(NULLIF(analyst_comment, ''), ?),
                        updated_at=?
                    WHERE id=?
                    """,
                    (
                        source_id,
                        family_id,
                        threat_type_id,
                        vt_danger_level(stats),
                        summary,
                        now_iso(),
                        sample_id,
                    ),
                )
            else:
                created_at = now_iso()
                sample_id = execute_insert_returning_id(
                    conn,
                    """
                    INSERT INTO malware_samples (
                        name, family_id, threat_type_id, description, file_format,
                        size_bytes, md5, sha1, sha256, discovered_at, source_id,
                        danger_level, status, analyst_comment, behavior_json,
                        created_by, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        family_id,
                        threat_type_id,
                        summary,
                        text_value(attrs.get("type_extension")),
                        int_value(attrs.get("size")),
                        optional_text(md5),
                        optional_text(sha1),
                        optional_text(sha256),
                        created_at[:10],
                        source_id,
                        vt_danger_level(stats),
                        "imported",
                        summary,
                        json.dumps({"virustotal_stats": stats}, ensure_ascii=False),
                        user["id"],
                        created_at,
                        created_at,
                    ),
                )

            execute_insert_returning_id(
                conn,
                """
                INSERT INTO reports (
                    title, report_type, url, source_id, summary, created_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"VirusTotal: {name}",
                    "external",
                    f"https://www.virustotal.com/gui/file/{sha256}",
                    source_id,
                    summary,
                    user["id"],
                    now_iso(),
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        audit(user["id"], "import_virustotal", {"sample_id": sample_id, "sha256": sha256})
        self._send_json({"ok": True, "sample_id": sample_id, "sha256": sha256, "summary": summary})

    def support_ticket_row(self, conn, ticket_id):
        return conn.execute(
            """
            SELECT support_tickets.*, users.username
            FROM support_tickets
            JOIN users ON users.id = support_tickets.user_id
            WHERE support_tickets.id=? AND COALESCE(support_tickets.is_deleted, 0)=0
            """,
            (ticket_id,),
        ).fetchone()

    def support_ticket_visible(self, user, ticket_row):
        if not ticket_row:
            return False
        if bool(ticket_row["is_deleted"]) if "is_deleted" in ticket_row.keys() else False:
            return False
        if user["role"] in {"manager", "admin"}:
            return True
        return ticket_row["user_id"] == user["id"]

    def handle_support_tickets(self, query):
        user = self._require_user()
        if not user:
            return

        ticket_id = int_value((query.get("ticket_id") or [""])[0])
        conn = get_connection()
        try:
            if ticket_id:
                ticket = self.support_ticket_row(conn, ticket_id)
                if not self.support_ticket_visible(user, ticket):
                    self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                    return

                messages = conn.execute(
                    """
                    SELECT support_messages.*, users.username, users.role
                    FROM support_messages
                    JOIN users ON users.id = support_messages.user_id
                    WHERE support_messages.ticket_id=? AND COALESCE(support_messages.is_deleted, 0)=0
                    ORDER BY support_messages.created_at ASC, support_messages.id ASC
                    """,
                    (ticket_id,),
                ).fetchall()
                self._send_json(
                    {
                        "ticket": row_to_support_ticket(ticket),
                        "messages": [row_to_support_message(row) for row in messages],
                    }
                )
                return

            limit = query_limit(query, default=200)
            search = text_value((query.get("search") or [""])[0])
            status_filter = text_value((query.get("status") or [""])[0])
            where = []
            params = []
            if user["role"] not in {"manager", "admin"}:
                where.append("support_tickets.user_id=?")
                params.append(user["id"])
            if status_filter:
                status_filter = normalize_support_status(status_filter) or status_filter
                where.append("support_tickets.status=?")
                params.append(status_filter)
            where.append("COALESCE(support_tickets.is_deleted, 0)=0")
            if search:
                where.append(
                    "(" 
                    "CAST(support_tickets.id AS TEXT)=? "
                    "OR LOWER(support_tickets.subject) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.description, '')) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.status, '')) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.category, '')) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.priority, '')) LIKE LOWER(?) "
                    "OR LOWER(users.username) LIKE LOWER(?)"
                    ")"
                )
                params.extend([
                    search,
                    f"%{search}%",
                    f"%{search}%",
                    f"%{search}%",
                    f"%{search}%",
                    f"%{search}%",
                    f"%{search}%",
                ])

            where_sql = f"WHERE {' AND '.join(where)}" if where else ""
            rows = conn.execute(
                f"""
                SELECT support_tickets.*, users.username,
                       (SELECT COUNT(*) FROM support_messages WHERE support_messages.ticket_id=support_tickets.id AND COALESCE(is_deleted, 0)=0) AS message_count,
                       (SELECT MAX(created_at) FROM support_messages WHERE support_messages.ticket_id=support_tickets.id AND COALESCE(is_deleted, 0)=0) AS last_message_at,
                       (SELECT message FROM support_messages WHERE support_messages.ticket_id=support_tickets.id AND COALESCE(is_deleted, 0)=0 ORDER BY created_at DESC, id DESC LIMIT 1) AS last_message
                FROM support_tickets
                JOIN users ON users.id = support_tickets.user_id
                {where_sql}
                ORDER BY support_tickets.updated_at DESC, support_tickets.id DESC
                LIMIT ?
                """,
                params + [limit],
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"tickets": [row_to_support_ticket(row) for row in rows]})

    def handle_create_support_ticket(self, payload):
        user = self._require_user()
        if not user:
            return

        subject = text_value(payload.get("subject"))
        message = text_value(payload.get("message"))
        description = text_value(payload.get("description") or message)
        category = text_value(payload.get("category") or "Інше")
        priority = normalize_support_priority(payload.get("priority") or "середній") or "середній"
        if not subject:
            self._error("Вкажіть тему звернення")
            return
        if not description:
            self._error("Опишіть проблему або запит")
            return
        if priority not in SUPPORT_PRIORITIES:
            self._error("Невідомий пріоритет")
            return

        created_at = now_iso()
        conn = get_connection()
        try:
            ticket_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO support_tickets (user_id, subject, category, priority, description, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user["id"],
                    subject,
                    category,
                    priority,
                    description,
                    SUPPORT_STATUS_WAITING,
                    created_at,
                    created_at,
                ),
            )
            execute_insert_returning_id(
                conn,
                """
                INSERT INTO support_messages (ticket_id, user_id, message, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (ticket_id, user["id"], description, created_at),
            )
            write_support_audit(
                conn,
                ticket_id,
                user["id"],
                "create_ticket",
                None,
                SUPPORT_STATUS_WAITING,
                {"subject": subject, "category": category, "priority": priority},
            )
            write_audit(conn, user["id"], "create_support_ticket", {"ticket_id": ticket_id, "subject": subject})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "id": ticket_id, "status": SUPPORT_STATUS_WAITING})

    def handle_create_support_message(self, payload):
        user = self._require_user()
        if not user:
            return

        ticket_id = int_value(payload.get("ticket_id"))
        message = text_value(payload.get("message"))
        if not ticket_id:
            self._error("Не вказано ID заявки")
            return
        if not message:
            self._error("Повідомлення не може бути порожнім")
            return

        conn = get_connection()
        try:
            ticket = self.support_ticket_row(conn, ticket_id)
            if not self.support_ticket_visible(user, ticket):
                self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                return
            old_status = ticket["status"]
            new_status = old_status
            if user["role"] in {"manager", "admin"} and old_status not in {"вирішено", "закрито"}:
                new_status = "в роботі"
            timestamp = now_iso()
            execute_insert_returning_id(
                conn,
                """
                INSERT INTO support_messages (ticket_id, user_id, message, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (ticket_id, user["id"], message, timestamp),
            )
            closed_at = timestamp if new_status in {"вирішено", "закрито"} else None
            conn.execute(
                "UPDATE support_tickets SET status=?, updated_at=?, closed_at=? WHERE id=?",
                (new_status, timestamp, closed_at, ticket_id),
            )
            write_support_audit(conn, ticket_id, user["id"], "add_message", old_status, new_status, {"message_length": len(message)})
            write_audit(conn, user["id"], "add_support_message", {"ticket_id": ticket_id})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "status": new_status})

    def handle_delete_support_message(self, payload):
        user = self._require_user()
        if not user:
            return

        message_id = int_value(payload.get("message_id"))
        if not message_id:
            self._error("Не вказано ID повідомлення")
            return

        conn = get_connection()
        try:
            row = conn.execute(
                """
                SELECT support_messages.*, support_tickets.user_id AS ticket_user_id,
                       support_tickets.status AS ticket_status
                FROM support_messages
                JOIN support_tickets ON support_tickets.id = support_messages.ticket_id
                WHERE support_messages.id=? AND COALESCE(support_messages.is_deleted, 0)=0
                """,
                (message_id,),
            ).fetchone()
            if not row:
                self._error("Повідомлення не знайдено", HTTPStatus.NOT_FOUND)
                return

            ticket = self.support_ticket_row(conn, row["ticket_id"])
            if not self.support_ticket_visible(user, ticket):
                self._error("Повідомлення не знайдено", HTTPStatus.NOT_FOUND)
                return
            if user["role"] not in {"manager", "admin"} and row["user_id"] != user["id"]:
                self._error("Можна видаляти тільки власні повідомлення", HTTPStatus.FORBIDDEN)
                return

            timestamp = now_iso()
            conn.execute(
                """
                UPDATE support_messages
                SET is_deleted=1, deleted_at=?, deleted_by=?
                WHERE id=?
                """,
                (timestamp, user["id"], message_id),
            )
            conn.execute("UPDATE support_tickets SET updated_at=? WHERE id=?", (timestamp, row["ticket_id"]))
            write_support_audit(
                conn,
                row["ticket_id"],
                user["id"],
                "delete_message",
                row["ticket_status"],
                row["ticket_status"],
                {"message_id": message_id, "message_owner_id": row["user_id"]},
            )
            write_audit(conn, user["id"], "delete_support_message", {"ticket_id": row["ticket_id"], "message_id": message_id})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "ticket_id": row["ticket_id"]})

    def handle_update_support_status(self, payload):
        user = self._require_roles({"manager", "admin"})
        if not user:
            return

        ticket_id = int_value(payload.get("ticket_id"))
        new_status = normalize_support_status(payload.get("status"))
        if not ticket_id:
            self._error("Не вказано ID заявки")
            return
        if new_status not in SUPPORT_STATUSES:
            self._error("Невідомий статус заявки")
            return

        conn = get_connection()
        try:
            ticket = self.support_ticket_row(conn, ticket_id)
            if not ticket:
                self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                return
            old_status = ticket["status"]
            closed_at = now_iso() if new_status in {"вирішено", "закрито"} else None
            conn.execute(
                """
                UPDATE support_tickets
                SET status=?, updated_at=?, closed_at=?
                WHERE id=?
                """,
                (new_status, now_iso(), closed_at, ticket_id),
            )
            write_support_audit(conn, ticket_id, user["id"], "change_status", old_status, new_status)
            write_audit(conn, user["id"], "change_support_status", {"ticket_id": ticket_id, "old_status": old_status, "new_status": new_status})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "status": new_status})

    def handle_delete_support_ticket(self, payload):
        user = self._require_user()
        if not user:
            return

        ticket_id = int_value(payload.get("ticket_id"))
        if not ticket_id:
            self._error("Не вказано ID заявки")
            return

        conn = get_connection()
        try:
            ticket = self.support_ticket_row(conn, ticket_id)
            if not ticket:
                self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                return
            if user["role"] not in {"manager", "admin"} and ticket["user_id"] != user["id"]:
                self._error("Недостатньо прав для видалення заявки", HTTPStatus.FORBIDDEN)
                return

            timestamp = now_iso()
            conn.execute(
                """
                UPDATE support_tickets
                SET is_deleted=1, deleted_at=?, deleted_by=?, updated_at=?
                WHERE id=?
                """,
                (timestamp, user["id"], timestamp, ticket_id),
            )
            write_support_audit(
                conn,
                ticket_id,
                user["id"],
                "delete_ticket",
                ticket["status"],
                ticket["status"],
            )
            write_audit(conn, user["id"], "delete_support_ticket", {"ticket_id": ticket_id})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "ticket_id": ticket_id})

    def handle_support_audit(self, query):
        admin = self._require_roles({"admin"})
        if not admin:
            return

        limit = query_limit(query, default=200)
        conn = get_connection()
        try:
            rows = conn.execute(
                """
                SELECT support_audit.*,
                       actor.username AS actor_username,
                       actor.role AS actor_role,
                       support_tickets.subject AS ticket_subject,
                       owner.username AS ticket_owner
                FROM support_audit
                LEFT JOIN users AS actor ON actor.id = support_audit.actor_user_id
                LEFT JOIN support_tickets ON support_tickets.id = support_audit.ticket_id
                LEFT JOIN users AS owner ON owner.id = support_tickets.user_id
                ORDER BY support_audit.created_at DESC, support_audit.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"audit": [row_to_support_audit(row) for row in rows]})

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


def create_server(host=HOST, port=PORT):
    init_db()
    server = ThreadingHTTPServer((host, port), ParserRequestHandler)
    server.daemon_threads = True
    return server


def server_url(server):
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


def print_startup(server):
    logger.info("%s server started: %s", APP_NAME, server_url(server))
    logger.info("Application version: %s", APP_VERSION)
    logger.info("Database: %s", database_label())


def run_server(host=HOST, port=PORT):
    setup_logging()
    server = create_server(host, port)
    print_startup(server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Stopping server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
