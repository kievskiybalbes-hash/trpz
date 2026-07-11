"""Database schema: table DDL, column migrations, indexes, and init_db()."""

from __future__ import annotations

from backend.config import PASSWORD_HASH_ITERATIONS_LEGACY, load_environment_config
from backend.db import get_connection, use_postgres
from backend.seed import seed_default_users, seed_knowledge_base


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


def migrate_users_schema(conn):
    """Add PBKDF2-iteration tracking and login-lockout columns.

    The DEFAULT of PASSWORD_HASH_ITERATIONS_LEGACY for the new
    password_hash_iterations column is what makes this migration safe for
    every row that already exists: those hashes were computed with that
    exact iteration count, so verify_password() keeps validating them
    correctly. New logins transparently upgrade the row to
    PASSWORD_HASH_ITERATIONS_CURRENT - see security.maybe_upgrade_password_hash().
    """
    ensure_column(
        conn,
        "users",
        "password_hash_iterations",
        f"INTEGER NOT NULL DEFAULT {PASSWORD_HASH_ITERATIONS_LEGACY}",
    )
    ensure_column(conn, "users", "failed_login_attempts", "INTEGER NOT NULL DEFAULT 0")
    ensure_column(conn, "users", "locked_until", "TEXT")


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
    load_environment_config()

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
            migrate_users_schema(conn)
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
            migrate_users_schema(conn)

        conn.executescript(INDEX_DEFINITIONS)
        count = conn.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"]
        conn.commit()
    finally:
        conn.close()

    if count == 0:
        seed_default_users()

    seed_knowledge_base()
