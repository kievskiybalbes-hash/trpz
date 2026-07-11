"""Database connection management: SQLite (WAL + busy_timeout + retry) and
pooled PostgreSQL (ThreadedConnectionPool + retry + timeout), plus a shared
:func:`db_transaction` context manager and :func:`health_check`.
"""

from __future__ import annotations

import contextlib
import logging
import sqlite3
import threading
import time

from backend.config import (
    DATABASE_URL_ENV,
    DB_CONNECT_MAX_RETRIES,
    DB_CONNECT_RETRY_BACKOFF_SECONDS,
    DB_FILE,
    POSTGRES_CONNECT_TIMEOUT_SECONDS,
    POSTGRES_POOL_MAX_CONN,
    POSTGRES_POOL_MIN_CONN,
    SQLITE_BUSY_TIMEOUT_MS,
    database_url,
)

logger = logging.getLogger(__name__)


def use_postgres():
    return bool(database_url())


def load_psycopg2():
    try:
        import psycopg2
        import psycopg2.pool
        from psycopg2.extras import RealDictCursor
    except ImportError as exc:
        raise RuntimeError(
            f"{DATABASE_URL_ENV} заданий, але пакет psycopg2-binary не встановлений. "
            "Виконайте: pip install -r requirements.txt"
        ) from exc
    return psycopg2, RealDictCursor


def convert_placeholders(sql):
    return sql.replace("?", "%s")


_postgres_pool = None
_postgres_pool_lock = threading.Lock()


def _get_postgres_pool(psycopg2_module, dsn, cursor_factory):
    """Lazily create (once) and return the shared PostgreSQL connection pool."""
    global _postgres_pool
    with _postgres_pool_lock:
        if _postgres_pool is not None:
            return _postgres_pool

        last_exc = None
        for attempt in range(DB_CONNECT_MAX_RETRIES):
            try:
                _postgres_pool = psycopg2_module.pool.ThreadedConnectionPool(
                    POSTGRES_POOL_MIN_CONN,
                    POSTGRES_POOL_MAX_CONN,
                    dsn,
                    connect_timeout=POSTGRES_CONNECT_TIMEOUT_SECONDS,
                    cursor_factory=cursor_factory,
                )
                return _postgres_pool
            except psycopg2_module.OperationalError as exc:
                last_exc = exc
                logger.warning(
                    "PostgreSQL pool creation failed (attempt %d/%d): %s",
                    attempt + 1,
                    DB_CONNECT_MAX_RETRIES,
                    exc,
                )
                time.sleep(DB_CONNECT_RETRY_BACKOFF_SECONDS * (attempt + 1))
        raise RuntimeError(
            f"Не вдалося підключитися до PostgreSQL після {DB_CONNECT_MAX_RETRIES} спроб"
        ) from last_exc


class PostgresConnection:
    """A connection borrowed from the shared pool.

    close() returns it to the pool instead of actually closing the
    socket - always preceded by a defensive rollback() so a caller that
    forgot to commit/rollback can never leak an open transaction into the
    pool for the next borrower.
    """

    def __init__(self, dsn):
        psycopg2, real_dict_cursor = load_psycopg2()
        self._psycopg2 = psycopg2
        self._pool = _get_postgres_pool(psycopg2, dsn, real_dict_cursor)
        self._conn = self._pool.getconn()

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
        try:
            self._conn.rollback()
        except Exception:
            logger.debug("Defensive rollback before returning connection to pool failed", exc_info=True)
        self._pool.putconn(self._conn)


def get_connection():
    """Acquire a database connection (SQLite or pooled PostgreSQL).

    Prefer :func:`db_transaction` for normal read/write handlers - it wraps
    this call with the standard commit-or-rollback-and-close pattern.
    """
    if use_postgres():
        return PostgresConnection(database_url())

    last_exc = None
    conn = None
    for attempt in range(DB_CONNECT_MAX_RETRIES):
        try:
            conn = sqlite3.connect(DB_FILE, timeout=SQLITE_BUSY_TIMEOUT_MS / 1000)
            break
        except OSError as exc:
            last_exc = exc
            time.sleep(DB_CONNECT_RETRY_BACKOFF_SECONDS * (attempt + 1))
    if conn is None:
        raise RuntimeError(f"Не вдалося відкрити файл бази даних: {DB_FILE}") from last_exc

    conn.row_factory = sqlite3.Row
    # SQLite does not enforce FOREIGN KEY constraints unless this is set on
    # every connection - without it the FOREIGN KEY(...) declarations in the
    # schema below are documentation only.
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
    return conn


@contextlib.contextmanager
def db_transaction():
    """Context manager for the common get-connection/commit-or-rollback/close pattern.

    Usage::

        with db_transaction() as conn:
            conn.execute("UPDATE ...", params)
            # committed automatically on success; rolled back and re-raised
            # on exception; connection always closed/returned to the pool.
    """
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def health_check():
    """Run a trivial query to confirm the configured database is reachable."""
    try:
        conn = get_connection()
        try:
            conn.execute("SELECT 1")
        finally:
            conn.close()
        return True
    except Exception:
        logger.warning("Database health check failed", exc_info=True)
        return False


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
