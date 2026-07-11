"""IS-MalwareLab backend: HTTP API server split into focused modules.

This package re-exports the complete public surface so callers can do
``from backend import create_server`` (or, for backward compatibility,
``import server`` - see server.py, the thin entry point that re-exports
this same surface).

Submodules:
    config      - environment loading and every tunable constant
    db          - SQLite/PostgreSQL connection management, pooling, health check
    security    - password hashing, PBKDF2 migration, login lockout, rate limiting
    schema      - table DDL, column migrations, indexes, init_db()
    seed        - first-run default accounts and demo knowledge base
    utils       - value coercion, row-to-dict projections, indicator parsing
    audit       - audit-log writers
    base_handler, auth, scans, knowledge, reports, support, users
                - one HTTP handler mixin per domain
    middleware  - route dispatch, bounded threading server, process lifecycle
"""

from __future__ import annotations

from backend.audit import audit, write_audit, write_support_audit
from backend.config import (
    DATABASE_URL_ENV,
    DEFAULT_JSON_BODY_LIMIT_BYTES,
    HOST,
    LOGIN_LOCKOUT_MINUTES,
    MAX_FAILED_LOGIN_ATTEMPTS,
    MAX_UPLOAD_BYTES,
    MAX_UPLOAD_MB,
    PASSWORD_HASH_ITERATIONS_CURRENT,
    PASSWORD_HASH_ITERATIONS_LEGACY,
    PORT,
    RATE_LIMIT_MAX_REQUESTS,
    RATE_LIMIT_WINDOW_SECONDS,
    ROLES,
    SESSION_HOURS,
    UserAlreadyExistsError,
    database_url,
    encoded_upload_limit_bytes,
    load_environment_config,
)
from backend.db import (
    SQLITE_BUSY_TIMEOUT_MS,
    database_label,
    db_transaction,
    execute_insert_returning_id,
    get_connection,
    health_check,
    is_unique_error,
    use_postgres,
)
from backend.middleware import (
    BoundedThreadingHTTPServer,
    ParserRequestHandler,
    create_server,
    print_startup,
    run_server,
    server_url,
)
from backend.schema import init_db
from backend.security import (
    _rate_limit_hits,
    check_rate_limit,
    create_user,
    is_account_locked,
    maybe_upgrade_password_hash,
    password_hash,
    register_failed_login,
    reset_failed_login,
    verify_password,
)
from backend.seed import seed_default_users, seed_knowledge_base
from backend.utils import int_value, now_iso, query_limit, row_to_user

__all__ = [
    "BoundedThreadingHTTPServer",
    "DATABASE_URL_ENV",
    # Test-visible internal state (tests clear it between rate-limit
    # assertions) - intentionally re-exported despite the leading
    # underscore, not a public API for application code to rely on.
    "_rate_limit_hits",
    "DEFAULT_JSON_BODY_LIMIT_BYTES",
    "HOST",
    "LOGIN_LOCKOUT_MINUTES",
    "MAX_FAILED_LOGIN_ATTEMPTS",
    "MAX_UPLOAD_BYTES",
    "MAX_UPLOAD_MB",
    "PASSWORD_HASH_ITERATIONS_CURRENT",
    "PASSWORD_HASH_ITERATIONS_LEGACY",
    "PORT",
    "ParserRequestHandler",
    "RATE_LIMIT_MAX_REQUESTS",
    "RATE_LIMIT_WINDOW_SECONDS",
    "ROLES",
    "SESSION_HOURS",
    "SQLITE_BUSY_TIMEOUT_MS",
    "UserAlreadyExistsError",
    "audit",
    "check_rate_limit",
    "create_server",
    "create_user",
    "database_label",
    "database_url",
    "db_transaction",
    "encoded_upload_limit_bytes",
    "execute_insert_returning_id",
    "get_connection",
    "health_check",
    "init_db",
    "int_value",
    "is_account_locked",
    "is_unique_error",
    "load_environment_config",
    "maybe_upgrade_password_hash",
    "now_iso",
    "password_hash",
    "print_startup",
    "query_limit",
    "register_failed_login",
    "reset_failed_login",
    "row_to_user",
    "run_server",
    "seed_default_users",
    "seed_knowledge_base",
    "server_url",
    "use_postgres",
    "verify_password",
    "write_audit",
    "write_support_audit",
]
