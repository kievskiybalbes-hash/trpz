"""Filesystem layout for all writable application data.

Everything the app writes at runtime (server DB, quarantine, results, logs,
DB connection string) lives under ``%LOCALAPPDATA%\\IS-MalwareLab`` so the
install directory (e.g. Program Files) never needs write access.
"""

from __future__ import annotations

import os

APP_DATA_DIR = os.path.join(
    os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
    "IS-MalwareLab",
)
SERVER_DATA_DIR = os.path.join(APP_DATA_DIR, "server_data")
QUARANTINE_DIR = os.path.join(APP_DATA_DIR, "quarantine")
RESULTS_DIR = os.path.join(APP_DATA_DIR, "results")
LOGS_DIR = os.path.join(APP_DATA_DIR, "logs")
DATABASE_DIR = os.path.join(APP_DATA_DIR, "database")

# Per-user .env file (DATABASE_URL=... etc.) - see server.load_environment_config().
ENV_FILE_PATH = os.path.join(DATABASE_DIR, ".env")
# Legacy plaintext DSN file, no longer read - kept only so the app can detect
# it and warn the operator to migrate to ENV_FILE_PATH / a real env var.
LEGACY_DATABASE_URL_FILE_PATH = os.path.join(DATABASE_DIR, "database_url.txt")
SERVER_DB_PATH = os.path.join(SERVER_DATA_DIR, "parser_server.db")
QUARANTINE_INDEX_PATH = os.path.join(QUARANTINE_DIR, "index.json")


_REQUIRED_DIRS = (
    APP_DATA_DIR,
    SERVER_DATA_DIR,
    QUARANTINE_DIR,
    RESULTS_DIR,
    LOGS_DIR,
    DATABASE_DIR,
)


def ensure_directory(path: str) -> None:
    """Create ``path`` (and parents) if missing.

    Raises the original :class:`OSError` subclass (e.g.
    :class:`PermissionError`, :class:`FileExistsError`) unchanged so callers
    can distinguish the actual failure reason instead of always seeing a
    generic permission error.
    """
    os.makedirs(path, exist_ok=True)


def ensure_app_data_dirs() -> str:
    """Create every required application-data directory and return the root."""
    for directory in _REQUIRED_DIRS:
        ensure_directory(directory)
    return APP_DATA_DIR
