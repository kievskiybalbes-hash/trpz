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

DATABASE_URL_PATH = os.path.join(DATABASE_DIR, "database_url.txt")
SERVER_DB_PATH = os.path.join(SERVER_DATA_DIR, "parser_server.db")
RESULTS_DB_PATH = os.path.join(DATABASE_DIR, "antivirus.db")
QUARANTINE_INDEX_PATH = os.path.join(QUARANTINE_DIR, "index.json")


_REQUIRED_DIRS = (
    APP_DATA_DIR,
    SERVER_DATA_DIR,
    QUARANTINE_DIR,
    RESULTS_DIR,
    LOGS_DIR,
    DATABASE_DIR,
)


def ensure_directory(path):
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as exc:
        raise PermissionError(f"Не вдалося створити або відкрити каталог даних: {path}") from exc


def ensure_app_data_dirs():
    for directory in _REQUIRED_DIRS:
        ensure_directory(directory)
    return APP_DATA_DIR
