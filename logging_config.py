"""Centralised logging setup used by every entry point (desktop app, server).

Call :func:`setup_logging` once, as early as possible in the process
(before any other module logs anything of interest). All modules then use
``logging.getLogger(__name__)`` as usual; handlers/formatters/rotation are
configured here in one place instead of being duplicated per module.
"""

from __future__ import annotations

import logging
import os
from logging.handlers import RotatingFileHandler

from app_paths import LOGS_DIR, ensure_app_data_dirs

LOG_FILE_NAME = "is-malwarelab.log"
LOG_MAX_BYTES = 5 * 1024 * 1024
LOG_BACKUP_COUNT = 5
LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_configured = False


def setup_logging(level: int = logging.INFO) -> None:
    """Configure the root logger with a rotating file handler and console output.

    Safe to call multiple times: only the first call has any effect, so
    both the desktop entry point and the standalone server entry point can
    call it unconditionally without producing duplicate handlers.
    """
    global _configured
    if _configured:
        return

    ensure_app_data_dirs()
    log_path = os.path.join(LOGS_DIR, LOG_FILE_NAME)

    formatter = logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT)

    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)

    _configured = True
