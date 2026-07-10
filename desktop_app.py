"""Desktop entry point: starts the embedded HTTP server, then the Tk GUI."""

from __future__ import annotations

import atexit
import ctypes
import logging
import sys
import threading
import tkinter as tk
from http.server import HTTPServer
from tkinter import messagebox

from app_paths import ensure_app_data_dirs
from gui import DND_AVAILABLE, FileParserClientApp, TkinterDnD
from logging_config import setup_logging
from server import HOST, PORT, create_server, print_startup, server_url
from version import APP_NAME, APP_VERSION

logger = logging.getLogger(__name__)


def enable_windows_dpi_awareness() -> None:
    """Opt in to per-monitor DPI awareness on Windows so Tk does not get
    upscaled/blurred by the OS on displays with scaling above 100%.

    No-op on non-Windows platforms or if the API is unavailable.
    """
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
    except (AttributeError, OSError):
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except (AttributeError, OSError):
            logger.debug("DPI awareness API unavailable", exc_info=True)


class EmbeddedServer:
    """Runs the HTTP API server (server.py) on a background daemon thread."""

    def __init__(self, host: str = HOST, preferred_port: int = PORT) -> None:
        self.host = host
        self.preferred_port = preferred_port
        self.http_server: HTTPServer | None = None
        self.thread: threading.Thread | None = None
        self._stopped = False

    @property
    def url(self) -> str:
        return server_url(self.http_server)

    def start(self) -> "EmbeddedServer":
        try:
            self.http_server = create_server(self.host, self.preferred_port)
        except OSError:
            logger.warning(
                "Port %s is unavailable, falling back to an OS-assigned port",
                self.preferred_port,
                exc_info=True,
            )
            self.http_server = create_server(self.host, 0)

        self.thread = threading.Thread(
            target=self.http_server.serve_forever,
            name="FileParserServer",
            daemon=True,
        )
        self.thread.start()
        print_startup(self.http_server)
        return self

    def stop(self) -> None:
        if self._stopped or self.http_server is None:
            return
        self._stopped = True
        self.http_server.shutdown()
        self.http_server.server_close()


def create_root() -> tk.Tk:
    return TkinterDnD.Tk() if DND_AVAILABLE else tk.Tk()


def show_startup_error(exc: Exception) -> None:
    root = tk.Tk()
    root.withdraw()
    messagebox.showerror(
        f"{APP_NAME} v{APP_VERSION}",
        f"Не вдалося запустити локальний сервер:\n{exc}",
    )
    root.destroy()


def main() -> int:
    """Application entry point. Returns a process exit code."""
    setup_logging()
    enable_windows_dpi_awareness()
    ensure_app_data_dirs()

    embedded_server = EmbeddedServer()
    try:
        embedded_server.start()
    except Exception as exc:
        logger.exception("Failed to start the embedded server")
        show_startup_error(exc)
        return 1

    atexit.register(embedded_server.stop)

    root = create_root()
    FileParserClientApp(
        root,
        default_server_url=embedded_server.url,
        login_status="Локальний сервер запущено. Можна входити.",
    )
    root.protocol("WM_DELETE_WINDOW", root.destroy)

    try:
        root.mainloop()
    finally:
        embedded_server.stop()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
