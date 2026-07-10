import atexit
import threading
import tkinter as tk
from tkinter import messagebox

from gui import DND_AVAILABLE, FileParserClientApp, TkinterDnD
from server import HOST, PORT, create_server, print_startup, server_url
from version import APP_NAME, APP_VERSION
from app_paths import ensure_app_data_dirs


class EmbeddedServer:
    def __init__(self, host=HOST, preferred_port=PORT):
        self.host = host
        self.preferred_port = preferred_port
        self.http_server = None
        self.thread = None
        self._stopped = False

    @property
    def url(self):
        return server_url(self.http_server)

    def start(self):
        try:
            self.http_server = create_server(self.host, self.preferred_port)
        except OSError:
            self.http_server = create_server(self.host, 0)

        self.thread = threading.Thread(
            target=self.http_server.serve_forever,
            name="FileParserServer",
            daemon=True,
        )
        self.thread.start()
        print_startup(self.http_server)
        return self

    def stop(self):
        if self._stopped or self.http_server is None:
            return
        self._stopped = True
        self.http_server.shutdown()
        self.http_server.server_close()


def create_root():
    return TkinterDnD.Tk() if DND_AVAILABLE else tk.Tk()


def show_startup_error(exc):
    root = tk.Tk()
    root.withdraw()
    messagebox.showerror(
        f"{APP_NAME} v{APP_VERSION}",
        f"Не вдалося запустити локальний сервер:\n{exc}",
    )
    root.destroy()


def main():
    ensure_app_data_dirs()
    embedded_server = EmbeddedServer()
    try:
        embedded_server.start()
    except Exception as exc:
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
