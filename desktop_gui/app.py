"""Composition root: the FileParserClientApp class assembled from one mixin
per page/concern, and the (legacy, still-supported) standalone entry point.

Splitting FileParserClientApp across files does not change its runtime
behaviour at all: Python resolves ``self.method()`` the same way regardless
of which file a mixin's methods are defined in, so every existing
cross-page call (e.g. a support-page method calling
``self.refresh_history()``) keeps working unmodified.
"""

from __future__ import annotations

import tkinter as tk

from desktop_gui.analysis_page import AnalysisPageMixin
from desktop_gui.core import AppCoreMixin
from desktop_gui.dashboard_page import DashboardPageMixin
from desktop_gui.dialogs import DialogsMixin
from desktop_gui.dnd import DND_AVAILABLE, TkinterDnD
from desktop_gui.help_page import HelpPageMixin
from desktop_gui.knowledge_page import KnowledgePageMixin
from desktop_gui.login_page import LoginPageMixin
from desktop_gui.quarantine_page import QuarantinePageMixin
from desktop_gui.reports_page import ReportsPageMixin
from desktop_gui.support_page import SupportPageMixin
from desktop_gui.theme import ThemeMixin
from desktop_gui.users_page import UsersPageMixin
from desktop_gui.widgets import WidgetsMixin
from server_client import ParserServerClient
from version import APP_NAME, APP_VERSION_LABEL


class FileParserClientApp(
    AppCoreMixin,
    ThemeMixin,
    WidgetsMixin,
    DialogsMixin,
    LoginPageMixin,
    DashboardPageMixin,
    AnalysisPageMixin,
    QuarantinePageMixin,
    KnowledgePageMixin,
    SupportPageMixin,
    ReportsPageMixin,
    UsersPageMixin,
    HelpPageMixin,
):
    """Desktop client: login/registration, file analysis, threat-intel
    knowledge base, quarantine, statistics and the support desk.
    """

    def __init__(self, root, default_server_url="http://127.0.0.1:8080", login_status=None):
        self.root = root
        self.default_server_url = default_server_url
        self.login_status = login_status or "Запустіть server.py перед входом"
        self.client = ParserServerClient(default_server_url)
        self.user = None
        self.current_file = None
        self.quarantine_records = []
        self.busy = False
        self.server_features = {}
        self.server_limits = {}
        self.profile_dialog = None
        self.support_poll_job = None
        self.support_refresh_inflight = False
        self.support_poll_interval_ms = 2200

        self.root.title(f"{APP_NAME} — Версія: {APP_VERSION_LABEL}")
        self.root.geometry("1180x760")
        self.root.minsize(960, 620)
        self.configure_style()
        self.show_login()


def main():
    root = TkinterDnD.Tk() if DND_AVAILABLE else tk.Tk()
    FileParserClientApp(root)
    root.mainloop()
