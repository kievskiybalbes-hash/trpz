"""App-wide core mixin: session/role helpers, background-thread runner,
generic error surfacing, and the shared risk-score classification used by
both the analysis and knowledge-base pages.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox

from constants import RISK_SCORE_HIGH_THRESHOLD, RISK_SCORE_MEDIUM_THRESHOLD
from desktop_gui.formatting import format_bytes
from server_client import ApiError

logger = logging.getLogger(__name__)


class AppCoreMixin:
    def clear_root(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def is_admin(self):
        return bool(self.user and self.user.get("role") == "admin")

    def is_manager(self):
        return bool(self.user and self.user.get("role") == "manager")

    def max_upload_bytes(self):
        try:
            return int(self.server_limits.get("max_upload_bytes") or 0)
        except (TypeError, ValueError):
            return 0

    def upload_limit_text(self):
        limit = self.max_upload_bytes()
        return format_bytes(limit) if limit else "512 МБ"

    def current_username(self):
        return (self.user or {}).get("username") or "Користувач"

    def format_profile_time(self, value):
        if not value:
            return "Невідомо"
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return parsed.strftime("%d.%m.%Y %H:%M")
        except (TypeError, ValueError):
            return str(value)

    def friendly_error(self, exc):
        text = str(exc)
        if "File is too large" in text or "too large" in text:
            return f"Файл завеликий. Ліміт аналізу: {self.upload_limit_text()}."
        if "413" in text:
            return f"Файл завеликий. Ліміт аналізу: {self.upload_limit_text()}."
        if "Сервер недоступний" in text:
            return text
        return text

    def risk_tags(self, level=None, score=None):
        try:
            numeric_score = int(score)
        except (TypeError, ValueError):
            numeric_score = None

        text = str(level or "").strip().lower()
        if numeric_score is not None:
            if numeric_score >= RISK_SCORE_HIGH_THRESHOLD:
                return ("danger",)
            if numeric_score >= RISK_SCORE_MEDIUM_THRESHOLD:
                return ("warn",)
            return ("ok",)
        if text in ("high", "critical", "danger"):
            return ("danger",)
        if text in ("medium", "warning"):
            return ("warn",)
        if text in ("low", "safe", "verified"):
            return ("ok",)
        return ()

    def set_busy(self, busy, status=None):
        self.busy = busy
        if status:
            self.status_var.set(status)
        if hasattr(self, "analyze_button"):
            self.analyze_button.configure(state="disabled" if busy else "normal")

    def run_thread(self, task, on_success, on_error):
        def schedule(callback):
            with contextlib.suppress(RuntimeError, tk.TclError):
                self.root.after(0, callback)

        def worker():
            try:
                result = task()
            except Exception as exc:
                logger.warning("Background task failed: %s", exc, exc_info=True)
                schedule(lambda exc=exc: on_error(exc))
                return
            schedule(lambda result=result: on_success(result))

        threading.Thread(target=worker, daemon=True).start()

    def show_error(self, exc):
        message = self.friendly_error(exc)
        self.set_busy(False, f"Помилка: {message}")
        if not isinstance(exc, ApiError):
            messagebox.showerror("Помилка", message)

    def show_analysis_error(self, exc):
        message = self.friendly_error(exc)
        self.set_busy(False, f"Помилка: {message}")
        self.set_analysis_notice(message, "error")
        messagebox.showerror("Аналіз файлу", message)

    def clear_tree(self, tree):
        for item in tree.get_children():
            tree.delete(item)

    def set_text(self, widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")
