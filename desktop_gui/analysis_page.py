"""File-analysis page: upload/drag-drop, run analysis, render report and
risk gauge, and the personal scan-history tab.
"""

from __future__ import annotations

import contextlib
import json
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from constants import RISK_SCORE_HIGH_THRESHOLD, RISK_SCORE_MEDIUM_THRESHOLD
from desktop_gui.dnd import DND_AVAILABLE, DND_FILES
from desktop_gui.formatting import format_bytes, parse_drop_paths
from desktop_gui.theme import COLORS, FONT_FAMILY, RISK_LEGEND_ITEMS


class AnalysisPageMixin:
    def set_analysis_notice(self, message, level="info"):
        if not hasattr(self, "analysis_notice_var"):
            return
        self.analysis_notice_var.set(message)
        color = {
            "error": COLORS["danger"],
            "warning": COLORS["warning"],
            "success": COLORS["success"],
        }.get(level, COLORS["accent"])
        with contextlib.suppress(tk.TclError):
            self.analysis_notice_label.configure(fg=color)

    def build_analysis_tab_modern(self):
        self.tab_analysis.rowconfigure(1, weight=1)
        self.tab_analysis.columnconfigure(0, weight=1)

        top_outer, top = self.make_card(self.tab_analysis, padding=0)
        top_outer.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        top.columnconfigure(0, weight=1)
        top.columnconfigure(1, weight=0)

        upload = tk.Frame(top, bg=COLORS["surface"], bd=0)
        upload.grid(row=0, column=0, sticky="nsew", padx=16, pady=16)
        upload.columnconfigure(0, weight=3)
        upload.columnconfigure(1, weight=2)

        tk.Label(
            upload,
            text="Оберіть файл для аналізу",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 12, "bold"),
            anchor="w",
        ).grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))

        self.drop_label = tk.Label(
            upload,
            text="Перетягніть файл сюди\nабо натисніть, щоб вибрати",
            bg=COLORS["input"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 12, "bold"),
            height=6,
            bd=0,
            justify="center",
            cursor="hand2",
            highlightbackground=COLORS["primary"],
            highlightthickness=1,
        )
        self.drop_label.grid(row=1, column=0, sticky="nsew", padx=(0, 14))
        self.drop_label.bind("<Button-1>", lambda _event: self.choose_file())
        self.drop_label.bind(
            "<Enter>", lambda _event: self.drop_label.configure(bg=COLORS["primary_light"], fg="#ffffff")
        )
        self.drop_label.bind(
            "<Leave>", lambda _event: self.drop_label.configure(bg=COLORS["input"], fg=COLORS["text"])
        )
        if DND_AVAILABLE:
            try:
                self.drop_label.drop_target_register(DND_FILES)
                self.drop_label.dnd_bind("<<Drop>>", self.on_drop)
            except tk.TclError:
                pass

        file_box = tk.Frame(
            upload,
            bg=COLORS["surface_alt"],
            bd=0,
            highlightbackground=COLORS["border_soft"],
            highlightthickness=1,
        )
        file_box.grid(row=1, column=1, sticky="nsew")
        self.selected_file_var = tk.StringVar(value="Файл ще не вибрано")
        self.selected_file_meta_var = tk.StringVar(value=f"Ліміт аналізу: {self.upload_limit_text()}")
        self.file_state_var = tk.StringVar(value="Очікує вибору")
        tk.Label(
            file_box,
            textvariable=self.file_state_var,
            bg=COLORS["primary_light"],
            fg=COLORS["accent"],
            font=(FONT_FAMILY, 8, "bold"),
            padx=10,
            pady=5,
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            file_box,
            textvariable=self.selected_file_var,
            bg=COLORS["surface_alt"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 12, "bold"),
            anchor="w",
            justify="left",
            wraplength=360,
            padx=14,
        ).pack(fill="x", pady=(14, 4))
        tk.Label(
            file_box,
            textvariable=self.selected_file_meta_var,
            bg=COLORS["surface_alt"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            anchor="w",
            justify="left",
            wraplength=360,
            padx=14,
        ).pack(fill="x", pady=(0, 14))

        actions = tk.Frame(
            top,
            bg=COLORS["surface_alt"],
            bd=0,
            highlightbackground=COLORS["border_soft"],
            highlightthickness=1,
        )
        actions.grid(row=0, column=1, sticky="nsew", padx=(0, 16), pady=16)
        self.analyze_button = ttk.Button(
            actions, text="Аналізувати", command=self.analyze_file, style="Primary.TButton"
        )
        self.analyze_button.pack(fill="x", padx=12, pady=(12, 8))
        ttk.Button(actions, text="Очистити", command=self.clear_file, style="Ghost.TButton").pack(
            fill="x", padx=12, pady=(0, 8)
        )
        ttk.Button(actions, text="Оновити", command=self.refresh_all, style="Ghost.TButton").pack(
            fill="x", padx=12, pady=(0, 12)
        )

        body = tk.Frame(self.tab_analysis, bg=COLORS["bg"], bd=0)
        body.grid(row=1, column=0, sticky="nsew")
        body.rowconfigure(0, weight=0)
        body.rowconfigure(1, weight=1, minsize=240)
        body.columnconfigure(1, weight=1)

        risk_outer, risk = self.make_card(body, padding=14)
        risk_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 12), pady=(0, 12))
        risk_outer.configure(width=235)
        risk_outer.grid_propagate(False)
        self.card_label(risk, "Оцінка ризику", size=12, weight="bold", fill="x")
        self.risk_canvas = tk.Canvas(risk, width=150, height=150, bg=COLORS["surface"], highlightthickness=0)
        self.risk_canvas.pack(pady=(6, 0))
        self.risk_label = tk.Label(
            risk,
            text="Немає аналізу",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 13, "bold"),
            wraplength=210,
        )
        self.risk_label.pack(pady=(2, 4))
        self.risk_hint_var = tk.StringVar(value="Виберіть файл і запустіть перевірку.")
        tk.Label(
            risk,
            textvariable=self.risk_hint_var,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            wraplength=210,
            justify="center",
        ).pack(pady=(0, 8))
        tk.Frame(risk, bg=COLORS["border_soft"], height=1).pack(fill="x", pady=(0, 10))
        legend = tk.Frame(risk, bg=COLORS["surface"], bd=0)
        legend.pack(fill="x")
        for label, color in RISK_LEGEND_ITEMS:
            item = tk.Frame(legend, bg=COLORS["surface"], bd=0)
            item.pack(anchor="w", pady=2)
            tk.Label(item, text="●", bg=COLORS["surface"], fg=color, font=(FONT_FAMILY, 8)).pack(side="left")
            tk.Label(item, text=label, bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 8)).pack(
                side="left", padx=(6, 0)
            )

        summary_outer, summary = self.make_card(body, padding=14)
        summary_outer.grid(row=0, column=1, sticky="nsew", pady=(0, 12))
        self.card_label(summary, "Підсумок аналізу", size=12, weight="bold", fill="x", pady=(0, 8))
        self.summary_tree = self.make_tree(
            summary,
            ("field", "value"),
            {"field": "Поле", "value": "Значення"},
            {"field": 230, "value": 780},
            height=7,
        )

        details_outer, details = self.make_card(body, padding=14)
        details_outer.grid(row=1, column=0, columnspan=2, sticky="nsew")
        self.card_label(details, "Деталі", size=12, weight="bold", fill="x", pady=(0, 8))
        self.analysis_notebook = ttk.Notebook(details)
        self.analysis_notebook.pack(fill="both", expand=True)

        signals_tab = ttk.Frame(self.analysis_notebook, padding=6)
        metadata_tab = ttk.Frame(self.analysis_notebook, padding=6)
        self.analysis_notebook.add(signals_tab, text="Ознаки ризику")
        self.analysis_notebook.add(metadata_tab, text="JSON метадані")

        self.signals_tree = self.make_tree(
            signals_tab,
            ("points", "title", "description"),
            {"points": "Бали", "title": "Ознака", "description": "Опис"},
            {"points": 80, "title": 240, "description": 760},
        )
        self.metadata_text = self.make_text(metadata_tab)

    def build_analysis_tab(self):
        self.build_analysis_tab_modern()

    def build_history_tab(self):
        history_outer, history = self.make_card(self.tab_history, padding=14)
        history_outer.pack(fill="both", expand=True)
        self.card_label(history, "Історія перевірок", size=12, weight="bold", fill="x")
        self.card_label(
            history,
            (
                "Менеджер бачить перевірки всіх користувачів для контролю ризиків."
                if self.is_manager()
                else "Тут показані тільки перевірки поточного користувача."
            ),
            size=9,
            color=COLORS["muted"],
            fill="x",
            pady=(4, 10),
        )
        self.history_tree = self.make_tree(
            history,
            (
                "id",
                "date",
                "user",
                "filename",
                "type",
                "size",
                "risk",
                "score",
                "sha256",
            ),
            {
                "id": "ID",
                "date": "Дата",
                "user": "Користувач",
                "filename": "Файл",
                "type": "Тип",
                "size": "Розмір",
                "risk": "Ризик",
                "score": "Бали",
                "sha256": "SHA-256",
            },
            {
                "id": 50,
                "date": 150,
                "user": 110,
                "filename": 220,
                "type": 170,
                "size": 90,
                "risk": 130,
                "score": 70,
                "sha256": 360,
            },
        )

    def choose_file(self):
        path = filedialog.askopenfilename()
        if path:
            self.set_file(path)

    def set_file(self, path):
        self.current_file = os.path.abspath(path)
        self.file_var.set(self.current_file)
        self.status_var.set("Файл вибрано")
        size_bytes = 0
        if hasattr(self, "selected_file_var"):
            try:
                size_bytes = os.path.getsize(self.current_file)
                size = format_bytes(size_bytes)
            except OSError:
                size = ""
            self.selected_file_var.set(os.path.basename(self.current_file))
            if hasattr(self, "selected_file_meta_var"):
                self.selected_file_meta_var.set(f"{size} • {self.current_file}")
            if hasattr(self, "file_state_var"):
                limit = self.max_upload_bytes()
                if limit and size_bytes > limit:
                    self.file_state_var.set("Файл перевищує ліміт")
                    self.set_analysis_notice(
                        f"Файл завеликий: {size}. Ліміт аналізу: {self.upload_limit_text()}.", "error"
                    )
                else:
                    self.file_state_var.set("Готовий до аналізу")
                    self.set_analysis_notice(f"Файл вибрано: {size}. Можна запускати аналіз.", "success")

    def clear_file(self):
        self.current_file = None
        self.file_var.set("")
        if hasattr(self, "selected_file_var"):
            self.selected_file_var.set("Файл ще не вибрано")
        if hasattr(self, "selected_file_meta_var"):
            self.selected_file_meta_var.set(f"Ліміт аналізу: {self.upload_limit_text()}")
        if hasattr(self, "file_state_var"):
            self.file_state_var.set("Очікує вибору")
        self.set_analysis_notice(
            f"Готово до перевірки. Максимальний розмір файлу: {self.upload_limit_text()}."
        )
        self.status_var.set("Файл очищено")

    def on_drop(self, event):
        paths = [path for path in parse_drop_paths(event.data) if os.path.isfile(path)]
        if paths:
            self.set_file(paths[0])

    def analyze_file(self):
        if self.busy:
            return
        path = self.file_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showwarning("Файл", "Виберіть файл для аналізу")
            return
        try:
            file_size = os.path.getsize(path)
        except OSError as exc:
            self.show_analysis_error(exc)
            return

        limit = self.max_upload_bytes()
        if limit and file_size > limit:
            message = f"Файл завеликий: {format_bytes(file_size)}. Ліміт аналізу: {self.upload_limit_text()}."
            self.set_analysis_notice(message, "error")
            messagebox.showwarning("Аналіз файлу", message)
            return

        self.set_analysis_notice(
            f"Передаю файл на сервер: {format_bytes(file_size)}. Зачекайте завершення аналізу."
        )
        self.set_busy(True, f"Аналіз файлу: {format_bytes(file_size)}")
        self.run_thread(lambda: self.client.analyze_file(path), self.render_report, self.show_analysis_error)

    def render_report(self, report):
        self.set_busy(False, "Аналіз завершено")
        self.set_analysis_notice("Аналіз завершено. Результати збережено в історії та базі даних.", "success")
        self.clear_tree(self.summary_tree)
        self.clear_tree(self.signals_tree)

        self.draw_risk(report.get("risk_score", 0), report.get("risk_level", ""))
        fields = [
            ("ID аналізу", report.get("scan_id")),
            ("Назва файлу", report.get("filename")),
            ("Розширення", report.get("extension")),
            ("Розмір", format_bytes(report.get("size_bytes"))),
            ("MIME", report.get("mime_type")),
            ("Тип файлу", report.get("file_type")),
            ("Ентропія", report.get("entropy")),
            ("MD5", report.get("md5")),
            ("SHA-1", report.get("sha1")),
            ("SHA-256", report.get("sha256")),
        ]
        for field, value in fields:
            self.summary_tree.insert("", "end", values=(field, value))

        for signal in report.get("signals") or []:
            points = signal.get("points")
            self.signals_tree.insert(
                "",
                "end",
                values=(
                    points,
                    signal.get("title"),
                    signal.get("description"),
                ),
                tags=self.risk_tags(score=points),
            )

        self.set_text(
            self.metadata_text,
            json.dumps(report.get("metadata") or {}, ensure_ascii=False, indent=2),
        )
        quarantined = self.quarantine_high_risk_file(report)
        if quarantined and hasattr(self, "risk_hint_var"):
            self.risk_hint_var.set("Файл автоматично переміщено в карантин")
            self.set_analysis_notice("Небезпечний файл автоматично переміщено в карантин.", "warning")
        self.refresh_history()
        self.refresh_stats()
        self.show_page("analysis")

    def draw_risk(self, score, level):
        score = int(score or 0)
        if score >= RISK_SCORE_HIGH_THRESHOLD:
            color = COLORS["danger"]
            hint = "Файл має ознаки підвищеного ризику"
        elif score >= RISK_SCORE_MEDIUM_THRESHOLD:
            color = COLORS["warning"]
            hint = "Є сигнали, які потребують уваги"
        else:
            color = COLORS["success"]
            hint = "Файл виглядає безпечним"

        self.risk_canvas.delete("all")
        width = int(self.risk_canvas.cget("width"))
        height = int(self.risk_canvas.cget("height"))
        size = min(width, height)
        margin = 24
        center = size // 2
        self.risk_canvas.create_oval(
            margin, margin, size - margin, size - margin, width=13, outline=COLORS["border_soft"]
        )
        self.risk_canvas.create_arc(
            margin,
            margin,
            size - margin,
            size - margin,
            start=90,
            extent=-360 * min(score, 100) / 100,
            width=13,
            outline=color,
            style="arc",
        )
        self.risk_canvas.create_text(
            center,
            center - 12,
            text=str(score),
            fill=color,
            font=(FONT_FAMILY, 27, "bold"),
        )
        self.risk_canvas.create_text(
            center,
            center + 24,
            text="/100",
            fill=COLORS["muted"],
            font=(FONT_FAMILY, 10, "bold"),
        )
        self.risk_label.configure(text=level or "Немає аналізу", fg=color)
        if hasattr(self, "risk_hint_var"):
            self.risk_hint_var.set(hint)

    def refresh_history(self):
        self.run_thread(lambda: self.client.scans(limit=200), self.render_history, self.show_error)

    def render_history(self, scans):
        if not hasattr(self, "history_tree"):
            return
        self.clear_tree(self.history_tree)
        for scan in scans:
            self.history_tree.insert(
                "",
                "end",
                values=(
                    scan.get("id"),
                    scan.get("created_at"),
                    scan.get("username"),
                    scan.get("filename"),
                    scan.get("file_type"),
                    format_bytes(scan.get("size_bytes")),
                    scan.get("risk_level"),
                    scan.get("risk_score"),
                    scan.get("sha256"),
                ),
                tags=self.risk_tags(scan.get("risk_level"), scan.get("risk_score")),
            )
