"""Manager statistics/reports page: metric tiles and canvas-drawn charts."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from desktop_gui.theme import COLORS, FONT_FAMILY


class ReportsPageMixin:
    def make_metric_tile(self, parent, label, value, color):
        tile = tk.Frame(
            parent,
            bg=COLORS["surface_alt"],
            bd=0,
            highlightbackground=COLORS["border_soft"],
            highlightthickness=1,
        )
        tile.pack(side="left", fill="x", expand=True, padx=(0, 10))
        tk.Frame(tile, bg=color, width=4, bd=0).pack(side="left", fill="y")
        body = tk.Frame(tile, bg=COLORS["surface_alt"], bd=0)
        body.pack(side="left", fill="both", expand=True, padx=12, pady=10)
        tk.Label(
            body,
            text=label,
            bg=COLORS["surface_alt"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 8, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            body,
            text=value,
            bg=COLORS["surface_alt"],
            fg=color,
            font=(FONT_FAMILY, 13, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))
        return tile

    def make_stats_chart_card(self, parent, title):
        outer, panel = self.make_card(parent, padding=10)
        self.card_label(panel, title, size=10, weight="bold", fill="x", pady=(0, 6))
        canvas = tk.Canvas(
            panel,
            width=260,
            height=150,
            bg=COLORS["surface"],
            bd=0,
            highlightthickness=0,
        )
        canvas.pack(fill="both", expand=True)
        canvas.bind("<Configure>", lambda _event: self.redraw_stats_charts())
        return outer, canvas

    def number_value(self, value):
        try:
            return float(value or 0)
        except (TypeError, ValueError):
            return 0.0

    def short_label(self, value, limit=10):
        text = str(value or "")
        if len(text) <= limit:
            return text
        return text[: max(1, limit - 1)] + "…"

    def draw_empty_chart(self, canvas, message="Немає даних"):
        canvas.delete("all")
        width = max(int(canvas.winfo_width()), 220)
        height = max(int(canvas.winfo_height()), 120)
        canvas.create_rectangle(
            1, 1, width - 2, height - 2, outline=COLORS["border_soft"], fill=COLORS["surface_alt"]
        )
        canvas.create_text(
            width // 2,
            height // 2,
            text=message,
            fill=COLORS["muted"],
            font=(FONT_FAMILY, 10, "bold"),
        )

    def draw_vertical_bars(self, canvas, items, label_limit=8):
        canvas.delete("all")
        width = max(int(canvas.winfo_width()), 240)
        height = max(int(canvas.winfo_height()), 130)
        values = [self.number_value(item.get("value")) for item in items]
        max_value = max(values) if values else 0
        if max_value <= 0:
            self.draw_empty_chart(canvas)
            return

        left, right, top, bottom = 34, 12, 14, 32
        base_y = height - bottom
        chart_h = max(20, base_y - top)
        chart_w = max(20, width - left - right)
        canvas.create_line(left, top, left, base_y, fill=COLORS["border_soft"])
        canvas.create_line(left, base_y, width - right, base_y, fill=COLORS["border_soft"])

        count = len(items)
        step = chart_w / max(count, 1)
        bar_w = max(14, min(44, step * 0.56))
        for index, item in enumerate(items):
            value = self.number_value(item.get("value"))
            color = item.get("color") or COLORS["primary"]
            x_center = left + step * index + step / 2
            x0 = x_center - bar_w / 2
            x1 = x_center + bar_w / 2
            y0 = base_y - (value / max_value) * chart_h
            canvas.create_rectangle(x0, y0, x1, base_y, fill=color, outline="")
            canvas.create_rectangle(x0, y0, x1, base_y, outline=color, width=1)
            canvas.create_text(
                x_center,
                max(top + 8, y0 - 9),
                text=str(int(value) if value.is_integer() else round(value, 1)),
                fill=COLORS["text"],
                font=(FONT_FAMILY, 8, "bold"),
            )
            canvas.create_text(
                x_center,
                height - 13,
                text=self.short_label(item.get("label"), label_limit),
                fill=COLORS["muted"],
                font=(FONT_FAMILY, 8),
            )

    def draw_horizontal_bars(self, canvas, items, label_limit=12):
        canvas.delete("all")
        width = max(int(canvas.winfo_width()), 240)
        height = max(int(canvas.winfo_height()), 130)
        values = [self.number_value(item.get("value")) for item in items]
        max_value = max(values) if values else 0
        if max_value <= 0:
            self.draw_empty_chart(canvas)
            return

        left, right, top, bottom = 96, 34, 10, 12
        chart_w = max(30, width - left - right)
        chart_h = max(20, height - top - bottom)
        row_h = chart_h / max(len(items), 1)
        bar_h = max(10, min(22, row_h * 0.55))

        for index, item in enumerate(items):
            value = self.number_value(item.get("value"))
            color = item.get("color") or COLORS["primary"]
            y_center = top + row_h * index + row_h / 2
            y0 = y_center - bar_h / 2
            y1 = y_center + bar_h / 2
            bar_w = (value / max_value) * chart_w
            canvas.create_text(
                left - 8,
                y_center,
                text=self.short_label(item.get("label"), label_limit),
                fill=COLORS["muted"],
                font=(FONT_FAMILY, 8, "bold"),
                anchor="e",
            )
            canvas.create_rectangle(left, y0, left + chart_w, y1, fill=COLORS["surface_alt"], outline="")
            canvas.create_rectangle(left, y0, left + bar_w, y1, fill=color, outline="")
            canvas.create_text(
                min(width - 8, left + bar_w + 18),
                y_center,
                text=str(int(value) if value.is_integer() else round(value, 1)),
                fill=COLORS["text"],
                font=(FONT_FAMILY, 8, "bold"),
                anchor="w",
            )

    def redraw_stats_charts(self):
        for canvas_name in (
            "risk_hist_canvas",
            "day_hist_canvas",
            "extension_hist_canvas",
            "user_hist_canvas",
        ):
            if not hasattr(self, canvas_name):
                return
        if not self.risk_hist_canvas.winfo_exists():
            return
        stats = getattr(self, "stats_chart_payload", {}) or {}
        totals = stats.get("totals") or {}
        risk_items = [
            {"label": "Низький", "value": totals.get("low", 0), "color": COLORS["success"]},
            {"label": "Середній", "value": totals.get("medium", 0), "color": COLORS["warning"]},
            {"label": "Високий", "value": totals.get("high", 0), "color": COLORS["danger"]},
        ]
        day_rows = list(stats.get("by_day") or [])
        day_rows.sort(key=lambda row: row.get("day") or "")
        day_items = [
            {"label": str(row.get("day") or "")[5:], "value": row.get("count", 0), "color": COLORS["primary"]}
            for row in day_rows[-7:]
        ]
        extension_items = [
            {"label": row.get("label"), "value": row.get("count", 0), "color": COLORS["accent"]}
            for row in (stats.get("by_extension") or [])[:6]
        ]
        user_items = [
            {"label": row.get("username"), "value": row.get("count", 0), "color": COLORS["primary"]}
            for row in (stats.get("by_user") or [])[:6]
        ]

        self.draw_vertical_bars(self.risk_hist_canvas, risk_items, label_limit=8)
        self.draw_vertical_bars(self.day_hist_canvas, day_items, label_limit=5)
        self.draw_horizontal_bars(self.extension_hist_canvas, extension_items, label_limit=11)
        self.draw_horizontal_bars(self.user_hist_canvas, user_items, label_limit=11)

    def build_stats_tab(self):
        self.total_var = tk.StringVar(value="0")
        self.high_var = tk.StringVar(value="0")
        self.medium_var = tk.StringVar(value="0")
        self.low_var = tk.StringVar(value="0")
        self.avg_var = tk.StringVar(value="0")
        self.knowledge_samples_var = tk.StringVar(value="0")
        self.knowledge_iocs_var = tk.StringVar(value="0")
        self.knowledge_incidents_var = tk.StringVar(value="0")
        self.knowledge_assets_var = tk.StringVar(value="0")
        self.knowledge_reports_var = tk.StringVar(value="0")

        ttk.Label(
            self.tab_stats,
            text="Звіти менеджера",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 4))
        ttk.Label(
            self.tab_stats,
            text="Операційний контроль перевірок, ризиків та активності користувачів.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(0, 12))

        top = ttk.Frame(self.tab_stats, style="Page.TFrame")
        top.pack(fill="x", pady=(0, 12))

        for label, var, color in (
            ("Всього", self.total_var, COLORS["primary"]),
            ("Високий ризик", self.high_var, COLORS["danger"]),
            ("Середній ризик", self.medium_var, COLORS["warning"]),
            ("Низький ризик", self.low_var, COLORS["success"]),
            ("Середній бал", self.avg_var, COLORS["accent"]),
        ):
            box = tk.Frame(
                top,
                bg=COLORS["surface_alt"],
                bd=0,
                highlightbackground=COLORS["border_soft"],
                highlightthickness=1,
            )
            box.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(
                box,
                text=label,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 9, "bold"),
            ).pack(anchor="w", padx=14, pady=(12, 2))
            tk.Label(
                box,
                textvariable=var,
                bg=COLORS["surface_alt"],
                fg=color,
                font=(FONT_FAMILY, 20, "bold"),
            ).pack(anchor="w", padx=14, pady=(0, 12))

        knowledge_top = ttk.Frame(self.tab_stats, style="Page.TFrame")
        knowledge_top.pack(fill="x", pady=(0, 12))

        for label, var, color in (
            ("Зразки ШПЗ", self.knowledge_samples_var, COLORS["primary"]),
            ("IOC", self.knowledge_iocs_var, COLORS["accent"]),
            ("Інциденти", self.knowledge_incidents_var, COLORS["warning"]),
            ("Активи", self.knowledge_assets_var, COLORS["success"]),
            ("Звіти", self.knowledge_reports_var, COLORS["muted"]),
        ):
            box = tk.Frame(
                knowledge_top,
                bg=COLORS["surface_alt"],
                bd=0,
                highlightbackground=COLORS["border_soft"],
                highlightthickness=1,
            )
            box.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(
                box,
                text=label,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 9, "bold"),
            ).pack(anchor="w", padx=14, pady=(10, 2))
            tk.Label(
                box,
                textvariable=var,
                bg=COLORS["surface_alt"],
                fg=color,
                font=(FONT_FAMILY, 18, "bold"),
            ).pack(anchor="w", padx=14, pady=(0, 10))

        self.stats_chart_payload = {}
        charts = ttk.Frame(self.tab_stats, style="Page.TFrame")
        charts.pack(fill="x", pady=(0, 12))
        for column in range(4):
            charts.columnconfigure(column, weight=1)

        risk_chart_outer, self.risk_hist_canvas = self.make_stats_chart_card(charts, "Гістограма ризиків")
        risk_chart_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        day_chart_outer, self.day_hist_canvas = self.make_stats_chart_card(charts, "Перевірки по днях")
        day_chart_outer.grid(row=0, column=1, sticky="nsew", padx=(0, 8))
        extension_chart_outer, self.extension_hist_canvas = self.make_stats_chart_card(
            charts, "Топ розширень"
        )
        extension_chart_outer.grid(row=0, column=2, sticky="nsew", padx=(0, 8))
        user_chart_outer, self.user_hist_canvas = self.make_stats_chart_card(
            charts, "Активність користувачів"
        )
        user_chart_outer.grid(row=0, column=3, sticky="nsew")

        panes = ttk.PanedWindow(self.tab_stats, orient="horizontal")
        panes.pack(fill="both", expand=True)
        left = ttk.Frame(panes, style="Page.TFrame")
        right = ttk.Frame(panes, style="Page.TFrame")
        panes.add(left, weight=1)
        panes.add(right, weight=1)

        ext_outer, ext_panel = self.make_card(left, padding=12)
        ext_outer.pack(fill="both", expand=True, padx=(0, 6), pady=(0, 10))
        self.card_label(ext_panel, "Топ розширень", size=11, weight="bold", fill="x", pady=(0, 8))
        self.ext_tree = self.make_tree(
            ext_panel,
            ("extension", "count", "avg"),
            {"extension": "Розширення", "count": "К-сть", "avg": "Середній бал"},
            {"extension": 180, "count": 80, "avg": 120},
            height=7,
        )

        day_outer, day_panel = self.make_card(left, padding=12)
        day_outer.pack(fill="both", expand=True, padx=(0, 6))
        self.card_label(day_panel, "Перевірки по днях", size=11, weight="bold", fill="x", pady=(0, 8))
        self.day_tree = self.make_tree(
            day_panel,
            ("day", "count"),
            {"day": "День", "count": "К-сть"},
            {"day": 160, "count": 80},
            height=7,
        )

        high_outer, high_panel = self.make_card(right, padding=12)
        high_outer.pack(fill="both", expand=True, padx=(6, 0), pady=(0, 10))
        self.card_label(high_panel, "Найризиковіші файли", size=11, weight="bold", fill="x", pady=(0, 8))
        self.high_tree = self.make_tree(
            high_panel,
            ("filename", "user", "risk", "score"),
            {"filename": "Файл", "user": "Користувач", "risk": "Ризик", "score": "Бали"},
            {"filename": 230, "user": 120, "risk": 130, "score": 70},
            height=7,
        )

        users_outer, users_panel = self.make_card(right, padding=12)
        users_outer.pack(fill="both", expand=True, padx=(6, 0))
        self.card_label(users_panel, "Активність користувачів", size=11, weight="bold", fill="x", pady=(0, 8))
        self.user_stats_tree = self.make_tree(
            users_panel,
            ("user", "count", "max", "avg"),
            {"user": "Користувач", "count": "К-сть", "max": "Макс.", "avg": "Середній"},
            {"user": 160, "count": 80, "max": 80, "avg": 100},
            height=7,
        )

    def refresh_stats(self):
        if not self.is_manager():
            return

        def task():
            return {
                "files": self.client.stats(),
                "knowledge": self.client.knowledge_stats(),
            }

        self.run_thread(task, self.render_stats, self.show_error)

    def render_stats(self, stats):
        if not hasattr(self, "total_var"):
            return

        knowledge = stats.get("knowledge") or {}
        file_stats = stats.get("files") or stats
        totals = file_stats.get("totals") or {}
        self.total_var.set(str(totals.get("total", 0)))
        self.high_var.set(str(totals.get("high", 0)))
        self.medium_var.set(str(totals.get("medium", 0)))
        self.low_var.set(str(totals.get("low", 0)))
        self.avg_var.set(str(totals.get("avg_score", 0)))
        self.stats_chart_payload = file_stats
        self.redraw_stats_charts()

        knowledge_totals = knowledge.get("totals") or {}
        self.knowledge_samples_var.set(str(knowledge_totals.get("samples", 0)))
        self.knowledge_iocs_var.set(str(knowledge_totals.get("indicators", 0)))
        self.knowledge_incidents_var.set(str(knowledge_totals.get("incidents", 0)))
        self.knowledge_assets_var.set(str(knowledge_totals.get("assets", 0)))
        self.knowledge_reports_var.set(str(knowledge_totals.get("reports", 0)))

        self.clear_tree(self.ext_tree)
        for row in file_stats.get("by_extension") or []:
            self.ext_tree.insert("", "end", values=(row.get("label"), row.get("count"), row.get("avg_score")))

        self.clear_tree(self.day_tree)
        for row in file_stats.get("by_day") or []:
            self.day_tree.insert("", "end", values=(row.get("day"), row.get("count")))

        self.clear_tree(self.high_tree)
        for scan in file_stats.get("high_risk") or []:
            self.high_tree.insert(
                "",
                "end",
                values=(
                    scan.get("filename"),
                    scan.get("username"),
                    scan.get("risk_level"),
                    scan.get("risk_score"),
                ),
                tags=self.risk_tags(scan.get("risk_level"), scan.get("risk_score")),
            )

        self.clear_tree(self.user_stats_tree)
        for row in file_stats.get("by_user") or []:
            self.user_stats_tree.insert(
                "",
                "end",
                values=(row.get("username"), row.get("count"), row.get("max_score"), row.get("avg_score")),
            )
