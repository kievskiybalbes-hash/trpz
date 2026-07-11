"""Help/quick-start page content."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from constants import QUARANTINE_RISK_SCORE
from desktop_gui.theme import COLORS, FONT_FAMILY
from version import APP_COMPANY, APP_VERSION_LABEL


class HelpPageMixin:
    def build_help_section(self, parent, title, rows):
        outer, panel = self.make_card(parent, padding=16)
        outer.pack(fill="x", pady=(0, 12))
        self.card_label(panel, title, size=13, weight="bold", fill="x", pady=(0, 10))

        for index, row in enumerate(rows):
            heading, body = row
            item = tk.Frame(panel, bg=COLORS["surface"], bd=0)
            item.pack(fill="x", pady=(0, 10 if index < len(rows) - 1 else 0))
            tk.Label(
                item,
                text=heading,
                bg=COLORS["surface"],
                fg=COLORS["accent"],
                font=(FONT_FAMILY, 10, "bold"),
                anchor="w",
                justify="left",
            ).pack(fill="x", pady=(0, 2))
            self.help_text(item, body, size=9, color=COLORS["muted"])

        return outer

    def build_help_tab(self):
        self.tab_help.rowconfigure(0, weight=1)
        self.tab_help.columnconfigure(0, weight=1)

        canvas = tk.Canvas(self.tab_help, bg=COLORS["bg"], bd=0, highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.tab_help, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

        content = tk.Frame(canvas, bg=COLORS["bg"], bd=0)
        window_id = canvas.create_window((0, 0), window=content, anchor="nw")

        def sync_scrollregion(_event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))

        def sync_width(event):
            canvas.itemconfigure(window_id, width=event.width)

        content.bind("<Configure>", sync_scrollregion)
        canvas.bind("<Configure>", sync_width)

        # ── Hero-банер ─────────────────────────────────────────────────────
        hero_outer, hero = self.make_card(content, padding=22)
        hero_outer.pack(fill="x", pady=(0, 14))
        hero.columnconfigure(0, weight=1)
        hero.columnconfigure(1, weight=0)

        hero_left = tk.Frame(hero, bg=COLORS["surface"], bd=0)
        hero_left.grid(row=0, column=0, sticky="nsew")

        tk.Label(
            hero_left,
            text="IS-MalwareLab",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 20, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            hero_left,
            text=f"{APP_COMPANY}\nВерсія: {APP_VERSION_LABEL}",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 10),
            wraplength=780,
            justify="left",
            anchor="w",
        ).pack(anchor="w", pady=(6, 0))
        tk.Label(
            hero_left,
            text="Інформаційна система статичного аналізу шкідливого програмного забезпечення.\n"
            "Перевіряє файли, зберігає результати, веде реєстр ШПЗ та контролює доступ.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 10),
            wraplength=780,
            justify="left",
            anchor="w",
        ).pack(anchor="w", pady=(8, 16))
        ttk.Button(
            hero_left,
            text="Написати в підтримку",
            command=self.open_support_request_dialog,
            style="Primary.TButton",
        ).pack(anchor="w")
        ttk.Button(
            hero_left,
            text="Про програму",
            command=self.open_about_dialog,
        ).pack(anchor="w", pady=(10, 0))

        # ── Швидкий старт — 3 кроки ────────────────────────────────────────
        steps_outer, steps = self.make_card(content, padding=18)
        steps_outer.pack(fill="x", pady=(0, 14))
        tk.Label(
            steps,
            text="Швидкий старт — 3 кроки",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 13, "bold"),
            anchor="w",
        ).pack(anchor="w", pady=(0, 14))

        steps_row = tk.Frame(steps, bg=COLORS["surface"], bd=0)
        steps_row.pack(fill="x")
        for idx, (num, title, body) in enumerate(
            (
                ("1", "Виберіть файл", "Перетягніть або натисніть у зоні «Аналіз файлу»."),
                ("2", "Натисніть «Аналізувати»", "Система вирахує ризик, хеші, ентропію та ознаки загроз."),
                (
                    "3",
                    "Перегляньте результат",
                    "Бал ризику, підсумок та деталі з'являться одразу після завершення.",
                ),
            )
        ):
            col = tk.Frame(
                steps_row,
                bg=COLORS["surface_alt"],
                bd=0,
                highlightbackground=COLORS["border_soft"],
                highlightthickness=1,
            )
            col.pack(side="left", fill="both", expand=True, padx=(0 if idx == 0 else 8, 0))
            num_bg = tk.Frame(col, bg=COLORS["primary"], bd=0, width=34, height=34)
            num_bg.pack(anchor="w", padx=14, pady=(14, 8))
            num_bg.pack_propagate(False)
            tk.Label(
                num_bg, text=num, bg=COLORS["primary"], fg="#ffffff", font=(FONT_FAMILY, 12, "bold")
            ).place(relx=0.5, rely=0.5, anchor="center")
            tk.Label(
                col,
                text=title,
                bg=COLORS["surface_alt"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 10, "bold"),
                anchor="w",
            ).pack(fill="x", padx=14)
            tk.Label(
                col,
                text=body,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 9),
                wraplength=240,
                justify="left",
                anchor="w",
            ).pack(fill="x", padx=14, pady=(4, 14))

        # ── Розділи: сітка 2×N ─────────────────────────────────────────────
        grid_outer, grid = self.make_card(content, padding=18)
        grid_outer.pack(fill="x", pady=(0, 14))
        tk.Label(
            grid,
            text="Що є в застосунку",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 13, "bold"),
            anchor="w",
        ).pack(anchor="w", pady=(0, 14))

        tiles_row = tk.Frame(grid, bg=COLORS["surface"], bd=0)
        tiles_row.pack(fill="x")
        tiles_row.columnconfigure(0, weight=1)
        tiles_row.columnconfigure(1, weight=1)

        section_items = (
            (
                COLORS["primary"],
                "Аналіз файлу",
                "Статична перевірка: хеші, ентропія, MIME, сигнатурні ознаки та бал ризику. Файли не запускаються.",
            ),
            (
                COLORS["accent"],
                "Реєстр ШПЗ",
                "База зразків, IOC, сімейств, типів загроз, джерел, активів, інцидентів і звітів.",
            ),
            (
                COLORS["warning"],
                "Карантин",
                f"Файли з ризиком {QUARANTINE_RISK_SCORE}+ автоматично ізолюються. Можна відновити або видалити.",
            ),
            (
                COLORS["success"],
                "Історія аналізів",
                "Хронологія перевірок із фільтрацією. Кожен результат зберігається у базі даних.",
            ),
            (COLORS["danger"], "Звіти", "Графіки ризиків, активності та топ-розширень. Доступно менеджеру."),
            (
                COLORS["muted"],
                "Підтримка",
                "Чат-система заявок з авто-оновленням. Статуси: очікування → в обробці → виконано.",
            ),
        )
        for i, (color, title, desc) in enumerate(section_items):
            row_idx, col_idx = divmod(i, 2)
            tile = tk.Frame(
                tiles_row,
                bg=COLORS["surface_alt"],
                bd=0,
                highlightbackground=COLORS["border_soft"],
                highlightthickness=1,
            )
            tile.grid(
                row=row_idx, column=col_idx, sticky="nsew", padx=(0 if col_idx == 0 else 8, 0), pady=(0, 8)
            )
            accent = tk.Frame(tile, bg=color, width=4, bd=0)
            accent.pack(side="left", fill="y")
            body_f = tk.Frame(tile, bg=COLORS["surface_alt"], bd=0)
            body_f.pack(side="left", fill="both", expand=True, padx=12, pady=10)
            tk.Label(
                body_f,
                text=title,
                bg=COLORS["surface_alt"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 10, "bold"),
                anchor="w",
            ).pack(anchor="w")
            tk.Label(
                body_f,
                text=desc,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 9),
                wraplength=440,
                justify="left",
                anchor="w",
            ).pack(anchor="w", pady=(3, 0))

        # ── Ролі ───────────────────────────────────────────────────────────
        roles_outer, roles = self.make_card(content, padding=18)
        roles_outer.pack(fill="x", pady=(0, 14))
        tk.Label(
            roles,
            text="Ролі та доступ",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 13, "bold"),
            anchor="w",
        ).pack(anchor="w", pady=(0, 12))
        roles_row = tk.Frame(roles, bg=COLORS["surface"], bd=0)
        roles_row.pack(fill="x")
        for color, role_title, desc in (
            (COLORS["success"], "Користувач", "Аналіз файлів, власна історія, карантин, реєстр, підтримка."),
            (
                COLORS["warning"],
                "Менеджер",
                "Все, що Користувач + звіти, статистика, управління заявками підтримки.",
            ),
            (
                COLORS["danger"],
                "Адміністратор",
                "Повний доступ: керування користувачами, ролями та аудит заявок.",
            ),
        ):
            r = tk.Frame(
                roles_row, bg=COLORS["surface_alt"], bd=0, highlightbackground=color, highlightthickness=1
            )
            r.pack(side="left", fill="both", expand=True, padx=(0, 8))
            tk.Label(
                r,
                text=role_title,
                bg=COLORS["surface_alt"],
                fg=color,
                font=(FONT_FAMILY, 10, "bold"),
                anchor="w",
            ).pack(fill="x", padx=12, pady=(10, 2))
            tk.Label(
                r,
                text=desc,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 9),
                wraplength=260,
                justify="left",
                anchor="w",
            ).pack(fill="x", padx=12, pady=(0, 10))

        # ── Примітки ───────────────────────────────────────────────────────
        notes_outer, notes = self.make_card(content, padding=18)
        notes_outer.pack(fill="x", pady=(0, 6))
        tk.Label(
            notes,
            text="Важливо знати",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 13, "bold"),
            anchor="w",
        ).pack(anchor="w", pady=(0, 10))
        for bullet, text in (
            ("●", "Система виконує лише статичний аналіз — жодного запуску файлів."),
            ("●", f"Ліміт завантаження: {self.upload_limit_text()}. Перевищення буде відхилено."),
            ("●", "Карантин зберігається локально на комп'ютері, де запущено застосунок."),
            ("●", "Реєстр ШПЗ зберігається в хмарній базі — дані синхронізуються між усіма клієнтами."),
        ):
            row_f = tk.Frame(notes, bg=COLORS["surface"], bd=0)
            row_f.pack(fill="x", pady=3)
            tk.Label(
                row_f, text=bullet, bg=COLORS["surface"], fg=COLORS["primary"], font=(FONT_FAMILY, 9)
            ).pack(side="left", padx=(0, 8))
            tk.Label(
                row_f, text=text, bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 9), anchor="w"
            ).pack(side="left", fill="x")
