"""Visual theme: color palette, fonts, and the ttk.Style setup, plus small
shared vocabularies (role labels, support ticket statuses/categories, page
navigation metadata) that many pages reference.
"""

from __future__ import annotations

import contextlib
import tkinter as tk
from tkinter import ttk

from constants import RISK_SCORE_HIGH_THRESHOLD, RISK_SCORE_MEDIUM_THRESHOLD

ROLE_LABELS = {
    "user": "Користувач",
    "manager": "Менеджер",
    "admin": "Адміністратор",
}

ROLE_BY_LABEL = {label: value for value, label in ROLE_LABELS.items()}


FONT_FAMILY = "Segoe UI"

SUPPORT_STATUSES = ("очікування", "в роботі", "вирішено", "закрито")

SUPPORT_FILTER_STATUSES = ("Усі", "Очікування", "В роботі", "Вирішено", "Закрито")

SUPPORT_CATEGORIES = (
    "Помилка застосунку",
    "Проблема з аналізом файлу",
    "Проблема з базою даних",
    "Проблема із запуском",
    "Пропозиція щодо покращення",
    "Інше",
)

SUPPORT_PRIORITIES = ("Низький", "Середній", "Високий", "Критичний")

SUPPORT_STATUS_COLORS = {
    "очікування": "#ffb547",
    "в роботі": "#2f8cff",
    "вирішено": "#27d980",
    "закрито": "#8ea8c3",
}


COLORS = {
    "bg": "#06111f",
    "sidebar": "#050b16",
    "sidebar_alt": "#081a2d",
    "surface": "#0d2136",
    "surface_alt": "#09192a",
    "surface_hover": "#123a5f",
    "border": "#1f5f90",
    "border_soft": "#17344f",
    "text": "#f4f8ff",
    "muted": "#9dc3e8",
    "primary": "#2f8cff",
    "primary_dark": "#1768d6",
    "primary_light": "#123f70",
    "accent": "#24e6a3",
    "warning": "#ffb547",
    "danger": "#ff5a67",
    "success": "#27d980",
    "input": "#071522",
    "table": "#081827",
    "table_heading": "#103253",
}


# Single source of truth for the risk legend shown under the risk gauge -
# derived from the same thresholds file_parser.py uses to classify a score,
# so the legend can never contradict the gauge color (see draw_risk/risk_tags).

RISK_LEGEND_ITEMS = (
    (f"0-{RISK_SCORE_MEDIUM_THRESHOLD - 1} Низький", COLORS["success"]),
    (f"{RISK_SCORE_MEDIUM_THRESHOLD}-{RISK_SCORE_HIGH_THRESHOLD - 1} Середній", COLORS["warning"]),
    (f"{RISK_SCORE_HIGH_THRESHOLD}-100 Високий", COLORS["danger"]),
)


PAGE_META = {
    "analysis": ("Аналіз файлу", "Перевірка файлів та персональна історія аналізів"),
    "knowledge": ("Реєстр ШПЗ", "Централізована база зразків, IOC, сімейств, джерел та інцидентів"),
    "history": ("Історія аналізів", "Перегляд результатів перевірок поточного користувача"),
    "quarantine": ("Карантин", "Ізольовані файли з високим рівнем ризику"),
    "stats": ("Звіти менеджера", "Контроль усіх перевірок, ризиків та активності користувачів"),
    "users": ("Користувачі", "Керування акаунтами, ролями та доступом"),
    "help": ("Довідка", "Швидкий старт, сценарії роботи та поради з використання"),
    "support": ("Підтримка", "Центр звернень, повідомлення та контроль статусів"),
}


class ThemeMixin:
    def configure_style(self):
        style = ttk.Style()
        with contextlib.suppress(tk.TclError):
            style.theme_use("clam")
        self.root.option_add("*TCombobox*Listbox.background", COLORS["surface"])
        self.root.option_add("*TCombobox*Listbox.foreground", COLORS["text"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", COLORS["primary"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
        self.root.option_add("*TCombobox*Listbox.font", (FONT_FAMILY, 10))

        style.configure("TFrame", background=COLORS["bg"])
        style.configure("Page.TFrame", background=COLORS["bg"])
        style.configure("Panel.TFrame", background=COLORS["surface"])
        style.configure("Header.TFrame", background=COLORS["bg"])
        style.configure(
            "Header.TLabel",
            background=COLORS["bg"],
            foreground="#ffffff",
            font=(FONT_FAMILY, 10),
        )
        style.configure(
            "TLabel",
            background=COLORS["bg"],
            foreground=COLORS["text"],
            font=(FONT_FAMILY, 10),
        )
        style.configure(
            "Muted.TLabel",
            background=COLORS["bg"],
            foreground=COLORS["muted"],
            font=(FONT_FAMILY, 9),
        )
        style.configure(
            "Section.TLabel",
            background=COLORS["bg"],
            foreground=COLORS["text"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        style.configure(
            "TEntry",
            padding=(8, 7),
            relief="flat",
            fieldbackground=COLORS["input"],
            background=COLORS["input"],
            foreground=COLORS["text"],
            insertcolor=COLORS["text"],
            bordercolor=COLORS["border_soft"],
            lightcolor=COLORS["border_soft"],
            darkcolor=COLORS["border_soft"],
            focuscolor=COLORS["primary"],
            borderwidth=1,
        )
        style.map(
            "TEntry",
            fieldbackground=[("readonly", COLORS["input"]), ("!disabled", COLORS["input"])],
            foreground=[("!disabled", COLORS["text"])],
            bordercolor=[("focus", COLORS["primary"]), ("!disabled", COLORS["border_soft"])],
            lightcolor=[("focus", COLORS["primary"]), ("!disabled", COLORS["border_soft"])],
            darkcolor=[("focus", COLORS["primary"]), ("!disabled", COLORS["border_soft"])],
        )
        style.configure(
            "TCombobox",
            padding=(6, 5),
            fieldbackground=COLORS["input"],
            background=COLORS["input"],
            foreground=COLORS["text"],
            arrowcolor=COLORS["muted"],
            bordercolor=COLORS["border_soft"],
            lightcolor=COLORS["border_soft"],
            darkcolor=COLORS["border_soft"],
            focuscolor=COLORS["primary"],
            borderwidth=1,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", COLORS["input"]), ("!disabled", COLORS["input"])],
            background=[("active", COLORS["surface_hover"]), ("!disabled", COLORS["input"])],
            foreground=[("!disabled", COLORS["text"])],
            arrowcolor=[("active", COLORS["accent"]), ("!disabled", COLORS["muted"])],
            bordercolor=[("focus", COLORS["primary"]), ("!disabled", COLORS["border_soft"])],
        )
        style.configure(
            "TButton",
            padding=(11, 7),
            font=(FONT_FAMILY, 10),
            foreground=COLORS["text"],
            background=COLORS["surface_hover"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["border"],
            darkcolor=COLORS["border"],
            focuscolor=COLORS["primary"],
            borderwidth=1,
            relief="flat",
        )
        style.map(
            "TButton",
            background=[
                ("pressed", COLORS["primary_light"]),
                ("active", COLORS["primary_light"]),
                ("!disabled", COLORS["surface_hover"]),
            ],
            foreground=[
                ("active", COLORS["text"]),
                ("!disabled", COLORS["text"]),
                ("disabled", COLORS["muted"]),
            ],
            bordercolor=[("active", COLORS["primary"]), ("!disabled", COLORS["border"])],
        )
        style.configure(
            "Primary.TButton",
            padding=(13, 8),
            font=(FONT_FAMILY, 10, "bold"),
            foreground="#ffffff",
            background=COLORS["primary"],
            bordercolor=COLORS["primary"],
            lightcolor=COLORS["primary"],
            darkcolor=COLORS["primary_dark"],
            focuscolor=COLORS["accent"],
            borderwidth=1,
            relief="flat",
        )
        style.map(
            "Primary.TButton",
            background=[
                ("pressed", COLORS["primary_dark"]),
                ("active", COLORS["primary_dark"]),
                ("disabled", COLORS["border_soft"]),
            ],
            foreground=[("active", "#ffffff"), ("!disabled", "#ffffff"), ("disabled", "#f4f7f9")],
            bordercolor=[("active", COLORS["accent"]), ("!disabled", COLORS["primary"])],
        )
        style.configure(
            "Ghost.TButton",
            foreground=COLORS["text"],
            background=COLORS["surface"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["border_soft"],
            darkcolor=COLORS["border_soft"],
            focuscolor=COLORS["primary"],
            borderwidth=1,
            relief="flat",
        )
        style.map(
            "Ghost.TButton",
            background=[
                ("pressed", COLORS["primary_light"]),
                ("active", COLORS["surface_hover"]),
                ("!disabled", COLORS["surface"]),
            ],
            foreground=[("active", "#ffffff"), ("!disabled", COLORS["text"]), ("disabled", COLORS["muted"])],
            bordercolor=[("active", COLORS["primary"]), ("!disabled", COLORS["border_soft"])],
        )
        style.configure(
            "TNotebook",
            background=COLORS["bg"],
            borderwidth=0,
            tabmargins=(0, 3, 0, 0),
        )
        style.configure("TPanedwindow", background=COLORS["bg"])
        style.configure("Sash", background=COLORS["border_soft"], borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            padding=(16, 9),
            font=(FONT_FAMILY, 10, "bold"),
            background=COLORS["surface_alt"],
            foreground=COLORS["muted"],
            bordercolor=COLORS["border_soft"],
            lightcolor=COLORS["border_soft"],
            darkcolor=COLORS["border_soft"],
            focuscolor=COLORS["primary"],
            borderwidth=1,
        )
        style.map(
            "TNotebook.Tab",
            background=[
                ("selected", COLORS["primary"]),
                ("active", COLORS["surface_hover"]),
                ("!selected", COLORS["surface_alt"]),
            ],
            foreground=[("selected", "#ffffff"), ("active", COLORS["text"]), ("!selected", COLORS["muted"])],
            bordercolor=[
                ("selected", COLORS["accent"]),
                ("active", COLORS["primary"]),
                ("!selected", COLORS["border_soft"]),
            ],
        )
        style.configure(
            "Treeview",
            rowheight=30,
            background=COLORS["table"],
            fieldbackground=COLORS["table"],
            foreground=COLORS["text"],
            borderwidth=0,
            font=(FONT_FAMILY, 10),
            relief="flat",
        )
        style.configure(
            "Treeview.Heading",
            background=COLORS["table_heading"],
            foreground=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
            padding=(6, 7),
            bordercolor=COLORS["border_soft"],
            lightcolor=COLORS["border_soft"],
            darkcolor=COLORS["border_soft"],
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", COLORS["primary_dark"])],
            foreground=[("selected", "#ffffff")],
        )
        style.map(
            "Treeview.Heading",
            background=[("active", COLORS["surface_hover"]), ("!active", COLORS["table_heading"])],
            foreground=[("active", "#ffffff"), ("!active", COLORS["text"])],
        )
        for scrollbar_style in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
            style.configure(
                scrollbar_style,
                background=COLORS["surface_alt"],
                troughcolor=COLORS["bg"],
                bordercolor=COLORS["border_soft"],
                arrowcolor=COLORS["muted"],
                lightcolor=COLORS["border_soft"],
                darkcolor=COLORS["border_soft"],
                relief="flat",
                borderwidth=1,
            )
            style.map(
                scrollbar_style,
                background=[("active", COLORS["primary_light"]), ("!active", COLORS["surface_alt"])],
                arrowcolor=[("active", COLORS["accent"]), ("!active", COLORS["muted"])],
            )
        self.root.configure(bg=COLORS["bg"])
