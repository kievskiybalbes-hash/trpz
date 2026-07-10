import json
import os
import shutil
import threading
import uuid
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD

    DND_AVAILABLE = True
except ImportError:
    DND_AVAILABLE = False
    DND_FILES = None
    TkinterDnD = None

from server_client import ApiError, ParserServerClient
from version import APP_COMPANY, APP_NAME, APP_VERSION_LABEL
from app_paths import QUARANTINE_DIR as APP_QUARANTINE_DIR, QUARANTINE_INDEX_PATH, ensure_app_data_dirs


ROLE_LABELS = {
    "user": "Користувач",
    "manager": "Менеджер",
    "admin": "Адміністратор",
}
ROLE_BY_LABEL = {label: value for value, label in ROLE_LABELS.items()}

FONT_FAMILY = "Segoe UI"
QUARANTINE_RISK_SCORE = 70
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


def parse_drop_paths(data):
    paths = []
    cur = ""
    in_brace = False

    for ch in data:
        if ch == "{":
            in_brace = True
            cur = ""
            continue
        if ch == "}":
            in_brace = False
            paths.append(cur)
            cur = ""
            continue
        if in_brace:
            cur += ch
        elif ch.isspace():
            if cur:
                paths.append(cur)
                cur = ""
        else:
            cur += ch

    if cur:
        paths.append(cur)
    return [path for path in paths if path]


def format_bytes(size):
    try:
        size = int(size)
    except (TypeError, ValueError):
        return str(size or "")

    units = ["Б", "КБ", "МБ", "ГБ"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "Б" else f"{int(value)} {unit}"
        value /= 1024
    return str(size)


def stringify(value, limit=500):
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, indent=2)
    else:
        text = str(value)
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def int_value(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class FileParserClientApp:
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

    def configure_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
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
            background=[("pressed", COLORS["primary_light"]), ("active", COLORS["primary_light"]), ("!disabled", COLORS["surface_hover"])],
            foreground=[("active", COLORS["text"]), ("!disabled", COLORS["text"]), ("disabled", COLORS["muted"])],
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
            background=[("pressed", COLORS["primary_dark"]), ("active", COLORS["primary_dark"]), ("disabled", COLORS["border_soft"])],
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
            background=[("pressed", COLORS["primary_light"]), ("active", COLORS["surface_hover"]), ("!disabled", COLORS["surface"])],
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
            background=[("selected", COLORS["primary"]), ("active", COLORS["surface_hover"]), ("!selected", COLORS["surface_alt"])],
            foreground=[("selected", "#ffffff"), ("active", COLORS["text"]), ("!selected", COLORS["muted"])],
            bordercolor=[("selected", COLORS["accent"]), ("active", COLORS["primary"]), ("!selected", COLORS["border_soft"])],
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

    def make_card(self, parent, padding=16):
        if isinstance(padding, tuple):
            padx, pady = padding
        else:
            padx = pady = padding

        outer = tk.Frame(parent, bg=COLORS["border_soft"], bd=0, highlightthickness=0)
        tk.Frame(outer, bg=COLORS["primary_light"], height=2, bd=0).pack(fill="x")
        shell = tk.Frame(outer, bg=COLORS["surface"], bd=0)
        shell.pack(fill="both", expand=True, padx=1, pady=(0, 1))
        inner = tk.Frame(shell, bg=COLORS["surface"], bd=0)
        inner.pack(fill="both", expand=True, padx=padx, pady=pady)
        return outer, inner

    def card_label(self, parent, text, size=10, weight="normal", color=None, **pack):
        label = tk.Label(
            parent,
            text=text,
            bg=COLORS["surface"],
            fg=color or COLORS["text"],
            font=(FONT_FAMILY, size, weight),
            anchor="w",
            justify="left",
        )
        label.pack(**pack)
        return label

    def clear_root(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def make_auth_shell(self, title, subtitle):
        self.clear_root()
        self.root.configure(bg=COLORS["bg"])
        self.root.geometry("1180x720")
        self.root.minsize(980, 640)

        outer = tk.Frame(self.root, bg=COLORS["bg"], bd=0)
        outer.pack(fill="both", expand=True, padx=34, pady=34)
        outer.columnconfigure(0, weight=1)
        outer.columnconfigure(1, weight=1)
        outer.rowconfigure(0, weight=1)

        hero = tk.Frame(outer, bg=COLORS["sidebar"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
        hero.grid(row=0, column=0, sticky="nsew", padx=(0, 18))
        hero_inner = tk.Frame(hero, bg=COLORS["sidebar"], bd=0)
        hero_inner.place(relx=0.08, rely=0.5, anchor="w")

        mark = tk.Canvas(hero_inner, width=88, height=88, bg=COLORS["sidebar"], bd=0, highlightthickness=0)
        mark.pack(anchor="w", pady=(0, 18))
        mark.create_polygon(44, 5, 76, 19, 70, 63, 44, 83, 18, 63, 12, 19, fill=COLORS["surface_alt"], outline=COLORS["primary"], width=2)
        mark.create_oval(28, 24, 60, 56, fill=COLORS["primary_light"], outline=COLORS["primary"], width=3)
        mark.create_line(44, 31, 44, 49, fill=COLORS["accent"], width=4)
        mark.create_line(35, 40, 53, 40, fill=COLORS["accent"], width=4)

        tk.Label(
            hero_inner,
            text="IS-MalwareLab",
            bg=COLORS["sidebar"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 30, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            hero_inner,
            text="Інформаційна система аналізу шкідливого програмного забезпечення",
            bg=COLORS["sidebar"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 12),
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(12, 26))

        for label, value, color in (
            ("Призначення", "єдиний простір для перевірки підозрілих файлів", COLORS["primary"]),
            ("Робочий процес", "завантаження, аналіз, висновок та контроль результатів", COLORS["danger"]),
            ("Для команди", "зручний інтерфейс, історія дій та швидкий старт", COLORS["accent"]),
        ):
            row = tk.Frame(hero_inner, bg=COLORS["sidebar"], bd=0)
            row.pack(fill="x", pady=5)
            tk.Label(row, text="■", bg=COLORS["sidebar"], fg=color, font=(FONT_FAMILY, 9)).pack(side="left")
            tk.Label(
                row,
                text=f"{label}: {value}",
                bg=COLORS["sidebar"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 9, "bold"),
                anchor="w",
            ).pack(side="left", padx=(8, 0))

        panel, form = self.make_card(outer, padding=30)
        panel.grid(row=0, column=1, sticky="nsew")
        form.columnconfigure(0, weight=1)

        self.card_label(form, title, size=22, weight="bold", anchor="w")
        if subtitle:
            self.card_label(
                form,
                subtitle,
                size=10,
                color=COLORS["muted"],
                fill="x",
                pady=(6, 22),
            )
        else:
            tk.Frame(form, bg=COLORS["surface"], height=10, bd=0).pack(fill="x")
        return form

    def show_login(self):
        form = self.make_auth_shell(
            "Вхід у систему",
            "",
        )

        tk.Label(
            form,
            text="Увійдіть у свій обліковий запис",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 10),
            anchor="w",
            justify="left",
        ).pack(fill="x", pady=(0, 18))

        self.card_label(form, "Логін", size=9, weight="bold", color=COLORS["muted"], fill="x")
        self.username_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.username_var).pack(fill="x", pady=(4, 14))

        self.card_label(form, "Пароль", size=9, weight="bold", color=COLORS["muted"], fill="x")
        self.password_var = tk.StringVar()
        password_entry = ttk.Entry(form, textvariable=self.password_var, show="*")
        password_entry.pack(fill="x", pady=(4, 16))
        password_entry.bind("<Return>", lambda _event: self.login())

        self.login_status_var = tk.StringVar(value="")
        status = tk.Label(
            form,
            textvariable=self.login_status_var,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            anchor="w",
            justify="left",
        )
        status.pack(fill="x", pady=(0, 10))

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.pack(fill="x")
        button_row.columnconfigure(0, weight=1)
        button_row.columnconfigure(1, weight=1)

        self.login_button = ttk.Button(button_row, text="Увійти", command=self.login, style="Primary.TButton")
        self.login_button.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.register_nav_button = ttk.Button(
            button_row,
            text="Зареєструватися",
            command=self.show_register,
            style="Ghost.TButton",
        )
        self.register_nav_button.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        self.root.bind("<Return>", lambda _event: self.login())

    def show_register(self):
        form = self.make_auth_shell(
            "Реєстрація",
            "",
        )

        tk.Label(
            form,
            text="Створіть новий обліковий запис",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 10),
            anchor="w",
            justify="left",
        ).pack(fill="x", pady=(0, 18))

        self.card_label(form, "Логін", size=9, weight="bold", color=COLORS["muted"], fill="x")
        self.register_username_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.register_username_var).pack(fill="x", pady=(4, 14))

        self.card_label(form, "Пароль", size=9, weight="bold", color=COLORS["muted"], fill="x")
        self.register_password_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.register_password_var, show="*").pack(fill="x", pady=(4, 14))

        self.card_label(form, "Повторіть пароль", size=9, weight="bold", color=COLORS["muted"], fill="x")
        self.register_confirm_var = tk.StringVar()
        confirm_entry = ttk.Entry(form, textvariable=self.register_confirm_var, show="*")
        confirm_entry.pack(fill="x", pady=(4, 16))
        confirm_entry.bind("<Return>", lambda _event: self.register())

        self.register_status_var = tk.StringVar(value="")
        tk.Label(
            form,
            textvariable=self.register_status_var,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            anchor="w",
            justify="left",
        ).pack(fill="x", pady=(0, 10))

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.pack(fill="x")
        button_row.columnconfigure(0, weight=1)
        self.register_button = ttk.Button(
            button_row,
            text="Створити акаунт",
            command=self.register,
            style="Primary.TButton",
        )
        self.register_button.grid(row=0, column=0, sticky="ew")
        self.back_to_login_button = ttk.Button(
            button_row,
            text="Назад до входу",
            command=self.show_login,
            style="Ghost.TButton",
        )
        self.back_to_login_button.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.root.bind("<Return>", lambda _event: self.register())

    def login(self):
        if self.busy:
            return
        self.set_login_busy(True, "Підключення до сервера...")
        base_url = self.default_server_url
        username = self.username_var.get().strip()
        password = self.password_var.get()

        def task():
            client = ParserServerClient(base_url)
            client.login(username, password)
            return client

        self.run_thread(task, self.after_login, self.show_login_error)

    def register(self):
        if self.busy:
            return

        base_url = self.default_server_url
        if hasattr(self, "server_var"):
            base_url = self.server_var.get().strip() or self.default_server_url
        username = self.register_username_var.get().strip()
        password = self.register_password_var.get()
        confirm = self.register_confirm_var.get()

        if not base_url:
            self.register_status_var.set("Вкажіть адресу сервера.")
            return
        if not username or not password:
            self.register_status_var.set("Вкажіть логін і пароль.")
            return
        if password != confirm:
            self.register_status_var.set("Паролі не збігаються.")
            return

        self.set_register_busy(True, "Створення акаунта...")

        def task():
            client = ParserServerClient(base_url)
            client.register(username, password)
            return base_url, username

        self.run_thread(task, self.after_register, self.show_register_error)

    def set_login_busy(self, busy, status):
        self.busy = busy
        self.login_status_var.set(status)
        self.login_button.configure(state="disabled" if busy else "normal")
        if hasattr(self, "register_nav_button"):
            try:
                self.register_nav_button.configure(state="disabled" if busy else "normal")
            except tk.TclError:
                pass

    def set_register_busy(self, busy, status):
        self.busy = busy
        self.register_status_var.set(status)
        for button_name in ("register_button", "back_to_login_button"):
            if not hasattr(self, button_name):
                continue
            try:
                getattr(self, button_name).configure(state="disabled" if busy else "normal")
            except tk.TclError:
                pass

    def after_login(self, client):
        self.client = client
        self.user = client.user
        try:
            health = client.health()
            self.server_features = health.get("features") or {}
            self.server_limits = health.get("limits") or {}
        except Exception:
            self.server_features = {}
            self.server_limits = {}
        self.busy = False
        self.show_main()
        self.refresh_knowledge()
        self.refresh_history()
        self.refresh_stats()

    def show_login_error(self, exc):
        self.set_login_busy(False, f"Помилка: {exc}")

    def after_register(self, result):
        base_url, username = result
        self.default_server_url = base_url
        self.login_status = "Акаунт створено. Увійдіть із новим логіном і паролем."
        self.busy = False
        self.show_login()
        self.username_var.set(username)
        self.password_var.set("")
        self.login_status_var.set(self.login_status)

    def show_register_error(self, exc):
        self.set_register_busy(False, f"Помилка: {exc}")

    def logout(self):
        self.stop_support_live_updates()
        try:
            self.client.token = None
            self.client.user = None
        except AttributeError:
            pass
        self.user = None
        self.profile_dialog = None
        self.show_login()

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

    def set_analysis_notice(self, message, level="info"):
        if not hasattr(self, "analysis_notice_var"):
            return
        self.analysis_notice_var.set(message)
        color = {
            "error": COLORS["danger"],
            "warning": COLORS["warning"],
            "success": COLORS["success"],
        }.get(level, COLORS["accent"])
        try:
            self.analysis_notice_label.configure(fg=color)
        except tk.TclError:
            pass

    def friendly_error(self, exc):
        text = str(exc)
        if "File is too large" in text or "too large" in text:
            return f"Файл завеликий. Ліміт аналізу: {self.upload_limit_text()}."
        if "413" in text:
            return f"Файл завеликий. Ліміт аналізу: {self.upload_limit_text()}."
        if "Сервер недоступний" in text:
            return text
        return text

    def show_main(self):
        self.root.unbind("<Return>")
        self.clear_root()
        self.root.configure(bg=COLORS["bg"])
        self.root.geometry("1280x780")
        self.root.minsize(1120, 700)

        self.pages = {}
        self.nav_buttons = {}
        self.status_var = tk.StringVar(value="Готово")
        self.file_var = tk.StringVar()

        shell = tk.Frame(self.root, bg=COLORS["bg"], bd=0)
        shell.pack(fill="both", expand=True)

        sidebar = tk.Frame(shell, bg=COLORS["sidebar"], width=320, bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        logo_row = tk.Frame(sidebar, bg=COLORS["sidebar"], bd=0)
        logo_row.pack(fill="x", padx=20, pady=(18, 14))
        logo = tk.Canvas(logo_row, width=52, height=52, bg=COLORS["sidebar"], bd=0, highlightthickness=0)
        logo.pack(side="left", padx=(0, 12))
        logo.create_polygon(26, 3, 45, 12, 41, 38, 26, 49, 11, 38, 7, 12, fill=COLORS["surface_alt"], outline=COLORS["primary"], width=2)
        logo.create_oval(15, 13, 37, 35, fill=COLORS["primary_light"], outline=COLORS["primary"], width=2)
        logo.create_line(26, 17, 26, 31, fill=COLORS["accent"], width=3)
        logo.create_line(19, 24, 33, 24, fill=COLORS["accent"], width=3)
        title_box = tk.Frame(logo_row, bg=COLORS["sidebar"], bd=0)
        title_box.pack(side="left", fill="x", expand=True)
        tk.Label(
            title_box,
            text="IS-MalwareLab",
            bg=COLORS["sidebar"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 16, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text="ІНФОРМАЦІЙНА СИСТЕМА\nАНАЛІЗУ ШКІДЛИВОГО ПЗ",
            bg=COLORS["sidebar"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 7, "bold"),
            justify="left",
            wraplength=220,
            anchor="w",
        ).pack(anchor="w", pady=(4, 0))

        nav = tk.Frame(sidebar, bg=COLORS["sidebar"], bd=0)
        nav.pack(fill="x", padx=10, pady=(12, 0))
        self.make_nav_button(nav, "analysis", "Аналіз файлу")
        self.make_nav_button(nav, "knowledge", "Реєстр ШПЗ")
        self.make_nav_button(nav, "history", "Історія аналізів")
        self.make_nav_button(nav, "quarantine", "Карантин")
        self.make_nav_button(nav, "help", "Довідка")
        self.make_nav_button(nav, "support", "Підтримка")
        if self.is_manager():
            self.make_nav_button(nav, "stats", "Звіти")
        if self.is_admin():
            self.make_nav_button(nav, "users", "Користувачі")

        bottom = tk.Frame(
            sidebar,
            bg=COLORS["sidebar_alt"],
            bd=0,
            highlightbackground=COLORS["border_soft"],
            highlightthickness=1,
            cursor="hand2",
        )
        bottom.pack(side="bottom", fill="x", padx=14, pady=16)
        avatar = tk.Canvas(bottom, width=42, height=42, bg=COLORS["sidebar_alt"], bd=0, highlightthickness=0)
        avatar.pack(side="left", padx=(12, 10), pady=12)
        avatar.create_oval(4, 4, 38, 38, fill=COLORS["surface_hover"], outline=COLORS["border"], width=1)
        avatar.create_oval(16, 11, 26, 21, fill=COLORS["text"], outline="")
        avatar.create_arc(12, 19, 30, 35, start=0, extent=180, fill=COLORS["text"], outline="")
        profile_label = tk.Label(
            bottom,
            text=self.current_username(),
            bg=COLORS["sidebar_alt"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
            justify="left",
            anchor="w",
            cursor="hand2",
        )
        profile_label.pack(side="left", fill="x", expand=True, pady=12)

        def set_profile_hover(active):
            color = COLORS["surface_hover"] if active else COLORS["sidebar_alt"]
            bottom.configure(bg=color)
            avatar.configure(bg=color)
            profile_label.configure(bg=color)

        for widget in (bottom, avatar, profile_label):
            widget.bind("<Button-1>", lambda _event: self.open_profile_dialog())
            widget.bind("<Enter>", lambda _event: set_profile_hover(True))
            widget.bind("<Leave>", lambda _event: set_profile_hover(False))

        main = tk.Frame(shell, bg=COLORS["bg"], bd=0)
        main.pack(side="left", fill="both", expand=True)

        header = tk.Frame(main, bg=COLORS["bg"], bd=0)
        header.pack(fill="x", padx=30, pady=(20, 12))
        title_area = tk.Frame(header, bg=COLORS["bg"], bd=0)
        title_area.pack(side="left", fill="x", expand=True)
        self.page_title_var = tk.StringVar()
        self.page_subtitle_var = tk.StringVar()
        tk.Label(
            title_area,
            textvariable=self.page_title_var,
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 18, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            title_area,
            textvariable=self.page_subtitle_var,
            bg=COLORS["bg"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            anchor="w",
        ).pack(anchor="w", pady=(3, 0))

        ttk.Button(header, text="Вийти", command=self.logout, style="Ghost.TButton").pack(side="right", padx=(8, 0))
        ttk.Button(header, text="Оновити", command=self.refresh_all, style="Ghost.TButton").pack(side="right", padx=(8, 0))
        tk.Label(
            header,
            textvariable=self.status_var,
            bg=COLORS["primary_light"],
            fg=COLORS["accent"],
            font=(FONT_FAMILY, 9),
            padx=12,
            pady=8,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        ).pack(side="right", padx=(8, 0))

        self.content = tk.Frame(main, bg=COLORS["bg"], bd=0)
        self.content.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.content.rowconfigure(0, weight=1)
        self.content.columnconfigure(0, weight=1)

        self.tab_analysis = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
        self.tab_knowledge = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
        self.tab_history = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
        self.tab_quarantine = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
        self.tab_help = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
        self.tab_support = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
        self.tab_stats = None
        self.tab_users = None
        self.pages["analysis"] = self.tab_analysis
        self.pages["knowledge"] = self.tab_knowledge
        self.pages["history"] = self.tab_history
        self.pages["quarantine"] = self.tab_quarantine
        self.pages["help"] = self.tab_help
        self.pages["support"] = self.tab_support
        if self.is_manager():
            self.tab_stats = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
            self.pages["stats"] = self.tab_stats
        if self.is_admin():
            self.tab_users = tk.Frame(self.content, bg=COLORS["bg"], bd=0)
            self.pages["users"] = self.tab_users

        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")

        self.build_analysis_tab()
        self.build_knowledge_tab()
        self.build_history_tab()
        self.build_quarantine_tab()
        self.build_help_tab()
        self.build_support_tab()
        if self.is_manager():
            self.build_stats_tab()
        if self.is_admin():
            self.build_users_tab()
        self.show_page("analysis")

    def open_profile_dialog(self):
        if not self.user:
            return

        existing = getattr(self, "profile_dialog", None)
        try:
            if existing and existing.winfo_exists():
                existing.lift()
                existing.focus_force()
                return
        except tk.TclError:
            pass

        dialog = tk.Toplevel(self.root)
        self.profile_dialog = dialog
        dialog.title("Профіль користувача")
        dialog.geometry("520x520")
        dialog.minsize(480, 460)
        dialog.configure(bg=COLORS["bg"])
        dialog.transient(self.root)

        def close_dialog():
            self.profile_dialog = None
            try:
                dialog.destroy()
            except tk.TclError:
                pass

        dialog.protocol("WM_DELETE_WINDOW", close_dialog)

        wrapper = tk.Frame(dialog, bg=COLORS["bg"], bd=0)
        wrapper.pack(fill="both", expand=True, padx=22, pady=22)

        card_outer, card = self.make_card(wrapper, padding=18)
        card_outer.pack(fill="both", expand=True)

        header = tk.Frame(card, bg=COLORS["surface"], bd=0)
        header.pack(fill="x", pady=(0, 18))
        avatar = tk.Canvas(header, width=58, height=58, bg=COLORS["surface"], bd=0, highlightthickness=0)
        avatar.pack(side="left", padx=(0, 14))
        avatar.create_oval(5, 5, 53, 53, fill=COLORS["primary_light"], outline=COLORS["primary"], width=2)
        avatar.create_oval(22, 15, 36, 29, fill=COLORS["text"], outline="")
        avatar.create_arc(16, 27, 42, 49, start=0, extent=180, fill=COLORS["text"], outline="")

        header_text = tk.Frame(header, bg=COLORS["surface"], bd=0)
        header_text.pack(side="left", fill="x", expand=True)
        tk.Label(
            header_text,
            text=self.current_username(),
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 18, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            header_text,
            text="Профіль акаунта",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 10),
            anchor="w",
        ).pack(anchor="w", pady=(3, 0))

        info = tk.Frame(card, bg=COLORS["surface"], bd=0)
        info.pack(fill="x", pady=(2, 18))

        def info_row(title, value):
            row = tk.Frame(info, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
            row.pack(fill="x", pady=(0, 8))
            tk.Label(
                row,
                text=title,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 9, "bold"),
                anchor="w",
                width=18,
                padx=10,
                pady=9,
            ).pack(side="left")
            tk.Label(
                row,
                text=value,
                bg=COLORS["surface_alt"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 10),
                anchor="w",
                padx=10,
                pady=9,
            ).pack(side="left", fill="x", expand=True)

        info_row("Нік користувача", self.current_username())
        info_row("Час реєстрації", self.format_profile_time(self.user.get("created_at")))

        hint = tk.Label(
            card,
            text="Тут можна звернутися в підтримку, змінити пароль або вийти з акаунта.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            anchor="w",
            justify="left",
            wraplength=430,
        )
        hint.pack(fill="x", pady=(0, 14))

        actions = tk.Frame(card, bg=COLORS["surface"], bd=0)
        actions.pack(fill="x", side="bottom")
        actions.columnconfigure(0, weight=1)
        actions.columnconfigure(1, weight=1)

        def open_support():
            close_dialog()
            self.open_support_request_dialog()

        def logout():
            close_dialog()
            self.logout()

        ttk.Button(actions, text="Підтримка", command=open_support, style="Primary.TButton").grid(
            row=0, column=0, sticky="ew", padx=(0, 6), pady=(0, 8)
        )
        ttk.Button(actions, text="Змінити пароль", command=self.open_change_password_dialog, style="Ghost.TButton").grid(
            row=0, column=1, sticky="ew", padx=(6, 0), pady=(0, 8)
        )
        ttk.Button(actions, text="Вийти", command=logout, style="Ghost.TButton").grid(
            row=1, column=0, sticky="ew", padx=(0, 6)
        )
        ttk.Button(actions, text="Закрити", command=close_dialog, style="Ghost.TButton").grid(
            row=1, column=1, sticky="ew", padx=(6, 0)
        )

    def open_change_password_dialog(self):
        if not self.user:
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("Зміна пароля")
        width, height = 520, 500
        root_x = self.root.winfo_rootx()
        root_y = self.root.winfo_rooty()
        root_w = max(self.root.winfo_width(), width)
        root_h = max(self.root.winfo_height(), height)
        screen_w = dialog.winfo_screenwidth()
        screen_h = dialog.winfo_screenheight()
        x = max(0, min(root_x + (root_w - width) // 2, screen_w - width))
        y = max(0, min(root_y + 90, screen_h - height - 40))
        dialog.geometry(f"{width}x{height}+{x}+{y}")
        dialog.minsize(500, 480)
        dialog.configure(bg=COLORS["bg"])
        dialog.transient(self.root)
        dialog.grab_set()

        wrapper = tk.Frame(dialog, bg=COLORS["bg"], bd=0)
        wrapper.pack(fill="both", expand=True, padx=18, pady=18)
        card_outer, card = self.make_card(wrapper, padding=16)
        card_outer.pack(fill="both", expand=True)

        tk.Label(
            card,
            text="Зміна пароля",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 16, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        tk.Label(
            card,
            text="Введіть поточний пароль і новий пароль для акаунта.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            anchor="w",
            justify="left",
            wraplength=400,
        ).pack(fill="x", pady=(0, 16))

        current_var = tk.StringVar()
        new_var = tk.StringVar()
        confirm_var = tk.StringVar()
        status_var = tk.StringVar(value="")

        def password_field(label, variable):
            tk.Label(
                card,
                text=label,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 9, "bold"),
                anchor="w",
            ).pack(fill="x", pady=(0, 4))
            entry = ttk.Entry(card, textvariable=variable, show="*")
            entry.pack(fill="x", pady=(0, 12))
            return entry

        first_entry = password_field("Поточний пароль", current_var)
        password_field("Новий пароль", new_var)
        password_field("Повторіть новий пароль", confirm_var)

        status_label = tk.Label(
            card,
            textvariable=status_var,
            bg=COLORS["surface"],
            fg=COLORS["warning"],
            font=(FONT_FAMILY, 9),
            anchor="w",
            justify="left",
            wraplength=400,
        )
        status_label.pack(fill="x", pady=(0, 12))

        buttons = tk.Frame(card, bg=COLORS["surface"], bd=0)
        buttons.pack(fill="x", pady=(6, 0))
        buttons.columnconfigure(0, weight=1)
        buttons.columnconfigure(1, weight=1)

        def close_password_dialog():
            try:
                dialog.grab_release()
            except tk.TclError:
                pass
            dialog.destroy()

        def save_password():
            current_password = current_var.get()
            new_password = new_var.get()
            confirm_password = confirm_var.get()
            if not current_password or not new_password:
                status_var.set("Введіть поточний і новий пароль.")
                return
            if len(new_password) < 6:
                status_var.set("Новий пароль має містити щонайменше 6 символів.")
                return
            if new_password != confirm_password:
                status_var.set("Нові паролі не збігаються.")
                return

            save_button.configure(state="disabled")
            cancel_button.configure(state="disabled")
            status_label.configure(fg=COLORS["accent"])
            status_var.set("Зміна пароля...")

            def on_success(_payload):
                self.status_var.set("Пароль змінено")
                close_password_dialog()
                messagebox.showinfo("Зміна пароля", "Пароль успішно змінено.")

            def on_error(exc):
                save_button.configure(state="normal")
                cancel_button.configure(state="normal")
                status_label.configure(fg=COLORS["danger"])
                status_var.set(f"Помилка: {self.friendly_error(exc)}")

            self.run_thread(lambda: self.client.change_password(current_password, new_password), on_success, on_error)

        save_button = ttk.Button(buttons, text="Змінити пароль", command=save_password, style="Primary.TButton")
        save_button.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        cancel_button = ttk.Button(buttons, text="Скасувати", command=close_password_dialog, style="Ghost.TButton")
        cancel_button.grid(row=0, column=1, sticky="ew", padx=(6, 0))

        dialog.protocol("WM_DELETE_WINDOW", close_password_dialog)
        first_entry.focus_set()
        dialog.bind("<Return>", lambda _event: save_password())

    def make_nav_button(self, parent, key, text):
        button = tk.Button(
            parent,
            text=f"  {text}",
            command=lambda: self.show_page(key),
            bg=COLORS["sidebar"],
            fg=COLORS["muted"],
            activebackground=COLORS["primary_light"],
            activeforeground=COLORS["text"],
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=COLORS["sidebar"],
            highlightcolor=COLORS["primary"],
            anchor="w",
            padx=16,
            pady=12,
            font=(FONT_FAMILY, 10, "bold"),
            cursor="hand2",
            overrelief="flat",
        )

        def on_enter(_event):
            if getattr(self, "active_page", None) != key:
                button.configure(bg=COLORS["surface_hover"], fg=COLORS["text"], highlightbackground=COLORS["border_soft"])

        def on_leave(_event):
            if getattr(self, "active_page", None) != key:
                button.configure(bg=COLORS["sidebar"], fg=COLORS["muted"], highlightbackground=COLORS["sidebar"])

        button.bind("<Enter>", on_enter)
        button.bind("<Leave>", on_leave)
        button.pack(fill="x", pady=3)
        self.nav_buttons[key] = button
        return button

    def show_page(self, key):
        if not hasattr(self, "pages") or key not in self.pages:
            return
        previous_page = getattr(self, "active_page", None)
        self.active_page = key
        self.pages[key].tkraise()
        title, subtitle = PAGE_META.get(key, ("IS-MalwareLab", ""))
        if hasattr(self, "page_title_var"):
            self.page_title_var.set(title)
            self.page_subtitle_var.set(subtitle)
        for name, button in getattr(self, "nav_buttons", {}).items():
            active = name == key
            button.configure(
                bg=COLORS["primary"] if active else COLORS["sidebar"],
                fg="#ffffff" if active else COLORS["muted"],
                activebackground=COLORS["primary_dark"] if active else COLORS["surface_hover"],
                highlightbackground=COLORS["accent"] if active else COLORS["sidebar"],
            )
        if key == "support":
            self.start_support_live_updates()
        elif previous_page == "support":
            self.stop_support_live_updates()
        if key == "history":
            self.refresh_history()
        elif key == "knowledge":
            self.refresh_knowledge()
        elif key == "quarantine":
            self.refresh_quarantine()
        elif key == "support":
            self.refresh_support()
        elif key == "stats" and self.is_manager():
            self.refresh_stats()
        elif key == "users" and self.is_admin():
            self.refresh_users()

    def make_metric_tile(self, parent, label, value, color):
        tile = tk.Frame(parent, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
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
        canvas.create_rectangle(1, 1, width - 2, height - 2, outline=COLORS["border_soft"], fill=COLORS["surface_alt"])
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
        for canvas_name in ("risk_hist_canvas", "day_hist_canvas", "extension_hist_canvas", "user_hist_canvas"):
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
        self.drop_label.bind("<Enter>", lambda _event: self.drop_label.configure(bg=COLORS["primary_light"], fg="#ffffff"))
        self.drop_label.bind("<Leave>", lambda _event: self.drop_label.configure(bg=COLORS["input"], fg=COLORS["text"]))
        if DND_AVAILABLE:
            try:
                self.drop_label.drop_target_register(DND_FILES)
                self.drop_label.dnd_bind("<<Drop>>", self.on_drop)
            except tk.TclError:
                pass

        file_box = tk.Frame(upload, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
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

        actions = tk.Frame(top, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
        actions.grid(row=0, column=1, sticky="nsew", padx=(0, 16), pady=16)
        self.analyze_button = ttk.Button(actions, text="Аналізувати", command=self.analyze_file, style="Primary.TButton")
        self.analyze_button.pack(fill="x", padx=12, pady=(12, 8))
        ttk.Button(actions, text="Очистити", command=self.clear_file, style="Ghost.TButton").pack(fill="x", padx=12, pady=(0, 8))
        ttk.Button(actions, text="Оновити", command=self.refresh_all, style="Ghost.TButton").pack(fill="x", padx=12, pady=(0, 12))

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
        for label, color in (("0-29 Низький", COLORS["success"]), ("30-69 Середній", COLORS["warning"]), ("70-100 Високий", COLORS["danger"])):
            item = tk.Frame(legend, bg=COLORS["surface"], bd=0)
            item.pack(anchor="w", pady=2)
            tk.Label(item, text="●", bg=COLORS["surface"], fg=color, font=(FONT_FAMILY, 8)).pack(side="left")
            tk.Label(item, text=label, bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 8)).pack(side="left", padx=(6, 0))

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
        return
        self.tab_analysis.rowconfigure(1, weight=1)
        self.tab_analysis.columnconfigure(0, weight=1)

        top = tk.Frame(self.tab_analysis, bg=COLORS["bg"], bd=0)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        top.columnconfigure(0, weight=1)

        upload_outer, upload = self.make_card(top, padding=14)
        upload_outer.grid(row=0, column=0, sticky="ew", padx=(0, 14))
        self.card_label(upload, "Оберіть файл для аналізу", size=11, weight="bold", fill="x", pady=(0, 10))
        upload_body = tk.Frame(upload, bg=COLORS["surface"], bd=0)
        upload_body.pack(fill="x")
        upload_body.columnconfigure(0, weight=1)
        upload_body.columnconfigure(2, weight=1)

        self.drop_label = tk.Label(
            upload_body,
            text="Перетягніть файл сюди\nабо натисніть для вибору файлу",
            bg=COLORS["surface_alt"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 10, "bold"),
            height=4,
            bd=0,
            justify="center",
            cursor="hand2",
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.drop_label.grid(row=0, column=0, sticky="ew")
        self.drop_label.bind("<Button-1>", lambda _event: self.choose_file())
        if DND_AVAILABLE:
            try:
                self.drop_label.drop_target_register(DND_FILES)
                self.drop_label.dnd_bind("<<Drop>>", self.on_drop)
            except tk.TclError:
                pass

        tk.Frame(upload_body, bg=COLORS["border"], width=1).grid(row=0, column=1, sticky="ns", padx=18)
        self.selected_file_var = tk.StringVar(value="Файл ще не вибрано")
        tk.Label(
            upload_body,
            textvariable=self.selected_file_var,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
            justify="left",
            anchor="w",
            padx=4,
        ).grid(row=0, column=2, sticky="ew")

        actions_outer, actions = self.make_card(top, padding=12)
        actions_outer.grid(row=0, column=1, sticky="nsew")
        self.analyze_button = ttk.Button(actions, text="Аналізувати", command=self.analyze_file, style="Primary.TButton")
        self.analyze_button.pack(fill="x", pady=(0, 8))
        ttk.Button(actions, text="Очистити", command=self.clear_file, style="Ghost.TButton").pack(fill="x", pady=(0, 8))
        ttk.Button(actions, text="Оновити", command=self.refresh_all, style="Ghost.TButton").pack(fill="x")

        body = tk.Frame(self.tab_analysis, bg=COLORS["bg"], bd=0)
        body.grid(row=1, column=0, sticky="nsew")
        body.rowconfigure(1, weight=1)
        body.columnconfigure(1, weight=1)

        risk_outer, risk = self.make_card(body, padding=16)
        risk_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 12), pady=(0, 12))
        risk_outer.configure(width=220)
        risk_outer.grid_propagate(False)
        self.card_label(risk, "Оцінка ризику", size=11, weight="bold", fill="x")
        self.risk_canvas = tk.Canvas(
            risk,
            width=178,
            height=178,
            bg=COLORS["surface"],
            highlightthickness=0,
        )
        self.risk_canvas.pack(pady=(10, 0))

        self.risk_label = tk.Label(
            risk,
            text="Немає аналізу",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 14, "bold"),
            wraplength=180,
        )
        self.risk_label.pack(pady=(4, 4))
        self.risk_hint_var = tk.StringVar(value="Оберіть файл і запустіть аналіз")
        tk.Label(
            risk,
            textvariable=self.risk_hint_var,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            wraplength=180,
            justify="center",
        ).pack(pady=(0, 12))
        tk.Frame(risk, bg=COLORS["border"], height=1).pack(fill="x", pady=(0, 10))
        legend = tk.Frame(risk, bg=COLORS["surface"], bd=0)
        legend.pack(fill="x")
        for label, color in (("0-29 Низький", COLORS["success"]), ("30-69 Середній", COLORS["warning"]), ("70-100 Високий", COLORS["danger"])):
            item = tk.Frame(legend, bg=COLORS["surface"], bd=0)
            item.pack(anchor="w", pady=1)
            tk.Label(item, text="●", bg=COLORS["surface"], fg=color, font=(FONT_FAMILY, 8)).pack(side="left")
            tk.Label(item, text=label, bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 8)).pack(side="left", padx=(5, 0))

        summary_outer, summary = self.make_card(body, padding=16)
        summary_outer.grid(row=0, column=1, sticky="nsew", pady=(0, 12))
        self.card_label(summary, "Підсумок аналізу", size=11, weight="bold", fill="x", pady=(0, 8))
        self.summary_tree = self.make_tree(
            summary,
            ("field", "value"),
            {"field": "Поле", "value": "Значення"},
            {"field": 220, "value": 700},
            height=10,
        )

        details_outer, details = self.make_card(body, padding=16)
        details_outer.grid(row=1, column=0, columnspan=2, sticky="nsew")
        self.card_label(details, "Деталі", size=11, weight="bold", fill="x", pady=(0, 8))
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
            {"points": 80, "title": 220, "description": 650},
        )
        self.metadata_text = self.make_text(metadata_tab)

    def make_form_entry(self, parent, label, variable, row, column, columnspan=1, width=22):
        block = tk.Frame(parent, bg=COLORS["surface"], bd=0)
        block.grid(row=row, column=column, columnspan=columnspan, sticky="ew", padx=5, pady=5)
        tk.Label(
            block,
            text=label,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 8, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 3))
        entry = ttk.Entry(block, textvariable=variable, width=width)
        entry.pack(fill="x")
        return entry

    def make_form_text(self, parent, label, row, column, columnspan=1, height=3):
        block = tk.Frame(parent, bg=COLORS["surface"], bd=0)
        block.grid(row=row, column=column, columnspan=columnspan, sticky="nsew", padx=5, pady=5)
        tk.Label(
            block,
            text=label,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 8, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 3))
        text = tk.Text(
            block,
            height=height,
            bg=COLORS["input"],
            fg=COLORS["text"],
            insertbackground=COLORS["primary"],
            selectbackground=COLORS["primary"],
            selectforeground="#ffffff",
            relief="flat",
            borderwidth=0,
            font=(FONT_FAMILY, 10),
            padx=8,
            pady=6,
            wrap="word",
            highlightbackground=COLORS["border_soft"],
            highlightcolor=COLORS["primary"],
            highlightthickness=1,
        )
        text.pack(fill="both", expand=True)
        return text

    def text_content(self, widget):
        return widget.get("1.0", "end").strip()

    def clear_text_input(self, widget):
        widget.delete("1.0", "end")

    def make_registry_search(self, parent, variable):
        row = tk.Frame(parent, bg=COLORS["surface"], bd=0)
        row.pack(fill="x", pady=(0, 8))
        tk.Label(
            row,
            text="Пошук",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 8, "bold"),
        ).pack(side="left", padx=(0, 6))
        entry = ttk.Entry(row, textvariable=variable, width=32)
        entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        entry.bind("<Return>", lambda _event: self.refresh_knowledge())
        ttk.Button(row, text="Знайти", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left", padx=(0, 6))
        ttk.Button(
            row,
            text="Скинути",
            command=lambda: (variable.set(""), self.refresh_knowledge()),
            style="Ghost.TButton",
        ).pack(side="left")
        return entry

    def risk_tags(self, level=None, score=None):
        try:
            numeric_score = int(score)
        except (TypeError, ValueError):
            numeric_score = None

        text = str(level or "").strip().lower()
        if numeric_score is not None:
            if numeric_score >= 70:
                return ("danger",)
            if numeric_score >= 30:
                return ("warn",)
            return ("ok",)
        if text in ("high", "critical", "danger"):
            return ("danger",)
        if text in ("medium", "warning"):
            return ("warn",)
        if text in ("low", "safe", "verified"):
            return ("ok",)
        return ()

    def parse_id_list(self, value):
        text = value.replace(";", ",").replace("\n", ",")
        ids = []
        for part in text.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                ids.append(int(part))
            except ValueError:
                continue
        return ids

    def build_knowledge_tab(self):
        self.tab_knowledge.rowconfigure(0, weight=1)
        self.tab_knowledge.columnconfigure(0, weight=1)

        self.knowledge_notebook = ttk.Notebook(self.tab_knowledge)
        self.knowledge_notebook.grid(row=0, column=0, sticky="nsew")

        samples_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)
        indicators_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)
        incidents_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)
        families_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)
        threat_types_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)
        sources_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)
        assets_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)
        reports_tab = tk.Frame(self.knowledge_notebook, bg=COLORS["bg"], bd=0)

        self.knowledge_notebook.add(samples_tab, text="Зразки ШПЗ")
        self.knowledge_notebook.add(indicators_tab, text="IOC")
        self.knowledge_notebook.add(incidents_tab, text="Інциденти")
        self.knowledge_notebook.add(families_tab, text="Сімейства")
        self.knowledge_notebook.add(threat_types_tab, text="Типи загроз")
        self.knowledge_notebook.add(sources_tab, text="Джерела")
        self.knowledge_notebook.add(assets_tab, text="Активи")
        self.knowledge_notebook.add(reports_tab, text="Звіти")

        self.build_samples_registry_tab(samples_tab)
        self.build_indicators_registry_tab(indicators_tab)
        self.build_incidents_registry_tab(incidents_tab)
        self.build_families_registry_tab(families_tab)
        self.build_threat_types_registry_tab(threat_types_tab)
        self.build_sources_registry_tab(sources_tab)
        self.build_assets_registry_tab(assets_tab)
        self.build_reports_registry_tab(reports_tab)

    def build_samples_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.sample_search_var = tk.StringVar()
        self.sample_name_var = tk.StringVar()
        self.sample_sha256_var = tk.StringVar()
        self.sample_family_var = tk.StringVar()
        self.sample_threat_type_var = tk.StringVar()
        self.sample_source_var = tk.StringVar()
        self.sample_platform_var = tk.StringVar(value="Windows")
        self.sample_format_var = tk.StringVar()
        self.sample_danger_var = tk.StringVar(value="medium")
        self.sample_status_var = tk.StringVar(value="new")

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for column in range(4):
            form.columnconfigure(column, weight=1)

        self.make_form_entry(form, "Назва зразка", self.sample_name_var, 0, 0)
        self.make_form_entry(form, "SHA-256", self.sample_sha256_var, 0, 1)
        self.make_form_entry(form, "Сімейство", self.sample_family_var, 0, 2)
        self.make_form_entry(form, "Тип загрози", self.sample_threat_type_var, 0, 3)
        self.make_form_entry(form, "Джерело", self.sample_source_var, 1, 0)
        self.make_form_entry(form, "Платформа", self.sample_platform_var, 1, 1)
        self.make_form_entry(form, "Формат файлу", self.sample_format_var, 1, 2)
        self.make_form_entry(form, "Рівень небезпеки", self.sample_danger_var, 1, 3)
        self.sample_description_text = self.make_form_text(form, "Опис / коментар аналітика", 2, 0, columnspan=2, height=3)
        self.sample_iocs_text = self.make_form_text(form, "IOC", 2, 2, columnspan=2, height=3)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=3, column=0, columnspan=4, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти зразок", command=self.create_knowledge_sample, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        self.vt_import_button = ttk.Button(button_row, text="Імпорт VT", command=self.import_virustotal_sample, style="Ghost.TButton")
        self.vt_import_button.pack(
            side="left", padx=(0, 8)
        )
        if not self.server_features.get("virustotal"):
            self.vt_import_button.configure(state="disabled")
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Картки зразків шкідливого ПЗ", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.sample_search_var)
        self.samples_tree = self.make_tree(
            panel,
            ("id", "name", "threat", "family", "source", "danger", "status", "iocs", "sha256"),
            {
                "id": "ID",
                "name": "Назва",
                "threat": "Тип",
                "family": "Сімейство",
                "source": "Джерело",
                "danger": "Небезпека",
                "status": "Статус",
                "iocs": "IOC",
                "sha256": "SHA-256",
            },
            {"id": 55, "name": 160, "threat": 120, "family": 140, "source": 130, "danger": 90, "status": 90, "iocs": 60, "sha256": 260},
        )

    def build_indicators_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.ioc_search_var = tk.StringVar()
        self.ioc_type_var = tk.StringVar(value="domain")
        self.ioc_value_var = tk.StringVar()
        self.ioc_source_var = tk.StringVar()
        self.ioc_confidence_var = tk.StringVar(value="medium")

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for column in range(4):
            form.columnconfigure(column, weight=1)
        self.make_form_entry(form, "Тип IOC", self.ioc_type_var, 0, 0)
        self.make_form_entry(form, "Значення", self.ioc_value_var, 0, 1, columnspan=2)
        self.make_form_entry(form, "Джерело", self.ioc_source_var, 0, 3)
        self.make_form_entry(form, "Довіра", self.ioc_confidence_var, 1, 0)
        self.ioc_description_text = self.make_form_text(form, "Опис", 1, 1, columnspan=3, height=2)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=2, column=0, columnspan=4, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти IOC", command=self.create_knowledge_indicator, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Індикатори компрометації", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.ioc_search_var)
        self.indicators_tree = self.make_tree(
            panel,
            ("id", "type", "value", "source", "confidence", "first", "last"),
            {
                "id": "ID",
                "type": "Тип",
                "value": "Значення",
                "source": "Джерело",
                "confidence": "Довіра",
                "first": "Перше виявлення",
                "last": "Останнє підтвердження",
            },
            {"id": 55, "type": 90, "value": 360, "source": 160, "confidence": 90, "first": 145, "last": 145},
        )

    def build_incidents_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.incident_search_var = tk.StringVar()
        self.incident_title_var = tk.StringVar()
        self.incident_code_var = tk.StringVar()
        self.incident_severity_var = tk.StringVar(value="medium")
        self.incident_status_var = tk.StringVar(value="new")
        self.incident_responsible_var = tk.StringVar()
        self.incident_sample_ids_var = tk.StringVar()
        self.incident_ioc_ids_var = tk.StringVar()

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for column in range(4):
            form.columnconfigure(column, weight=1)
        self.make_form_entry(form, "Назва інциденту", self.incident_title_var, 0, 0, columnspan=2)
        self.make_form_entry(form, "Код", self.incident_code_var, 0, 2)
        self.make_form_entry(form, "Критичність", self.incident_severity_var, 0, 3)
        self.make_form_entry(form, "Стан", self.incident_status_var, 1, 0)
        self.make_form_entry(form, "Відповідальний", self.incident_responsible_var, 1, 1)
        self.incident_assets_text = self.make_form_text(form, "Уражені активи", 1, 2, columnspan=2, height=2)
        self.make_form_entry(form, "ID зразків через кому", self.incident_sample_ids_var, 2, 0, columnspan=2)
        self.make_form_entry(form, "ID IOC через кому", self.incident_ioc_ids_var, 2, 2, columnspan=2)
        self.incident_description_text = self.make_form_text(form, "Опис / висновок", 3, 0, columnspan=4, height=3)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=4, column=0, columnspan=4, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти інцидент", command=self.create_knowledge_incident, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Журнал інцидентів", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.incident_search_var)
        self.incidents_tree = self.make_tree(
            panel,
            ("id", "title", "severity", "status", "assets", "samples", "iocs", "date"),
            {
                "id": "ID",
                "title": "Назва",
                "severity": "Критичність",
                "status": "Стан",
                "assets": "Активи",
                "samples": "Зразки",
                "iocs": "IOC",
                "date": "Дата",
            },
            {"id": 55, "title": 260, "severity": 110, "status": 100, "assets": 280, "samples": 70, "iocs": 70, "date": 150},
        )

    def build_families_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.family_search_var = tk.StringVar()
        self.family_name_var = tk.StringVar()
        self.family_aliases_var = tk.StringVar()
        self.family_threat_type_var = tk.StringVar()

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for column in range(3):
            form.columnconfigure(column, weight=1)
        self.make_form_entry(form, "Назва сімейства", self.family_name_var, 0, 0)
        self.make_form_entry(form, "Альтернативні назви", self.family_aliases_var, 0, 1)
        self.make_form_entry(form, "Тип загрози", self.family_threat_type_var, 0, 2)
        self.family_description_text = self.make_form_text(form, "Опис / поведінка", 1, 0, columnspan=3, height=3)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=2, column=0, columnspan=3, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти сімейство", command=self.create_knowledge_family, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Довідник сімейств ШПЗ", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.family_search_var)
        self.families_tree = self.make_tree(
            panel,
            ("id", "name", "aliases", "threat", "created"),
            {"id": "ID", "name": "Назва", "aliases": "Альтернативні назви", "threat": "Тип", "created": "Створено"},
            {"id": 55, "name": 200, "aliases": 280, "threat": 160, "created": 160},
        )

    def build_threat_types_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.threat_type_search_var = tk.StringVar()
        self.threat_type_name_var = tk.StringVar()

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        form.columnconfigure(0, weight=1)
        form.columnconfigure(1, weight=2)

        self.make_form_entry(form, "Назва типу загрози", self.threat_type_name_var, 0, 0)
        self.threat_type_description_text = self.make_form_text(form, "Опис", 0, 1, height=2)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=1, column=0, columnspan=2, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти тип", command=self.create_knowledge_threat_type, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Каталогізація за типами загроз", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.threat_type_search_var)
        self.threat_types_tree = self.make_tree(
            panel,
            ("id", "name", "description", "created"),
            {"id": "ID", "name": "Назва", "description": "Опис", "created": "Створено"},
            {"id": 55, "name": 180, "description": 520, "created": 160},
        )

    def build_sources_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.source_search_var = tk.StringVar()
        self.source_name_var = tk.StringVar()
        self.source_type_var = tk.StringVar(value="manual")
        self.source_url_var = tk.StringVar()
        self.source_trust_var = tk.StringVar(value="medium")

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for column in range(4):
            form.columnconfigure(column, weight=1)
        self.make_form_entry(form, "Назва джерела", self.source_name_var, 0, 0)
        self.make_form_entry(form, "Тип джерела", self.source_type_var, 0, 1)
        self.make_form_entry(form, "URL", self.source_url_var, 0, 2)
        self.make_form_entry(form, "Рівень довіри", self.source_trust_var, 0, 3)
        self.source_notes_text = self.make_form_text(form, "Примітки", 1, 0, columnspan=4, height=3)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=2, column=0, columnspan=4, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти джерело", command=self.create_knowledge_source, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Джерела інформації", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.source_search_var)
        self.sources_tree = self.make_tree(
            panel,
            ("id", "name", "type", "trust", "url", "created"),
            {"id": "ID", "name": "Назва", "type": "Тип", "trust": "Довіра", "url": "URL", "created": "Створено"},
            {"id": 55, "name": 220, "type": 130, "trust": 100, "url": 360, "created": 160},
        )

    def build_assets_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.asset_search_var = tk.StringVar()
        self.asset_name_var = tk.StringVar()
        self.asset_type_var = tk.StringVar(value="workstation")
        self.asset_owner_var = tk.StringVar()

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for column in range(3):
            form.columnconfigure(column, weight=1)
        self.make_form_entry(form, "Назва активу", self.asset_name_var, 0, 0)
        self.make_form_entry(form, "Тип активу", self.asset_type_var, 0, 1)
        self.make_form_entry(form, "Власник / підрозділ", self.asset_owner_var, 0, 2)
        self.asset_notes_text = self.make_form_text(form, "Примітки", 1, 0, columnspan=3, height=3)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=2, column=0, columnspan=3, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти актив", command=self.create_knowledge_asset, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Уражені або контрольовані активи", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.asset_search_var)
        self.assets_tree = self.make_tree(
            panel,
            ("id", "name", "type", "owner", "notes", "created"),
            {"id": "ID", "name": "Назва", "type": "Тип", "owner": "Власник", "notes": "Примітки", "created": "Створено"},
            {"id": 55, "name": 220, "type": 130, "owner": 170, "notes": 360, "created": 160},
        )

    def build_reports_registry_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        self.report_search_var = tk.StringVar()
        self.report_title_var = tk.StringVar()
        self.report_type_var = tk.StringVar(value="external")
        self.report_source_var = tk.StringVar()
        self.report_url_var = tk.StringVar()

        form_outer, form = self.make_card(parent, padding=12)
        form_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for column in range(4):
            form.columnconfigure(column, weight=1)
        self.make_form_entry(form, "Назва звіту", self.report_title_var, 0, 0)
        self.make_form_entry(form, "Тип звіту", self.report_type_var, 0, 1)
        self.make_form_entry(form, "Джерело", self.report_source_var, 0, 2)
        self.make_form_entry(form, "URL", self.report_url_var, 0, 3)
        self.report_summary_text = self.make_form_text(form, "Короткий зміст", 1, 0, columnspan=4, height=3)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=2, column=0, columnspan=4, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(button_row, text="Зберегти звіт", command=self.create_knowledge_report, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(side="left")

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Зовнішні та внутрішні аналітичні звіти", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.report_search_var)
        self.reports_tree = self.make_tree(
            panel,
            ("id", "title", "type", "source", "url", "summary", "created"),
            {"id": "ID", "title": "Назва", "type": "Тип", "source": "Джерело", "url": "URL", "summary": "Зміст", "created": "Створено"},
            {"id": 55, "title": 220, "type": 100, "source": 140, "url": 260, "summary": 360, "created": 160},
        )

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

    def build_quarantine_tab(self):
        top_outer, top = self.make_card(self.tab_quarantine, padding=14)
        top_outer.pack(fill="x", pady=(0, 12))
        self.card_label(top, "Зона карантину", size=12, weight="bold", fill="x")
        self.card_label(
            top,
            "Файли з оцінкою ризику 70+ автоматично вилучаються з початкової папки і переносяться сюди. Остаточне видалення виконується вручну.",
            size=9,
            color=COLORS["muted"],
            fill="x",
            pady=(4, 12),
        )
        buttons = tk.Frame(top, bg=COLORS["surface"], bd=0)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Оновити", command=self.refresh_quarantine, style="Ghost.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(buttons, text="Відновити файл", command=self.restore_quarantine_file, style="Ghost.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(
            buttons,
            text="Видалити остаточно",
            command=self.delete_quarantine_file,
            style="Primary.TButton",
        ).pack(side="left")

        list_outer, list_panel = self.make_card(self.tab_quarantine, padding=14)
        list_outer.pack(fill="both", expand=True)
        self.card_label(list_panel, "Ізольовані файли", size=12, weight="bold", fill="x", pady=(0, 8))
        self.quarantine_tree = self.make_tree(
            list_panel,
            ("id", "date", "filename", "risk", "size", "original"),
            {
                "id": "ID",
                "date": "Дата",
                "filename": "Файл",
                "risk": "Ризик",
                "size": "Розмір",
                "original": "Початковий шлях",
            },
            {"id": 90, "date": 155, "filename": 220, "risk": 80, "size": 90, "original": 520},
        )
        self.refresh_quarantine()

    def help_text(self, parent, text, size=9, weight="normal", color=None, pady=(0, 0)):
        label = tk.Label(
            parent,
            text=text,
            bg=COLORS["surface"],
            fg=color or COLORS["text"],
            font=(FONT_FAMILY, size, weight),
            anchor="w",
            justify="left",
            wraplength=980,
        )
        label.pack(fill="x", pady=pady)
        return label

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
        for idx, (num, title, body) in enumerate((
            ("1", "Виберіть файл", "Перетягніть або натисніть у зоні «Аналіз файлу»."),
            ("2", "Натисніть «Аналізувати»", "Система вирахує ризик, хеші, ентропію та ознаки загроз."),
            ("3", "Перегляньте результат", "Бал ризику, підсумок та деталі з'являться одразу після завершення."),
        )):
            col = tk.Frame(steps_row, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
            col.pack(side="left", fill="both", expand=True, padx=(0 if idx == 0 else 8, 0))
            num_bg = tk.Frame(col, bg=COLORS["primary"], bd=0, width=34, height=34)
            num_bg.pack(anchor="w", padx=14, pady=(14, 8))
            num_bg.pack_propagate(False)
            tk.Label(num_bg, text=num, bg=COLORS["primary"], fg="#ffffff", font=(FONT_FAMILY, 12, "bold")).place(relx=0.5, rely=0.5, anchor="center")
            tk.Label(col, text=title, bg=COLORS["surface_alt"], fg=COLORS["text"], font=(FONT_FAMILY, 10, "bold"), anchor="w").pack(fill="x", padx=14)
            tk.Label(col, text=body, bg=COLORS["surface_alt"], fg=COLORS["muted"], font=(FONT_FAMILY, 9), wraplength=240, justify="left", anchor="w").pack(fill="x", padx=14, pady=(4, 14))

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
            (COLORS["primary"], "Аналіз файлу",
             "Статична перевірка: хеші, ентропія, MIME, сигнатурні ознаки та бал ризику. Файли не запускаються."),
            (COLORS["accent"], "Реєстр ШПЗ",
             "База зразків, IOC, сімейств, типів загроз, джерел, активів, інцидентів і звітів."),
            (COLORS["warning"], "Карантин",
             f"Файли з ризиком {QUARANTINE_RISK_SCORE}+ автоматично ізолюються. Можна відновити або видалити."),
            (COLORS["success"], "Історія аналізів",
             "Хронологія перевірок із фільтрацією. Кожен результат зберігається у базі даних."),
            (COLORS["danger"], "Звіти",
             "Графіки ризиків, активності та топ-розширень. Доступно менеджеру."),
            (COLORS["muted"], "Підтримка",
             "Чат-система заявок з авто-оновленням. Статуси: очікування → в обробці → виконано."),
        )
        for i, (color, title, desc) in enumerate(section_items):
            row_idx, col_idx = divmod(i, 2)
            tile = tk.Frame(tiles_row, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
            tile.grid(row=row_idx, column=col_idx, sticky="nsew", padx=(0 if col_idx == 0 else 8, 0), pady=(0, 8))
            accent = tk.Frame(tile, bg=color, width=4, bd=0)
            accent.pack(side="left", fill="y")
            body_f = tk.Frame(tile, bg=COLORS["surface_alt"], bd=0)
            body_f.pack(side="left", fill="both", expand=True, padx=12, pady=10)
            tk.Label(body_f, text=title, bg=COLORS["surface_alt"], fg=COLORS["text"], font=(FONT_FAMILY, 10, "bold"), anchor="w").pack(anchor="w")
            tk.Label(body_f, text=desc, bg=COLORS["surface_alt"], fg=COLORS["muted"], font=(FONT_FAMILY, 9), wraplength=440, justify="left", anchor="w").pack(anchor="w", pady=(3, 0))

        # ── Ролі ───────────────────────────────────────────────────────────
        roles_outer, roles = self.make_card(content, padding=18)
        roles_outer.pack(fill="x", pady=(0, 14))
        tk.Label(roles, text="Ролі та доступ", bg=COLORS["surface"], fg=COLORS["text"], font=(FONT_FAMILY, 13, "bold"), anchor="w").pack(anchor="w", pady=(0, 12))
        roles_row = tk.Frame(roles, bg=COLORS["surface"], bd=0)
        roles_row.pack(fill="x")
        for color, role_title, desc in (
            (COLORS["success"], "Користувач", "Аналіз файлів, власна історія, карантин, реєстр, підтримка."),
            (COLORS["warning"], "Менеджер", "Все, що Користувач + звіти, статистика, управління заявками підтримки."),
            (COLORS["danger"], "Адміністратор", "Повний доступ: керування користувачами, ролями та аудит заявок."),
        ):
            r = tk.Frame(roles_row, bg=COLORS["surface_alt"], bd=0, highlightbackground=color, highlightthickness=1)
            r.pack(side="left", fill="both", expand=True, padx=(0, 8))
            tk.Label(r, text=role_title, bg=COLORS["surface_alt"], fg=color, font=(FONT_FAMILY, 10, "bold"), anchor="w").pack(fill="x", padx=12, pady=(10, 2))
            tk.Label(r, text=desc, bg=COLORS["surface_alt"], fg=COLORS["muted"], font=(FONT_FAMILY, 9), wraplength=260, justify="left", anchor="w").pack(fill="x", padx=12, pady=(0, 10))

        # ── Примітки ───────────────────────────────────────────────────────
        notes_outer, notes = self.make_card(content, padding=18)
        notes_outer.pack(fill="x", pady=(0, 6))
        tk.Label(notes, text="Важливо знати", bg=COLORS["surface"], fg=COLORS["text"], font=(FONT_FAMILY, 13, "bold"), anchor="w").pack(anchor="w", pady=(0, 10))
        for bullet, text in (
            ("●", "Система виконує лише статичний аналіз — жодного запуску файлів."),
            ("●", f"Ліміт завантаження: {self.upload_limit_text()}. Перевищення буде відхилено."),
            ("●", "Карантин зберігається локально на комп'ютері, де запущено застосунок."),
            ("●", "Реєстр ШПЗ зберігається в хмарній базі — дані синхронізуються між усіма клієнтами."),
        ):
            row_f = tk.Frame(notes, bg=COLORS["surface"], bd=0)
            row_f.pack(fill="x", pady=3)
            tk.Label(row_f, text=bullet, bg=COLORS["surface"], fg=COLORS["primary"], font=(FONT_FAMILY, 9)).pack(side="left", padx=(0, 8))
            tk.Label(row_f, text=text, bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 9), anchor="w").pack(side="left", fill="x")

    def open_support_request_dialog(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Підтримка")
        dialog.configure(bg=COLORS["bg"])
        dialog.geometry("760x640")
        dialog.minsize(620, 560)
        dialog.transient(self.root)
        dialog.grab_set()

        outer, panel = self.make_card(dialog, padding=18)
        outer.pack(fill="both", expand=True, padx=16, pady=16)
        self.card_label(panel, "Нове звернення до підтримки", size=14, weight="bold", fill="x")
        self.card_label(
            panel,
            "Опишіть питання або проблему. Заявка буде доступна менеджеру та адміністратору.",
            size=9,
            color=COLORS["muted"],
            fill="x",
            pady=(4, 14),
        )

        subject_var = tk.StringVar()
        category_var = tk.StringVar(value=SUPPORT_CATEGORIES[0])
        priority_var = tk.StringVar(value=SUPPORT_PRIORITIES[1])

        self.card_label(panel, "Тема", size=9, weight="bold", color=COLORS["muted"], fill="x")
        subject_entry = ttk.Entry(panel, textvariable=subject_var)
        subject_entry.pack(fill="x", pady=(4, 12))

        form_row = tk.Frame(panel, bg=COLORS["surface"], bd=0)
        form_row.pack(fill="x", pady=(0, 12))
        form_row.columnconfigure(0, weight=1)
        form_row.columnconfigure(1, weight=1)

        category_wrap = tk.Frame(form_row, bg=COLORS["surface"], bd=0)
        category_wrap.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.card_label(category_wrap, "Категорія", size=9, weight="bold", color=COLORS["muted"], fill="x")
        ttk.Combobox(category_wrap, textvariable=category_var, values=SUPPORT_CATEGORIES, state="readonly").pack(fill="x", pady=(4, 0))

        priority_wrap = tk.Frame(form_row, bg=COLORS["surface"], bd=0)
        priority_wrap.grid(row=0, column=1, sticky="ew", padx=(8, 0))
        self.card_label(priority_wrap, "Пріоритет", size=9, weight="bold", color=COLORS["muted"], fill="x")
        ttk.Combobox(priority_wrap, textvariable=priority_var, values=SUPPORT_PRIORITIES, state="readonly").pack(fill="x", pady=(4, 0))

        self.card_label(panel, "Опис проблеми", size=9, weight="bold", color=COLORS["muted"], fill="x")
        message_text = tk.Text(
            panel,
            height=10,
            bg=COLORS["input"],
            fg=COLORS["text"],
            insertbackground=COLORS["primary"],
            selectbackground=COLORS["primary"],
            selectforeground="#ffffff",
            relief="flat",
            borderwidth=0,
            font=(FONT_FAMILY, 10),
            padx=10,
            pady=8,
            wrap="word",
            highlightbackground=COLORS["border_soft"],
            highlightcolor=COLORS["primary"],
            highlightthickness=1,
        )
        message_text.pack(fill="both", expand=True)

        button_row = tk.Frame(panel, bg=COLORS["surface"], bd=0)
        button_row.pack(side="bottom", fill="x", pady=(12, 0))

        def submit():
            subject = subject_var.get().strip()
            message = message_text.get("1.0", "end").strip()
            category = category_var.get().strip() or "Інше"
            priority = priority_var.get().strip() or "Середній"
            if not subject:
                messagebox.showwarning("Підтримка", "Тема заявки не може бути порожньою")
                return
            if not message:
                messagebox.showwarning("Підтримка", "Опис проблеми не може бути порожнім")
                return

            def on_success(result):
                dialog.destroy()
                self.status_var.set(f"Заявку підтримки створено: #{result.get('id')}")
                messagebox.showinfo("Підтримка", "Заявку створено")
                self.support_selected_ticket_id = result.get("id")
                if getattr(self, "active_page", "") == "support":
                    self.refresh_support()
                elif "support" in getattr(self, "pages", {}):
                    self.show_page("support")

            self.run_thread(
                lambda: self.client.create_support_ticket(subject, message, category=category, priority=priority),
                on_success,
                self.show_support_error,
            )

        ttk.Button(button_row, text="Створити", command=submit, style="Primary.TButton").pack(
            side="left", fill="x", expand=True, padx=(0, 6)
        )
        ttk.Button(button_row, text="Скасувати", command=dialog.destroy, style="Ghost.TButton").pack(
            side="left", fill="x", expand=True, padx=(6, 0)
        )
        subject_entry.focus_set()
        dialog.bind("<Escape>", lambda _event: dialog.destroy())

    def open_about_dialog(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Про програму")
        dialog.configure(bg=COLORS["bg"])
        dialog.geometry("620x340")
        dialog.minsize(560, 300)
        dialog.transient(self.root)
        dialog.grab_set()

        outer, panel = self.make_card(dialog, padding=20)
        outer.pack(fill="both", expand=True, padx=16, pady=16)

        self.card_label(panel, APP_NAME, size=18, weight="bold", fill="x")
        self.card_label(
            panel,
            APP_COMPANY,
            size=11,
            color=COLORS["muted"],
            fill="x",
            pady=(4, 8),
        )

        for label, value in (
            ("Версія", APP_VERSION_LABEL),
            ("Тип", "Python-застосунок"),
            ("Збірка", "PyInstaller"),
            ("Інсталятор", "Inno Setup"),
        ):
            row = tk.Frame(panel, bg=COLORS["surface"], bd=0)
            row.pack(fill="x", pady=3)
            tk.Label(
                row,
                text=label,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 10, "bold"),
                anchor="w",
                width=14,
            ).pack(side="left")
            tk.Label(
                row,
                text=value,
                bg=COLORS["surface"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 10),
                anchor="w",
            ).pack(side="left")

        self.help_text(
            panel,
            "IS-MalwareLab зберігає поточний Python-функціонал, використовує локальний карантин, базу даних і VirusTotal API без включення секретів у релізні артефакти.",
            size=9,
            color=COLORS["muted"],
            pady=(10, 0),
        )

        ttk.Button(panel, text="Закрити", command=dialog.destroy).pack(anchor="e", pady=(16, 0))

    def support_status_tag(self, status):
        if status == "вирішено":
            return ("ok",)
        if status == "в роботі":
            return ("warn",)
        if status == "закрито":
            return ()
        return ("danger",)

    def build_support_tab(self):
        self.support_selected_ticket_id = None
        self.support_search_var = tk.StringVar()
        self.support_status_filter_var = tk.StringVar(value=SUPPORT_FILTER_STATUSES[0])
        self.support_status_var = tk.StringVar(value=SUPPORT_STATUSES[0])
        self.support_status_display_var = tk.StringVar(value="Статус: очікування")
        self.support_subject_var = tk.StringVar(value="Виберіть заявку зліва або створіть нову")
        self.support_ticket_meta_var = tk.StringVar(value="")
        self.support_hint_var = tk.StringVar(value="Виберіть заявку зліва або створіть нову")
        self.support_empty_title_var = tk.StringVar(value="Заявок поки немає")
        self._chat_message_ids = []

        if self.is_admin():
            notebook = ttk.Notebook(self.tab_support)
            notebook.pack(fill="both", expand=True)
            tickets_tab = tk.Frame(notebook, bg=COLORS["bg"], bd=0)
            audit_tab = tk.Frame(notebook, bg=COLORS["bg"], bd=0)
            notebook.add(tickets_tab, text="Заявки")
            notebook.add(audit_tab, text="Аудит")
            self.build_support_tickets_area(tickets_tab)
            self.build_support_audit_area(audit_tab)
        else:
            self.build_support_tickets_area(self.tab_support)

    def build_support_tickets_area(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        # ── Панель пошуку / дій ─────────────────────────────────────────
        toolbar_outer, toolbar = self.make_card(parent, padding=10)
        toolbar_outer.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        toolbar.columnconfigure(1, weight=1)
        tk.Label(toolbar, text="Пошук", bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 8, "bold")).grid(row=0, column=0, sticky="w", padx=(0, 6))
        search_entry = ttk.Entry(toolbar, textvariable=self.support_search_var)
        search_entry.grid(row=0, column=1, sticky="ew", padx=(0, 8))
        search_entry.bind("<Return>", lambda _event: self.refresh_support())
        ttk.Combobox(toolbar, textvariable=self.support_status_filter_var, values=SUPPORT_FILTER_STATUSES, state="readonly", width=14).grid(row=0, column=2, sticky="ew", padx=(0, 8))
        ttk.Button(toolbar, text="Знайти", command=self.refresh_support, style="Ghost.TButton", width=12).grid(row=0, column=3, padx=(0, 6))
        ttk.Button(
            toolbar,
            text="Скинути",
            command=lambda: (self.support_search_var.set(""), self.support_status_filter_var.set(SUPPORT_FILTER_STATUSES[0]), self.refresh_support()),
            style="Ghost.TButton",
            width=12,
        ).grid(row=0, column=4, padx=(0, 6))
        ttk.Button(toolbar, text="+ Нова заявка", command=self.open_support_request_dialog, style="Primary.TButton", width=16).grid(row=0, column=5)

        status_row = tk.Frame(toolbar, bg=COLORS["surface"], bd=0)
        status_row.grid(row=1, column=0, columnspan=6, sticky="ew", pady=(10, 0))
        tk.Label(status_row, text="Статуси:", bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 8, "bold")).pack(side="left", padx=(0, 8))
        for label, value in (("Очікування", "очікування"), ("В роботі", "в роботі"), ("Вирішено", "вирішено"), ("Закрито", "закрито")):
            chip = tk.Label(
                status_row,
                text=label,
                bg=COLORS["surface_alt"],
                fg=SUPPORT_STATUS_COLORS.get(value, COLORS["muted"]),
                font=(FONT_FAMILY, 8, "bold"),
                padx=10,
                pady=4,
                highlightbackground=COLORS["border_soft"],
                highlightthickness=1,
            )
            chip.pack(side="left", padx=(0, 6))

        # ── Основне тіло: список | чат ──────────────────────────────────
        body = tk.Frame(parent, bg=COLORS["bg"], bd=0)
        body.grid(row=1, column=0, sticky="nsew")
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=2)
        body.columnconfigure(1, weight=3)

        # Список заявок
        list_outer, list_panel = self.make_card(body, padding=12)
        list_outer.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        list_title = "Заявки клієнтів" if self.is_manager() or self.is_admin() else "Мої звернення"
        self.card_label(list_panel, list_title, size=12, weight="bold", fill="x", pady=(0, 8))

        columns = ("id", "status", "subject", "priority", "updated")
        headings = {"id": "ID", "status": "Статус", "subject": "Тема", "priority": "Пріоритет", "updated": "Оновлено"}
        widths = {"id": 56, "status": 105, "subject": 260, "priority": 100, "updated": 135}
        if self.is_manager() or self.is_admin():
            columns = ("id", "status", "user", "subject", "priority", "updated")
            headings["user"] = "Користувач"
            widths["user"] = 130

        self.support_tickets_tree = self.make_tree(
            list_panel,
            columns,
            headings,
            widths,
        )
        self.support_tickets_tree.bind("<<TreeviewSelect>>", self.on_support_ticket_select)

        self.support_empty_state = tk.Frame(list_panel, bg=COLORS["surface"], bd=0)
        tk.Label(
            self.support_empty_state,
            text="🛡",
            bg=COLORS["surface"],
            fg=COLORS["primary"],
            font=(FONT_FAMILY, 24, "bold"),
        ).pack(pady=(34, 8))
        tk.Label(
            self.support_empty_state,
            textvariable=self.support_empty_title_var,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 12, "bold"),
        ).pack()
        tk.Label(
            self.support_empty_state,
            text="Створіть нову заявку, щоб звернутися до підтримки",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
        ).pack(pady=(4, 10))
        ttk.Button(self.support_empty_state, text="+ Нова заявка", command=self.open_support_request_dialog, style="Primary.TButton").pack()

        # Панель чату
        detail_outer, detail = self.make_card(body, padding=12)
        detail_outer.grid(row=0, column=1, sticky="nsew")
        detail.rowconfigure(3, weight=1)
        detail.columnconfigure(0, weight=1)

        # Заголовок чату
        chat_header = tk.Frame(detail, bg=COLORS["surface"], bd=0)
        chat_header.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        chat_header.columnconfigure(0, weight=1)
        tk.Label(chat_header, textvariable=self.support_subject_var, bg=COLORS["surface"], fg=COLORS["text"], font=(FONT_FAMILY, 11, "bold"), anchor="w").grid(row=0, column=0, sticky="ew")

        status_control = tk.Frame(chat_header, bg=COLORS["surface"], bd=0)
        status_control.grid(row=0, column=1, sticky="e")
        if self.is_manager() or self.is_admin():
            ttk.Combobox(status_control, textvariable=self.support_status_var, values=SUPPORT_STATUSES, state="readonly", width=14).pack(side="left", padx=(0, 6))
            ttk.Button(status_control, text="Оновити статус", command=self.update_support_status, style="Ghost.TButton").pack(side="left")
            ttk.Button(status_control, text="Позначити виконаною", command=lambda: self.set_support_status("вирішено"), style="Ghost.TButton").pack(side="left", padx=(6, 0))
        else:
            self._status_badge = tk.Label(chat_header, textvariable=self.support_status_display_var, bg=COLORS["primary_light"], fg=COLORS["accent"], font=(FONT_FAMILY, 9, "bold"), padx=10, pady=5)
            self._status_badge.grid(row=0, column=1, padx=(8, 0))

        meta_card = tk.Frame(detail, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
        meta_card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        tk.Label(meta_card, textvariable=self.support_ticket_meta_var, bg=COLORS["surface_alt"], fg=COLORS["muted"], justify="left", anchor="w", font=(FONT_FAMILY, 9), padx=10, pady=8).pack(fill="x")

        self.support_description_text = tk.Text(
            detail,
            height=4,
            bg=COLORS["input"],
            fg=COLORS["text"],
            relief="flat",
            borderwidth=0,
            wrap="word",
            padx=10,
            pady=8,
            font=(FONT_FAMILY, 9),
            highlightbackground=COLORS["border_soft"],
            highlightcolor=COLORS["border_soft"],
            highlightthickness=1,
        )
        self.support_description_text.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.support_description_text.configure(state="disabled")

        # Область бульбашок
        chat_scroll_frame = tk.Frame(detail, bg=COLORS["surface_alt"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
        chat_scroll_frame.grid(row=3, column=0, sticky="nsew", pady=(0, 8))
        chat_scroll_frame.rowconfigure(0, weight=1)
        chat_scroll_frame.columnconfigure(0, weight=1)

        self.support_chat_canvas = tk.Canvas(chat_scroll_frame, bg=COLORS["surface_alt"], bd=0, highlightthickness=0)
        chat_yscroll = ttk.Scrollbar(chat_scroll_frame, orient="vertical", command=self.support_chat_canvas.yview)
        self.support_chat_canvas.configure(yscrollcommand=chat_yscroll.set)
        self.support_chat_canvas.grid(row=0, column=0, sticky="nsew")
        chat_yscroll.grid(row=0, column=1, sticky="ns")

        self.support_chat_inner = tk.Frame(self.support_chat_canvas, bg=COLORS["surface_alt"], bd=0)
        self._chat_window = self.support_chat_canvas.create_window((0, 0), window=self.support_chat_inner, anchor="nw")

        def on_chat_configure(_e=None):
            self.support_chat_canvas.configure(scrollregion=self.support_chat_canvas.bbox("all"))

        def on_chat_width(event):
            self.support_chat_canvas.itemconfigure(self._chat_window, width=event.width)

        self.support_chat_inner.bind("<Configure>", on_chat_configure)
        self.support_chat_canvas.bind("<Configure>", on_chat_width)

        def _scroll_chat(event):
            self.support_chat_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        self.support_chat_canvas.bind("<MouseWheel>", _scroll_chat)
        self.support_chat_inner.bind("<MouseWheel>", _scroll_chat)

        # Поле вводу
        reply_frame = tk.Frame(detail, bg=COLORS["surface"], bd=0)
        reply_frame.grid(row=4, column=0, sticky="ew")
        reply_frame.columnconfigure(0, weight=1)
        self.support_reply_text = tk.Text(
            reply_frame, height=3, bg=COLORS["input"], fg=COLORS["text"],
            insertbackground=COLORS["primary"], selectbackground=COLORS["primary"],
            selectforeground="#ffffff", relief="flat", borderwidth=0,
            font=(FONT_FAMILY, 10), padx=8, pady=6, wrap="word",
            highlightbackground=COLORS["border_soft"], highlightcolor=COLORS["primary"], highlightthickness=1,
        )
        self.support_reply_text.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.support_reply_text.bind("<Control-Return>", lambda _e: self.send_support_reply())
        actions_col = tk.Frame(reply_frame, bg=COLORS["surface"], bd=0)
        actions_col.grid(row=0, column=1, sticky="ns")
        ttk.Button(actions_col, text="Надіслати", command=self.send_support_reply, style="Primary.TButton", width=18).pack(fill="x", pady=(0, 6))
        ttk.Button(actions_col, text="Видалити заявку", command=self.delete_support_ticket, style="Ghost.TButton", width=18).pack(fill="x", pady=(0, 6))
        ttk.Button(actions_col, text="Видалити повідомлення", command=self.delete_support_message, style="Ghost.TButton", width=18).pack(fill="x")
        tk.Label(reply_frame, text="Ctrl+Enter для відправки", bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 7)).grid(row=1, column=0, sticky="w", pady=(3, 0))
        self.clear_support_detail()

    def build_support_audit_area(self, parent):
        audit_outer, audit_panel = self.make_card(parent, padding=12)
        audit_outer.pack(fill="both", expand=True)
        self.card_label(audit_panel, "Аудит заявок підтримки", size=12, weight="bold", fill="x", pady=(0, 8))
        ttk.Button(audit_panel, text="Оновити аудит", command=self.refresh_support_audit, style="Ghost.TButton").pack(anchor="w", pady=(0, 8))
        self.support_audit_tree = self.make_tree(
            audit_panel,
            ("id", "date", "ticket", "owner", "actor", "action", "old", "new"),
            {
                "id": "ID",
                "date": "Дата",
                "ticket": "Заявка",
                "owner": "Клієнт",
                "actor": "Хто виконав",
                "action": "Дія",
                "old": "Було",
                "new": "Стало",
            },
            {"id": 55, "date": 150, "ticket": 220, "owner": 120, "actor": 140, "action": 140, "old": 110, "new": 110},
        )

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
        extension_chart_outer, self.extension_hist_canvas = self.make_stats_chart_card(charts, "Топ розширень")
        extension_chart_outer.grid(row=0, column=2, sticky="nsew", padx=(0, 8))
        user_chart_outer, self.user_hist_canvas = self.make_stats_chart_card(charts, "Активність користувачів")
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

    def build_users_tab(self):
        self.new_username_var = tk.StringVar()
        self.new_password_var = tk.StringVar()
        self.new_role_var = tk.StringVar(value=ROLE_LABELS["user"])

        form_outer, toolbar = self.make_card(self.tab_users, padding=14)
        form_outer.pack(fill="x", pady=(0, 12))
        self.card_label(toolbar, "Керування користувачами", size=12, weight="bold", fill="x")
        self.card_label(
            toolbar,
            "Створення акаунтів, зміна ролей та статусу доступні тільки адміністратору. Для зміни ролі виберіть користувача у таблиці.",
            size=9,
            color=COLORS["muted"],
            fill="x",
            pady=(4, 12),
        )

        form_row = tk.Frame(toolbar, bg=COLORS["surface"], bd=0)
        form_row.pack(fill="x")
        tk.Label(
            form_row,
            text="Логін",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9, "bold"),
        ).pack(side="left")
        ttk.Entry(form_row, textvariable=self.new_username_var, width=18).pack(side="left", padx=(4, 10))
        tk.Label(
            form_row,
            text="Пароль",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9, "bold"),
        ).pack(side="left")
        ttk.Entry(form_row, textvariable=self.new_password_var, width=18, show="*").pack(side="left", padx=(4, 10))
        tk.Label(
            form_row,
            text="Роль",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9, "bold"),
        ).pack(side="left")
        ttk.Combobox(
            form_row,
            textvariable=self.new_role_var,
            values=tuple(ROLE_LABELS.values()),
            state="readonly",
            width=12,
        ).pack(side="left", padx=(4, 10))

        ttk.Button(form_row, text="Створити", command=self.create_user, style="Primary.TButton").pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(
            form_row,
            text="Активувати/деактивувати",
            command=self.toggle_user,
            style="Ghost.TButton",
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            form_row,
            text="Змінити роль",
            command=self.change_user_role,
            style="Ghost.TButton",
        ).pack(side="left")

        users_outer, users_panel = self.make_card(self.tab_users, padding=14)
        users_outer.pack(fill="both", expand=True)
        self.card_label(users_panel, "Список користувачів", size=12, weight="bold", fill="x", pady=(0, 8))
        self.users_tree = self.make_tree(
            users_panel,
            ("id", "username", "role", "active", "created"),
            {
                "id": "ID",
                "username": "Логін",
                "role": "Роль",
                "active": "Активний",
                "created": "Створено",
            },
            {"id": 60, "username": 180, "role": 140, "active": 100, "created": 170},
        )
        self.refresh_users()

    def make_tree(self, parent, columns, headings, widths, height=None):
        frame = ttk.Frame(parent, style="Panel.TFrame")
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=columns, show="headings", height=height, selectmode="browse")
        yscroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        xscroll = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)

        for column in columns:
            tree.heading(column, text=headings.get(column, column))
            tree.column(column, width=widths.get(column, 120), anchor="w", stretch=True)

        tree.tag_configure("ok", foreground=COLORS["success"])
        tree.tag_configure("warn", foreground=COLORS["warning"])
        tree.tag_configure("danger", foreground=COLORS["danger"])

        tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return tree

    def make_text(self, parent):
        frame = ttk.Frame(parent, style="Panel.TFrame")
        frame.pack(fill="both", expand=True)
        text = tk.Text(
            frame,
            wrap="none",
            font=("Consolas", 10),
            borderwidth=0,
            padx=10,
            pady=10,
            bg=COLORS["table"],
            fg=COLORS["text"],
            insertbackground=COLORS["primary"],
            selectbackground=COLORS["primary"],
            selectforeground="#ffffff",
            highlightbackground=COLORS["border_soft"],
            highlightcolor=COLORS["primary"],
            highlightthickness=1,
        )
        yscroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=yscroll.set)
        text.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        text.configure(state="disabled")
        return text

    def quarantine_dir(self):
        ensure_app_data_dirs()
        return APP_QUARANTINE_DIR

    def quarantine_index_path(self):
        ensure_app_data_dirs()
        return QUARANTINE_INDEX_PATH

    def load_quarantine_records(self):
        index_path = self.quarantine_index_path()
        try:
            with open(index_path, "r", encoding="utf-8") as file_obj:
                records = json.load(file_obj)
        except (OSError, json.JSONDecodeError):
            records = []
        self.quarantine_records = records if isinstance(records, list) else []
        return self.quarantine_records

    def save_quarantine_records(self):
        index_path = self.quarantine_index_path()
        try:
            with open(index_path, "w", encoding="utf-8") as file_obj:
                json.dump(self.quarantine_records, file_obj, ensure_ascii=False, indent=2)
        except OSError as exc:
            messagebox.showerror("Карантин", f"Не вдалося зберегти індекс карантину:\n{index_path}\n\n{exc}")
            raise

    def quarantine_high_risk_file(self, report):
        score = int(report.get("risk_score") or 0)
        source_path = self.current_file or self.file_var.get().strip()
        if score < QUARANTINE_RISK_SCORE or not source_path or not os.path.isfile(source_path):
            return False

        source_path = os.path.abspath(source_path)
        quarantine_root = os.path.abspath(self.quarantine_dir())
        try:
            if os.path.commonpath([source_path, quarantine_root]) == quarantine_root:
                return False
        except ValueError:
            pass

        filename = os.path.basename(source_path)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        record_id = f"q-{stamp}-{uuid.uuid4().hex[:8]}"
        target_name = f"{record_id}_{filename}"
        target_path = os.path.join(quarantine_root, target_name)

        try:
            shutil.move(source_path, target_path)
        except OSError as exc:
            self.status_var.set(f"Карантин не спрацював: {exc}")
            messagebox.showwarning("Карантин", f"Не вдалося перемістити файл у карантин:\n{exc}")
            return False

        record = {
            "id": record_id,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "filename": filename,
            "original_path": source_path,
            "quarantine_path": target_path,
            "risk_score": score,
            "risk_level": report.get("risk_level") or "",
            "size_bytes": report.get("size_bytes"),
            "scan_id": report.get("scan_id"),
        }
        self.load_quarantine_records()
        self.quarantine_records.insert(0, record)
        self.save_quarantine_records()
        self.clear_file()
        self.status_var.set("Небезпечний файл переміщено в карантин")
        self.refresh_quarantine()
        return True

    def refresh_quarantine(self):
        records = self.load_quarantine_records()
        self.render_quarantine(records)

    def render_quarantine(self, records):
        if not hasattr(self, "quarantine_tree"):
            return
        self.clear_tree(self.quarantine_tree)
        for record in records:
            self.quarantine_tree.insert(
                "",
                "end",
                values=(
                    record.get("id"),
                    record.get("created_at"),
                    record.get("filename"),
                    record.get("risk_score"),
                    format_bytes(record.get("size_bytes")),
                    record.get("original_path"),
                ),
                tags=("danger",),
            )

    def selected_quarantine_record(self):
        if not hasattr(self, "quarantine_tree"):
            return None
        selection = self.quarantine_tree.selection()
        if not selection:
            messagebox.showwarning("Карантин", "Виберіть файл у таблиці")
            return None
        record_id = self.quarantine_tree.item(selection[0], "values")[0]
        for record in self.load_quarantine_records():
            if record.get("id") == record_id:
                return record
        messagebox.showwarning("Карантин", "Запис не знайдено")
        return None

    def delete_quarantine_file(self):
        record = self.selected_quarantine_record()
        if not record:
            return
        if not messagebox.askyesno(
            "Карантин",
            "Остаточно видалити файл з карантину? Цю дію не можна скасувати.",
        ):
            return

        path = record.get("quarantine_path")
        if path and os.path.exists(path):
            try:
                os.remove(path)
            except OSError as exc:
                messagebox.showerror("Карантин", f"Не вдалося видалити файл:\n{exc}")
                return

        self.quarantine_records = [
            item for item in self.load_quarantine_records() if item.get("id") != record.get("id")
        ]
        self.save_quarantine_records()
        self.refresh_quarantine()
        self.status_var.set("Файл остаточно видалено")

    def restore_quarantine_file(self):
        record = self.selected_quarantine_record()
        if not record:
            return
        source = record.get("quarantine_path")
        target = record.get("original_path")
        if not source or not os.path.exists(source):
            messagebox.showwarning("Карантин", "Файл у карантині не знайдено")
            return
        if not target:
            messagebox.showwarning("Карантин", "Початковий шлях не збережено")
            return

        target_dir = os.path.dirname(target)
        try:
            os.makedirs(target_dir, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("Карантин", f"Не вдалося створити папку відновлення:\n{exc}")
            return
        if os.path.exists(target):
            base, ext = os.path.splitext(target)
            target = f"{base}_restored{ext}"

        try:
            shutil.move(source, target)
        except OSError as exc:
            messagebox.showerror("Карантин", f"Не вдалося відновити файл:\n{exc}")
            return

        self.quarantine_records = [
            item for item in self.load_quarantine_records() if item.get("id") != record.get("id")
        ]
        self.save_quarantine_records()
        self.refresh_quarantine()
        self.status_var.set("Файл відновлено з карантину")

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
                    self.set_analysis_notice(f"Файл завеликий: {size}. Ліміт аналізу: {self.upload_limit_text()}.", "error")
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
        self.set_analysis_notice(f"Готово до перевірки. Максимальний розмір файлу: {self.upload_limit_text()}.")
        self.status_var.set("Файл очищено")

    def on_drop(self, event):
        paths = [path for path in parse_drop_paths(event.data) if os.path.isfile(path)]
        if paths:
            self.set_file(paths[0])

    def analyze_file(self):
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

        self.set_analysis_notice(f"Передаю файл на сервер: {format_bytes(file_size)}. Зачекайте завершення аналізу.")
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
        if score >= 60:
            color = COLORS["danger"]
            hint = "Файл має ознаки підвищеного ризику"
        elif score >= 25:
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
        self.risk_canvas.create_oval(margin, margin, size - margin, size - margin, width=13, outline=COLORS["border_soft"])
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

    def refresh_knowledge(self):
        if not hasattr(self, "samples_tree"):
            return

        def task():
            return {
                "samples": self.client.malware_samples(search=self.sample_search_var.get(), limit=200),
                "indicators": self.client.indicators(search=self.ioc_search_var.get(), limit=200),
                "incidents": self.client.incidents(search=self.incident_search_var.get(), limit=200),
                "families": self.client.malware_families(search=self.family_search_var.get(), limit=200),
                "threat_types": self.client.threat_types(search=self.threat_type_search_var.get(), limit=200),
                "sources": self.client.sources(search=self.source_search_var.get(), limit=200),
                "assets": self.client.assets(search=self.asset_search_var.get(), limit=200),
                "reports": self.client.reports(search=self.report_search_var.get(), limit=200),
            }

        self.run_thread(task, self.render_knowledge, self.show_error)

    def render_knowledge(self, data):
        if hasattr(self, "samples_tree"):
            self.clear_tree(self.samples_tree)
            for sample in data.get("samples") or []:
                self.samples_tree.insert(
                    "",
                    "end",
                    values=(
                        sample.get("id"),
                        sample.get("name"),
                        sample.get("threat_type"),
                        sample.get("family"),
                        sample.get("source"),
                        sample.get("danger_level"),
                        sample.get("status"),
                        sample.get("ioc_count"),
                        sample.get("sha256"),
                    ),
                    tags=self.risk_tags(sample.get("danger_level")),
                )

        if hasattr(self, "indicators_tree"):
            self.clear_tree(self.indicators_tree)
            for indicator in data.get("indicators") or []:
                self.indicators_tree.insert(
                    "",
                    "end",
                    values=(
                        indicator.get("id"),
                        indicator.get("indicator_type"),
                        indicator.get("value"),
                        indicator.get("source"),
                        indicator.get("confidence"),
                        indicator.get("first_seen"),
                        indicator.get("last_seen"),
                    ),
                    tags=self.risk_tags(indicator.get("confidence")),
                )

        if hasattr(self, "incidents_tree"):
            self.clear_tree(self.incidents_tree)
            for incident in data.get("incidents") or []:
                self.incidents_tree.insert(
                    "",
                    "end",
                    values=(
                        incident.get("id"),
                        incident.get("title"),
                        incident.get("severity"),
                        incident.get("status"),
                        stringify(incident.get("affected_assets"), limit=70),
                        incident.get("sample_count"),
                        incident.get("ioc_count"),
                        incident.get("incident_date") or incident.get("created_at"),
                    ),
                    tags=self.risk_tags(incident.get("severity")),
                )

        if hasattr(self, "families_tree"):
            self.clear_tree(self.families_tree)
            for family in data.get("families") or []:
                self.families_tree.insert(
                    "",
                    "end",
                    values=(
                        family.get("id"),
                        family.get("name"),
                        family.get("aliases"),
                        family.get("threat_type"),
                        family.get("created_at"),
                    ),
                )

        if hasattr(self, "sources_tree"):
            self.clear_tree(self.sources_tree)
            for source in data.get("sources") or []:
                self.sources_tree.insert(
                    "",
                    "end",
                    values=(
                        source.get("id"),
                        source.get("name"),
                        source.get("source_type"),
                        source.get("trust_level"),
                        source.get("url"),
                        source.get("created_at"),
                    ),
                )

        if hasattr(self, "threat_types_tree"):
            self.clear_tree(self.threat_types_tree)
            for threat_type in data.get("threat_types") or []:
                self.threat_types_tree.insert(
                    "",
                    "end",
                    values=(
                        threat_type.get("id"),
                        threat_type.get("name"),
                        stringify(threat_type.get("description"), limit=120),
                        threat_type.get("created_at"),
                    ),
                )

        if hasattr(self, "assets_tree"):
            self.clear_tree(self.assets_tree)
            for asset in data.get("assets") or []:
                self.assets_tree.insert(
                    "",
                    "end",
                    values=(
                        asset.get("id"),
                        asset.get("name"),
                        asset.get("asset_type"),
                        asset.get("owner"),
                        stringify(asset.get("notes"), limit=90),
                        asset.get("created_at"),
                    ),
                )

        if hasattr(self, "reports_tree"):
            self.clear_tree(self.reports_tree)
            for report in data.get("reports") or []:
                self.reports_tree.insert(
                    "",
                    "end",
                    values=(
                        report.get("id"),
                        report.get("title"),
                        report.get("report_type"),
                        report.get("source"),
                        report.get("url"),
                        stringify(report.get("summary"), limit=90),
                        report.get("created_at"),
                    ),
                )

    def after_knowledge_action(self, message, clear_callback=None):
        self.status_var.set(message)
        if clear_callback:
            clear_callback()
        self.refresh_knowledge()

    def show_knowledge_error(self, exc):
        self.set_busy(False, f"Помилка: {exc}")
        messagebox.showerror("Реєстр ШПЗ", str(exc))

    def create_knowledge_sample(self):
        name = self.sample_name_var.get().strip()
        if not name:
            messagebox.showwarning("Реєстр ШПЗ", "Вкажіть назву зразка")
            return

        payload = {
            "name": name,
            "sha256": self.sample_sha256_var.get().strip(),
            "family": self.sample_family_var.get().strip(),
            "threat_type": self.sample_threat_type_var.get().strip(),
            "source": self.sample_source_var.get().strip(),
            "platform": self.sample_platform_var.get().strip(),
            "file_format": self.sample_format_var.get().strip(),
            "danger_level": self.sample_danger_var.get().strip(),
            "status": self.sample_status_var.get().strip(),
            "description": self.text_content(self.sample_description_text),
            "analyst_comment": self.text_content(self.sample_description_text),
            "iocs": self.text_content(self.sample_iocs_text),
        }
        self.run_thread(
            lambda: self.client.create_malware_sample(payload),
            lambda _result: self.after_knowledge_action("Зразок ШПЗ збережено", self.clear_sample_form),
            self.show_knowledge_error,
        )

    def clear_sample_form(self):
        for variable in (
            self.sample_name_var,
            self.sample_sha256_var,
            self.sample_family_var,
            self.sample_threat_type_var,
            self.sample_source_var,
            self.sample_format_var,
        ):
            variable.set("")
        self.sample_platform_var.set("Windows")
        self.sample_danger_var.set("medium")
        self.sample_status_var.set("new")
        self.clear_text_input(self.sample_description_text)
        self.clear_text_input(self.sample_iocs_text)

    def import_virustotal_sample(self):
        if not self.server_features.get("virustotal"):
            messagebox.showinfo(
                "VirusTotal",
                "Імпорт VirusTotal вимкнений, бо на сервері не задано VT_API_KEY. Реєстр уже заповнений навчальними даними, тому ця кнопка не потрібна для роботи системи.",
            )
            return

        file_hash = self.sample_sha256_var.get().strip()
        if not file_hash:
            messagebox.showwarning("VirusTotal", "Вкажіть SHA-256 у полі зразка")
            return

        self.run_thread(
            lambda: self.client.import_virustotal(file_hash),
            lambda result: self.after_knowledge_action(
                f"Імпорт VirusTotal завершено: ID {result.get('sample_id')}"
            ),
            self.show_knowledge_error,
        )

    def create_knowledge_indicator(self):
        value = self.ioc_value_var.get().strip()
        if not value:
            messagebox.showwarning("IOC", "Вкажіть значення IOC")
            return

        payload = {
            "indicator_type": self.ioc_type_var.get().strip(),
            "value": value,
            "source": self.ioc_source_var.get().strip(),
            "confidence": self.ioc_confidence_var.get().strip(),
            "description": self.text_content(self.ioc_description_text),
        }
        self.run_thread(
            lambda: self.client.create_indicator(payload),
            lambda _result: self.after_knowledge_action("IOC збережено", self.clear_indicator_form),
            self.show_knowledge_error,
        )

    def clear_indicator_form(self):
        self.ioc_type_var.set("domain")
        self.ioc_value_var.set("")
        self.ioc_source_var.set("")
        self.ioc_confidence_var.set("medium")
        self.clear_text_input(self.ioc_description_text)

    def create_knowledge_incident(self):
        title = self.incident_title_var.get().strip()
        if not title:
            messagebox.showwarning("Інцидент", "Вкажіть назву інциденту")
            return

        payload = {
            "title": title,
            "incident_code": self.incident_code_var.get().strip(),
            "severity": self.incident_severity_var.get().strip(),
            "status": self.incident_status_var.get().strip(),
            "responsible": self.incident_responsible_var.get().strip(),
            "affected_assets": self.text_content(self.incident_assets_text),
            "description": self.text_content(self.incident_description_text),
            "conclusion": self.text_content(self.incident_description_text),
            "sample_ids": self.parse_id_list(self.incident_sample_ids_var.get()),
            "indicator_ids": self.parse_id_list(self.incident_ioc_ids_var.get()),
        }
        self.run_thread(
            lambda: self.client.create_incident(payload),
            lambda _result: self.after_knowledge_action("Інцидент збережено", self.clear_incident_form),
            self.show_knowledge_error,
        )

    def clear_incident_form(self):
        self.incident_title_var.set("")
        self.incident_code_var.set("")
        self.incident_severity_var.set("medium")
        self.incident_status_var.set("new")
        self.incident_responsible_var.set("")
        self.incident_sample_ids_var.set("")
        self.incident_ioc_ids_var.set("")
        self.clear_text_input(self.incident_assets_text)
        self.clear_text_input(self.incident_description_text)

    def create_knowledge_family(self):
        name = self.family_name_var.get().strip()
        if not name:
            messagebox.showwarning("Сімейство", "Вкажіть назву сімейства")
            return

        payload = {
            "name": name,
            "aliases": self.family_aliases_var.get().strip(),
            "threat_type": self.family_threat_type_var.get().strip(),
            "description": self.text_content(self.family_description_text),
            "behavior": self.text_content(self.family_description_text),
        }
        self.run_thread(
            lambda: self.client.create_malware_family(payload),
            lambda _result: self.after_knowledge_action("Сімейство збережено", self.clear_family_form),
            self.show_knowledge_error,
        )

    def clear_family_form(self):
        self.family_name_var.set("")
        self.family_aliases_var.set("")
        self.family_threat_type_var.set("")
        self.clear_text_input(self.family_description_text)

    def create_knowledge_threat_type(self):
        name = self.threat_type_name_var.get().strip()
        if not name:
            messagebox.showwarning("Тип загрози", "Вкажіть назву типу загрози")
            return

        payload = {
            "name": name,
            "description": self.text_content(self.threat_type_description_text),
        }
        self.run_thread(
            lambda: self.client.create_threat_type(payload),
            lambda _result: self.after_knowledge_action("Тип загрози збережено", self.clear_threat_type_form),
            self.show_knowledge_error,
        )

    def clear_threat_type_form(self):
        self.threat_type_name_var.set("")
        self.clear_text_input(self.threat_type_description_text)

    def create_knowledge_source(self):
        name = self.source_name_var.get().strip()
        if not name:
            messagebox.showwarning("Джерело", "Вкажіть назву джерела")
            return

        payload = {
            "name": name,
            "source_type": self.source_type_var.get().strip(),
            "url": self.source_url_var.get().strip(),
            "trust_level": self.source_trust_var.get().strip(),
            "notes": self.text_content(self.source_notes_text),
        }
        self.run_thread(
            lambda: self.client.create_source(payload),
            lambda _result: self.after_knowledge_action("Джерело збережено", self.clear_source_form),
            self.show_knowledge_error,
        )

    def clear_source_form(self):
        self.source_name_var.set("")
        self.source_type_var.set("manual")
        self.source_url_var.set("")
        self.source_trust_var.set("medium")
        self.clear_text_input(self.source_notes_text)

    def create_knowledge_asset(self):
        name = self.asset_name_var.get().strip()
        if not name:
            messagebox.showwarning("Актив", "Вкажіть назву активу")
            return

        payload = {
            "name": name,
            "asset_type": self.asset_type_var.get().strip(),
            "owner": self.asset_owner_var.get().strip(),
            "notes": self.text_content(self.asset_notes_text),
        }
        self.run_thread(
            lambda: self.client.create_asset(payload),
            lambda _result: self.after_knowledge_action("Актив збережено", self.clear_asset_form),
            self.show_knowledge_error,
        )

    def clear_asset_form(self):
        self.asset_name_var.set("")
        self.asset_type_var.set("workstation")
        self.asset_owner_var.set("")
        self.clear_text_input(self.asset_notes_text)

    def create_knowledge_report(self):
        title = self.report_title_var.get().strip()
        if not title:
            messagebox.showwarning("Звіт", "Вкажіть назву звіту")
            return

        payload = {
            "title": title,
            "report_type": self.report_type_var.get().strip(),
            "source": self.report_source_var.get().strip(),
            "url": self.report_url_var.get().strip(),
            "summary": self.text_content(self.report_summary_text),
        }
        self.run_thread(
            lambda: self.client.create_report(payload),
            lambda _result: self.after_knowledge_action("Звіт збережено", self.clear_report_form),
            self.show_knowledge_error,
        )

    def clear_report_form(self):
        self.report_title_var.set("")
        self.report_type_var.set("external")
        self.report_source_var.set("")
        self.report_url_var.set("")
        self.clear_text_input(self.report_summary_text)

    def refresh_support(self):
        if not hasattr(self, "support_tickets_tree"):
            return

        status_filter = self.support_status_filter_var.get().strip().lower()
        if status_filter in {"", "усі"}:
            status_filter = ""

        def task():
            return self.client.support_tickets(
                search=self.support_search_var.get(),
                status=status_filter,
                limit=300,
            )

        self.run_thread(task, self.render_support_tickets, self.show_support_error)
        if self.is_admin():
            self.refresh_support_audit()

    def render_support_tickets(self, tickets):
        if not hasattr(self, "support_tickets_tree"):
            return
        current_id = self.support_selected_ticket_id
        self.clear_tree(self.support_tickets_tree)
        self.support_tickets_data = {str(ticket.get("id")): ticket for ticket in tickets}
        selected_item = None
        first_item = None
        for ticket in tickets:
            values = (
                ticket.get("id"),
                ticket.get("status"),
                ticket.get("subject"),
                ticket.get("priority") or "",
                ticket.get("updated_at") or ticket.get("created_at"),
            )
            if self.is_manager() or self.is_admin():
                values = (
                    ticket.get("id"),
                    ticket.get("status"),
                    ticket.get("username"),
                    ticket.get("subject"),
                    ticket.get("priority") or "",
                    ticket.get("updated_at") or ticket.get("created_at"),
                )
            item = self.support_tickets_tree.insert(
                "",
                "end",
                values=values,
                tags=self.support_status_tag(ticket.get("status")),
            )
            if first_item is None:
                first_item = item
            if current_id and str(ticket.get("id")) == str(current_id):
                selected_item = item

        if hasattr(self, "support_empty_state") and self.support_empty_state.winfo_exists():
            if tickets:
                self.support_empty_state.pack_forget()
            else:
                message = "Заявок поки немає"
                if self.support_search_var.get().strip() or self.support_status_filter_var.get().strip() not in {"", "Усі"}:
                    message = "За вашим запитом заявок не знайдено"
                self.support_empty_title_var.set(message)
                self.support_empty_state.pack(fill="both", expand=True)

        if selected_item is None:
            selected_item = first_item
        if selected_item:
            self.support_tickets_tree.selection_set(selected_item)
            self.support_tickets_tree.focus(selected_item)
            self.on_support_ticket_select()
        else:
            self.clear_support_detail()

    def selected_support_ticket_id(self):
        if not hasattr(self, "support_tickets_tree"):
            return None
        selection = self.support_tickets_tree.selection()
        if not selection:
            return None
        values = self.support_tickets_tree.item(selection[0], "values")
        return int_value(values[0]) if values else None

    def on_support_ticket_select(self, _event=None):
        ticket_id = self.selected_support_ticket_id()
        if not ticket_id:
            return
        self.load_support_ticket(ticket_id)

    def load_support_ticket(self, ticket_id):
        self.support_selected_ticket_id = ticket_id
        self.run_thread(lambda: self.client.support_ticket(ticket_id), self.render_support_detail, self.show_support_error)

    def render_support_detail(self, payload):
        ticket = payload.get("ticket") or {}
        messages = payload.get("messages") or []
        new_ids = [m.get("id") for m in messages]

        self.support_selected_ticket_id = ticket.get("id")
        if ticket.get("id"):
            self.support_subject_var.set(f"#{ticket.get('id')} • {ticket.get('subject')}")
        else:
            self.support_subject_var.set("Виберіть заявку зліва або створіть нову")
        self.support_status_var.set(ticket.get("status") or SUPPORT_STATUSES[0])
        self.support_status_display_var.set(f"Статус: {ticket.get('status') or SUPPORT_STATUSES[0]}")

        meta_lines = [
            f"ID: #{ticket.get('id')}",
            f"Статус: {ticket.get('status') or '-'}",
            f"Категорія: {ticket.get('category') or 'Інше'}",
            f"Пріоритет: {ticket.get('priority') or 'Середній'}",
            f"Створено: {ticket.get('created_at') or '-'}",
            f"Оновлено: {ticket.get('updated_at') or '-'}",
        ]
        self.support_ticket_meta_var.set("\n".join(meta_lines))
        if hasattr(self, "support_description_text"):
            self.support_description_text.configure(state="normal")
            self.support_description_text.delete("1.0", "end")
            self.support_description_text.insert("1.0", ticket.get("description") or "")
            self.support_description_text.configure(state="disabled")

        if hasattr(self, "_status_badge"):
            status = ticket.get("status") or SUPPORT_STATUSES[0]
            self._status_badge.configure(fg=SUPPORT_STATUS_COLORS.get(status, COLORS["accent"]))

        if not hasattr(self, "support_chat_inner") or not self.support_chat_inner.winfo_exists():
            return

        # Тільки перемальовуємо якщо набір повідомлень змінився
        if new_ids == getattr(self, "_chat_message_ids", None):
            return
        self._chat_message_ids = new_ids

        for widget in self.support_chat_inner.winfo_children():
            widget.destroy()

        if not messages:
            self.support_hint_var.set("Повідомлень ще немає")
            empty = tk.Frame(self.support_chat_inner, bg=COLORS["surface_alt"], bd=0)
            empty.pack(fill="both", expand=True)
            tk.Label(
                empty,
                textvariable=self.support_hint_var,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 10, "bold"),
                pady=20,
            ).pack()
            self.support_chat_inner.update_idletasks()
            self.support_chat_canvas.configure(scrollregion=self.support_chat_canvas.bbox("all"))
            return

        me_id = (self.user or {}).get("id")
        for msg in messages:
            is_mine = msg.get("user_id") == me_id
            role = ROLE_LABELS.get(msg.get("role"), msg.get("role") or "")
            author = f"{msg.get('username')} ({role})"
            timestamp = (msg.get("created_at") or "")[:16].replace("T", "  ")

            row_frame = tk.Frame(self.support_chat_inner, bg=COLORS["surface_alt"], bd=0)
            row_frame.pack(fill="x", padx=10, pady=4)

            bubble_outer = tk.Frame(row_frame, bg=COLORS["surface_alt"], bd=0)
            if is_mine:
                bubble_outer.pack(side="right", anchor="e")
            else:
                bubble_outer.pack(side="left", anchor="w")

            bubble_color = COLORS["primary_light"] if is_mine else COLORS["surface"]
            fg_name = COLORS["accent"] if is_mine else COLORS["muted"]

            bubble = tk.Frame(bubble_outer, bg=bubble_color, bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1)
            bubble.pack()

            tk.Label(bubble, text=author, bg=bubble_color, fg=fg_name, font=(FONT_FAMILY, 8, "bold"), anchor="w", padx=10, pady=(6, 0)).pack(fill="x")
            tk.Label(
                bubble, text=msg.get("message") or "", bg=bubble_color, fg=COLORS["text"],
                font=(FONT_FAMILY, 10), anchor="w", justify="left", wraplength=440, padx=10, pady=4,
            ).pack(fill="x")
            tk.Label(bubble, text=timestamp, bg=bubble_color, fg=COLORS["muted"], font=(FONT_FAMILY, 7), anchor="e", padx=10, pady=(0, 6)).pack(fill="x")

            # Зберігаємо id повідомлення на бульбашці для видалення
            bubble._msg_id = msg.get("id")
            bubble.bind("<Button-1>", lambda _e, mid=msg.get("id"): self._select_chat_message(mid))
            for child in bubble.winfo_children():
                child.bind("<Button-1>", lambda _e, mid=msg.get("id"): self._select_chat_message(mid))

        self.support_chat_inner.update_idletasks()
        self.support_chat_canvas.configure(scrollregion=self.support_chat_canvas.bbox("all"))
        self.support_chat_canvas.yview_moveto(1.0)

    def _select_chat_message(self, msg_id):
        self._selected_chat_msg_id = msg_id
        # Підсвітити вибрану бульбашку
        if not hasattr(self, "support_chat_inner") or not self.support_chat_inner.winfo_exists():
            return
        for widget in self.support_chat_inner.winfo_children():
            for bubble_outer in widget.winfo_children():
                for bubble in bubble_outer.winfo_children():
                    try:
                        bid = getattr(bubble, "_msg_id", None)
                        if bid is not None:
                            hl = COLORS["accent"] if bid == msg_id else COLORS["border_soft"]
                            bubble.configure(highlightbackground=hl)
                    except tk.TclError:
                        pass

    def clear_support_detail(self):
        if hasattr(self, "support_subject_var"):
            self.support_subject_var.set("Виберіть заявку зліва або створіть нову")
            self.support_status_var.set(SUPPORT_STATUSES[0])
            self.support_status_display_var.set("Статус: очікування")
            self.support_ticket_meta_var.set("")
            self.support_hint_var.set("Виберіть заявку зліва або створіть нову")
        if hasattr(self, "support_chat_inner") and self.support_chat_inner.winfo_exists():
            for w in self.support_chat_inner.winfo_children():
                w.destroy()
            empty = tk.Frame(self.support_chat_inner, bg=COLORS["surface_alt"], bd=0)
            empty.pack(fill="both", expand=True)
            tk.Label(
                empty,
                textvariable=self.support_hint_var,
                bg=COLORS["surface_alt"],
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 10, "bold"),
                pady=20,
            ).pack()
        if hasattr(self, "support_description_text"):
            self.support_description_text.configure(state="normal")
            self.support_description_text.delete("1.0", "end")
            self.support_description_text.configure(state="disabled")
        self._chat_message_ids = []
        self.support_selected_ticket_id = None
        if hasattr(self, "support_reply_text"):
            self.support_reply_text.delete("1.0", "end")

    def send_support_reply(self):
        ticket_id = self.support_selected_ticket_id
        if not ticket_id:
            messagebox.showwarning("Підтримка", "Спочатку виберіть заявку")
            return
        message = self.support_reply_text.get("1.0", "end").strip()
        if not message:
            messagebox.showwarning("Підтримка", "Повідомлення не може бути порожнім")
            return

        def on_success(_result):
            self.support_reply_text.delete("1.0", "end")
            self.status_var.set(f"Повідомлення додано до заявки #{ticket_id}")
            self.load_support_ticket(ticket_id)

        self.run_thread(lambda: self.client.add_support_message(ticket_id, message), on_success, self.show_support_error)

    def selected_support_message_id(self):
        return getattr(self, "_selected_chat_msg_id", None)

    def delete_support_message(self):
        message_id = self.selected_support_message_id()
        if not message_id:
            messagebox.showwarning("Підтримка", "Натисніть на повідомлення, яке хочете видалити")
            return
        if not messagebox.askyesno("Підтримка", "Видалити вибране повідомлення?"):
            return
        ticket_id = self.support_selected_ticket_id

        def on_success(_result):
            self._selected_chat_msg_id = None
            self.status_var.set("Повідомлення видалено")
            if ticket_id:
                self.load_support_ticket(ticket_id)

        self.run_thread(lambda: self.client.delete_support_message(message_id), on_success, self.show_support_error)

    def delete_support_ticket(self):
        ticket_id = self.support_selected_ticket_id
        if not ticket_id:
            messagebox.showwarning("Підтримка", "Виберіть заявку для видалення")
            return
        if not messagebox.askyesno("Підтримка", "Ви дійсно хочете видалити цю заявку?"):
            return

        def on_success(_result):
            self.status_var.set(f"Заявку #{ticket_id} видалено")
            self.support_selected_ticket_id = None
            self._selected_chat_msg_id = None
            self.refresh_support()
            self.clear_support_detail()

        self.run_thread(lambda: self.client.delete_support_ticket(ticket_id), on_success, self.show_support_error)

    def set_support_status(self, status):
        self.support_status_var.set(status)
        self.update_support_status()

    def update_support_status(self):
        if not (self.is_manager() or self.is_admin()):
            messagebox.showwarning("Підтримка", "Статус заявки змінює менеджер або адміністратор")
            return
        ticket_id = self.support_selected_ticket_id
        if not ticket_id:
            messagebox.showwarning("Підтримка", "Виберіть заявку")
            return
        status = self.support_status_var.get()
        if status not in SUPPORT_STATUSES:
            messagebox.showwarning("Підтримка", "Виберіть коректний статус")
            return

        def on_success(_result):
            self.status_var.set(f"Статус заявки #{ticket_id}: {status}")
            self.support_selected_ticket_id = ticket_id
            self.refresh_support()

        self.run_thread(lambda: self.client.update_support_status(ticket_id, status), on_success, self.show_support_error)

    def refresh_support_audit(self):
        if not self.is_admin() or not hasattr(self, "support_audit_tree"):
            return
        self.run_thread(lambda: self.client.support_audit(limit=300), self.render_support_audit, self.show_support_error)

    def render_support_audit(self, rows):
        if not hasattr(self, "support_audit_tree"):
            return
        self.clear_tree(self.support_audit_tree)
        for row in rows:
            actor = row.get("actor_username") or ""
            if row.get("actor_role"):
                actor = f"{actor} ({ROLE_LABELS.get(row.get('actor_role'), row.get('actor_role'))})"
            self.support_audit_tree.insert(
                "",
                "end",
                values=(
                    row.get("id"),
                    row.get("created_at"),
                    f"#{row.get('ticket_id')} {row.get('ticket_subject') or ''}",
                    row.get("ticket_owner"),
                    actor,
                    row.get("action"),
                    row.get("old_status"),
                    row.get("new_status"),
                ),
                tags=self.support_status_tag(row.get("new_status")),
            )

    def start_support_live_updates(self):
        self.stop_support_live_updates()
        self.refresh_support()
        self._schedule_support_poll()

    def _schedule_support_poll(self):
        try:
            self.support_poll_job = self.root.after(
                self.support_poll_interval_ms, self._do_support_poll
            )
        except tk.TclError:
            pass

    def _do_support_poll(self):
        if getattr(self, "active_page", "") != "support":
            self.support_poll_job = None
            return
        if getattr(self, "support_refresh_inflight", False):
            self._schedule_support_poll()
            return

        ticket_id = self.support_selected_ticket_id
        if ticket_id:
            self.support_refresh_inflight = True

            def on_done(payload):
                self.support_refresh_inflight = False
                self.render_support_detail(payload)
                self._schedule_support_poll()

            def on_err(_exc):
                self.support_refresh_inflight = False
                self._schedule_support_poll()

            self.run_thread(lambda: self.client.support_ticket(ticket_id), on_done, on_err)
        else:
            self._schedule_support_poll()

    def stop_support_live_updates(self):
        job = getattr(self, "support_poll_job", None)
        if job:
            try:
                self.root.after_cancel(job)
            except tk.TclError:
                pass
            self.support_poll_job = None

    def show_support_error(self, exc):
        message = self.friendly_error(exc)
        if isinstance(exc, ApiError):
            message = "Сервер недоступний або локальний режим. Перевірте підключення та спробуйте ще раз."
        self.set_busy(False, f"Підтримка: {message}")
        messagebox.showerror("Підтримка", message)

    def refresh_all(self):
        self.refresh_history()
        self.refresh_knowledge()
        if self.is_manager():
            self.refresh_stats()
        if self.is_admin():
            self.refresh_users()
        self.refresh_support()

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

    def refresh_users(self):
        if not self.is_admin():
            return
        self.run_thread(self.client.users, self.render_users, self.show_error)

    def render_users(self, users):
        if not hasattr(self, "users_tree"):
            return
        self.clear_tree(self.users_tree)
        for user in users:
            self.users_tree.insert(
                "",
                "end",
                values=(
                    user.get("id"),
                    user.get("username"),
                    ROLE_LABELS.get(user.get("role"), user.get("role")),
                    "так" if user.get("is_active") else "ні",
                    user.get("created_at"),
                ),
            )

    def selected_user(self):
        selection = self.users_tree.selection()
        if not selection:
            messagebox.showwarning("Користувач", "Виберіть користувача у таблиці")
            return None
        return self.users_tree.item(selection[0], "values")

    def create_user(self):
        username = self.new_username_var.get().strip()
        password = self.new_password_var.get()
        role = ROLE_BY_LABEL.get(self.new_role_var.get(), self.new_role_var.get())
        if not username or not password:
            messagebox.showwarning("Користувач", "Вкажіть логін і пароль")
            return
        self.run_thread(
            lambda: self.client.create_user(username, password, role),
            lambda _result: self.after_user_action("Користувача створено"),
            self.show_user_action_error,
        )

    def toggle_user(self):
        values = self.selected_user()
        if not values:
            return
        user_id = int(values[0])
        is_active = values[3] != "так"
        self.run_thread(
            lambda: self.client.set_user_active(user_id, is_active),
            lambda _result: self.after_user_action("Статус користувача змінено"),
            self.show_user_action_error,
        )

    def change_user_role(self):
        values = self.selected_user()
        if not values:
            return
        user_id = int(values[0])
        username = values[1]
        current_role = ROLE_BY_LABEL.get(values[2], values[2])
        if self.user and user_id == self.user.get("id"):
            messagebox.showwarning(
                "Користувач",
                "Не можна змінити власну роль під час поточного сеансу.",
            )
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("Змінити роль")
        dialog.resizable(False, False)
        dialog.transient(self.root)
        dialog.grab_set()

        body = tk.Frame(dialog, bg=COLORS["surface"], padx=18, pady=16)
        body.pack(fill="both", expand=True)
        tk.Label(
            body,
            text=f"Користувач: {username}",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            body,
            text="Оберіть нову роль для цього акаунта.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 9),
            anchor="w",
        ).pack(fill="x", pady=(4, 12))

        role_var = tk.StringVar(value=ROLE_LABELS.get(current_role, current_role))
        role_combo = ttk.Combobox(
            body,
            textvariable=role_var,
            values=tuple(ROLE_LABELS.values()),
            state="readonly",
            width=24,
        )
        role_combo.pack(fill="x")
        role_combo.focus_set()

        button_row = tk.Frame(body, bg=COLORS["surface"], bd=0)
        button_row.pack(fill="x", pady=(16, 0))

        def submit():
            new_role = ROLE_BY_LABEL.get(role_var.get(), role_var.get())
            if new_role == current_role:
                messagebox.showinfo("Користувач", "Ця роль уже встановлена.")
                return
            dialog.destroy()
            self.run_thread(
                lambda: self.client.change_user_role(user_id, new_role),
                lambda _result: self.after_user_action("Роль користувача змінено"),
                self.show_user_action_error,
            )

        ttk.Button(button_row, text="Зберегти", command=submit, style="Primary.TButton").pack(
            side="left", fill="x", expand=True, padx=(0, 6)
        )
        ttk.Button(button_row, text="Скасувати", command=dialog.destroy, style="Ghost.TButton").pack(
            side="left", fill="x", expand=True, padx=(6, 0)
        )
        dialog.bind("<Return>", lambda _event: submit())
        dialog.bind("<Escape>", lambda _event: dialog.destroy())

    def show_user_action_error(self, exc):
        self.set_busy(False, f"Помилка: {exc}")
        messagebox.showerror("Користувач", str(exc))

    def after_user_action(self, message):
        self.status_var.set(message)
        self.new_username_var.set("")
        self.new_password_var.set("")
        self.refresh_users()
        messagebox.showinfo("Користувач", message)

    def set_busy(self, busy, status=None):
        self.busy = busy
        if status:
            self.status_var.set(status)
        if hasattr(self, "analyze_button"):
            self.analyze_button.configure(state="disabled" if busy else "normal")

    def run_thread(self, task, on_success, on_error):
        def schedule(callback):
            try:
                self.root.after(0, callback)
            except (RuntimeError, tk.TclError):
                pass

        def worker():
            try:
                result = task()
            except Exception as exc:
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


def main():
    root = TkinterDnD.Tk() if DND_AVAILABLE else tk.Tk()
    FileParserClientApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
