"""Login/registration screens and session lifecycle (login, register, logout)."""

from __future__ import annotations

import contextlib
import logging
import tkinter as tk
from tkinter import ttk

from desktop_gui.theme import COLORS, FONT_FAMILY
from server_client import ParserServerClient

logger = logging.getLogger(__name__)


class LoginPageMixin:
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

        hero = tk.Frame(
            outer, bg=COLORS["sidebar"], bd=0, highlightbackground=COLORS["border_soft"], highlightthickness=1
        )
        hero.grid(row=0, column=0, sticky="nsew", padx=(0, 18))
        hero_inner = tk.Frame(hero, bg=COLORS["sidebar"], bd=0)
        hero_inner.place(relx=0.08, rely=0.5, anchor="w")

        mark = tk.Canvas(hero_inner, width=88, height=88, bg=COLORS["sidebar"], bd=0, highlightthickness=0)
        mark.pack(anchor="w", pady=(0, 18))
        mark.create_polygon(
            44,
            5,
            76,
            19,
            70,
            63,
            44,
            83,
            18,
            63,
            12,
            19,
            fill=COLORS["surface_alt"],
            outline=COLORS["primary"],
            width=2,
        )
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
            with contextlib.suppress(tk.TclError):
                self.register_nav_button.configure(state="disabled" if busy else "normal")

    def set_register_busy(self, busy, status):
        self.busy = busy
        self.register_status_var.set(status)
        for button_name in ("register_button", "back_to_login_button"):
            if not hasattr(self, button_name):
                continue
            with contextlib.suppress(tk.TclError):
                getattr(self, button_name).configure(state="disabled" if busy else "normal")

    def after_login(self, client):
        self.client = client
        self.user = client.user
        try:
            health = client.health()
            self.server_features = health.get("features") or {}
            self.server_limits = health.get("limits") or {}
        except Exception:
            logger.warning("Не вдалося отримати /api/health після входу", exc_info=True)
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
