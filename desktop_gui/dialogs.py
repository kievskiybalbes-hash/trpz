"""Modal dialogs: user profile, change password, support request, about."""

from __future__ import annotations

import contextlib
import tkinter as tk
from tkinter import messagebox, ttk

from desktop_gui.theme import COLORS, FONT_FAMILY, SUPPORT_CATEGORIES, SUPPORT_PRIORITIES
from version import APP_COMPANY, APP_NAME, APP_VERSION_LABEL


class DialogsMixin:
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
            with contextlib.suppress(tk.TclError):
                dialog.destroy()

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
            row = tk.Frame(
                info,
                bg=COLORS["surface_alt"],
                bd=0,
                highlightbackground=COLORS["border_soft"],
                highlightthickness=1,
            )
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
        ttk.Button(
            actions, text="Змінити пароль", command=self.open_change_password_dialog, style="Ghost.TButton"
        ).grid(row=0, column=1, sticky="ew", padx=(6, 0), pady=(0, 8))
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
        max(self.root.winfo_height(), height)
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
            with contextlib.suppress(tk.TclError):
                dialog.grab_release()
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

            self.run_thread(
                lambda: self.client.change_password(current_password, new_password), on_success, on_error
            )

        save_button = ttk.Button(
            buttons, text="Змінити пароль", command=save_password, style="Primary.TButton"
        )
        save_button.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        cancel_button = ttk.Button(
            buttons, text="Скасувати", command=close_password_dialog, style="Ghost.TButton"
        )
        cancel_button.grid(row=0, column=1, sticky="ew", padx=(6, 0))

        dialog.protocol("WM_DELETE_WINDOW", close_password_dialog)
        first_entry.focus_set()
        dialog.bind("<Return>", lambda _event: save_password())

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
        ttk.Combobox(
            category_wrap, textvariable=category_var, values=SUPPORT_CATEGORIES, state="readonly"
        ).pack(fill="x", pady=(4, 0))

        priority_wrap = tk.Frame(form_row, bg=COLORS["surface"], bd=0)
        priority_wrap.grid(row=0, column=1, sticky="ew", padx=(8, 0))
        self.card_label(priority_wrap, "Пріоритет", size=9, weight="bold", color=COLORS["muted"], fill="x")
        ttk.Combobox(
            priority_wrap, textvariable=priority_var, values=SUPPORT_PRIORITIES, state="readonly"
        ).pack(fill="x", pady=(4, 0))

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
                lambda: self.client.create_support_ticket(
                    subject, message, category=category, priority=priority
                ),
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
