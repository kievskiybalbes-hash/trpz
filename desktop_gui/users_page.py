"""Admin user-management page: list, create, activate/deactivate, change role."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from desktop_gui.theme import COLORS, FONT_FAMILY, ROLE_BY_LABEL, ROLE_LABELS


class UsersPageMixin:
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
        ttk.Entry(form_row, textvariable=self.new_password_var, width=18, show="*").pack(
            side="left", padx=(4, 10)
        )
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
