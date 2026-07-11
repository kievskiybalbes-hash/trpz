"""Support-desk page: ticket list/detail, chat-style messages, status
control, and the admin audit trail. Includes the short-interval polling
that keeps an open ticket's chat live.
"""

from __future__ import annotations

import contextlib
import tkinter as tk
from tkinter import messagebox, ttk

from desktop_gui.formatting import int_value
from desktop_gui.theme import (
    COLORS,
    FONT_FAMILY,
    ROLE_LABELS,
    SUPPORT_FILTER_STATUSES,
    SUPPORT_STATUS_COLORS,
    SUPPORT_STATUSES,
)
from server_client import ApiError


class SupportPageMixin:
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
        tk.Label(
            toolbar, text="Пошук", bg=COLORS["surface"], fg=COLORS["muted"], font=(FONT_FAMILY, 8, "bold")
        ).grid(row=0, column=0, sticky="w", padx=(0, 6))
        search_entry = ttk.Entry(toolbar, textvariable=self.support_search_var)
        search_entry.grid(row=0, column=1, sticky="ew", padx=(0, 8))
        search_entry.bind("<Return>", lambda _event: self.refresh_support())
        ttk.Combobox(
            toolbar,
            textvariable=self.support_status_filter_var,
            values=SUPPORT_FILTER_STATUSES,
            state="readonly",
            width=14,
        ).grid(row=0, column=2, sticky="ew", padx=(0, 8))
        ttk.Button(
            toolbar, text="Знайти", command=self.refresh_support, style="Ghost.TButton", width=12
        ).grid(row=0, column=3, padx=(0, 6))
        ttk.Button(
            toolbar,
            text="Скинути",
            command=lambda: (
                self.support_search_var.set(""),
                self.support_status_filter_var.set(SUPPORT_FILTER_STATUSES[0]),
                self.refresh_support(),
            ),
            style="Ghost.TButton",
            width=12,
        ).grid(row=0, column=4, padx=(0, 6))
        ttk.Button(
            toolbar,
            text="+ Нова заявка",
            command=self.open_support_request_dialog,
            style="Primary.TButton",
            width=16,
        ).grid(row=0, column=5)

        status_row = tk.Frame(toolbar, bg=COLORS["surface"], bd=0)
        status_row.grid(row=1, column=0, columnspan=6, sticky="ew", pady=(10, 0))
        tk.Label(
            status_row,
            text="Статуси:",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 8, "bold"),
        ).pack(side="left", padx=(0, 8))
        for label, value in (
            ("Очікування", "очікування"),
            ("В роботі", "в роботі"),
            ("Вирішено", "вирішено"),
            ("Закрито", "закрито"),
        ):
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
        headings = {
            "id": "ID",
            "status": "Статус",
            "subject": "Тема",
            "priority": "Пріоритет",
            "updated": "Оновлено",
        }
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
        ttk.Button(
            self.support_empty_state,
            text="+ Нова заявка",
            command=self.open_support_request_dialog,
            style="Primary.TButton",
        ).pack()

        # Панель чату
        detail_outer, detail = self.make_card(body, padding=12)
        detail_outer.grid(row=0, column=1, sticky="nsew")
        detail.rowconfigure(3, weight=1)
        detail.columnconfigure(0, weight=1)

        # Заголовок чату
        chat_header = tk.Frame(detail, bg=COLORS["surface"], bd=0)
        chat_header.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        chat_header.columnconfigure(0, weight=1)
        tk.Label(
            chat_header,
            textvariable=self.support_subject_var,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew")

        status_control = tk.Frame(chat_header, bg=COLORS["surface"], bd=0)
        status_control.grid(row=0, column=1, sticky="e")
        if self.is_manager() or self.is_admin():
            ttk.Combobox(
                status_control,
                textvariable=self.support_status_var,
                values=SUPPORT_STATUSES,
                state="readonly",
                width=14,
            ).pack(side="left", padx=(0, 6))
            ttk.Button(
                status_control,
                text="Оновити статус",
                command=self.update_support_status,
                style="Ghost.TButton",
            ).pack(side="left")
            ttk.Button(
                status_control,
                text="Позначити виконаною",
                command=lambda: self.set_support_status("вирішено"),
                style="Ghost.TButton",
            ).pack(side="left", padx=(6, 0))
        else:
            self._status_badge = tk.Label(
                chat_header,
                textvariable=self.support_status_display_var,
                bg=COLORS["primary_light"],
                fg=COLORS["accent"],
                font=(FONT_FAMILY, 9, "bold"),
                padx=10,
                pady=5,
            )
            self._status_badge.grid(row=0, column=1, padx=(8, 0))

        meta_card = tk.Frame(
            detail,
            bg=COLORS["surface_alt"],
            bd=0,
            highlightbackground=COLORS["border_soft"],
            highlightthickness=1,
        )
        meta_card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        tk.Label(
            meta_card,
            textvariable=self.support_ticket_meta_var,
            bg=COLORS["surface_alt"],
            fg=COLORS["muted"],
            justify="left",
            anchor="w",
            font=(FONT_FAMILY, 9),
            padx=10,
            pady=8,
        ).pack(fill="x")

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
        chat_scroll_frame = tk.Frame(
            detail,
            bg=COLORS["surface_alt"],
            bd=0,
            highlightbackground=COLORS["border_soft"],
            highlightthickness=1,
        )
        chat_scroll_frame.grid(row=3, column=0, sticky="nsew", pady=(0, 8))
        chat_scroll_frame.rowconfigure(0, weight=1)
        chat_scroll_frame.columnconfigure(0, weight=1)

        self.support_chat_canvas = tk.Canvas(
            chat_scroll_frame, bg=COLORS["surface_alt"], bd=0, highlightthickness=0
        )
        chat_yscroll = ttk.Scrollbar(
            chat_scroll_frame, orient="vertical", command=self.support_chat_canvas.yview
        )
        self.support_chat_canvas.configure(yscrollcommand=chat_yscroll.set)
        self.support_chat_canvas.grid(row=0, column=0, sticky="nsew")
        chat_yscroll.grid(row=0, column=1, sticky="ns")

        self.support_chat_inner = tk.Frame(self.support_chat_canvas, bg=COLORS["surface_alt"], bd=0)
        self._chat_window = self.support_chat_canvas.create_window(
            (0, 0), window=self.support_chat_inner, anchor="nw"
        )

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
            reply_frame,
            height=3,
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
        self.support_reply_text.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.support_reply_text.bind("<Control-Return>", lambda _e: self.send_support_reply())
        actions_col = tk.Frame(reply_frame, bg=COLORS["surface"], bd=0)
        actions_col.grid(row=0, column=1, sticky="ns")
        ttk.Button(
            actions_col, text="Надіслати", command=self.send_support_reply, style="Primary.TButton", width=18
        ).pack(fill="x", pady=(0, 6))
        ttk.Button(
            actions_col,
            text="Видалити заявку",
            command=self.delete_support_ticket,
            style="Ghost.TButton",
            width=18,
        ).pack(fill="x", pady=(0, 6))
        ttk.Button(
            actions_col,
            text="Видалити повідомлення",
            command=self.delete_support_message,
            style="Ghost.TButton",
            width=18,
        ).pack(fill="x")
        tk.Label(
            reply_frame,
            text="Ctrl+Enter для відправки",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(FONT_FAMILY, 7),
        ).grid(row=1, column=0, sticky="w", pady=(3, 0))
        self.clear_support_detail()

    def build_support_audit_area(self, parent):
        audit_outer, audit_panel = self.make_card(parent, padding=12)
        audit_outer.pack(fill="both", expand=True)
        self.card_label(audit_panel, "Аудит заявок підтримки", size=12, weight="bold", fill="x", pady=(0, 8))
        ttk.Button(
            audit_panel, text="Оновити аудит", command=self.refresh_support_audit, style="Ghost.TButton"
        ).pack(anchor="w", pady=(0, 8))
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
            {
                "id": 55,
                "date": 150,
                "ticket": 220,
                "owner": 120,
                "actor": 140,
                "action": 140,
                "old": 110,
                "new": 110,
            },
        )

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
                if (
                    self.support_search_var.get().strip()
                    or self.support_status_filter_var.get().strip() not in {"", "Усі"}
                ):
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
        self.run_thread(
            lambda: self.client.support_ticket(ticket_id), self.render_support_detail, self.show_support_error
        )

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

            bubble = tk.Frame(
                bubble_outer,
                bg=bubble_color,
                bd=0,
                highlightbackground=COLORS["border_soft"],
                highlightthickness=1,
            )
            bubble.pack()

            tk.Label(
                bubble,
                text=author,
                bg=bubble_color,
                fg=fg_name,
                font=(FONT_FAMILY, 8, "bold"),
                anchor="w",
                padx=10,
                pady=(6, 0),
            ).pack(fill="x")
            tk.Label(
                bubble,
                text=msg.get("message") or "",
                bg=bubble_color,
                fg=COLORS["text"],
                font=(FONT_FAMILY, 10),
                anchor="w",
                justify="left",
                wraplength=440,
                padx=10,
                pady=4,
            ).pack(fill="x")
            tk.Label(
                bubble,
                text=timestamp,
                bg=bubble_color,
                fg=COLORS["muted"],
                font=(FONT_FAMILY, 7),
                anchor="e",
                padx=10,
                pady=(0, 6),
            ).pack(fill="x")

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

        self.run_thread(
            lambda: self.client.add_support_message(ticket_id, message), on_success, self.show_support_error
        )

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

        self.run_thread(
            lambda: self.client.delete_support_message(message_id), on_success, self.show_support_error
        )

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

        self.run_thread(
            lambda: self.client.delete_support_ticket(ticket_id), on_success, self.show_support_error
        )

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

        self.run_thread(
            lambda: self.client.update_support_status(ticket_id, status), on_success, self.show_support_error
        )

    def refresh_support_audit(self):
        if not self.is_admin() or not hasattr(self, "support_audit_tree"):
            return
        self.run_thread(
            lambda: self.client.support_audit(limit=300), self.render_support_audit, self.show_support_error
        )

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
        with contextlib.suppress(tk.TclError):
            self.support_poll_job = self.root.after(self.support_poll_interval_ms, self._do_support_poll)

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
            with contextlib.suppress(tk.TclError):
                self.root.after_cancel(job)
            self.support_poll_job = None

    def show_support_error(self, exc):
        message = self.friendly_error(exc)
        if isinstance(exc, ApiError):
            message = "Сервер недоступний або локальний режим. Перевірте підключення та спробуйте ще раз."
        self.set_busy(False, f"Підтримка: {message}")
        messagebox.showerror("Підтримка", message)
