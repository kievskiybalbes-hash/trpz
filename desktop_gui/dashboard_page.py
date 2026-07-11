"""Main application shell: sidebar navigation, page switching, top bar."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from desktop_gui.theme import COLORS, FONT_FAMILY, PAGE_META


class DashboardPageMixin:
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

        sidebar = tk.Frame(
            shell,
            bg=COLORS["sidebar"],
            width=320,
            bd=0,
            highlightbackground=COLORS["border_soft"],
            highlightthickness=1,
        )
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        logo_row = tk.Frame(sidebar, bg=COLORS["sidebar"], bd=0)
        logo_row.pack(fill="x", padx=20, pady=(18, 14))
        logo = tk.Canvas(logo_row, width=52, height=52, bg=COLORS["sidebar"], bd=0, highlightthickness=0)
        logo.pack(side="left", padx=(0, 12))
        logo.create_polygon(
            26,
            3,
            45,
            12,
            41,
            38,
            26,
            49,
            11,
            38,
            7,
            12,
            fill=COLORS["surface_alt"],
            outline=COLORS["primary"],
            width=2,
        )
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

        ttk.Button(header, text="Вийти", command=self.logout, style="Ghost.TButton").pack(
            side="right", padx=(8, 0)
        )
        ttk.Button(header, text="Оновити", command=self.refresh_all, style="Ghost.TButton").pack(
            side="right", padx=(8, 0)
        )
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
                button.configure(
                    bg=COLORS["surface_hover"], fg=COLORS["text"], highlightbackground=COLORS["border_soft"]
                )

        def on_leave(_event):
            if getattr(self, "active_page", None) != key:
                button.configure(
                    bg=COLORS["sidebar"], fg=COLORS["muted"], highlightbackground=COLORS["sidebar"]
                )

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

    def refresh_all(self):
        self.refresh_history()
        self.refresh_knowledge()
        if self.is_manager():
            self.refresh_stats()
        if self.is_admin():
            self.refresh_users()
        self.refresh_support()
