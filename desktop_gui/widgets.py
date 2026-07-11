"""Small reusable Tk widget-building helpers shared by every page."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from desktop_gui.theme import COLORS, FONT_FAMILY


class WidgetsMixin:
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
