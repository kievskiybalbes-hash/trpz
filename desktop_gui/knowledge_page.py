"""Threat-intel knowledge base page: dictionaries, malware samples,
indicators, incidents, families, threat types, sources, assets, reports.
"""

from __future__ import annotations

import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import messagebox, ttk

from desktop_gui.formatting import stringify
from desktop_gui.theme import COLORS, FONT_FAMILY


class KnowledgePageMixin:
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
        ttk.Button(row, text="Знайти", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(
            row,
            text="Скинути",
            command=lambda: (variable.set(""), self.refresh_knowledge()),
            style="Ghost.TButton",
        ).pack(side="left")
        return entry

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
        self.sample_description_text = self.make_form_text(
            form, "Опис / коментар аналітика", 2, 0, columnspan=2, height=3
        )
        self.sample_iocs_text = self.make_form_text(form, "IOC", 2, 2, columnspan=2, height=3)

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=3, column=0, columnspan=4, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(
            button_row, text="Зберегти зразок", command=self.create_knowledge_sample, style="Primary.TButton"
        ).pack(side="left", padx=(0, 8))
        self.vt_import_button = ttk.Button(
            button_row, text="Імпорт VT", command=self.import_virustotal_sample, style="Ghost.TButton"
        )
        self.vt_import_button.pack(side="left", padx=(0, 8))
        if not self.server_features.get("virustotal"):
            self.vt_import_button.configure(state="disabled")
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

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
            {
                "id": 55,
                "name": 160,
                "threat": 120,
                "family": 140,
                "source": 130,
                "danger": 90,
                "status": 90,
                "iocs": 60,
                "sha256": 260,
            },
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
        ttk.Button(
            button_row, text="Зберегти IOC", command=self.create_knowledge_indicator, style="Primary.TButton"
        ).pack(side="left", padx=(0, 8))
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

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
        self.incident_description_text = self.make_form_text(
            form, "Опис / висновок", 3, 0, columnspan=4, height=3
        )

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=4, column=0, columnspan=4, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(
            button_row,
            text="Зберегти інцидент",
            command=self.create_knowledge_incident,
            style="Primary.TButton",
        ).pack(side="left", padx=(0, 8))
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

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
            {
                "id": 55,
                "title": 260,
                "severity": 110,
                "status": 100,
                "assets": 280,
                "samples": 70,
                "iocs": 70,
                "date": 150,
            },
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
        self.family_description_text = self.make_form_text(
            form, "Опис / поведінка", 1, 0, columnspan=3, height=3
        )

        button_row = tk.Frame(form, bg=COLORS["surface"], bd=0)
        button_row.grid(row=2, column=0, columnspan=3, sticky="ew", padx=5, pady=(8, 0))
        ttk.Button(
            button_row,
            text="Зберегти сімейство",
            command=self.create_knowledge_family,
            style="Primary.TButton",
        ).pack(side="left", padx=(0, 8))
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Довідник сімейств ШПЗ", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.family_search_var)
        self.families_tree = self.make_tree(
            panel,
            ("id", "name", "aliases", "threat", "created"),
            {
                "id": "ID",
                "name": "Назва",
                "aliases": "Альтернативні назви",
                "threat": "Тип",
                "created": "Створено",
            },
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
        ttk.Button(
            button_row,
            text="Зберегти тип",
            command=self.create_knowledge_threat_type,
            style="Primary.TButton",
        ).pack(side="left", padx=(0, 8))
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(
            panel, "Каталогізація за типами загроз", size=11, weight="bold", fill="x", pady=(0, 8)
        )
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
        ttk.Button(
            button_row, text="Зберегти джерело", command=self.create_knowledge_source, style="Primary.TButton"
        ).pack(side="left", padx=(0, 8))
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(panel, "Джерела інформації", size=11, weight="bold", fill="x", pady=(0, 8))
        self.make_registry_search(panel, self.source_search_var)
        self.sources_tree = self.make_tree(
            panel,
            ("id", "name", "type", "trust", "url", "created"),
            {
                "id": "ID",
                "name": "Назва",
                "type": "Тип",
                "trust": "Довіра",
                "url": "URL",
                "created": "Створено",
            },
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
        ttk.Button(
            button_row, text="Зберегти актив", command=self.create_knowledge_asset, style="Primary.TButton"
        ).pack(side="left", padx=(0, 8))
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(
            panel, "Уражені або контрольовані активи", size=11, weight="bold", fill="x", pady=(0, 8)
        )
        self.make_registry_search(panel, self.asset_search_var)
        self.assets_tree = self.make_tree(
            panel,
            ("id", "name", "type", "owner", "notes", "created"),
            {
                "id": "ID",
                "name": "Назва",
                "type": "Тип",
                "owner": "Власник",
                "notes": "Примітки",
                "created": "Створено",
            },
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
        ttk.Button(
            button_row, text="Зберегти звіт", command=self.create_knowledge_report, style="Primary.TButton"
        ).pack(side="left", padx=(0, 8))
        ttk.Button(button_row, text="Оновити", command=self.refresh_knowledge, style="Ghost.TButton").pack(
            side="left"
        )

        list_outer, panel = self.make_card(parent, padding=12)
        list_outer.grid(row=1, column=0, sticky="nsew")
        self.card_label(
            panel, "Зовнішні та внутрішні аналітичні звіти", size=11, weight="bold", fill="x", pady=(0, 8)
        )
        self.make_registry_search(panel, self.report_search_var)
        self.reports_tree = self.make_tree(
            panel,
            ("id", "title", "type", "source", "url", "summary", "created"),
            {
                "id": "ID",
                "title": "Назва",
                "type": "Тип",
                "source": "Джерело",
                "url": "URL",
                "summary": "Зміст",
                "created": "Створено",
            },
            {"id": 55, "title": 220, "type": 100, "source": 140, "url": 260, "summary": 360, "created": 160},
        )

    def refresh_knowledge(self):
        if not hasattr(self, "samples_tree"):
            return

        def task():
            # These 8 GET requests are independent, so they are fanned out
            # concurrently instead of one after another: wall-clock time is
            # roughly the slowest single request instead of the sum of all 8.
            jobs = {
                "samples": (
                    self.client.malware_samples,
                    {"search": self.sample_search_var.get(), "limit": 200},
                ),
                "indicators": (self.client.indicators, {"search": self.ioc_search_var.get(), "limit": 200}),
                "incidents": (
                    self.client.incidents,
                    {"search": self.incident_search_var.get(), "limit": 200},
                ),
                "families": (
                    self.client.malware_families,
                    {"search": self.family_search_var.get(), "limit": 200},
                ),
                "threat_types": (
                    self.client.threat_types,
                    {"search": self.threat_type_search_var.get(), "limit": 200},
                ),
                "sources": (self.client.sources, {"search": self.source_search_var.get(), "limit": 200}),
                "assets": (self.client.assets, {"search": self.asset_search_var.get(), "limit": 200}),
                "reports": (self.client.reports, {"search": self.report_search_var.get(), "limit": 200}),
            }
            with ThreadPoolExecutor(max_workers=len(jobs)) as executor:
                futures = {key: executor.submit(func, **kwargs) for key, (func, kwargs) in jobs.items()}
                return {key: future.result() for key, future in futures.items()}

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
