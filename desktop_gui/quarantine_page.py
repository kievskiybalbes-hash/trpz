"""Quarantine page: isolate/restore/delete high-risk files, backed by a
JSON index file under the per-user app-data quarantine directory.
"""

from __future__ import annotations

import json
import os
import shutil
import tkinter as tk
import uuid
from datetime import datetime
from tkinter import messagebox, ttk

from app_paths import QUARANTINE_DIR as APP_QUARANTINE_DIR
from app_paths import QUARANTINE_INDEX_PATH, ensure_app_data_dirs
from constants import QUARANTINE_RISK_SCORE
from desktop_gui.formatting import format_bytes
from desktop_gui.theme import COLORS


class QuarantinePageMixin:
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
        ttk.Button(
            buttons, text="Відновити файл", command=self.restore_quarantine_file, style="Ghost.TButton"
        ).pack(side="left", padx=(0, 8))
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

    def quarantine_dir(self):
        ensure_app_data_dirs()
        return APP_QUARANTINE_DIR

    def quarantine_index_path(self):
        ensure_app_data_dirs()
        return QUARANTINE_INDEX_PATH

    def load_quarantine_records(self):
        index_path = self.quarantine_index_path()
        try:
            with open(index_path, encoding="utf-8") as file_obj:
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
