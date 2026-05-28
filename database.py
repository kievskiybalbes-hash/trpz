import json
import os
import sqlite3
from datetime import datetime


RESULTS_DIR = "результати"
os.makedirs(RESULTS_DIR, exist_ok=True)

DB_FILE = os.path.join(RESULTS_DIR, "antivirus.db")


def get_connection():
    return sqlite3.connect(DB_FILE)


def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 TEXT UNIQUE,
            name TEXT,
            size INTEGER,
            added_at TEXT
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER,
            malicious INTEGER,
            suspicious INTEGER,
            harmless INTEGER,
            undetected INTEGER,
            scan_date TEXT,
            FOREIGN KEY(file_id) REFERENCES files(id)
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_type TEXT,
            target TEXT,
            verdict TEXT,
            malicious INTEGER,
            suspicious INTEGER,
            harmless INTEGER,
            undetected INTEGER,
            timeout INTEGER,
            sha256 TEXT,
            raw_json TEXT,
            scan_date TEXT
        )
        """
    )

    conn.commit()
    conn.close()


init_db()


def save_file(sha256, name, size):
    conn = get_connection()
    cursor = conn.cursor()
    now = datetime.now().isoformat(timespec="seconds")
    cursor.execute(
        """
        INSERT OR IGNORE INTO files (sha256, name, size, added_at)
        VALUES (?, ?, ?, ?)
        """,
        (sha256, name, size, now),
    )
    conn.commit()
    cursor.execute("SELECT id FROM files WHERE sha256=?", (sha256,))
    file_id = cursor.fetchone()[0]
    conn.close()
    return file_id


def save_result(file_id, malicious=0, suspicious=0, harmless=0, undetected=0):
    conn = get_connection()
    cursor = conn.cursor()
    now = datetime.now().isoformat(timespec="seconds")
    cursor.execute(
        """
        INSERT INTO results (
            file_id, malicious, suspicious, harmless, undetected, scan_date
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (file_id, malicious, suspicious, harmless, undetected, now),
    )
    conn.commit()
    conn.close()


def get_last_result(file_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT malicious, suspicious, harmless, undetected, scan_date
        FROM results
        WHERE file_id=?
        ORDER BY scan_date DESC
        LIMIT 1
        """,
        (file_id,),
    )
    row = cursor.fetchone()
    conn.close()
    return row


def save_scan(
    target_type,
    target,
    verdict,
    stats=None,
    sha256=None,
    raw_json=None,
):
    stats = stats or {}
    raw_text = ""
    if raw_json is not None:
        raw_text = json.dumps(raw_json, ensure_ascii=False, indent=2)

    conn = get_connection()
    cursor = conn.cursor()
    now = datetime.now().isoformat(timespec="seconds")
    cursor.execute(
        """
        INSERT INTO scans (
            target_type, target, verdict, malicious, suspicious, harmless,
            undetected, timeout, sha256, raw_json, scan_date
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            target_type,
            target,
            verdict,
            int(stats.get("malicious", 0) or 0),
            int(stats.get("suspicious", 0) or 0),
            int(stats.get("harmless", 0) or 0),
            int(stats.get("undetected", 0) or 0),
            int(stats.get("timeout", 0) or 0),
            sha256,
            raw_text,
            now,
        ),
    )
    conn.commit()
    conn.close()


def get_recent_scans(limit=100):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT
            id, target_type, target, verdict, malicious, suspicious,
            harmless, undetected, timeout, sha256, scan_date
        FROM scans
        ORDER BY scan_date DESC
        LIMIT ?
        """,
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_scan_raw(scan_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT raw_json FROM scans WHERE id=?", (scan_id,))
    row = cursor.fetchone()
    conn.close()
    return row[0] if row else ""
