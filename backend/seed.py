"""First-run data seeding: default accounts and the demo threat-intel
knowledge base, plus small VirusTotal-attribute extraction helpers used when
importing a VT report into the knowledge base.
"""

from __future__ import annotations

import json
import logging
import secrets

from backend.db import execute_insert_returning_id, get_connection
from backend.security import create_user
from backend.utils import (
    get_or_create_indicator,
    get_or_create_named,
    insert_link,
    now_iso,
    parse_indicator_lines,
    text_value,
)

logger = logging.getLogger(__name__)

# (username, role) pairs bootstrapped on first run when the users table is
# empty. Passwords are generated fresh each time (see seed_default_users) -
# never hardcoded - so a well-known default credential can't ship in the app.
DEFAULT_ACCOUNT_SPECS = (
    ("admin", "admin"),
    ("manager", "manager"),
    ("user", "user"),
)


def seed_default_users():
    """Create the initial admin/manager/user accounts with random one-time passwords.

    The generated passwords are logged once (WARNING level, server log +
    console) so whoever runs the server for the first time can retrieve
    them; they are not persisted anywhere else in plain text.
    """
    for username, role in DEFAULT_ACCOUNT_SPECS:
        password = secrets.token_urlsafe(12)
        create_user(username, password, role)
        logger.warning(
            "Створено обліковий запис за замовчуванням '%s' (роль: %s) "
            "з одноразовим паролем: %s -- змініть цей пароль одразу після першого входу.",
            username,
            role,
            password,
        )


def vt_threat_label(attrs):
    classification = attrs.get("popular_threat_classification") or {}
    suggested = text_value(classification.get("suggested_threat_label"))
    if suggested:
        return suggested

    names = classification.get("popular_threat_name") or []
    if names and isinstance(names[0], dict):
        return text_value(names[0].get("value"))
    return ""


def vt_threat_category(attrs):
    classification = attrs.get("popular_threat_classification") or {}
    categories = classification.get("popular_threat_category") or []
    if categories and isinstance(categories[0], dict):
        return text_value(categories[0].get("value"))
    return ""


def vt_sample_name(attrs, sha256):
    names = attrs.get("names") or []
    return (
        text_value(attrs.get("meaningful_name"))
        or (text_value(names[0]) if names else "")
        or f"VT-{sha256[:12]}"
    )


def vt_danger_level(stats):
    if int(stats.get("malicious", 0) or 0) > 0:
        return "high"
    if int(stats.get("suspicious", 0) or 0) > 0:
        return "medium"
    return "low"


def default_seed_user_id(conn):
    row = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()
    if row:
        return row["id"]
    row = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
    return row["id"] if row else None


def insert_seed_sample(conn, user_id, payload):
    existing = conn.execute("SELECT id FROM malware_samples WHERE sha256=?", (payload["sha256"],)).fetchone()
    if existing:
        return existing["id"]

    source_id = get_or_create_named(
        conn,
        "sources",
        payload["source"],
        payload.get("source_extra") or {},
    )
    threat_type_id = get_or_create_named(
        conn,
        "threat_types",
        payload["threat_type"],
        {"description": payload.get("threat_description", "")},
    )
    family_id = get_or_create_named(
        conn,
        "malware_families",
        payload["family"],
        {
            "aliases": payload.get("aliases", ""),
            "description": payload.get("family_description", ""),
            "threat_type": payload["threat_type"],
            "behavior": payload.get("behavior", ""),
            "vectors": payload.get("vectors", ""),
            "known_iocs": payload.get("iocs", ""),
            "external_links": payload.get("external_links", ""),
        },
    )

    created_at = now_iso()
    sample_id = execute_insert_returning_id(
        conn,
        """
        INSERT INTO malware_samples (
            name, alt_name, family_id, threat_type_id, description, platform,
            file_format, size_bytes, md5, sha1, sha256, discovered_at,
            source_id, danger_level, status, analyst_comment, behavior_json,
            created_by, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            payload["name"],
            payload.get("alt_name", ""),
            family_id,
            threat_type_id,
            payload.get("description", ""),
            payload.get("platform", "Windows"),
            payload.get("file_format", ""),
            payload.get("size_bytes"),
            payload.get("md5"),
            payload.get("sha1"),
            payload["sha256"],
            payload.get("discovered_at", created_at[:10]),
            source_id,
            payload.get("danger_level", "medium"),
            payload.get("status", "verified"),
            payload.get("analyst_comment", ""),
            json.dumps(payload.get("behavior_json") or {}, ensure_ascii=False),
            user_id,
            created_at,
            created_at,
        ),
    )

    for indicator in parse_indicator_lines(payload.get("iocs", "")):
        indicator_id = get_or_create_indicator(
            conn,
            indicator["indicator_type"],
            indicator["value"],
            source_id=source_id,
            user_id=user_id,
            description=f"Навчальний IOC для {payload['family']}",
        )
        insert_link(conn, "sample_indicator_links", "sample_id", "indicator_id", sample_id, indicator_id)
    return sample_id


def seed_knowledge_base():
    conn = get_connection()
    try:
        existing = conn.execute("SELECT COUNT(*) AS count FROM malware_samples").fetchone()["count"]
        if existing:
            return

        user_id = default_seed_user_id(conn)
        source_extras = {
            "VirusTotal": {
                "source_type": "API",
                "url": "https://www.virustotal.com/",
                "trust_level": "high",
            },
            "MISP": {
                "source_type": "Threat intelligence platform",
                "url": "https://www.misp-project.org/",
                "trust_level": "high",
            },
            "CERT-UA": {
                "source_type": "CERT/CSIRT advisory",
                "url": "https://cert.gov.ua/",
                "trust_level": "high",
            },
            "Microsoft Threat Intelligence": {
                "source_type": "Vendor report",
                "url": "https://www.microsoft.com/security/blog/",
                "trust_level": "high",
            },
            "Manual analyst input": {
                "source_type": "manual",
                "trust_level": "medium",
            },
        }

        for threat_type, description in (
            ("ransomware", "Шифрує файли або блокує доступ до системи з вимогою викупу."),
            ("spyware", "Збирає дані користувача або організації без дозволу."),
            ("trojan", "Маскується під легітимне ПЗ і виконує приховані дії."),
            ("worm", "Самостійно поширюється мережею або через вразливості."),
            ("backdoor", "Створює прихований канал віддаленого доступу."),
            ("downloader", "Завантажує додаткові шкідливі компоненти."),
            ("bot", "Підключає систему до керованої бот-мережі."),
            ("adware", "Показує небажану рекламу та може збирати телеметрію."),
            ("rootkit", "Приховує присутність шкідливого коду в системі."),
        ):
            get_or_create_named(conn, "threat_types", threat_type, {"description": description})

        for source, extra in source_extras.items():
            get_or_create_named(conn, "sources", source, extra)

        samples = [
            {
                "name": "WannaCry reference case",
                "family": "WannaCry",
                "aliases": "WanaCrypt0r, WCry",
                "threat_type": "ransomware",
                "source": "Microsoft Threat Intelligence",
                "source_extra": source_extras["Microsoft Threat Intelligence"],
                "description": "Навчальна картка ransomware-кампанії з фокусом на шифрування файлів і мережеве поширення.",
                "family_description": "Відоме ransomware-сімейство, пов'язане з масовими інцидентами шифрування файлів.",
                "behavior": "Шифрування файлів, спроби поширення мережею, створення служб.",
                "vectors": "Експлуатація мережевих вразливостей, незахищені системи.",
                "file_format": "exe",
                "size_bytes": 3514368,
                "md5": "11aa11aa11aa11aa11aa11aa11aa11aa",
                "sha1": "11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa",
                "sha256": "1111111111111111111111111111111111111111111111111111111111111111",
                "danger_level": "high",
                "status": "verified",
                "iocs": "domain:payment.example\nip:192.0.2.10\nmutex:Global\\WanaCrypt0r",
            },
            {
                "name": "Emotet loader observation",
                "family": "Emotet",
                "aliases": "Geodo, Heodo",
                "threat_type": "downloader",
                "source": "CERT-UA",
                "source_extra": source_extras["CERT-UA"],
                "description": "Навчальний запис про завантажувач, який може доставляти додаткові модулі.",
                "family_description": "Сімейство, відоме як loader і платформа доставки інших загроз.",
                "behavior": "Завантаження модулів, C2-комунікація, розсилання фішингових листів.",
                "vectors": "Фішингові вкладення, макродокументи, посилання.",
                "file_format": "docm",
                "size_bytes": 524288,
                "md5": "22bb22bb22bb22bb22bb22bb22bb22bb",
                "sha1": "22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb",
                "sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "danger_level": "high",
                "status": "verified",
                "iocs": "domain:loader.example\nurl:https://loader.example/update\nip:198.51.100.23",
            },
            {
                "name": "AgentTesla credential theft sample",
                "family": "AgentTesla",
                "aliases": "Agent Tesla",
                "threat_type": "spyware",
                "source": "VirusTotal",
                "source_extra": source_extras["VirusTotal"],
                "description": "Навчальна картка spyware-зразка з ознаками викрадення облікових даних.",
                "family_description": "Spyware/stealer, який використовується для збору паролів, поштових даних і телеметрії.",
                "behavior": "Збір облікових даних, знімки екрана, відправлення даних на C2.",
                "vectors": "Фішингові листи, вкладення, архіви.",
                "file_format": "exe",
                "size_bytes": 849920,
                "md5": "33cc33cc33cc33cc33cc33cc33cc33cc",
                "sha1": "33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc",
                "sha256": "3333333333333333333333333333333333333333333333333333333333333333",
                "danger_level": "medium",
                "status": "new",
                "iocs": "domain:telemetry.example\nemail:operator@example.com\nprocess:updater.exe",
            },
            {
                "name": "TrickBot botnet artifact",
                "family": "TrickBot",
                "aliases": "TheTrick",
                "threat_type": "bot",
                "source": "MISP",
                "source_extra": source_extras["MISP"],
                "description": "Навчальний запис про ботнет-артефакт із мережевими IOC.",
                "family_description": "Модульне сімейство, пов'язане з ботнет-активністю та крадіжкою даних.",
                "behavior": "C2-комунікація, завантаження модулів, збір системної інформації.",
                "vectors": "Фішинг, вторинне завантаження іншими loader-ами.",
                "file_format": "dll",
                "size_bytes": 1048576,
                "md5": "44dd44dd44dd44dd44dd44dd44dd44dd",
                "sha1": "44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd",
                "sha256": "4444444444444444444444444444444444444444444444444444444444444444",
                "danger_level": "high",
                "status": "archived",
                "iocs": "domain:c2.example\nip:203.0.113.45\nmutex:trickbot-demo",
            },
            {
                "name": "Unknown phishing dropper",
                "family": "Unknown",
                "aliases": "",
                "threat_type": "trojan",
                "source": "Manual analyst input",
                "source_extra": source_extras["Manual analyst input"],
                "description": "Приклад ручного внесення зразка, коли сімейство ще не визначене.",
                "family_description": "Тимчасова категорія для зразків без підтвердженої класифікації.",
                "behavior": "Запуск вкладеного payload, створення тимчасових файлів.",
                "vectors": "Фішингові листи, архіви з паролем.",
                "file_format": "js",
                "size_bytes": 74231,
                "md5": "55ee55ee55ee55ee55ee55ee55ee55ee",
                "sha1": "55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee",
                "sha256": "5555555555555555555555555555555555555555555555555555555555555555",
                "danger_level": "medium",
                "status": "new",
                "iocs": "url:https://download.example/payload\nfile_path:%TEMP%\\payload.tmp",
            },
        ]

        sample_ids = [insert_seed_sample(conn, user_id, sample) for sample in samples]

        assets = [
            ("SOC-WKS-01", "workstation", "SOC", "Навчальний актив для перевірки підозрілих вкладень."),
            ("FIN-FILESRV-01", "server", "Finance", "Файловий сервер, потенційно уражений ransomware."),
            ("MAIL-GW-01", "gateway", "IT", "Поштовий шлюз, через який зафіксовано фішингову кампанію."),
        ]
        for name, asset_type, owner, notes in assets:
            conn.execute(
                """
                INSERT INTO assets (name, asset_type, owner, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, asset_type, owner, notes, now_iso()),
            )

        incidents = [
            {
                "title": "Фішинговий лист із loader-вкладенням",
                "incident_code": "INC-2026-001",
                "severity": "high",
                "status": "in_progress",
                "affected_assets": "MAIL-GW-01, SOC-WKS-01",
                "description": "Зафіксовано фішинговий лист, пов'язаний із loader-активністю.",
                "sample_id": sample_ids[1],
            },
            {
                "title": "Підозра на викрадення облікових даних",
                "incident_code": "INC-2026-002",
                "severity": "medium",
                "status": "new",
                "affected_assets": "SOC-WKS-01",
                "description": "Аналітик вніс інцидент після виявлення spyware IOC.",
                "sample_id": sample_ids[2],
            },
            {
                "title": "Навчальний сценарій ransomware",
                "incident_code": "INC-2026-003",
                "severity": "critical",
                "status": "closed",
                "affected_assets": "FIN-FILESRV-01",
                "description": "Сценарій для демонстрації зв'язку інциденту зі зразком ransomware.",
                "sample_id": sample_ids[0],
            },
        ]
        for incident in incidents:
            incident_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO incidents (
                    title, incident_code, incident_date, description, severity, status,
                    affected_assets, impact, responsible, conclusion, created_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident["title"],
                    incident["incident_code"],
                    now_iso()[:10],
                    incident["description"],
                    incident["severity"],
                    incident["status"],
                    incident["affected_assets"],
                    "Навчальний запис без реального впливу.",
                    "Аналітик SOC",
                    "Дані внесено для демонстрації роботи інформаційної системи.",
                    user_id,
                    now_iso(),
                ),
            )
            insert_link(
                conn, "incident_sample_links", "incident_id", "sample_id", incident_id, incident["sample_id"]
            )

        report_source_id = get_or_create_named(
            conn, "sources", "Manual analyst input", source_extras["Manual analyst input"]
        )
        for title, report_type, summary in (
            (
                "Огляд ransomware-індикаторів",
                "internal",
                "Навчальний звіт про зв'язок зразків ransomware, IOC та інцидентів.",
            ),
            (
                "Зведення IOC за фішинговою кампанією",
                "internal",
                "Перелік доменів, URL та IP, внесених у реєстр знань.",
            ),
            (
                "Довідка про сімейства ШПЗ",
                "training",
                "Короткий опис сімейств, типів загроз і джерел інформації.",
            ),
        ):
            execute_insert_returning_id(
                conn,
                """
                INSERT INTO reports (title, report_type, url, source_id, summary, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (title, report_type, "", report_source_id, summary, user_id, now_iso()),
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
