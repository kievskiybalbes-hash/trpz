"""Threat-intel knowledge base endpoints: dictionaries (families/threat
types/sources), malware samples, indicators, incidents, assets, and
VirusTotal-report import.
"""

from __future__ import annotations

import json
from http import HTTPStatus

from backend.audit import audit
from backend.db import execute_insert_returning_id, get_connection, is_unique_error
from backend.seed import vt_danger_level, vt_sample_name, vt_threat_category, vt_threat_label
from backend.utils import (
    get_or_create_indicator,
    get_or_create_named,
    infer_indicator_type,
    insert_link,
    int_value,
    now_iso,
    optional_text,
    parse_indicator_lines,
    query_limit,
    row_to_asset,
    row_to_dictionary_item,
    row_to_incident,
    row_to_indicator,
    row_to_malware_sample,
    row_to_plain_dict,
    text_value,
)
from vt_api import VirusTotalClient, VirusTotalError, extract_attributes, extract_stats


class KnowledgeHandlersMixin:
    def handle_knowledge_options(self):
        user = self._require_user()
        if not user:
            return

        conn = get_connection()
        try:
            families = conn.execute("SELECT id, name FROM malware_families ORDER BY name").fetchall()
            threat_types = conn.execute("SELECT id, name FROM threat_types ORDER BY name").fetchall()
            sources = conn.execute("SELECT id, name FROM sources ORDER BY name").fetchall()
        finally:
            conn.close()

        self._send_json(
            {
                "families": [row_to_plain_dict(row) for row in families],
                "threat_types": [row_to_plain_dict(row) for row in threat_types],
                "sources": [row_to_plain_dict(row) for row in sources],
            }
        )

    def handle_knowledge_stats(self):
        user = self._require_roles({"manager"})
        if not user:
            return

        conn = get_connection()
        try:
            totals = {
                "samples": conn.execute("SELECT COUNT(*) AS count FROM malware_samples").fetchone()["count"],
                "indicators": conn.execute("SELECT COUNT(*) AS count FROM indicators").fetchone()["count"],
                "incidents": conn.execute("SELECT COUNT(*) AS count FROM incidents").fetchone()["count"],
                "families": conn.execute("SELECT COUNT(*) AS count FROM malware_families").fetchone()[
                    "count"
                ],
                "sources": conn.execute("SELECT COUNT(*) AS count FROM sources").fetchone()["count"],
                "assets": conn.execute("SELECT COUNT(*) AS count FROM assets").fetchone()["count"],
                "reports": conn.execute("SELECT COUNT(*) AS count FROM reports").fetchone()["count"],
            }
            by_threat = conn.execute(
                """
                SELECT COALESCE(threat_types.name, 'Unknown') AS label, COUNT(malware_samples.id) AS count
                FROM malware_samples
                LEFT JOIN threat_types ON threat_types.id = malware_samples.threat_type_id
                GROUP BY COALESCE(threat_types.name, 'Unknown')
                ORDER BY count DESC, label
                LIMIT 10
                """
            ).fetchall()
            by_source = conn.execute(
                """
                SELECT COALESCE(sources.name, 'Unknown') AS label, COUNT(malware_samples.id) AS count
                FROM malware_samples
                LEFT JOIN sources ON sources.id = malware_samples.source_id
                GROUP BY COALESCE(sources.name, 'Unknown')
                ORDER BY count DESC, label
                LIMIT 10
                """
            ).fetchall()
            by_indicator_type = conn.execute(
                """
                SELECT indicator_type AS label, COUNT(*) AS count
                FROM indicators
                GROUP BY indicator_type
                ORDER BY count DESC, label
                LIMIT 10
                """
            ).fetchall()
            recent_samples = conn.execute(
                """
                SELECT malware_samples.*, malware_families.name AS family_name,
                       threat_types.name AS threat_type_name, sources.name AS source_name,
                       users.username AS created_by_username,
                       (SELECT COUNT(*) FROM sample_indicator_links
                        WHERE sample_indicator_links.sample_id = malware_samples.id) AS ioc_count
                FROM malware_samples
                LEFT JOIN malware_families ON malware_families.id = malware_samples.family_id
                LEFT JOIN threat_types ON threat_types.id = malware_samples.threat_type_id
                LEFT JOIN sources ON sources.id = malware_samples.source_id
                LEFT JOIN users ON users.id = malware_samples.created_by
                ORDER BY malware_samples.created_at DESC
                LIMIT 10
                """
            ).fetchall()
            recent_incidents = conn.execute(
                """
                SELECT incidents.*, users.username AS created_by_username,
                       (SELECT COUNT(*) FROM incident_sample_links
                        WHERE incident_sample_links.incident_id = incidents.id) AS sample_count,
                       (SELECT COUNT(*) FROM incident_indicator_links
                        WHERE incident_indicator_links.incident_id = incidents.id) AS ioc_count
                FROM incidents
                LEFT JOIN users ON users.id = incidents.created_by
                ORDER BY incidents.created_at DESC
                LIMIT 10
                """
            ).fetchall()
        finally:
            conn.close()

        self._send_json(
            {
                "totals": totals,
                "by_threat": [row_to_plain_dict(row) for row in by_threat],
                "by_source": [row_to_plain_dict(row) for row in by_source],
                "by_indicator_type": [row_to_plain_dict(row) for row in by_indicator_type],
                "recent_samples": [row_to_malware_sample(row) for row in recent_samples],
                "recent_incidents": [row_to_incident(row) for row in recent_incidents],
            }
        )

    def handle_malware_samples(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = """
                WHERE LOWER(malware_samples.name) LIKE ?
                   OR LOWER(COALESCE(malware_samples.sha256, '')) LIKE ?
                   OR LOWER(COALESCE(malware_samples.md5, '')) LIKE ?
                   OR LOWER(COALESCE(malware_samples.sha1, '')) LIKE ?
                   OR LOWER(COALESCE(malware_families.name, '')) LIKE ?
                   OR LOWER(COALESCE(threat_types.name, '')) LIKE ?
                   OR LOWER(COALESCE(sources.name, '')) LIKE ?
            """
            params = [pattern] * 7

        params.append(limit)
        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT malware_samples.*, malware_families.name AS family_name,
                       threat_types.name AS threat_type_name, sources.name AS source_name,
                       users.username AS created_by_username,
                       (SELECT COUNT(*) FROM sample_indicator_links
                        WHERE sample_indicator_links.sample_id = malware_samples.id) AS ioc_count
                FROM malware_samples
                LEFT JOIN malware_families ON malware_families.id = malware_samples.family_id
                LEFT JOIN threat_types ON threat_types.id = malware_samples.threat_type_id
                LEFT JOIN sources ON sources.id = malware_samples.source_id
                LEFT JOIN users ON users.id = malware_samples.created_by
                {where}
                ORDER BY malware_samples.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"samples": [row_to_malware_sample(row) for row in rows]})

    def handle_indicators(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = """
                WHERE LOWER(indicators.value) LIKE ?
                   OR LOWER(indicators.indicator_type) LIKE ?
                   OR LOWER(COALESCE(sources.name, '')) LIKE ?
            """
            params = [pattern] * 3

        params.append(limit)
        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT indicators.*, sources.name AS source_name, users.username AS created_by_username
                FROM indicators
                LEFT JOIN sources ON sources.id = indicators.source_id
                LEFT JOIN users ON users.id = indicators.created_by
                {where}
                ORDER BY indicators.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"indicators": [row_to_indicator(row) for row in rows]})

    def handle_incidents(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = """
                WHERE LOWER(incidents.title) LIKE ?
                   OR LOWER(COALESCE(incidents.incident_code, '')) LIKE ?
                   OR LOWER(COALESCE(incidents.severity, '')) LIKE ?
                   OR LOWER(COALESCE(incidents.status, '')) LIKE ?
                   OR LOWER(COALESCE(incidents.affected_assets, '')) LIKE ?
            """
            params = [pattern] * 5

        params.append(limit)
        conn = get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT incidents.*, users.username AS created_by_username,
                       (SELECT COUNT(*) FROM incident_sample_links
                        WHERE incident_sample_links.incident_id = incidents.id) AS sample_count,
                       (SELECT COUNT(*) FROM incident_indicator_links
                        WHERE incident_indicator_links.incident_id = incidents.id) AS ioc_count
                FROM incidents
                LEFT JOIN users ON users.id = incidents.created_by
                {where}
                ORDER BY incidents.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"incidents": [row_to_incident(row) for row in rows]})

    def handle_malware_families(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = "WHERE LOWER(name) LIKE ? OR LOWER(COALESCE(aliases, '')) LIKE ?"
            params = [pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM malware_families {where} ORDER BY name LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"families": [row_to_dictionary_item(row) for row in rows]})

    def handle_threat_types(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = "WHERE LOWER(name) LIKE ? OR LOWER(COALESCE(description, '')) LIKE ?"
            params = [pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM threat_types {where} ORDER BY name LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"threat_types": [row_to_dictionary_item(row) for row in rows]})

    def handle_sources(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = "WHERE LOWER(name) LIKE ? OR LOWER(COALESCE(source_type, '')) LIKE ?"
            params = [pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM sources {where} ORDER BY name LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"sources": [row_to_dictionary_item(row) for row in rows]})

    def handle_assets(self, query):
        user = self._require_user()
        if not user:
            return

        limit = query_limit(query)
        search = text_value((query.get("search") or [""])[0]).lower()
        params = []
        where = ""
        if search:
            pattern = f"%{search}%"
            where = """
                WHERE LOWER(name) LIKE ?
                   OR LOWER(COALESCE(asset_type, '')) LIKE ?
                   OR LOWER(COALESCE(owner, '')) LIKE ?
            """
            params = [pattern, pattern, pattern]
        params.append(limit)

        conn = get_connection()
        try:
            rows = conn.execute(
                f"SELECT * FROM assets {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        finally:
            conn.close()
        self._send_json({"assets": [row_to_asset(row) for row in rows]})

    def handle_create_malware_sample(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва зразка обов'язкова")
            return

        family_name = text_value(payload.get("family") or payload.get("family_name"))
        threat_type_name = text_value(payload.get("threat_type") or payload.get("threat_type_name"))
        source_name = text_value(payload.get("source") or payload.get("source_name"))

        conn = get_connection()
        try:
            family_id = get_or_create_named(conn, "malware_families", family_name) if family_name else None
            threat_type_id = (
                get_or_create_named(conn, "threat_types", threat_type_name) if threat_type_name else None
            )
            source_id = int_value(payload.get("source_id"))
            if not source_id and source_name:
                source_id = get_or_create_named(conn, "sources", source_name)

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
                    name,
                    text_value(payload.get("alt_name")),
                    family_id,
                    threat_type_id,
                    text_value(payload.get("description")),
                    text_value(payload.get("platform")),
                    text_value(payload.get("file_format")),
                    int_value(payload.get("size_bytes")),
                    optional_text(payload.get("md5")),
                    optional_text(payload.get("sha1")),
                    optional_text(payload.get("sha256")),
                    text_value(payload.get("discovered_at")) or created_at[:10],
                    source_id,
                    text_value(payload.get("danger_level")) or "medium",
                    text_value(payload.get("status")) or "new",
                    text_value(payload.get("analyst_comment")),
                    json.dumps(payload.get("behavior") or {}, ensure_ascii=False),
                    user["id"],
                    created_at,
                    created_at,
                ),
            )

            for indicator in parse_indicator_lines(payload.get("iocs") or payload.get("indicators")):
                indicator_id = get_or_create_indicator(
                    conn,
                    indicator["indicator_type"],
                    indicator["value"],
                    source_id=source_id,
                    user_id=user["id"],
                )
                insert_link(
                    conn,
                    "sample_indicator_links",
                    "sample_id",
                    "indicator_id",
                    sample_id,
                    indicator_id,
                )

            conn.commit()
        except Exception as exc:
            conn.rollback()
            if is_unique_error(exc):
                self._error("Зразок з таким SHA-256 або IOC вже існує")
                return
            raise
        finally:
            conn.close()

        audit(user["id"], "create_malware_sample", {"sample_id": sample_id, "name": name})
        self._send_json({"ok": True, "id": sample_id})

    def handle_create_indicator(self, payload):
        user = self._require_user()
        if not user:
            return

        value = text_value(payload.get("value"))
        indicator_type = text_value(
            payload.get("indicator_type") or payload.get("type")
        ) or infer_indicator_type(value)
        if not value:
            self._error("Значення IOC обов'язкове")
            return

        source_name = text_value(payload.get("source") or payload.get("source_name"))
        conn = get_connection()
        try:
            source_id = int_value(payload.get("source_id"))
            if not source_id and source_name:
                source_id = get_or_create_named(conn, "sources", source_name)
            indicator_id = get_or_create_indicator(
                conn,
                indicator_type,
                value,
                source_id=source_id,
                user_id=user["id"],
                description=text_value(payload.get("description")),
            )
            conn.execute(
                """
                UPDATE indicators
                SET description=COALESCE(NULLIF(?, ''), description),
                    confidence=COALESCE(NULLIF(?, ''), confidence),
                    last_seen=COALESCE(NULLIF(?, ''), last_seen)
                WHERE id=?
                """,
                (
                    text_value(payload.get("description")),
                    text_value(payload.get("confidence")),
                    text_value(payload.get("last_seen")) or now_iso(),
                    indicator_id,
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        audit(user["id"], "create_indicator", {"indicator_id": indicator_id, "type": indicator_type})
        self._send_json({"ok": True, "id": indicator_id})

    def handle_create_incident(self, payload):
        user = self._require_user()
        if not user:
            return

        title = text_value(payload.get("title"))
        if not title:
            self._error("Назва інциденту обов'язкова")
            return

        conn = get_connection()
        try:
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
                    title,
                    text_value(payload.get("incident_code")),
                    text_value(payload.get("incident_date")) or now_iso()[:10],
                    text_value(payload.get("description")),
                    text_value(payload.get("severity")) or "medium",
                    text_value(payload.get("status")) or "new",
                    text_value(payload.get("affected_assets")),
                    text_value(payload.get("impact")),
                    text_value(payload.get("responsible")),
                    text_value(payload.get("conclusion")),
                    user["id"],
                    now_iso(),
                ),
            )

            for sample_id in payload.get("sample_ids") or []:
                insert_link(
                    conn,
                    "incident_sample_links",
                    "incident_id",
                    "sample_id",
                    incident_id,
                    int_value(sample_id),
                )
            for indicator_id in payload.get("indicator_ids") or []:
                insert_link(
                    conn,
                    "incident_indicator_links",
                    "incident_id",
                    "indicator_id",
                    incident_id,
                    int_value(indicator_id),
                )

            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_incident", {"incident_id": incident_id, "title": title})
        self._send_json({"ok": True, "id": incident_id})

    def handle_create_malware_family(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва сімейства обов'язкова")
            return

        conn = get_connection()
        try:
            family_id = get_or_create_named(
                conn,
                "malware_families",
                name,
                {
                    "aliases": text_value(payload.get("aliases")),
                    "description": text_value(payload.get("description")),
                    "threat_type": text_value(payload.get("threat_type")),
                    "behavior": text_value(payload.get("behavior")),
                    "vectors": text_value(payload.get("vectors")),
                    "known_iocs": text_value(payload.get("known_iocs")),
                    "external_links": text_value(payload.get("external_links")),
                },
            )
            for alias in parse_indicator_lines(text_value(payload.get("aliases")).replace(",", "\n")):
                alias_value = alias["value"]
                exists = conn.execute(
                    "SELECT 1 FROM family_aliases WHERE family_id=? AND LOWER(alias)=LOWER(?)",
                    (family_id, alias_value),
                ).fetchone()
                if not exists:
                    conn.execute(
                        "INSERT INTO family_aliases (family_id, alias) VALUES (?, ?)",
                        (family_id, alias_value),
                    )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_malware_family", {"family_id": family_id, "name": name})
        self._send_json({"ok": True, "id": family_id})

    def handle_create_threat_type(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва типу загрози обов'язкова")
            return

        conn = get_connection()
        try:
            threat_type_id = get_or_create_named(
                conn,
                "threat_types",
                name,
                {"description": text_value(payload.get("description"))},
            )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_threat_type", {"threat_type_id": threat_type_id, "name": name})
        self._send_json({"ok": True, "id": threat_type_id})

    def handle_create_source(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва джерела обов'язкова")
            return

        conn = get_connection()
        try:
            source_id = get_or_create_named(
                conn,
                "sources",
                name,
                {
                    "source_type": text_value(payload.get("source_type")),
                    "url": text_value(payload.get("url")),
                    "trust_level": text_value(payload.get("trust_level")),
                    "contact": text_value(payload.get("contact")),
                    "notes": text_value(payload.get("notes")),
                },
            )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_source", {"source_id": source_id, "name": name})
        self._send_json({"ok": True, "id": source_id})

    def handle_create_asset(self, payload):
        user = self._require_user()
        if not user:
            return

        name = text_value(payload.get("name"))
        if not name:
            self._error("Назва активу обов'язкова")
            return

        conn = get_connection()
        try:
            asset_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO assets (name, asset_type, owner, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    name,
                    text_value(payload.get("asset_type")),
                    text_value(payload.get("owner")),
                    text_value(payload.get("notes")),
                    now_iso(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        audit(user["id"], "create_asset", {"asset_id": asset_id, "name": name})
        self._send_json({"ok": True, "id": asset_id})

    def handle_import_virustotal(self, payload):
        user = self._require_user()
        if not user:
            return

        file_hash = text_value(payload.get("sha256") or payload.get("hash"))
        if not file_hash:
            self._error("Вкажіть SHA-256 або інший хеш для імпорту")
            return

        try:
            report = VirusTotalClient().get_file_report(file_hash)
        except VirusTotalError as exc:
            self._error(str(exc))
            return

        if not report:
            self._error("VirusTotal не знайшов файл за цим хешем", HTTPStatus.NOT_FOUND)
            return

        attrs = extract_attributes(report)
        sha256 = text_value(attrs.get("sha256")) or file_hash
        md5 = text_value(attrs.get("md5"))
        sha1 = text_value(attrs.get("sha1"))
        stats = extract_stats(report)
        threat_type = vt_threat_category(attrs)
        family = vt_threat_label(attrs)
        source_name = "VirusTotal"
        name = vt_sample_name(attrs, sha256)
        summary = (
            f"VirusTotal detections: malicious={stats['malicious']}, "
            f"suspicious={stats['suspicious']}, harmless={stats['harmless']}, "
            f"undetected={stats['undetected']}."
        )

        conn = get_connection()
        try:
            existing = conn.execute("SELECT id FROM malware_samples WHERE sha256=?", (sha256,)).fetchone()
            source_id = get_or_create_named(
                conn,
                "sources",
                source_name,
                {"source_type": "API", "url": "https://www.virustotal.com/", "trust_level": "high"},
            )
            threat_type_id = get_or_create_named(conn, "threat_types", threat_type) if threat_type else None
            family_id = get_or_create_named(conn, "malware_families", family) if family else None

            if existing:
                sample_id = existing["id"]
                conn.execute(
                    """
                    UPDATE malware_samples
                    SET source_id=COALESCE(source_id, ?),
                        family_id=COALESCE(family_id, ?),
                        threat_type_id=COALESCE(threat_type_id, ?),
                        danger_level=?,
                        analyst_comment=COALESCE(NULLIF(analyst_comment, ''), ?),
                        updated_at=?
                    WHERE id=?
                    """,
                    (
                        source_id,
                        family_id,
                        threat_type_id,
                        vt_danger_level(stats),
                        summary,
                        now_iso(),
                        sample_id,
                    ),
                )
            else:
                created_at = now_iso()
                sample_id = execute_insert_returning_id(
                    conn,
                    """
                    INSERT INTO malware_samples (
                        name, family_id, threat_type_id, description, file_format,
                        size_bytes, md5, sha1, sha256, discovered_at, source_id,
                        danger_level, status, analyst_comment, behavior_json,
                        created_by, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        family_id,
                        threat_type_id,
                        summary,
                        text_value(attrs.get("type_extension")),
                        int_value(attrs.get("size")),
                        optional_text(md5),
                        optional_text(sha1),
                        optional_text(sha256),
                        created_at[:10],
                        source_id,
                        vt_danger_level(stats),
                        "imported",
                        summary,
                        json.dumps({"virustotal_stats": stats}, ensure_ascii=False),
                        user["id"],
                        created_at,
                        created_at,
                    ),
                )

            execute_insert_returning_id(
                conn,
                """
                INSERT INTO reports (
                    title, report_type, url, source_id, summary, created_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"VirusTotal: {name}",
                    "external",
                    f"https://www.virustotal.com/gui/file/{sha256}",
                    source_id,
                    summary,
                    user["id"],
                    now_iso(),
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        audit(user["id"], "import_virustotal", {"sample_id": sample_id, "sha256": sha256})
        self._send_json({"ok": True, "sample_id": sample_id, "sha256": sha256, "summary": summary})
