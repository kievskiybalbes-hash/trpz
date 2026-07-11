"""Integration tests exercising the full REST surface end-to-end: knowledge
base CRUD (samples/indicators/incidents/families/threat-types/sources/
assets/reports), the support desk lifecycle, and user administration.

These complement tests/test_regression.py and tests/test_security_hardening.py
(which target specific bug fixes) by walking normal, successful usage of
every endpoint so the business logic in backend/*.py is actually exercised,
not just imported. Same isolated-environment bootstrap as the other test
modules: forced SQLite, isolated LOCALAPPDATA, never touches production.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

_TEST_DATA_DIR = tempfile.mkdtemp(prefix="ismw_api_coverage_")
os.environ["LOCALAPPDATA"] = _TEST_DATA_DIR
os.environ["DATABASE_URL"] = ""
atexit.register(shutil.rmtree, _TEST_DATA_DIR, True)

import requests  # noqa: E402

import server  # noqa: E402

_force_sqlite_patch = mock.patch.object(server, "use_postgres", return_value=False)
_force_sqlite_patch.start()
atexit.register(_force_sqlite_patch.stop)


class ApiCoverageTests(unittest.TestCase):
    """Walks the full CRUD surface of the API as an authenticated admin."""

    @classmethod
    def setUpClass(cls):
        cls.http_server = server.create_server(host="127.0.0.1", port=0)
        cls.base_url = server.server_url(cls.http_server)
        cls.thread = threading.Thread(target=cls.http_server.serve_forever, daemon=True)
        cls.thread.start()

        cls.admin_password = "Coverage-Test-Passw0rd!"
        server.create_user("coverage_admin", cls.admin_password, "admin")
        cls.manager_password = "Coverage-Manager-Passw0rd!"
        server.create_user("coverage_manager", cls.manager_password, "manager")

        login = requests.post(
            f"{cls.base_url}/api/login",
            json={"username": "coverage_admin", "password": cls.admin_password},
            timeout=10,
        )
        cls.admin_token = login.json()["token"]
        cls.admin_headers = {"Authorization": f"Bearer {cls.admin_token}"}

        manager_login = requests.post(
            f"{cls.base_url}/api/login",
            json={"username": "coverage_manager", "password": cls.manager_password},
            timeout=10,
        )
        cls.manager_token = manager_login.json()["token"]
        cls.manager_headers = {"Authorization": f"Bearer {cls.manager_token}"}

    @classmethod
    def tearDownClass(cls):
        cls.http_server.shutdown()
        cls.http_server.server_close()

    def _post(self, path, payload, headers=None):
        return requests.post(
            f"{self.base_url}{path}", json=payload, headers=headers or self.admin_headers, timeout=10
        )

    def _get(self, path, headers=None):
        return requests.get(f"{self.base_url}{path}", headers=headers or self.admin_headers, timeout=10)

    def test_me_and_health(self):
        self.assertEqual(self._get("/api/me").status_code, 200)
        self.assertEqual(requests.get(f"{self.base_url}/api/health", timeout=10).status_code, 200)

    def test_malware_family_threat_type_and_source_crud(self):
        family = self._post("/api/malware-families", {"name": "CoverageFamily", "description": "test"})
        self.assertEqual(family.status_code, 200)
        self.assertIn("id", family.json())

        threat_type = self._post("/api/threat-types", {"name": "coverage-threat", "description": "test"})
        self.assertEqual(threat_type.status_code, 200)

        source = self._post("/api/sources", {"name": "CoverageSource", "source_type": "manual"})
        self.assertEqual(source.status_code, 200)

        self.assertEqual(self._get("/api/malware-families?search=Coverage").status_code, 200)
        self.assertEqual(self._get("/api/threat-types?search=coverage").status_code, 200)
        self.assertEqual(self._get("/api/sources?search=Coverage").status_code, 200)
        self.assertEqual(self._get("/api/knowledge/options").status_code, 200)

    def test_malware_sample_and_indicator_crud(self):
        sample = self._post(
            "/api/malware-samples",
            {
                "name": "CoverageSample",
                "family": "CoverageSampleFamily",
                "threat_type": "coverage-sample-threat",
                "source": "CoverageSampleSource",
                "sha256": "c" * 64,
                "iocs": "domain:coverage.example",
            },
        )
        self.assertEqual(sample.status_code, 200)
        sample_id = sample.json()["id"]

        samples = self._get("/api/malware-samples?search=CoverageSample")
        self.assertEqual(samples.status_code, 200)
        self.assertTrue(any(s["id"] == sample_id for s in samples.json()["samples"]))

        indicator = self._post(
            "/api/indicators",
            {"value": "coverage-indicator.example", "indicator_type": "domain", "description": "test"},
        )
        self.assertEqual(indicator.status_code, 200)
        self.assertEqual(self._get("/api/indicators?search=coverage-indicator").status_code, 200)

    def test_incident_and_asset_crud(self):
        asset = self._post(
            "/api/assets", {"name": "Coverage-Asset", "asset_type": "workstation", "owner": "QA"}
        )
        self.assertEqual(asset.status_code, 200)

        incident = self._post(
            "/api/incidents",
            {"title": "Coverage incident", "severity": "medium", "status": "new", "description": "test"},
        )
        self.assertEqual(incident.status_code, 200)

        self.assertEqual(self._get("/api/incidents?search=Coverage").status_code, 200)
        self.assertEqual(self._get("/api/assets?search=Coverage").status_code, 200)

    def test_report_crud(self):
        report = self._post(
            "/api/reports",
            {"title": "Coverage report", "report_type": "internal", "summary": "test"},
        )
        self.assertEqual(report.status_code, 200)
        self.assertEqual(self._get("/api/reports?search=Coverage").status_code, 200)

    def test_scans_and_stats(self):
        analyze = self._post(
            "/api/analyze-file",
            {"filename": "coverage.txt", "content_base64": "Y292ZXJhZ2UgdGVzdA=="},
        )
        self.assertEqual(analyze.status_code, 200)
        self.assertIn("scan", analyze.json())

        self.assertEqual(self._get("/api/scans?limit=10").status_code, 200)
        # /api/stats requires manager or admin.
        self.assertEqual(self._get("/api/stats", headers=self.manager_headers).status_code, 200)
        self.assertEqual(self._get("/api/knowledge/stats", headers=self.manager_headers).status_code, 200)

    def test_support_ticket_full_lifecycle(self):
        ticket = self._post(
            "/api/support/tickets",
            {"subject": "Coverage ticket", "message": "initial", "description": "initial"},
        )
        self.assertEqual(ticket.status_code, 200)
        ticket_id = ticket.json()["id"]

        message = self._post("/api/support/messages", {"ticket_id": ticket_id, "message": "follow-up"})
        self.assertEqual(message.status_code, 200)

        detail = self._get(f"/api/support/tickets?ticket_id={ticket_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(len(detail.json()["messages"]), 2)

        status_update = self._post(
            "/api/support/status",
            {"ticket_id": ticket_id, "status": "в роботі"},
            headers=self.manager_headers,
        )
        self.assertEqual(status_update.status_code, 200)

        message_id = detail.json()["messages"][0]["id"]
        delete_message = self._post("/api/support/messages/delete", {"message_id": message_id})
        self.assertEqual(delete_message.status_code, 200)

        self.assertEqual(self._get("/api/support/tickets?limit=10").status_code, 200)
        self.assertEqual(self._get("/api/support/audit", headers=self.admin_headers).status_code, 200)

        delete_ticket = self._post("/api/support/tickets/delete", {"ticket_id": ticket_id})
        self.assertEqual(delete_ticket.status_code, 200)

    def test_user_administration(self):
        created = self._post(
            "/api/users", {"username": "coverage_new_user", "password": "Coverage-New-User1!", "role": "user"}
        )
        self.assertEqual(created.status_code, 200)

        users = self._get("/api/users")
        self.assertEqual(users.status_code, 200)
        target = next(u for u in users.json()["users"] if u["username"] == "coverage_new_user")

        toggle = self._post("/api/users/set-active", {"user_id": target["id"], "is_active": False})
        self.assertEqual(toggle.status_code, 200)

        role_change = self._post("/api/users/change-role", {"user_id": target["id"], "role": "manager"})
        self.assertEqual(role_change.status_code, 200)

    def test_change_password_roundtrip(self):
        username = "coverage_pw_user"
        password = "Coverage-Pw-User1!"
        server.create_user(username, password, "user")
        login = requests.post(
            f"{self.base_url}/api/login", json={"username": username, "password": password}, timeout=10
        )
        headers = {"Authorization": f"Bearer {login.json()['token']}"}

        change = requests.post(
            f"{self.base_url}/api/account/password",
            json={"current_password": password, "new_password": "Coverage-Pw-User2!"},
            headers=headers,
            timeout=10,
        )
        self.assertEqual(change.status_code, 200)

        relogin = requests.post(
            f"{self.base_url}/api/login",
            json={"username": username, "password": "Coverage-Pw-User2!"},
            timeout=10,
        )
        self.assertEqual(relogin.status_code, 200)


if __name__ == "__main__":
    unittest.main()
