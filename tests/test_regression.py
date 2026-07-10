"""Minimal regression tests for the audit-remediation fixes (2026-07).

Stdlib-only (unittest) - no new dependency added to requirements.txt.

Run with:
    python -m unittest discover -s tests -v

IMPORTANT: this module sets LOCALAPPDATA to an isolated temp directory and
forces SQLite mode *before* importing server/app_paths, and additionally
patches server.use_postgres() to always return False for the whole run.
This guarantees the tests can never touch the real %LOCALAPPDATA%\\IS-MalwareLab
data or the project's own database_url.txt / a real DATABASE_URL - both of
which point at a live production database (see AUDIT.md).
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

_TEST_DATA_DIR = tempfile.mkdtemp(prefix="ismw_regression_")
os.environ["LOCALAPPDATA"] = _TEST_DATA_DIR
os.environ["DATABASE_URL"] = ""
atexit.register(shutil.rmtree, _TEST_DATA_DIR, True)

import requests  # noqa: E402

import constants  # noqa: E402
import file_parser  # noqa: E402
import server  # noqa: E402
import vt_api  # noqa: E402
from server_client import ApiError  # noqa: E402

# Belt-and-suspenders: even if some ambient DATABASE_URL/database_url.txt is
# present on the machine running these tests, force every server.py
# connection to go through SQLite for the lifetime of this test module.
_force_sqlite_patch = mock.patch.object(server, "use_postgres", return_value=False)
_force_sqlite_patch.start()
atexit.register(_force_sqlite_patch.stop)


class EntropySampleCapTests(unittest.TestCase):
    """Regression test for the file_parser.shannon_entropy hang-on-large-files fix."""

    def test_entropy_is_bounded_to_the_sample_prefix(self):
        # First ENTROPY_SAMPLE_LIMIT_BYTES bytes are all identical (zero entropy);
        # everything after the cap is high-entropy random noise. If entropy is
        # (incorrectly) computed over the whole buffer, the result would be
        # pulled well above 0. If the cap is respected, the random tail is
        # never read and the result stays exactly 0.0.
        low_entropy_prefix = b"A" * file_parser.ENTROPY_SAMPLE_LIMIT_BYTES
        high_entropy_tail = os.urandom(65536)
        data = low_entropy_prefix + high_entropy_tail

        self.assertEqual(file_parser.shannon_entropy(data), 0.0)

    def test_entropy_basic_correctness_unaffected(self):
        self.assertEqual(file_parser.shannon_entropy(b""), 0.0)
        self.assertEqual(file_parser.shannon_entropy(b"AAAA"), 0.0)
        self.assertEqual(file_parser.shannon_entropy(b"AB"), 1.0)


class QueryLimitTests(unittest.TestCase):
    """Regression test for GET /api/scans?limit=-1 returning the whole table."""

    def test_negative_limit_is_clamped_to_minimum(self):
        self.assertEqual(server.query_limit({"limit": ["-1"]}), 1)

    def test_huge_limit_is_clamped_to_maximum(self):
        self.assertEqual(server.query_limit({"limit": ["999999"]}), 500)

    def test_missing_limit_uses_default(self):
        self.assertEqual(server.query_limit({}), 100)

    def test_non_numeric_limit_falls_back_to_default(self):
        self.assertEqual(server.query_limit({"limit": ["not-a-number"]}), 100)


class IntValueTests(unittest.TestCase):
    """Regression test for non-numeric user_id crashing handlers with a 500."""

    def test_non_numeric_value_returns_none(self):
        self.assertIsNone(server.int_value("abc"))

    def test_none_and_empty_return_none(self):
        self.assertIsNone(server.int_value(None))
        self.assertIsNone(server.int_value(""))

    def test_numeric_string_is_parsed(self):
        self.assertEqual(server.int_value("42"), 42)


class RiskThresholdConsistencyTests(unittest.TestCase):
    """Regression test for the gui.py draw_risk() vs risk_tags()/legend mismatch."""

    def test_file_parser_uses_the_shared_constants(self):
        self.assertIs(file_parser.risk_level_for_score, constants.risk_level_for_score)

    def test_score_boundaries_classify_consistently(self):
        self.assertEqual(
            constants.risk_level_for_score(constants.RISK_SCORE_MEDIUM_THRESHOLD - 1),
            constants.RiskLevel.LOW,
        )
        self.assertEqual(
            constants.risk_level_for_score(constants.RISK_SCORE_MEDIUM_THRESHOLD),
            constants.RiskLevel.MEDIUM,
        )
        self.assertEqual(
            constants.risk_level_for_score(constants.RISK_SCORE_HIGH_THRESHOLD - 1),
            constants.RiskLevel.MEDIUM,
        )
        self.assertEqual(
            constants.risk_level_for_score(constants.RISK_SCORE_HIGH_THRESHOLD),
            constants.RiskLevel.HIGH,
        )

    def test_gui_module_imports_the_same_threshold_values(self):
        # Import here (not at module scope) so a headless CI box without a
        # working Tk display still collects the rest of this test module.
        import gui

        self.assertEqual(gui.RISK_SCORE_MEDIUM_THRESHOLD, constants.RISK_SCORE_MEDIUM_THRESHOLD)
        self.assertEqual(gui.RISK_SCORE_HIGH_THRESHOLD, constants.RISK_SCORE_HIGH_THRESHOLD)
        # The legend text shown under the risk gauge must describe exactly
        # the same boundaries draw_risk()/risk_tags() color by.
        self.assertIn(f"{constants.RISK_SCORE_HIGH_THRESHOLD}-100", gui.RISK_LEGEND_ITEMS[2][0])


class VirusTotalRateLimitTests(unittest.TestCase):
    """Regression test for VirusTotal 429 responses not being distinguished from other errors."""

    def test_429_raises_the_dedicated_rate_limit_error(self):
        fake_response = mock.Mock()
        fake_response.status_code = 429
        fake_response.text = '{"error": {"message": "Quota exceeded"}}'
        fake_response.json.return_value = {"error": {"message": "Quota exceeded"}}

        client = vt_api.VirusTotalClient(api_key="dummy-key-for-test")
        with mock.patch.object(client.session, "request", return_value=fake_response):
            with self.assertRaises(vt_api.VirusTotalRateLimitError):
                client._request("GET", "/files/deadbeef")

    def test_other_error_codes_raise_the_base_error_not_rate_limit(self):
        fake_response = mock.Mock()
        fake_response.status_code = 500
        fake_response.text = "internal error"
        fake_response.json.side_effect = ValueError("not json")

        client = vt_api.VirusTotalClient(api_key="dummy-key-for-test")
        with mock.patch.object(client.session, "request", return_value=fake_response):
            with self.assertRaises(vt_api.VirusTotalError) as ctx:
                client._request("GET", "/files/deadbeef")
        self.assertNotIsInstance(ctx.exception, vt_api.VirusTotalRateLimitError)


class ServerHTTPIntegrationTests(unittest.TestCase):
    """End-to-end HTTP tests against a real server.py instance (isolated SQLite, ephemeral port)."""

    @classmethod
    def setUpClass(cls):
        cls.http_server = server.create_server(host="127.0.0.1", port=0)
        cls.base_url = server.server_url(cls.http_server)
        cls.thread = threading.Thread(target=cls.http_server.serve_forever, daemon=True)
        cls.thread.start()

        # Known-password admin for the HTTP tests below, independent of the
        # randomly generated default-account passwords (which are only ever
        # available via the log, by design - see seed_default_users()).
        cls.admin_password = "Regression-Test-Passw0rd!"
        server.create_user("regression_admin", cls.admin_password, "admin")

    @classmethod
    def tearDownClass(cls):
        cls.http_server.shutdown()
        cls.http_server.server_close()

    def _login(self, username, password):
        return requests.post(
            f"{self.base_url}/api/login",
            json={"username": username, "password": password},
            timeout=10,
        )

    def test_sqlite_foreign_keys_pragma_is_enabled(self):
        conn = server.get_connection()
        try:
            value = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(value, 1)

    def test_no_well_known_default_passwords(self):
        for username, password in (
            ("admin", "admin123"),
            ("manager", "manager123"),
            ("user", "user123"),
        ):
            response = self._login(username, password)
            self.assertEqual(
                response.status_code,
                401,
                f"{username}/{password} must NOT be a valid credential pair",
            )

    def test_oversized_json_body_is_rejected_not_buffered(self):
        # DEFAULT_JSON_BODY_LIMIT_BYTES applies to every endpoint except
        # /api/analyze-file; /api/login is a representative "plain" endpoint.
        oversized_password = "x" * (server.DEFAULT_JSON_BODY_LIMIT_BYTES + 1024)
        response = requests.post(
            f"{self.base_url}/api/login",
            json={"username": "admin", "password": oversized_password},
            timeout=10,
        )
        self.assertEqual(response.status_code, 413)

    def test_non_numeric_user_id_returns_400_not_500(self):
        login_response = self._login("regression_admin", self.admin_password)
        self.assertEqual(login_response.status_code, 200)
        token = login_response.json()["token"]

        response = requests.post(
            f"{self.base_url}/api/users/set-active",
            json={"user_id": "not-a-number", "is_active": True},
            headers={"Authorization": f"Bearer {token}"},
            timeout=10,
        )
        self.assertEqual(response.status_code, 400)

    def test_negative_scans_limit_does_not_return_unbounded_rows(self):
        login_response = self._login("regression_admin", self.admin_password)
        token = login_response.json()["token"]

        response = requests.get(
            f"{self.base_url}/api/scans?limit=-1",
            headers={"Authorization": f"Bearer {token}"},
            timeout=10,
        )
        self.assertEqual(response.status_code, 200)
        # Must not error out and must not be interpreted as "no limit" (SQLite
        # LIMIT -1 semantics) - the important thing already proven above is
        # that query_limit() clamps to 1, this just confirms the endpoint
        # accepts the request end-to-end instead of a raw 500.


if __name__ == "__main__":
    unittest.main()
