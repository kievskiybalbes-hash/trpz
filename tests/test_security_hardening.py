"""Tests for the second remediation pass: rate limiting, login lockout,
PBKDF2 iteration migration, .env-based config, and SQLite WAL hardening.

Stdlib-only (unittest). Shares the same isolated-environment bootstrap as
tests/test_regression.py (LOCALAPPDATA override + forced SQLite) so it can
never touch a real/production database.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

_TEST_DATA_DIR = tempfile.mkdtemp(prefix="ismw_security_")
os.environ["LOCALAPPDATA"] = _TEST_DATA_DIR
os.environ["DATABASE_URL"] = ""
atexit.register(shutil.rmtree, _TEST_DATA_DIR, True)

import requests  # noqa: E402

import server  # noqa: E402

_force_sqlite_patch = mock.patch.object(server, "use_postgres", return_value=False)
_force_sqlite_patch.start()
atexit.register(_force_sqlite_patch.stop)


class PasswordHashIterationTests(unittest.TestCase):
    """PBKDF2 iteration count is stored per-row and safely upgradeable."""

    def test_new_users_get_the_current_iteration_count(self):
        salt, digest = server.password_hash("Sup3rSecret!")
        self.assertTrue(
            server.verify_password("Sup3rSecret!", salt, digest, server.PASSWORD_HASH_ITERATIONS_CURRENT)
        )

    def test_legacy_iteration_count_still_verifies(self):
        salt, digest = server.password_hash("OldPassword1", iterations=server.PASSWORD_HASH_ITERATIONS_LEGACY)
        self.assertTrue(
            server.verify_password("OldPassword1", salt, digest, server.PASSWORD_HASH_ITERATIONS_LEGACY)
        )
        # Verifying with the WRONG iteration count must fail (proves the
        # count is actually load-bearing, not just accepted and ignored).
        self.assertFalse(
            server.verify_password("OldPassword1", salt, digest, server.PASSWORD_HASH_ITERATIONS_CURRENT)
        )

    def test_current_exceeds_legacy(self):
        self.assertGreater(server.PASSWORD_HASH_ITERATIONS_CURRENT, server.PASSWORD_HASH_ITERATIONS_LEGACY)


class RateLimitTests(unittest.TestCase):
    def test_allows_up_to_the_limit_then_rejects(self):
        key = ("test-client-1", "/api/login")
        for _ in range(server.RATE_LIMIT_MAX_REQUESTS):
            self.assertTrue(server.check_rate_limit(key))
        self.assertFalse(server.check_rate_limit(key))

    def test_different_keys_are_independent(self):
        key_a = ("test-client-a", "/api/login")
        key_b = ("test-client-b", "/api/login")
        for _ in range(server.RATE_LIMIT_MAX_REQUESTS):
            server.check_rate_limit(key_a)
        self.assertFalse(server.check_rate_limit(key_a))
        self.assertTrue(server.check_rate_limit(key_b))


class SecurityHardeningHTTPIntegrationTests(unittest.TestCase):
    """End-to-end tests against a real server.py instance."""

    @classmethod
    def setUpClass(cls):
        cls.http_server = server.create_server(host="127.0.0.1", port=0)
        cls.base_url = server.server_url(cls.http_server)
        cls.thread = threading.Thread(target=cls.http_server.serve_forever, daemon=True)
        cls.thread.start()

        cls.password = "Lockout-Test-Passw0rd!"
        server.create_user("lockout_test_user", cls.password, "user")

    @classmethod
    def tearDownClass(cls):
        cls.http_server.shutdown()
        cls.http_server.server_close()

    def setUp(self):
        # This test class deliberately makes many /api/login calls from the
        # same source (127.0.0.1) across several test methods to exercise
        # the DB-backed account-lockout mechanism specifically; clear the
        # independent per-IP rate limiter's state first so those tests don't
        # trip on each other (the rate limiter itself has its own dedicated
        # coverage in RateLimitTests).
        server._rate_limit_hits.clear()

    def test_sqlite_wal_mode_is_enabled(self):
        conn = server.get_connection()
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(str(mode).lower(), "wal")

    def test_sqlite_busy_timeout_is_configured(self):
        conn = server.get_connection()
        try:
            timeout_ms = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(timeout_ms, server.SQLITE_BUSY_TIMEOUT_MS)

    def test_health_endpoint_reports_database_status(self):
        response = requests.get(f"{self.base_url}/api/health", timeout=10)
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertIn("database", payload)
        self.assertTrue(payload["database"]["ok"])
        self.assertEqual(payload["database"]["backend"], "sqlite")

    def test_account_locks_after_max_failed_attempts(self):
        username = "lockout_test_user"
        for _ in range(server.MAX_FAILED_LOGIN_ATTEMPTS):
            response = requests.post(
                f"{self.base_url}/api/login",
                json={"username": username, "password": "wrong-password"},
                timeout=10,
            )
            self.assertEqual(response.status_code, 401)

        # One more attempt, even with the CORRECT password, must now be locked out.
        response = requests.post(
            f"{self.base_url}/api/login",
            json={"username": username, "password": self.password},
            timeout=10,
        )
        self.assertEqual(response.status_code, 429)

    def test_successful_login_resets_failed_attempt_counter(self):
        username = "reset_counter_user"
        password = "Reset-Counter-Passw0rd!"
        server.create_user(username, password, "user")

        # A couple of failures, but fewer than the lockout threshold.
        for _ in range(server.MAX_FAILED_LOGIN_ATTEMPTS - 1):
            requests.post(
                f"{self.base_url}/api/login",
                json={"username": username, "password": "wrong"},
                timeout=10,
            )

        ok_response = requests.post(
            f"{self.base_url}/api/login",
            json={"username": username, "password": password},
            timeout=10,
        )
        self.assertEqual(ok_response.status_code, 200)

        conn = server.get_connection()
        try:
            row = conn.execute(
                "SELECT failed_login_attempts, locked_until FROM users WHERE username=?",
                (username,),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["failed_login_attempts"], 0)
        self.assertIsNone(row["locked_until"])

    def test_login_migrates_legacy_password_hash_to_current_iterations(self):
        username = "legacy_hash_user"
        password = "Legacy-Hash-Passw0rd!"
        salt, digest = server.password_hash(password, iterations=server.PASSWORD_HASH_ITERATIONS_LEGACY)
        conn = server.get_connection()
        try:
            server.execute_insert_returning_id(
                conn,
                """
                INSERT INTO users (
                    username, password_salt, password_hash, password_hash_iterations,
                    role, is_active, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (username, salt, digest, server.PASSWORD_HASH_ITERATIONS_LEGACY, "user", 1, server.now_iso()),
            )
            conn.commit()
        finally:
            conn.close()

        response = requests.post(
            f"{self.base_url}/api/login",
            json={"username": username, "password": password},
            timeout=10,
        )
        self.assertEqual(response.status_code, 200)

        conn = server.get_connection()
        try:
            row = conn.execute(
                "SELECT password_hash_iterations FROM users WHERE username=?",
                (username,),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["password_hash_iterations"], server.PASSWORD_HASH_ITERATIONS_CURRENT)

        # And the password must still work after the transparent upgrade.
        second_login = requests.post(
            f"{self.base_url}/api/login",
            json={"username": username, "password": password},
            timeout=10,
        )
        self.assertEqual(second_login.status_code, 200)


if __name__ == "__main__":
    unittest.main()
