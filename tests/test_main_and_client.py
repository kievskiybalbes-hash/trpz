"""Tests for the main.py CLI entry point and the server_client.py HTTP client
(mocked - these do not need a live server).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

import main
import server_client


class MainCliTests(unittest.TestCase):
    def test_analyze_file_returns_a_report(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as handle:
            handle.write(b"hello from the CLI test")
            path = handle.name
        try:
            report = main.analyze_file(path)
            self.assertEqual(report["risk_score"], 0)
            self.assertIn("sha256", report)
        finally:
            os.unlink(path)

    def test_analyze_file_rejects_oversized_file(self):
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as handle:
            handle.write(b"x")
            path = handle.name
        try:
            with mock.patch("main.MAX_FILE_SIZE_BYTES", 0), self.assertRaises(ValueError):
                main.analyze_file(path)
        finally:
            os.unlink(path)

    def test_cli_missing_argument_returns_usage_error(self):
        with mock.patch("sys.argv", ["main.py"]):
            self.assertEqual(main.main(), 1)

    def test_cli_missing_file_returns_error_code(self):
        with mock.patch("sys.argv", ["main.py", "/no/such/file.bin"]):
            self.assertEqual(main.main(), 1)

    def test_cli_prints_json_report_to_stdout(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as handle:
            handle.write(b"cli stdout test")
            path = handle.name
        try:
            with mock.patch("sys.argv", ["main.py", path]), mock.patch("builtins.print") as mock_print:
                exit_code = main.main()
            self.assertEqual(exit_code, 0)
            printed = mock_print.call_args[0][0]
            payload = json.loads(printed)
            self.assertIn("risk_score", payload)
        finally:
            os.unlink(path)


class ParserServerClientTests(unittest.TestCase):
    """Exercises server_client.py against a mocked requests layer."""

    def setUp(self):
        self.client = server_client.ParserServerClient("http://127.0.0.1:8080")

    def _mock_response(self, status_code=200, payload=None):
        response = mock.Mock()
        response.status_code = status_code
        response.json.return_value = payload if payload is not None else {}
        return response

    def test_health_success(self):
        with mock.patch("requests.request", return_value=self._mock_response(200, {"ok": True})):
            result = self.client.health()
        self.assertEqual(result, {"ok": True})

    def test_login_stores_token_and_user(self):
        payload = {"token": "abc123", "user": {"id": 1, "username": "u"}, "expires_at": "2026-01-01T00:00:00"}
        with mock.patch("requests.request", return_value=self._mock_response(200, payload)):
            self.client.login("u", "p")
        self.assertEqual(self.client.token, "abc123")
        self.assertEqual(self.client.user, {"id": 1, "username": "u"})

    def test_error_response_raises_api_error_with_server_message(self):
        mock_response = self._mock_response(400, {"error": "bad request"})
        with (
            mock.patch("requests.request", return_value=mock_response),
            self.assertRaises(server_client.ApiError) as ctx,
        ):
            self.client.health()
        self.assertEqual(str(ctx.exception), "bad request")

    def test_non_dict_error_payload_does_not_crash(self):
        mock_response = self._mock_response(500, ["unexpected", "list"])
        with (
            mock.patch("requests.request", return_value=mock_response),
            self.assertRaises(server_client.ApiError) as ctx,
        ):
            self.client.health()
        self.assertIn("500", str(ctx.exception))

    def test_network_error_raises_api_error(self):
        with (
            mock.patch("requests.request", side_effect=server_client.requests.RequestException("boom")),
            self.assertRaises(server_client.ApiError),
        ):
            self.client.health()

    def test_non_json_response_raises_api_error(self):
        response = mock.Mock()
        response.status_code = 200
        response.json.side_effect = ValueError("not json")
        with (
            mock.patch("requests.request", return_value=response),
            self.assertRaises(server_client.ApiError),
        ):
            self.client.health()

    def test_analyze_file_encodes_and_posts_content(self):
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as handle:
            handle.write(b"payload bytes")
            path = handle.name
        try:
            with mock.patch(
                "requests.request",
                return_value=self._mock_response(200, {"scan": {"risk_score": 0}}),
            ) as mock_request:
                result = self.client.analyze_file(path)
            self.assertEqual(result, {"risk_score": 0})
            _, kwargs = mock_request.call_args
            self.assertIn("content_base64", kwargs["json"])
        finally:
            os.unlink(path)

    def test_users_list_unwraps_users_key(self):
        with mock.patch("requests.request", return_value=self._mock_response(200, {"users": [{"id": 1}]})):
            self.assertEqual(self.client.users(), [{"id": 1}])

    def test_local_http_base_url_does_not_warn(self):
        with mock.patch("server_client.logger") as mock_logger:
            server_client.ParserServerClient("http://127.0.0.1:8080")
            mock_logger.warning.assert_not_called()

    def test_remote_http_base_url_warns_about_plaintext(self):
        with mock.patch("server_client.logger") as mock_logger:
            server_client.ParserServerClient("http://example.com:8080")
            mock_logger.warning.assert_called_once()


if __name__ == "__main__":
    unittest.main()
