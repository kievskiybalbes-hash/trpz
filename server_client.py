"""HTTP client for the IS-MalwareLab API server (see server.py).

Thin wrapper around :mod:`requests`: every method maps to one server
endpoint, raises :class:`ApiError` on failure, and returns already-decoded
JSON. No retry/caching logic lives here by design - that belongs in the
caller (the GUI), which knows how to react to a failure.
"""

from __future__ import annotations

import base64
import logging
import os
from typing import Any
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)

BYTES_PER_MEGABYTE = 1024 * 1024

# Most GET/CRUD calls share this timeout; auth and health checks use a
# shorter one since they should fail fast, and long-running operations
# (VirusTotal import, file analysis) get generous, explicitly named budgets.
HEALTH_CHECK_TIMEOUT_SECONDS = 10
AUTH_TIMEOUT_SECONDS = 20
DEFAULT_TIMEOUT_SECONDS = 30
IMPORT_VIRUSTOTAL_TIMEOUT_SECONDS = 90
REQUEST_FALLBACK_TIMEOUT_SECONDS = 60

# analyze_file() timeout scales with upload size: base cost plus a per-MB
# allowance, clamped to a sane [min, max] window so neither a tiny file
# times out too aggressively nor a huge one waits forever.
ANALYZE_MIN_TIMEOUT_SECONDS = 180
ANALYZE_MAX_TIMEOUT_SECONDS = 900
ANALYZE_BASE_TIMEOUT_SECONDS = 60
ANALYZE_PER_MB_TIMEOUT_SECONDS = 4

DEFAULT_BASE_URL = "http://127.0.0.1:8080"


class ApiError(RuntimeError):
    """Raised for any failed request to the API server (network or HTTP error)."""


def _is_local_host(hostname: str | None) -> bool:
    return hostname in {"127.0.0.1", "localhost", "::1", None, ""}


class ParserServerClient:
    """Authenticated HTTP client for one API server session."""

    def __init__(self, base_url: str = DEFAULT_BASE_URL) -> None:
        self.base_url = base_url.rstrip("/")
        self.token: str | None = None
        self.user: dict[str, Any] | None = None

        parsed = urlparse(self.base_url)
        if parsed.scheme == "http" and not _is_local_host(parsed.hostname):
            logger.warning(
                "ParserServerClient підключається до %s без TLS (http://) - "
                "облікові дані передаватимуться у відкритому вигляді.",
                self.base_url,
            )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = requests.request(
                method,
                f"{self.base_url}{path}",
                headers=self._headers(),
                timeout=kwargs.pop("timeout", REQUEST_FALLBACK_TIMEOUT_SECONDS),
                **kwargs,
            )
        except requests.RequestException as exc:
            logger.warning("Request %s %s failed: %s", method, path, exc)
            raise ApiError(f"Сервер недоступний: {exc}") from exc

        try:
            payload = response.json()
        except ValueError as exc:
            raise ApiError("Сервер повернув не JSON-відповідь") from exc

        if response.status_code >= 400:
            message = payload.get("error") if isinstance(payload, dict) else None
            raise ApiError(message or f"HTTP {response.status_code}")
        return payload

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/api/health", timeout=HEALTH_CHECK_TIMEOUT_SECONDS)

    def login(self, username: str, password: str) -> dict[str, Any]:
        payload = self._request(
            "POST",
            "/api/login",
            json={"username": username, "password": password},
            timeout=AUTH_TIMEOUT_SECONDS,
        )
        self.token = payload["token"]
        self.user = payload["user"]
        return payload

    def register(self, username: str, password: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/register",
            json={"username": username, "password": password},
            timeout=AUTH_TIMEOUT_SECONDS,
        )

    def me(self) -> dict[str, Any]:
        payload = self._request("GET", "/api/me", timeout=DEFAULT_TIMEOUT_SECONDS)
        self.user = payload["user"]
        return self.user

    def change_password(self, current_password: str, new_password: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/account/password",
            json={"current_password": current_password, "new_password": new_password},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def analyze_file(self, file_path: str) -> dict[str, Any]:
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as file_obj:
            encoded = base64.b64encode(file_obj.read()).decode("ascii")

        timeout = max(
            ANALYZE_MIN_TIMEOUT_SECONDS,
            min(
                ANALYZE_MAX_TIMEOUT_SECONDS,
                ANALYZE_BASE_TIMEOUT_SECONDS
                + int(file_size / BYTES_PER_MEGABYTE) * ANALYZE_PER_MB_TIMEOUT_SECONDS,
            ),
        )
        return self._request(
            "POST",
            "/api/analyze-file",
            json={
                "filename": os.path.basename(file_path),
                "content_base64": encoded,
            },
            timeout=timeout,
        )["scan"]

    def scans(self, limit: int = 100, include_json: bool = False) -> list[dict[str, Any]]:
        value = 1 if include_json else 0
        return self._request(
            "GET",
            f"/api/scans?limit={limit}&include_json={value}",
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["scans"]

    def stats(self) -> dict[str, Any]:
        return self._request("GET", "/api/stats", timeout=DEFAULT_TIMEOUT_SECONDS)

    def knowledge_options(self) -> dict[str, Any]:
        return self._request("GET", "/api/knowledge/options", timeout=DEFAULT_TIMEOUT_SECONDS)

    def knowledge_stats(self) -> dict[str, Any]:
        return self._request("GET", "/api/knowledge/stats", timeout=DEFAULT_TIMEOUT_SECONDS)

    def malware_samples(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/malware-samples",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["samples"]

    def create_malware_sample(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/malware-samples", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def indicators(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/indicators",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["indicators"]

    def create_indicator(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/indicators", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def incidents(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/incidents",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["incidents"]

    def create_incident(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/incidents", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def malware_families(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/malware-families",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["families"]

    def create_malware_family(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/malware-families", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def threat_types(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/threat-types",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["threat_types"]

    def create_threat_type(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/threat-types", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def sources(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/sources",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["sources"]

    def create_source(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/sources", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def assets(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/assets",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["assets"]

    def create_asset(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/assets", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def reports(self, search: str = "", limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/reports",
            params={"search": search, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["reports"]

    def create_report(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/reports", json=payload, timeout=DEFAULT_TIMEOUT_SECONDS)

    def support_tickets(self, search: str = "", status: str = "", limit: int = 200) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/support/tickets",
            params={"search": search, "status": status, "limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["tickets"]

    def support_ticket(self, ticket_id: int) -> dict[str, Any]:
        return self._request(
            "GET",
            "/api/support/tickets",
            params={"ticket_id": ticket_id},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def create_support_ticket(
        self,
        subject: str,
        description: str,
        category: str = "Інше",
        priority: str = "Середній",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/support/tickets",
            json={
                "subject": subject,
                "message": description,
                "description": description,
                "category": category,
                "priority": priority,
            },
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def add_support_message(self, ticket_id: int, message: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/support/messages",
            json={"ticket_id": ticket_id, "message": message},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def delete_support_message(self, message_id: int) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/support/messages/delete",
            json={"message_id": message_id},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def delete_support_ticket(self, ticket_id: int) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/support/tickets/delete",
            json={"ticket_id": ticket_id},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def update_support_status(self, ticket_id: int, status: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/support/status",
            json={"ticket_id": ticket_id, "status": status},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def support_audit(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "/api/support/audit",
            params={"limit": limit},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )["audit"]

    def import_virustotal(self, file_hash: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/import/virustotal",
            json={"sha256": file_hash},
            timeout=IMPORT_VIRUSTOTAL_TIMEOUT_SECONDS,
        )

    def users(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/users", timeout=DEFAULT_TIMEOUT_SECONDS)["users"]

    def create_user(self, username: str, password: str, role: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/users",
            json={"username": username, "password": password, "role": role},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def set_user_active(self, user_id: int, is_active: bool) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/users/set-active",
            json={"user_id": user_id, "is_active": is_active},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def change_user_role(self, user_id: int, role: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/users/change-role",
            json={"user_id": user_id, "role": role},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )
