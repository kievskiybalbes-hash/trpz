import base64
import os

import requests


class ApiError(RuntimeError):
    pass


class ParserServerClient:
    def __init__(self, base_url="http://127.0.0.1:8080"):
        self.base_url = base_url.rstrip("/")
        self.token = None
        self.user = None

    def _headers(self):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request(self, method, path, **kwargs):
        try:
            response = requests.request(
                method,
                f"{self.base_url}{path}",
                headers=self._headers(),
                timeout=kwargs.pop("timeout", 60),
                **kwargs,
            )
        except requests.RequestException as exc:
            raise ApiError(f"Сервер недоступний: {exc}") from exc

        try:
            payload = response.json()
        except ValueError as exc:
            raise ApiError("Сервер повернув не JSON-відповідь") from exc

        if response.status_code >= 400:
            raise ApiError(payload.get("error") or f"HTTP {response.status_code}")
        return payload

    def health(self):
        return self._request("GET", "/api/health", timeout=10)

    def login(self, username, password):
        payload = self._request(
            "POST",
            "/api/login",
            json={"username": username, "password": password},
            timeout=20,
        )
        self.token = payload["token"]
        self.user = payload["user"]
        return payload

    def register(self, username, password):
        return self._request(
            "POST",
            "/api/register",
            json={"username": username, "password": password},
            timeout=20,
        )

    def me(self):
        payload = self._request("GET", "/api/me", timeout=20)
        self.user = payload["user"]
        return self.user

    def change_password(self, current_password, new_password):
        return self._request(
            "POST",
            "/api/account/password",
            json={"current_password": current_password, "new_password": new_password},
            timeout=30,
        )

    def analyze_file(self, file_path):
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as file_obj:
            encoded = base64.b64encode(file_obj.read()).decode("ascii")

        timeout = max(180, min(900, 60 + int(file_size / (1024 * 1024)) * 4))
        return self._request(
            "POST",
            "/api/analyze-file",
            json={
                "filename": os.path.basename(file_path),
                "content_base64": encoded,
            },
            timeout=timeout,
        )["scan"]

    def scans(self, limit=100, include_json=False):
        value = 1 if include_json else 0
        return self._request(
            "GET",
            f"/api/scans?limit={limit}&include_json={value}",
            timeout=30,
        )["scans"]

    def stats(self):
        return self._request("GET", "/api/stats", timeout=30)

    def knowledge_options(self):
        return self._request("GET", "/api/knowledge/options", timeout=30)

    def knowledge_stats(self):
        return self._request("GET", "/api/knowledge/stats", timeout=30)

    def malware_samples(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/malware-samples",
            params={"search": search, "limit": limit},
            timeout=30,
        )["samples"]

    def create_malware_sample(self, payload):
        return self._request("POST", "/api/malware-samples", json=payload, timeout=30)

    def indicators(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/indicators",
            params={"search": search, "limit": limit},
            timeout=30,
        )["indicators"]

    def create_indicator(self, payload):
        return self._request("POST", "/api/indicators", json=payload, timeout=30)

    def incidents(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/incidents",
            params={"search": search, "limit": limit},
            timeout=30,
        )["incidents"]

    def create_incident(self, payload):
        return self._request("POST", "/api/incidents", json=payload, timeout=30)

    def malware_families(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/malware-families",
            params={"search": search, "limit": limit},
            timeout=30,
        )["families"]

    def create_malware_family(self, payload):
        return self._request("POST", "/api/malware-families", json=payload, timeout=30)

    def threat_types(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/threat-types",
            params={"search": search, "limit": limit},
            timeout=30,
        )["threat_types"]

    def create_threat_type(self, payload):
        return self._request("POST", "/api/threat-types", json=payload, timeout=30)

    def sources(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/sources",
            params={"search": search, "limit": limit},
            timeout=30,
        )["sources"]

    def create_source(self, payload):
        return self._request("POST", "/api/sources", json=payload, timeout=30)

    def assets(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/assets",
            params={"search": search, "limit": limit},
            timeout=30,
        )["assets"]

    def create_asset(self, payload):
        return self._request("POST", "/api/assets", json=payload, timeout=30)

    def reports(self, search="", limit=100):
        return self._request(
            "GET",
            "/api/reports",
            params={"search": search, "limit": limit},
            timeout=30,
        )["reports"]

    def create_report(self, payload):
        return self._request("POST", "/api/reports", json=payload, timeout=30)

    def support_tickets(self, search="", status="", limit=200):
        return self._request(
            "GET",
            "/api/support/tickets",
            params={"search": search, "status": status, "limit": limit},
            timeout=30,
        )["tickets"]

    def support_ticket(self, ticket_id):
        return self._request(
            "GET",
            "/api/support/tickets",
            params={"ticket_id": ticket_id},
            timeout=30,
        )

    def create_support_ticket(self, subject, description, category="Інше", priority="Середній"):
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
            timeout=30,
        )

    def add_support_message(self, ticket_id, message):
        return self._request(
            "POST",
            "/api/support/messages",
            json={"ticket_id": ticket_id, "message": message},
            timeout=30,
        )

    def delete_support_message(self, message_id):
        return self._request(
            "POST",
            "/api/support/messages/delete",
            json={"message_id": message_id},
            timeout=30,
        )

    def delete_support_ticket(self, ticket_id):
        return self._request(
            "POST",
            "/api/support/tickets/delete",
            json={"ticket_id": ticket_id},
            timeout=30,
        )

    def update_support_status(self, ticket_id, status):
        return self._request(
            "POST",
            "/api/support/status",
            json={"ticket_id": ticket_id, "status": status},
            timeout=30,
        )

    def support_audit(self, limit=200):
        return self._request(
            "GET",
            "/api/support/audit",
            params={"limit": limit},
            timeout=30,
        )["audit"]

    def import_virustotal(self, file_hash):
        return self._request(
            "POST",
            "/api/import/virustotal",
            json={"sha256": file_hash},
            timeout=90,
        )

    def users(self):
        return self._request("GET", "/api/users", timeout=30)["users"]

    def create_user(self, username, password, role):
        return self._request(
            "POST",
            "/api/users",
            json={"username": username, "password": password, "role": role},
            timeout=30,
        )

    def set_user_active(self, user_id, is_active):
        return self._request(
            "POST",
            "/api/users/set-active",
            json={"user_id": user_id, "is_active": is_active},
            timeout=30,
        )

    def change_user_role(self, user_id, role):
        return self._request(
            "POST",
            "/api/users/change-role",
            json={"user_id": user_id, "role": role},
            timeout=30,
        )
