"""Thin client for the public VirusTotal API v3.

Used for optional enrichment (file/URL/domain/IP reports, re-analysis) when
a ``VT_API_KEY`` is configured; every feature that touches this module is
optional and degrades gracefully (see :func:`has_api_key`) when no key is set.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from typing import Any
from urllib.parse import quote, urlparse

import requests

logger = logging.getLogger(__name__)

BASE_URL = "https://www.virustotal.com/api/v3"
# VirusTotal requires the special "upload URL" flow (upload_file below) for
# files above this size; see https://docs.virustotal.com/reference/files-upload-url.
MAX_DIRECT_UPLOAD_BYTES = 32 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 60
UPLOAD_TIMEOUT_SECONDS = 180
HASH_READ_CHUNK_BYTES = 1024 * 1024

# The shipped .env/README template uses this literal as a placeholder value
# (e.g. "PASTE_YOUR_VIRUSTOTAL_API_KEY_HERE"); treat it as "no key configured".
API_KEY_PLACEHOLDER_MARKER = "PASTE_"

API_KEY = os.environ.get("VT_API_KEY", "")

# VirusTotal-hosted domains that a POST /files/upload_url response is allowed
# to point to, so a malware sample is never sent to an arbitrary attacker-
# controlled host if that response were ever tampered with.
TRUSTED_UPLOAD_HOSTS = frozenset({"www.virustotal.com", "virustotal.com"})


class VirusTotalError(RuntimeError):
    """Raised for any failed call to the VirusTotal API (network or HTTP error)."""


class VirusTotalRateLimitError(VirusTotalError):
    """Raised specifically for HTTP 429 responses (quota exceeded)."""


def has_api_key(api_key: str | None = None) -> bool:
    key = api_key if api_key is not None else API_KEY
    return bool(key and API_KEY_PLACEHOLDER_MARKER not in key)


def file_hashes(file_path: str) -> dict[str, str]:
    """Stream-hash a file on disk (MD5/SHA-1/SHA-256) without loading it fully into memory."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(HASH_READ_CHUNK_BYTES), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def url_identifier(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").strip("=")


def extract_object(report: Any) -> dict[str, Any] | None:
    if not isinstance(report, dict):
        return None

    data = report.get("data")
    if isinstance(data, dict):
        return data

    return None


def extract_attributes(report: Any) -> dict[str, Any]:
    obj = extract_object(report)
    if not obj:
        return {}

    return obj.get("attributes") or {}


def extract_stats(report: Any) -> dict[str, int]:
    attrs = extract_attributes(report)
    stats = attrs.get("last_analysis_stats") or attrs.get("stats") or {}
    return {
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
    }


def extract_results(report: Any) -> dict[str, Any]:
    attrs = extract_attributes(report)
    return attrs.get("last_analysis_results") or attrs.get("results") or {}


def verdict_from_stats(stats: dict[str, Any]) -> str:
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    if malicious > 0:
        return "Шкідливий"
    if suspicious > 0:
        return "Підозрілий"
    if harmless > 0 or undetected > 0:
        return "Без явних детекцій"
    return "Немає даних"


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class VirusTotalClient:
    """Session-based VirusTotal API v3 client."""

    def __init__(self, api_key: str | None = None, base_url: str = BASE_URL) -> None:
        self.api_key = api_key if api_key is not None else API_KEY
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        if not has_api_key(self.api_key):
            raise VirusTotalError("API ключ VirusTotal не заданий")

        headers = {"x-apikey": self.api_key}
        if extra:
            headers.update(extra)
        return headers

    def _request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
        url = endpoint if endpoint.startswith(("http://", "https://")) else f"{self.base_url}{endpoint}"
        timeout = kwargs.pop("timeout", DEFAULT_TIMEOUT_SECONDS)
        headers = kwargs.pop("headers", None)

        try:
            response = self.session.request(
                method,
                url,
                headers=self._headers(headers),
                timeout=timeout,
                **kwargs,
            )
        except requests.RequestException as exc:
            logger.warning("VirusTotal request %s %s failed: %s", method, url, exc)
            raise VirusTotalError(f"Помилка з'єднання з VirusTotal: {exc}") from exc

        if response.status_code == 404:
            return None

        if 200 <= response.status_code < 300:
            if not response.text:
                return {}
            try:
                return response.json()
            except ValueError as exc:
                raise VirusTotalError("VirusTotal повернув не JSON-відповідь") from exc

        message = response.text.strip()
        try:
            payload = response.json()
            error = payload.get("error") if isinstance(payload, dict) else None
            if isinstance(error, dict):
                message = error.get("message") or error.get("code") or message
        except ValueError:
            logger.debug("VirusTotal error response was not JSON: %s", message)

        if response.status_code == 429:
            raise VirusTotalRateLimitError(
                f"Перевищено ліміт запитів до VirusTotal (429): {message}"
            )
        raise VirusTotalError(f"VirusTotal API {response.status_code}: {message}")

    def search(self, query: str) -> Any:
        return self._request("GET", "/search", params={"query": query})

    def get_file_report(self, file_id: str) -> Any:
        return self._request("GET", f"/files/{quote(file_id.strip())}")

    def upload_file(self, file_path: str, password: str | None = None) -> Any:
        endpoint = "/files"
        if os.path.getsize(file_path) > MAX_DIRECT_UPLOAD_BYTES:
            upload_info = self._request("GET", "/files/upload_url")
            endpoint = (upload_info or {}).get("data")
            if not endpoint:
                raise VirusTotalError("VirusTotal не повернув URL для великого файлу")
            upload_host = urlparse(endpoint).hostname
            if upload_host not in TRUSTED_UPLOAD_HOSTS:
                raise VirusTotalError(
                    f"VirusTotal повернув URL завантаження на недовірений хост: {upload_host}"
                )

        data = {}
        if password:
            data["password"] = password

        with open(file_path, "rb") as file_obj:
            files = {"file": (os.path.basename(file_path), file_obj)}
            return self._request("POST", endpoint, files=files, data=data, timeout=UPLOAD_TIMEOUT_SECONDS)

    def reanalyse_file(self, file_id: str) -> Any:
        return self._request("POST", f"/files/{quote(file_id.strip())}/analyse")

    def reanalyse_url(self, url_or_id: str) -> Any:
        target = url_or_id.strip()
        if target.startswith(("http://", "https://")):
            target = url_identifier(target)
        return self._request("POST", f"/urls/{quote(target)}/analyse")

    def reanalyse_domain(self, domain: str) -> Any:
        return self._request("POST", f"/domains/{quote(domain.strip().lower())}/analyse")

    def reanalyse_ip(self, ip_address: str) -> Any:
        return self._request("POST", f"/ip_addresses/{quote(ip_address.strip())}/analyse")

    def reanalyse_object(self, object_type: str, object_id: str) -> Any:
        handlers = {
            "file": self.reanalyse_file,
            "url": self.reanalyse_url,
            "domain": self.reanalyse_domain,
            "ip_address": self.reanalyse_ip,
        }
        handler = handlers.get(object_type)
        if handler is None:
            raise VirusTotalError(f"Повторний аналіз не підтримується для типу {object_type}")
        return handler(object_id)

    def get_url_report(self, url_or_id: str) -> Any:
        target = url_or_id.strip()
        if target.startswith(("http://", "https://")):
            target = url_identifier(target)
        return self._request("GET", f"/urls/{quote(target)}")

    def scan_url(self, url: str) -> Any:
        return self._request("POST", "/urls", data={"url": url.strip()})

    def get_domain_report(self, domain: str) -> Any:
        return self._request("GET", f"/domains/{quote(domain.strip().lower())}")

    def get_ip_report(self, ip_address: str) -> Any:
        return self._request("GET", f"/ip_addresses/{quote(ip_address.strip())}")

    def get_analysis(self, analysis_id: str) -> Any:
        return self._request("GET", f"/analyses/{quote(analysis_id.strip())}")

    # object_type -> VirusTotal API collection name, shared with reanalyse_object's intent
    # (kept as one explicit mapping instead of an if/elif chain).
    RELATIONSHIP_COLLECTIONS = {
        "file": "files",
        "url": "urls",
        "domain": "domains",
        "ip_address": "ip_addresses",
    }

    def get_relationship(self, object_type: str, object_id: str, relationship: str, limit: int = 20) -> Any:
        collection = self.RELATIONSHIP_COLLECTIONS.get(object_type)
        if not collection:
            raise VirusTotalError(f"Relations не підтримуються для типу {object_type}")

        endpoint = f"/{collection}/{quote(object_id.strip())}/{quote(relationship)}"
        return self._request("GET", endpoint, params={"limit": limit})
