import base64
import hashlib
import json
import os
from urllib.parse import quote

import requests


BASE_URL = "https://www.virustotal.com/api/v3"
MAX_DIRECT_UPLOAD_BYTES = 32 * 1024 * 1024

API_KEY = os.environ.get("VT_API_KEY", "")


class VirusTotalError(RuntimeError):
    pass


def has_api_key(api_key=None):
    key = api_key if api_key is not None else API_KEY
    return bool(key and "PASTE_" not in key)


def file_hashes(file_path):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(1024 * 1024), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def url_identifier(url):
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").strip("=")


def extract_object(report):
    if not isinstance(report, dict):
        return None

    data = report.get("data")
    if isinstance(data, dict):
        return data

    return None


def extract_attributes(report):
    obj = extract_object(report)
    if not obj:
        return {}

    return obj.get("attributes") or {}


def extract_stats(report):
    attrs = extract_attributes(report)
    stats = attrs.get("last_analysis_stats") or attrs.get("stats") or {}
    return {
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
    }


def extract_results(report):
    attrs = extract_attributes(report)
    return attrs.get("last_analysis_results") or attrs.get("results") or {}


def verdict_from_stats(stats):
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


def compact_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class VirusTotalClient:
    def __init__(self, api_key=None, base_url=BASE_URL):
        self.api_key = api_key if api_key is not None else API_KEY
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()

    def _headers(self, extra=None):
        if not has_api_key(self.api_key):
            raise VirusTotalError("API ключ VirusTotal не заданий")

        headers = {"x-apikey": self.api_key}
        if extra:
            headers.update(extra)
        return headers

    def _request(self, method, endpoint, **kwargs):
        url = endpoint if endpoint.startswith("http") else f"{self.base_url}{endpoint}"
        timeout = kwargs.pop("timeout", 60)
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
            error = payload.get("error") or {}
            message = error.get("message") or error.get("code") or message
        except ValueError:
            pass

        raise VirusTotalError(f"VirusTotal API {response.status_code}: {message}")

    def search(self, query):
        return self._request("GET", "/search", params={"query": query})

    def get_file_report(self, file_id):
        return self._request("GET", f"/files/{quote(file_id.strip())}")

    def upload_file(self, file_path, password=None):
        endpoint = "/files"
        if os.path.getsize(file_path) > MAX_DIRECT_UPLOAD_BYTES:
            upload_info = self._request("GET", "/files/upload_url")
            endpoint = (upload_info or {}).get("data")
            if not endpoint:
                raise VirusTotalError("VirusTotal не повернув URL для великого файлу")

        data = {}
        if password:
            data["password"] = password

        with open(file_path, "rb") as file_obj:
            files = {"file": (os.path.basename(file_path), file_obj)}
            return self._request("POST", endpoint, files=files, data=data, timeout=180)

    def reanalyse_file(self, file_id):
        return self._request("POST", f"/files/{quote(file_id.strip())}/analyse")

    def reanalyse_url(self, url_or_id):
        target = url_or_id.strip()
        if target.startswith("http://") or target.startswith("https://"):
            target = url_identifier(target)
        return self._request("POST", f"/urls/{quote(target)}/analyse")

    def reanalyse_domain(self, domain):
        return self._request("POST", f"/domains/{quote(domain.strip().lower())}/analyse")

    def reanalyse_ip(self, ip_address):
        return self._request("POST", f"/ip_addresses/{quote(ip_address.strip())}/analyse")

    def reanalyse_object(self, object_type, object_id):
        if object_type == "file":
            return self.reanalyse_file(object_id)
        if object_type == "url":
            return self.reanalyse_url(object_id)
        if object_type == "domain":
            return self.reanalyse_domain(object_id)
        if object_type == "ip_address":
            return self.reanalyse_ip(object_id)
        raise VirusTotalError(f"Повторний аналіз не підтримується для типу {object_type}")

    def get_url_report(self, url_or_id):
        target = url_or_id.strip()
        if target.startswith("http://") or target.startswith("https://"):
            target = url_identifier(target)
        return self._request("GET", f"/urls/{quote(target)}")

    def scan_url(self, url):
        return self._request("POST", "/urls", data={"url": url.strip()})

    def get_domain_report(self, domain):
        return self._request("GET", f"/domains/{quote(domain.strip().lower())}")

    def get_ip_report(self, ip_address):
        return self._request("GET", f"/ip_addresses/{quote(ip_address.strip())}")

    def get_analysis(self, analysis_id):
        return self._request("GET", f"/analyses/{quote(analysis_id.strip())}")

    def get_relationship(self, object_type, object_id, relationship, limit=20):
        collections = {
            "file": "files",
            "url": "urls",
            "domain": "domains",
            "ip_address": "ip_addresses",
        }
        collection = collections.get(object_type)
        if not collection:
            raise VirusTotalError(f"Relations не підтримуються для типу {object_type}")

        endpoint = f"/{collection}/{quote(object_id.strip())}/{quote(relationship)}"
        return self._request("GET", endpoint, params={"limit": limit})


def check_hash(sha256):
    return VirusTotalClient().get_file_report(sha256)
