"""HTTP routing (composes every domain handler mixin into one request
handler class), the bounded-concurrency threading server, and process
lifecycle (create_server/run_server/print_startup).
"""

from __future__ import annotations

import logging
import os
import threading
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from backend.auth import AuthHandlersMixin
from backend.base_handler import BaseAPIHandler
from backend.config import HOST, MAX_UPLOAD_BYTES, MAX_UPLOAD_MB, PORT, REQUEST_SOCKET_TIMEOUT_SECONDS
from backend.db import database_label, health_check, use_postgres
from backend.knowledge import KnowledgeHandlersMixin
from backend.reports import ReportHandlersMixin
from backend.scans import ScanHandlersMixin
from backend.schema import init_db
from backend.security import check_rate_limit
from backend.support import SupportHandlersMixin
from backend.users import UserHandlersMixin
from logging_config import setup_logging
from version import APP_NAME, APP_VERSION
from vt_api import has_api_key

logger = logging.getLogger(__name__)


class ParserRequestHandler(
    UserHandlersMixin,
    SupportHandlersMixin,
    ReportHandlersMixin,
    KnowledgeHandlersMixin,
    ScanHandlersMixin,
    AuthHandlersMixin,
    BaseAPIHandler,
):
    """Routes /api/* requests to the handle_* methods contributed by the
    domain mixins above; JSON in, JSON out.
    """

    RATE_LIMITED_PATHS = frozenset({"/api/login", "/api/register"})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        try:
            if path == "/api/health":
                database_ok = health_check()
                self._send_json(
                    {
                        "ok": database_ok,
                        "service": "file-parser-server",
                        "features": {"virustotal": has_api_key()},
                        "limits": {
                            "max_upload_bytes": MAX_UPLOAD_BYTES,
                            "max_upload_mb": MAX_UPLOAD_MB,
                        },
                        "database": {
                            "ok": database_ok,
                            "backend": "postgresql" if use_postgres() else "sqlite",
                        },
                    }
                )
            elif path == "/api/me":
                user = self._require_user()
                if user:
                    self._send_json({"user": user})
            elif path == "/api/scans":
                self.handle_scans(query)
            elif path == "/api/stats":
                self.handle_stats()
            elif path == "/api/knowledge/options":
                self.handle_knowledge_options()
            elif path == "/api/knowledge/stats":
                self.handle_knowledge_stats()
            elif path == "/api/malware-samples":
                self.handle_malware_samples(query)
            elif path == "/api/indicators":
                self.handle_indicators(query)
            elif path == "/api/incidents":
                self.handle_incidents(query)
            elif path == "/api/malware-families":
                self.handle_malware_families(query)
            elif path == "/api/threat-types":
                self.handle_threat_types(query)
            elif path == "/api/sources":
                self.handle_sources(query)
            elif path == "/api/assets":
                self.handle_assets(query)
            elif path == "/api/reports":
                self.handle_reports(query)
            elif path == "/api/support/tickets":
                self.handle_support_tickets(query)
            elif path == "/api/support/audit":
                self.handle_support_audit(query)
            elif path == "/api/users":
                self.handle_users()
            else:
                self._error("Not found", HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._error(str(exc), HTTPStatus.BAD_REQUEST)
        except Exception:
            logger.exception("Unhandled error while handling GET %s", path)
            self._error("Внутрішня помилка сервера", HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path in self.RATE_LIMITED_PATHS and not check_rate_limit((self.client_address[0], path)):
            self._error(
                "Забагато запитів. Спробуйте ще раз через хвилину.",
                HTTPStatus.TOO_MANY_REQUESTS,
            )
            return
        try:
            payload = self._read_json()
            if path == "/api/register":
                self.handle_register(payload)
            elif path == "/api/login":
                self.handle_login(payload)
            elif path == "/api/analyze-file":
                self.handle_analyze_file(payload)
            elif path == "/api/malware-samples":
                self.handle_create_malware_sample(payload)
            elif path == "/api/indicators":
                self.handle_create_indicator(payload)
            elif path == "/api/incidents":
                self.handle_create_incident(payload)
            elif path == "/api/malware-families":
                self.handle_create_malware_family(payload)
            elif path == "/api/threat-types":
                self.handle_create_threat_type(payload)
            elif path == "/api/sources":
                self.handle_create_source(payload)
            elif path == "/api/assets":
                self.handle_create_asset(payload)
            elif path == "/api/reports":
                self.handle_create_report(payload)
            elif path == "/api/import/virustotal":
                self.handle_import_virustotal(payload)
            elif path == "/api/support/tickets":
                self.handle_create_support_ticket(payload)
            elif path == "/api/support/messages":
                self.handle_create_support_message(payload)
            elif path == "/api/support/messages/delete":
                self.handle_delete_support_message(payload)
            elif path == "/api/support/tickets/delete":
                self.handle_delete_support_ticket(payload)
            elif path == "/api/support/status":
                self.handle_update_support_status(payload)
            elif path == "/api/account/password":
                self.handle_change_password(payload)
            elif path == "/api/users":
                self.handle_create_user(payload)
            elif path == "/api/users/set-active":
                self.handle_set_user_active(payload)
            elif path == "/api/users/change-role":
                self.handle_change_user_role(payload)
            else:
                self._error("Not found", HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            status = (
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE
                if "завелик" in str(exc).lower()
                else HTTPStatus.BAD_REQUEST
            )
            self._error(str(exc), status)
        except Exception:
            logger.exception("Unhandled error while handling POST %s", path)
            self._error("Внутрішня помилка сервера", HTTPStatus.INTERNAL_SERVER_ERROR)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a hard cap on concurrent request-handling
    threads.

    Plain ThreadingHTTPServer spawns one new thread per incoming connection
    with no limit - a burst of connections (or a slow/abusive client held
    open up to REQUEST_SOCKET_TIMEOUT_SECONDS) can spawn an unbounded number
    of threads and exhaust memory/OS resources. This caps concurrency at
    max_worker_threads; once saturated, additional connections are rejected
    immediately instead of queueing more threads.
    """

    max_worker_threads = int(os.environ.get("MAX_WORKER_THREADS") or "50")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._thread_limiter = threading.Semaphore(self.max_worker_threads)

    def process_request(self, request, client_address):
        if not self._thread_limiter.acquire(timeout=REQUEST_SOCKET_TIMEOUT_SECONDS):
            logger.warning(
                "Server saturated (%d concurrent requests) - rejecting connection from %s",
                self.max_worker_threads,
                client_address,
            )
            self.shutdown_request(request)
            return
        thread = threading.Thread(
            target=self._process_request_and_release,
            args=(request, client_address),
        )
        thread.daemon = self.daemon_threads
        thread.start()

    def _process_request_and_release(self, request, client_address):
        try:
            self.finish_request(request, client_address)
            self.shutdown_request(request)
        except Exception:
            self.handle_error(request, client_address)
            self.shutdown_request(request)
        finally:
            self._thread_limiter.release()


def create_server(host=HOST, port=PORT):
    init_db()
    server = BoundedThreadingHTTPServer((host, port), ParserRequestHandler)
    server.daemon_threads = True
    return server


def server_url(server):
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


def print_startup(server):
    logger.info("%s server started: %s", APP_NAME, server_url(server))
    logger.info("Application version: %s", APP_VERSION)
    logger.info("Database: %s", database_label())


def run_server(host=HOST, port=PORT):
    setup_logging()
    server = create_server(host, port)
    print_startup(server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Stopping server...")
    finally:
        server.server_close()
