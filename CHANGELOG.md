# CHANGELOG

## Unreleased - 2026-07-11
Production-readiness pass: architecture, security, database, performance,
tooling, CI/CD, documentation, tests.

**Architecture**
- Split the `server.py` monolith (~3700 lines) into the `backend/` package
  (auth, scans, knowledge, reports, support, users, db, security, schema,
  seed, middleware) using a mixin-composition pattern. `server.py` is now a
  ~15-line entry point re-exporting `backend`'s public API.
- Split the `gui.py` monolith (~4700 lines) into the `desktop_gui/` package
  (one mixin per page, plus theme/widgets/dialogs/core/formatting/dnd).
  `gui.py` is now a thin entry point the same way.
- Verified behavior-preserving via a forced full-tab GUI build + render
  smoke test and a live end-to-end HTTP walk of every endpoint.

**Security**
- Removed the `database_url.txt` file-based DSN lookup entirely (it could
  silently pick up a leftover file from the source tree/bundle, including
  pointing a dev run at production). `DATABASE_URL` is now read only from
  the process environment or a per-user `.env` file.
- Added login lockout (5 failed attempts → 15 min lock) and per-IP rate
  limiting on `/api/login` and `/api/register`.
- Added PBKDF2 iteration-count migration: existing password hashes keep
  validating against their original iteration count; a successful login
  transparently upgrades them to a much higher current count.
- `/api/health` now reports real database reachability instead of a
  hardcoded `true`.

**Database**
- SQLite: WAL mode, `busy_timeout`, connect retry with backoff.
- PostgreSQL: pooled connections (`ThreadedConnectionPool`), connect
  timeout, connect retry with backoff.
- Added a `db_transaction()` context manager for the common
  commit-or-rollback-and-close pattern.

**Performance**
- Bounded the embedded HTTP server's concurrent thread count
  (`BoundedThreadingHTTPServer`, default 50) instead of unbounded
  `ThreadingHTTPServer`.
- Parallelized the GUI's 8 knowledge-base list requests (were sequential).

**Tooling / CI**
- Added `pyproject.toml` (ruff, black, isort, pytest, coverage config),
  `.editorconfig`, `.pre-commit-config.yaml`.
- Pinned all dependency versions in `requirements.txt`; added
  `requirements-dev.txt`.
- Added `.github/workflows/ci.yml` (lint, compile, test, coverage, smoke
  EXE build) and `release.yml` (build EXE + installer + ZIP, secret-scan,
  publish GitHub Release on `v*` tags).

**Documentation**
- Added `docs/` (Architecture, API, Security, Development, Deployment,
  Database, GUI), `docs/openapi.yaml`, `SECURITY.md`, `CONTRIBUTING.md`.
  Updated `README.md` to match the new structure and `.env` configuration.

**Tests**
- Added `tests/test_security_hardening.py`, `tests/test_api_coverage.py`,
  `tests/test_main_and_client.py` (39 new tests; 54 total, up from 19).
  Caught and fixed a real regression introduced by an automated lint
  "unsafe fix" (`sqlite3.Row.get()`/`in row` do not behave like a plain
  dict - see `backend/utils.py:row_value()`).

## 0.5.4.1 - 2026-06-26
- Додано централізовану версію застосунку у version.py.
- Оновлено документацію проєкту під тему IS-MalwareLab.
- Додано технічний документ збірки TECH_BUILD_DOCUMENT.md.
- Оновлено README.md зі структурою, запуском, збіркою та безпекою.
- Покращено BAT-скрипти запуску, налаштування та збірки.
- Додано і уточнено правила безпеки для секретів і карантину.
- Перевірено збірку EXE через build_exe.bat.
- Сформовано релізний пакет через build_release_package.bat.
