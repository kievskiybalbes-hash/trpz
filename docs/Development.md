# Development

## Setup

```bat
python -m venv venv
venv\Scripts\activate
pip install -r requirements-dev.txt
pre-commit install
```

`requirements-dev.txt` includes the runtime dependencies
(`requirements.txt`) plus `ruff`, `black`, `isort`, `pytest`, `coverage`,
`pre-commit`.

## Coding standard

- Python 3.12, PEP 8, type hints on new/touched public functions,
  docstrings where the *why* isn't obvious from the name.
- `snake_case` for functions/variables, `PascalCase` for classes,
  `UPPER_SNAKE_CASE` for constants - constants live in `constants.py`
  (cross-module) or `backend/config.py` / each module's own top-of-file
  block (module-local).
- `logging`, never `print()` - the one deliberate exception is `main.py`,
  whose entire purpose is to print a JSON report to stdout for piping.
- Formatting/linting is enforced, not just suggested: `black` (line length
  110), `isort` (black-compatible profile), `ruff` (pycodestyle, pyflakes,
  bugbear, bandit-security subset, simplify, pyupgrade). Config lives in
  `pyproject.toml`.

Run all three locally before committing:

```bat
python -m isort app_paths.py constants.py desktop_app.py file_parser.py gui.py logging_config.py main.py server.py server_client.py version.py vt_api.py backend desktop_gui tests
python -m black app_paths.py constants.py desktop_app.py file_parser.py gui.py logging_config.py main.py server.py server_client.py version.py vt_api.py backend desktop_gui tests
python -m ruff check --fix app_paths.py constants.py desktop_app.py file_parser.py gui.py logging_config.py main.py server.py server_client.py version.py vt_api.py backend desktop_gui tests
```

or just `pre-commit run --all-files` once hooks are installed.

**Caution with `ruff --unsafe-fixes`**: it can rewrite `sqlite3.Row` access
patterns (`key in row.keys()`, `for key in row.keys()`) into forms that
look equivalent but are not - `sqlite3.Row` does not support `.get()`, and
`key in row` tests *values* not column names for that type. Always rerun
the full test suite after applying unsafe fixes, and see
`backend/utils.py:row_value()` / [Database.md](Database.md#row-objects-and-sqlite3row).

## Running the app

```bat
run_desktop.bat            REM or: python desktop_app.py
run_server.bat              REM or: python server.py  (standalone server)
```

`setup_database_url.bat` configures `DATABASE_URL` for PostgreSQL/Neon (see
[Security.md](Security.md#configuration--secrets)); without it, SQLite is
used automatically, no configuration needed.

## Tests

Stdlib `unittest` only (no pytest-specific syntax), runnable both via
`unittest` and `pytest`:

```bat
python -m unittest discover -s tests -v
REM or
pytest
```

- `tests/test_regression.py` - one test per specific bug fixed during the
  2026-07 audit (entropy sample cap, negative `limit`, non-numeric
  `user_id`, oversized-body draining, SQLite `foreign_keys`, VirusTotal 429,
  unified risk thresholds).
- `tests/test_security_hardening.py` - login lockout, rate limiting,
  PBKDF2 iteration migration, `.env` loading precedence, SQLite
  WAL/busy_timeout, `/api/health` database status.
- `tests/test_api_coverage.py` - full CRUD lifecycle walk of the knowledge
  base, support desk, and user administration endpoints.
- `tests/test_main_and_client.py` - `main.py` CLI and `server_client.py`
  (mocked HTTP).

All server-side tests set `LOCALAPPDATA` to an isolated temp directory and
force `use_postgres()` to `False` **before** importing `server`/`backend`,
so they can never touch a real `%LOCALAPPDATA%\IS-MalwareLab` install or a
real `DATABASE_URL` - see the top of any test module for the exact
bootstrap.

Coverage:

```bat
python -m coverage run -m unittest discover -s tests
python -m coverage report
python -m coverage html -d coverage_html
```

## Adding a new API endpoint

1. Add the handler method to the relevant `backend/*.py` mixin (or create a
   new mixin file for a genuinely new domain, following the existing
   pattern: a plain class named `XxxHandlersMixin` with no base class).
2. Register the route in `backend/middleware.py`'s `do_GET`/`do_POST`.
3. Add the method to `ParserRequestHandler`'s base list in
   `backend/middleware.py` if it's a new mixin.
4. Add a corresponding method to `server_client.ParserServerClient`.
5. Document it in [API.md](API.md) and `docs/openapi.yaml`.
6. Add a test in `tests/test_api_coverage.py`.

## Adding a new GUI page

1. Create `desktop_gui/your_page.py` with a `YourPageMixin` class.
2. Add it to `desktop_gui/app.py`'s `FileParserClientApp` base list.
3. Add an entry to `PAGE_META` in `desktop_gui/theme.py` and a nav button
   in `desktop_gui.dashboard_page.DashboardPageMixin.show_main`.
