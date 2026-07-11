# Architecture

## Overview

IS-MalwareLab is a client-server desktop application:

- **`desktop_gui/`** - Tkinter GUI (login, file analysis, threat-intel knowledge
  base, quarantine, statistics, support desk). Entry point: `gui.py`.
- **`backend/`** - HTTP API server (auth, scans, knowledge base, support,
  users). Entry point: `server.py`.
- **`desktop_app.py`** - the actual desktop entry point: starts the `backend`
  server on a background thread (`EmbeddedServer`), then launches the GUI in
  the main thread pointed at that embedded server.
- **`server.py`** can also run standalone (`python server.py`) for a
  centralized deployment (e.g. one server, many desktop clients pointed at it
  via the login screen's server URL).

```
desktop_app.py
 ├── backend.middleware.create_server()  (background thread)
 │     └── backend/*  (auth, scans, knowledge, reports, support, users, db, security, schema, seed)
 └── desktop_gui.app.FileParserClientApp (main thread, Tk)
       └── desktop_gui/*  (theme, widgets, dialogs, core, one *_page.py per page)
```

## Why two "thin entry point + package" pairs

Both `server.py` and `gui.py` used to be single monolithic files (~3700 and
~4700 lines respectively - a classic God Object). They were split into
packages using a **mixin composition** pattern:

- Each domain (auth, scans, knowledge, support, users for the backend; each
  page for the GUI) is a small class named `XxxMixin` in its own file, with
  no base class of its own.
- The final class (`backend.middleware.ParserRequestHandler`,
  `desktop_gui.app.FileParserClientApp`) inherits from every mixin.

This is deliberately *not* a rewrite to "proper" dependency-injected
services: method bodies were moved close to verbatim. The benefit is
entirely organizational (frequently 40-800 lines per file to read/navigate
instead of one 3000+ line file) with **zero runtime behavior change** -
`self.method()` resolves identically via Python's MRO regardless of which
file defines `method`. `server.py`/`gui.py` themselves are now ~15-line
re-export shims (`from backend import *` / `from desktop_gui import *`) kept
only so `import server` / `import gui` / `python server.py` /
`python gui.py` keep working exactly as before for existing callers
(desktop_app.py, tests, anyone launching the file directly).

## backend/ module map

| Module | Responsibility |
|---|---|
| `config.py` | Every constant/tunable; `.env` loading (`load_environment_config`) |
| `db.py` | SQLite (WAL + busy_timeout + retry) / pooled PostgreSQL connections, `db_transaction()`, `health_check()` |
| `security.py` | Password hashing (PBKDF2, iteration-migration-aware), login lockout, rate limiting |
| `schema.py` | Table DDL, column migrations, indexes, `init_db()` |
| `seed.py` | First-run default accounts + demo knowledge base data |
| `utils.py` | Value coercion, row-to-dict projections (`row_to_*`), indicator parsing |
| `audit.py` | Audit-log writers |
| `base_handler.py` | `BaseAPIHandler`: JSON I/O, oversized-body draining, auth helpers |
| `auth.py`, `scans.py`, `knowledge.py`, `reports.py`, `support.py`, `users.py` | One `*HandlersMixin` per domain, each `handle_*` method = one endpoint |
| `middleware.py` | Composes all mixins into `ParserRequestHandler`, `do_GET`/`do_POST` route dispatch, `BoundedThreadingHTTPServer`, process lifecycle |

## desktop_gui/ module map

| Module | Responsibility |
|---|---|
| `theme.py` | Colors, fonts, `ttk.Style` setup, shared vocab (role labels, page metadata) |
| `formatting.py` | Pure value-formatting helpers (no Tk dependency) |
| `dnd.py` | Optional tkinterdnd2 drag-and-drop import, isolated to avoid a circular import |
| `widgets.py` | Reusable Tk building blocks (cards, trees, form fields) |
| `dialogs.py` | Modal dialogs (profile, change password, support request, about) |
| `core.py` | Session/role helpers, `run_thread` (background task runner), generic error surfacing |
| `login_page.py`, `dashboard_page.py`, `analysis_page.py`, `quarantine_page.py`, `knowledge_page.py`, `support_page.py`, `reports_page.py`, `users_page.py`, `help_page.py` | One mixin per page |
| `app.py` | `FileParserClientApp` composition + `main()` |

## Data flow example: analyzing a file

1. `desktop_gui.analysis_page.AnalysisPageMixin.analyze_file()` reads the
   file, base64-encodes it, calls `server_client.ParserServerClient.analyze_file()`
   on a background thread (`core.AppCoreMixin.run_thread`).
2. `server_client.py` POSTs to `/api/analyze-file`.
3. `backend.middleware.ParserRequestHandler.do_POST` routes to
   `backend.scans.ScanHandlersMixin.handle_analyze_file`.
4. That calls `file_parser.analyze_file_bytes()` (pure function, no I/O
   except the analysis itself - never executes the file), stores the result
   via `backend.db`, and returns JSON.
5. Back in the GUI, `render_report()` updates the summary tree and risk
   gauge (`draw_risk`, using thresholds from `constants.py` - the single
   source of truth shared by `file_parser.py`, `backend/`, and
   `desktop_gui/theme.py`'s risk legend, so the gauge color and legend text
   can never contradict each other).
6. If `risk_score >= constants.QUARANTINE_RISK_SCORE`, the GUI (not the
   server) moves the file into the local quarantine directory - quarantine
   is a client-side-only feature with no server API.

## Deliberately not done in this pass

- Full dependency-injection / service-layer rewrite of the mixins (would be
  a much larger, higher-risk change with no behavioral benefit).
- Splitting `backend/knowledge.py` (~850 lines, the largest remaining file)
  further by entity (samples/indicators/incidents/...) - it is already a
  single cohesive domain and further splitting would mostly move code
  around without reducing real complexity.
