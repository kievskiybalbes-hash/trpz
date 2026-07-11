# Database

## Backends

- **SQLite** (default): `%LOCALAPPDATA%\IS-MalwareLab\server_data\parser_server.db`.
  Every connection (`backend.db.get_connection`) sets:
  - `PRAGMA foreign_keys = ON` (off by default in SQLite; without this the
    `FOREIGN KEY(...)` declarations in the schema are documentation only).
  - `PRAGMA journal_mode = WAL` (readers and a writer can proceed
    concurrently instead of blocking each other outright).
  - `PRAGMA busy_timeout = 5000` (SQLite itself retries a blocked write for
    up to 5s before raising "database is locked").
  - Connection attempts retry up to `DB_CONNECT_MAX_RETRIES` times with
    backoff.
- **PostgreSQL** (when `DATABASE_URL` is configured - see
  [Security.md](Security.md#configuration--secrets)): a shared
  `psycopg2.pool.ThreadedConnectionPool` (`POSTGRES_POOL_MIN_CONN`..`POSTGRES_POOL_MAX_CONN`,
  default 1..10), `connect_timeout`, and the same connect-retry policy.
  `PostgresConnection.close()` returns the connection to the pool (after a
  defensive `rollback()`) instead of actually closing the socket.

Use `backend.db.db_transaction()` for the common
get-connection/commit-or-rollback/close pattern:

```python
from backend.db import db_transaction

with db_transaction() as conn:
    conn.execute("UPDATE ...", params)
    # committed on success; rolled back + re-raised on exception;
    # connection always closed / returned to the pool.
```

(Most existing handlers still use the older explicit
`try/commit/except/rollback/finally/close` pattern verbatim from before the
2026-07 hardening pass - migrating them all to `db_transaction()` is a
follow-up, not done wholesale to limit risk in that change.)

## Schema

Defined in `backend/schema.py`:

- `users`, `sessions`, `file_scans`, `audit_logs` - core auth/scan tables.
- Knowledge base (`backend.schema.knowledge_schema`): `threat_types`,
  `malware_families`, `family_aliases`, `sources`, `malware_samples`,
  `indicators`, `incidents`, `assets`, `reports`, plus link tables
  (`sample_indicator_links`, `incident_sample_links`, `incident_indicator_links`).
- Support desk (`backend.schema.support_schema`): `support_tickets`,
  `support_messages`, `support_audit`.

Indexes (`backend.schema.INDEX_DEFINITIONS`) cover every column actually
used in a `WHERE`/`JOIN` by a list/filter endpoint: `file_scans.user_id`,
`file_scans.created_at`, `sessions.user_id`, `sessions.expires_at`,
`audit_logs.user_id`, `support_tickets.user_id`, `support_messages.ticket_id`,
`incidents.created_by`, `malware_samples.family_id`, `indicators.source_id`.

## Migrations

There is no formal migration framework - `init_db()` runs
`CREATE TABLE IF NOT EXISTS` (idempotent) plus explicit
`ensure_column()`/`ALTER TABLE ... ADD COLUMN` calls
(`backend.schema.migrate_support_schema`, `migrate_users_schema`) on every
startup, both for SQLite and PostgreSQL. This is safe to re-run and how the
2026-07 pass added `users.password_hash_iterations`,
`users.failed_login_attempts`, and `users.locked_until` without breaking
existing rows (new columns get a `DEFAULT` that keeps old data valid - see
the docstring on `migrate_users_schema`).

If you add a column, add an `ensure_column()` call in the relevant migrate
function rather than only updating the `CREATE TABLE` string - existing
databases won't get the new `CREATE TABLE` (it's `IF NOT EXISTS`).

## Row objects and `sqlite3.Row`

`sqlite3.Row` is *not* a dict: it does not support `.get()`, and `key in row`
tests the row's **values**, not its column names (it behaves like a
sequence for `in`). Code that needs "this column if present, else a
default" (some queries `SELECT *` across a `LEFT JOIN` where a column may be
absent depending on backend) must use `backend.utils.row_value(row, key,
default)`, not `row.get(key, default)` or `key in row`. This was a real
regression introduced by an automated lint "unsafe fix" during the 2026-07
hardening pass and caught by `tests/test_api_coverage.py` - see that
module's git history / the audit report for details.

## Seeding

`backend.seed.seed_default_users()` creates `admin`/`manager`/`user` with
random one-time passwords the first time the `users` table is empty.
`backend.seed.seed_knowledge_base()` populates a small demo dataset
(5 malware samples, indicators, 3 incidents, 3 assets, 3 reports) the first
time `malware_samples` is empty - purely for a non-empty first-run UI, not
loaded if the database already has data.
