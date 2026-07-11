# Security

See also: [SECURITY.md](../SECURITY.md) (vulnerability reporting), the
in-code security notes at the top of `backend/config.py`, `backend/db.py`
and `backend/security.py`.

## Authentication & sessions

- Passwords: PBKDF2-HMAC-SHA256. The iteration count is stored per-row
  (`users.password_hash_iterations`), so it can be raised over time without
  breaking existing accounts - a successful login transparently re-hashes
  the password with the current, higher count
  (`backend.security.maybe_upgrade_password_hash`).
- Sessions: random 32-byte URL-safe tokens (`secrets.token_urlsafe(32)`),
  stored in a `sessions` table with an expiry (`SESSION_HOURS`, default 12h).
  Sent as `Authorization: Bearer <token>`.
- **Login lockout**: after `MAX_FAILED_LOGIN_ATTEMPTS` (5) consecutive
  failures, an account is locked for `LOGIN_LOCKOUT_MINUTES` (15) - even
  with the correct password. A successful login resets the counter.
- **Rate limiting**: `/api/login` and `/api/register` are additionally
  limited to `RATE_LIMIT_MAX_REQUESTS` (10) requests per source IP per
  `RATE_LIMIT_WINDOW_SECONDS` (60s), in-memory, process-local. This is a
  best-effort guard against scripted abuse; the DB-backed lockout above is
  the durable protection.
- Default accounts (`admin`/`manager`/`user`, seeded only when the `users`
  table is empty) get a random one-time password, logged once at WARNING
  level - never a hardcoded value like `admin123`.

## Configuration & secrets

- `DATABASE_URL` is read **only** from the process environment or a
  per-user `.env` file at `%LOCALAPPDATA%\IS-MalwareLab\database\.env`
  (see `backend.config.load_environment_config`). It is **never** read from
  a file next to the script or the packaged executable - that pattern used
  to let a leftover `database_url.txt` in the source tree get picked up
  silently by any local `python server.py` run, including pointing a dev
  machine at a production database by accident.
- `VT_API_KEY` (optional VirusTotal key) is read from the environment/`.env`
  the same way; never hardcoded.
- `.env` and the legacy `database_url.txt` are both git-ignored.
- Release ZIPs/installers must never include `.env`, `database_url.txt`, any
  `*.db`, or `*.log` file - CI checks this (see `.github/workflows/release.yml`).

## Input handling

- All SQL is parameterized. The only f-string-interpolated SQL fragments are
  table/column names drawn from an explicit allowlist
  (`backend.config.DICTIONARY_TABLES` / `LINK_TABLES`) or SQL keywords,
  never request data.
- Request bodies are size-capped (`DEFAULT_JSON_BODY_LIMIT_BYTES` for most
  endpoints, a larger `encoded_upload_limit_bytes()` for file analysis).
  Oversized bodies are drained (not just rejected) so the client's socket
  write completes and it actually receives the error response instead of a
  connection reset.
- Uploaded files are only ever analyzed as passive byte buffers
  (`file_parser.py`) - never executed, opened by an external program, or
  written to a predictable/executable path.
- `os.path.basename()` strips any path component from client-supplied
  filenames before they are used anywhere (analysis metadata, quarantine).

## Transport & network

- Server binds to `127.0.0.1` by default; `0.0.0.0` only if the operator
  explicitly sets `PORT`/`SERVER_HOST` (e.g. for a container deployment).
- The desktop client (`server_client.py`) logs a warning if configured to
  talk to a non-localhost server over plain HTTP (credentials would be sent
  in the clear).
- VirusTotal file uploads to the "large file" upload URL are checked against
  an allowlist of trusted hostnames before the file is sent, in case that
  response were ever tampered with.
- All outbound HTTP calls (`requests`) use TLS certificate verification
  (never `verify=False`) and an explicit timeout.

## Concurrency / availability

- `BoundedThreadingHTTPServer` caps concurrent request-handling threads
  (`MAX_WORKER_THREADS`, default 50) - a burst of connections is rejected
  once saturated instead of spawning unbounded threads.
- Each request handler has a socket-level timeout
  (`REQUEST_SOCKET_TIMEOUT_SECONDS`, 60s) so a slow/abusive client can't tie
  up a thread indefinitely.
- SQLite uses WAL mode + a `busy_timeout` so concurrent readers/writer don't
  fail immediately under light contention; PostgreSQL uses a small
  connection pool with a connect timeout and retry.

## Known, deliberately-scoped-out items

- Role-based write access to the knowledge base (any authenticated user can
  currently create malware samples/indicators/etc., not just
  manager/admin) - a business decision, not changed without explicit
  direction.
- `Access-Control-Allow-Origin: *` on API responses - left as-is; tightening
  it is a deployment-topology decision.
- Full audit of `IS-MalwareLab-Qt/` (the separate C++ prototype) is out of
  scope for this Python-focused pass.
