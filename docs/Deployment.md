# Deployment

## Desktop distribution (the primary deployment mode)

1. `build_exe.bat` (PyInstaller, `FileParserDesktopOneFile.spec`) →
   `dist\IS-MalwareLab.exe`. Bundles the embedded server + GUI into one
   executable; no separate server deployment needed for a single user.
2. `build_installer.bat` (Inno Setup, `installer.iss`) →
   `release\IS-MalwareLab_Setup_<version>.exe`. Only copies the EXE itself
   into the install directory (see `installer.iss`'s `[Files]` section) -
   never `.env`/`database_url.txt`/any local database.
3. `build_release_package.bat` stages EXE + installer + `.env.example` +
   docs into `release\package\` and zips it as
   `release\IS-MalwareLab_<version>_<date>.zip`.

All three are also automated in `.github/workflows/release.yml`, triggered
by pushing a `v*` tag - it runs the test suite first, builds the EXE,
verifies no secret-looking string is embedded in it, builds the installer,
zips the release package, verifies the ZIP contains no `database_url.txt`/
`.db`/`.log`, and publishes a GitHub Release with all three artifacts.

Runtime data lives under `%LOCALAPPDATA%\IS-MalwareLab\` (created on first
run by `app_paths.ensure_app_data_dirs()`) - the install directory (e.g.
`Program Files`) is never written to:

| Subdirectory | Contents |
|---|---|
| `database\` | `.env` (DATABASE_URL etc.), local SQLite DB |
| `server_data\` | `parser_server.db` (SQLite backend) |
| `quarantine\` | Isolated high-risk files + `index.json` |
| `results\` | (reserved for saved analysis results) |
| `logs\` | Rotating application log (`is-malwarelab.log`, 5×5MB) |

## Centralized/server deployment (optional)

`server.py` can run standalone (`python server.py` or `run_server.bat`) as
a shared backend for multiple desktop clients, each pointed at it via the
login screen's server URL field. In that mode:

- Set `DATABASE_URL` to a PostgreSQL/Neon connection string (see
  [Security.md](Security.md#configuration--secrets)) so all clients share
  one database instead of each having an independent local SQLite file.
- Set `SERVER_HOST=0.0.0.0` (and a firewall rule) to accept connections
  from other machines; it defaults to `127.0.0.1` (localhost-only) otherwise.
- Set `MAX_WORKER_THREADS` to tune concurrent-connection capacity (default
  50) and `DATABASE_POOL_MAX` for the PostgreSQL pool size (default 10) if
  load testing shows either needs adjusting.
- Put a reverse proxy with TLS termination in front of it if it will be
  reached over an untrusted network - the server itself speaks plain HTTP.

## CI

`.github/workflows/ci.yml` runs on every push/PR: isort → black → ruff →
`py_compile` every module → full test suite → coverage report (uploaded as
an artifact) → (on push only) a smoke EXE build with a secret-scan check.

## Rollback

Release artifacts are versioned by git tag and immutable once published as
a GitHub Release; to roll back, point users at the previous tag's release
assets. There is no in-place auto-update mechanism.
