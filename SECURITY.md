# Security Policy

IS-MalwareLab is an educational project (ТОВ «CyberTech Solutions»). It
handles potentially malicious files (statically only - see
[docs/Security.md](docs/Security.md)) and account credentials, so security
issues are taken seriously even though this is not a commercial SaaS
product.

## Supported versions

Only the latest released version (see [CHANGELOG.md](CHANGELOG.md)) is
supported with security fixes.

## Reporting a vulnerability

Do not open a public GitHub issue for a security vulnerability. Instead,
contact the project owner directly (ТОВ «CyberTech Solutions») with:

- A description of the issue and its potential impact.
- Steps to reproduce (or a proof-of-concept), if available.
- The affected version/commit.

You should expect an acknowledgement within a few business days. Once a fix
is available, it will be released and noted in [CHANGELOG.md](CHANGELOG.md).

## Scope

In scope: `backend/`, `desktop_gui/`, `server_client.py`, `vt_api.py`,
`file_parser.py`, the build/release pipeline (`.github/workflows/`,
`*.bat`, `installer.iss`).

Out of scope: `IS-MalwareLab-Qt/` (a separate, unmaintained C++ prototype),
third-party dependencies (report those upstream).

## Handling credentials found in the repository or a release artifact

If you find a live credential (database connection string, API key, etc.)
committed to the repository or bundled in a release artifact:

1. Report it privately (see above) - do not disclose it publicly, even in
   the report title.
2. If you are the project owner: rotate the credential immediately at its
   source (e.g. the Neon/PostgreSQL console), independent of any code fix.
   See [docs/Security.md](docs/Security.md#configuration--secrets) for how
   `DATABASE_URL` is meant to be supplied instead.

## Known accepted risks

Documented explicitly so they are not re-reported as new findings; see
[docs/Security.md](docs/Security.md#known-deliberately-scoped-out-items)
for the current list (e.g. `Access-Control-Allow-Origin: *`, uniform
knowledge-base write access across roles).
