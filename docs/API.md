# API Reference

Machine-readable spec: [`docs/openapi.yaml`](openapi.yaml) (OpenAPI 3.0 -
open it at https://editor.swagger.io/ or any OpenAPI viewer for interactive
docs).

Base URL: `http://<host>:<port>` (default `http://127.0.0.1:8080` for the
embedded desktop server). All requests/responses are JSON
(`application/json`).

## Authentication

Every endpoint except `/api/health`, `/api/login`, `/api/register` requires
`Authorization: Bearer <token>` (obtained from `POST /api/login`). Sessions
expire after `SESSION_HOURS` (12h). Endpoints marked **manager+** require
role `manager` or `admin`; **admin** requires role `admin`.

`POST /api/login` and `POST /api/register` are additionally rate-limited
(see [Security.md](Security.md#authentication--sessions)); repeated
`/api/login` failures for one account trigger a temporary lockout
(HTTP 429) independent of the rate limit.

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/health` | none | Liveness + DB reachability + feature flags |
| POST | `/api/register` | none | Create a `user`-role account |
| POST | `/api/login` | none | Authenticate, returns a session token |
| GET | `/api/me` | user | Current user's profile |
| POST | `/api/account/password` | user | Change own password |
| POST | `/api/analyze-file` | user | Statically analyze a base64-encoded file |
| GET | `/api/scans` | user | Own scan history (manager+: everyone's) |
| GET | `/api/stats` | manager+ | Aggregate scan statistics |
| GET | `/api/knowledge/options` | user | Dropdown data: families/threat-types/sources |
| GET | `/api/knowledge/stats` | manager+ | Knowledge-base aggregate statistics |
| GET / POST | `/api/malware-samples` | user | List (GET) / create (POST) malware samples |
| GET / POST | `/api/indicators` | user | List / create IOCs |
| GET / POST | `/api/incidents` | user | List / create incidents |
| GET / POST | `/api/malware-families` | user | List / create malware families |
| GET / POST | `/api/threat-types` | user | List / create threat types |
| GET / POST | `/api/sources` | user | List / create intel sources |
| GET / POST | `/api/assets` | user | List / create assets |
| GET / POST | `/api/reports` | user | List / create reports |
| POST | `/api/import/virustotal` | user | Import a VirusTotal report by hash into the knowledge base |
| GET | `/api/support/tickets` | user | List own tickets (manager+: everyone's); `?ticket_id=` for one ticket + its messages |
| POST | `/api/support/tickets` | user | Create a support ticket |
| POST | `/api/support/tickets/delete` | user (own) / manager+ (any) | Soft-delete a ticket |
| POST | `/api/support/messages` | user | Reply to a ticket |
| POST | `/api/support/messages/delete` | user (own) / manager+ (any) | Soft-delete a message |
| POST | `/api/support/status` | manager+ | Change a ticket's status |
| GET | `/api/support/audit` | admin | Support-desk audit trail |
| GET | `/api/users` | admin | List all users |
| POST | `/api/users` | admin | Create a user with a chosen role |
| POST | `/api/users/set-active` | admin | Activate/deactivate a user |
| POST | `/api/users/change-role` | admin | Change a user's role |

## Common query parameters (GET list endpoints)

- `search` - substring filter (case-insensitive), fields vary by endpoint.
- `limit` - max rows, default 100 (200 for scans/support), clamped to
  `[1, 500]` (`backend.utils.query_limit`) regardless of what's requested.
- `include_json=1` (scans only) - include full signals/metadata JSON.

## Error responses

`{"error": "<message>"}` with a standard HTTP status code:
`400` bad request/validation, `401` unauthenticated, `403` forbidden
(wrong role / not your resource), `404` not found, `413` body/file too
large, `429` rate-limited or account locked, `500` unexpected server error
(the message is generic; details are in the server log, never leaked to
the client - see [Security.md](Security.md)).
