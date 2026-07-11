"""Entry point for the HTTP API server.

All actual logic lives in the backend/ package (auth, scans, knowledge,
reports, support, users, db, security, schema, seed, middleware); this
module only re-exports that package's public surface (for `import server`
callers such as desktop_app.py and the test suite) and provides the
`python server.py` standalone entry point.
"""

from __future__ import annotations

from backend import *  # noqa: F401,F403 - re-export the full backend public API
from backend.security import _rate_limit_hits  # noqa: F401 - test-visible internal state

if __name__ == "__main__":
    run_server()  # noqa: F405,F821 - provided by `from backend import *`
