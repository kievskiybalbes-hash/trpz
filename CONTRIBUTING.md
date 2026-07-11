# Contributing

## Getting started

See [docs/Development.md](docs/Development.md) for environment setup,
coding standard, running tests, and how to add a new API endpoint or GUI
page.

## Before opening a pull request

1. `pre-commit run --all-files` (or manually: `isort`, `black`, `ruff check`)
   - CI (`.github/workflows/ci.yml`) enforces all three.
2. `python -m unittest discover -s tests -v` - all tests must pass.
3. If you touched `backend/` or `desktop_gui/`, run the relevant smoke test
   (see [docs/GUI.md](docs/GUI.md#manual-smoke-test) for the GUI one; for
   the server, start it and hit `/api/health`).
4. Update [CHANGELOG.md](CHANGELOG.md) with a one-line summary.
5. If you added/changed an endpoint, update
   [docs/API.md](docs/API.md) and [docs/openapi.yaml](docs/openapi.yaml).

## Commit messages

Short, imperative, present tense (`fix: ...`, `feat: ...`, `docs: ...`).
Explain *why* in the body if it's not obvious from the diff.

## Reporting bugs / requesting features

Open a GitHub issue. For security vulnerabilities, see
[SECURITY.md](SECURITY.md) instead - do not open a public issue.

## Code of conduct

Be respectful and constructive. This is an educational project; questions
from newcomers are welcome.
