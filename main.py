"""Command-line entry point for a one-off static file analysis.

Usage:
    python main.py <file_path>

Prints the analysis report as JSON to stdout. This is the tool's designed
output channel (meant to be piped/redirected), so it intentionally uses
``print`` rather than the ``logging`` module used elsewhere in the project.
"""

from __future__ import annotations

import json
import os
import sys

from file_parser import analyze_file_bytes

MAX_FILE_SIZE_MB = int(os.environ.get("MAX_UPLOAD_MB") or "512")
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024


def analyze_file(file_path: str) -> dict:
    """Read ``file_path`` from disk and run the static analyzer over it.

    Raises FileNotFoundError/IsADirectoryError/PermissionError as-is (they
    are descriptive enough for a CLI tool) and ValueError if the file
    exceeds :data:`MAX_FILE_SIZE_BYTES`.
    """
    file_size = os.path.getsize(file_path)
    if file_size > MAX_FILE_SIZE_BYTES:
        raise ValueError(
            f"Файл завеликий для аналізу: {file_size} байт "
            f"(ліміт {MAX_FILE_SIZE_BYTES} байт, {MAX_FILE_SIZE_MB} МБ)"
        )

    with open(file_path, "rb") as file_obj:
        return analyze_file_bytes(file_obj.read(), file_path)


def main() -> int:
    """CLI entry point. Returns a process exit code."""
    if len(sys.argv) != 2:
        print("Usage: python main.py <file_path>", file=sys.stderr)
        return 1

    try:
        report = analyze_file(sys.argv[1])
    except OSError as exc:
        print(f"Не вдалося прочитати файл: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
