"""Static, safe analysis of an uploaded file's bytes.

This module never executes, opens, or interprets the analysed file as code.
It only computes hashes, structural metadata (PE header), simple statistics
(entropy, printable-character ratio) and a heuristic risk score.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import mimetypes
import os
import re
import struct
from collections import Counter
from datetime import datetime
from typing import Any

from constants import RISK_LEVEL_LABELS, risk_level_for_score

logger = logging.getLogger(__name__)

EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jse",
    ".msi",
    ".jar",
    ".apk",
}

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar"}

SCRIPT_KEYWORDS = [
    b"powershell",
    b"cmd.exe",
    b"wscript",
    b"cscript",
    b"frombase64string",
    b"eval(",
    b"document.write",
    b"createobject",
]

# --- Analyzer safety limits -------------------------------------------------
# These caps keep analysis fast and bounded even for very large files: every
# metric below is computed on a fixed-size prefix of the data instead of the
# whole buffer, so runtime does not grow unbounded with file size.
KILOBYTE = 1024
MAGIC_PREVIEW_BYTES = 32
STRING_SCAN_LIMIT_BYTES = 128 * KILOBYTE
RISK_SIGNAL_SCAN_LIMIT_BYTES = 256 * KILOBYTE
TYPE_DETECTION_LOOKAHEAD_BYTES = 4 * KILOBYTE
PRINTABLE_RATIO_SAMPLE_BYTES = 128 * KILOBYTE
# Entropy is a full-file statistic (accuracy suffers if it is only sampled),
# but it must still stay bounded for very large files, so it is computed on
# a prefix beyond this size. 8 MiB is large enough to give a representative
# reading for typical malware samples while keeping worst-case latency low.
ENTROPY_SAMPLE_LIMIT_BYTES = 8 * 1024 * KILOBYTE
MAX_EXTRACTED_STRINGS = 20
MIN_EXTRACTED_STRING_LENGTH = 5

# --- Risk scoring points -----------------------------------------------------
RISK_POINTS_EXECUTABLE_EXTENSION = 20
RISK_POINTS_MACRO_EXTENSION = 18
RISK_POINTS_DOUBLE_EXTENSION = 25
RISK_POINTS_EXECUTABLE_FORMAT = 25
RISK_POINTS_HIGH_ENTROPY = 15
RISK_POINTS_SUSPICIOUS_STRING = 12
RISK_POINTS_HIGH_ENTROPY_PE_SECTIONS = 12
RISK_POINTS_EMPTY_FILE = 5
HIGH_ENTROPY_THRESHOLD = 7.2
MAX_REPORTED_HIGH_ENTROPY_SECTIONS = 5

# --- PE header layout constants (see Microsoft PE/COFF specification) -------
DOS_HEADER_MIN_SIZE = 0x40
PE_OFFSET_FIELD_POSITION = 0x3C
COFF_HEADER_SIZE = 24
COFF_HEADER_FIELDS_OFFSET = 4
OPTIONAL_HEADER_SIZE_OFFSET = 20
OPTIONAL_HEADER_START_OFFSET = 24
IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10B
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B
SUBSYSTEM_FIELD_OFFSET = 68
SUBSYSTEM_FIELD_END_OFFSET = 70
SECTION_HEADER_SIZE = 40
SECTION_NAME_SIZE = 8
MAX_PARSED_SECTIONS = 32

PE_MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "ARM",
    0xAA64: "ARM64",
}
PE_SUBSYSTEM_NAMES = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows CUI",
    9: "Windows CE GUI",
    10: "EFI application",
}


def sha_values(data: bytes) -> dict[str, str]:
    """Compute MD5, SHA-1 and SHA-256 hex digests of ``data``."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def shannon_entropy(data: bytes) -> float:
    """Compute the Shannon entropy (bits/byte) of ``data``.

    Bounded to :data:`ENTROPY_SAMPLE_LIMIT_BYTES` so a single call can never
    take more than roughly that many byte-counting operations, regardless of
    how large the input file is.
    """
    if not data:
        return 0.0

    sample = data[:ENTROPY_SAMPLE_LIMIT_BYTES]
    counts = Counter(sample)

    length = len(sample)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 3)


def printable_ratio(data: bytes) -> float:
    """Fraction of bytes in ``data`` that are printable ASCII or whitespace."""
    if not data:
        return 0.0
    printable = sum(1 for byte in data if byte in (9, 10, 13) or 32 <= byte <= 126)
    return round(printable / len(data), 3)


def magic_info(data: bytes) -> dict[str, str]:
    """Hex/ASCII preview of the first bytes of ``data`` (file "magic")."""
    prefix = data[:MAGIC_PREVIEW_BYTES]
    ascii_preview = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in prefix)
    return {
        "hex": prefix.hex(" "),
        "ascii": ascii_preview,
    }


def guess_file_type(data: bytes, extension: str) -> str:
    """Best-effort human-readable file type from magic bytes and extension."""
    lowered = data[:TYPE_DETECTION_LOOKAHEAD_BYTES].lower()
    if data.startswith(b"MZ"):
        return "Windows PE executable"
    if data.startswith(b"\x7fELF"):
        return "Linux ELF executable"
    if data.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        return "Mach-O executable"
    if data.startswith(b"%PDF"):
        return "PDF document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP/OpenXML archive"
    if data.startswith(b"Rar!"):
        return "RAR archive"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF image"
    if data.startswith(b"#!"):
        return "Script"
    if b"<html" in lowered or b"<!doctype html" in lowered:
        return "HTML document"
    if extension in ARCHIVE_EXTENSIONS:
        return "Archive"
    if extension in DOCUMENT_EXTENSIONS or extension in MACRO_EXTENSIONS:
        return "Office/document"
    if printable_ratio(data[: TYPE_DETECTION_LOOKAHEAD_BYTES * 2]) > 0.85:
        return "Text"
    return "Unknown binary"


def parse_pe(data: bytes) -> dict[str, Any]:
    """Parse a minimal subset of the PE/COFF header, if present.

    Purely a passive binary parser (struct.unpack over a bytes buffer) - it
    never loads, maps or executes the file.
    """
    info: dict[str, Any] = {"is_pe": False, "sections": []}
    if len(data) < DOS_HEADER_MIN_SIZE or not data.startswith(b"MZ"):
        return info

    try:
        pe_offset = struct.unpack_from("<I", data, PE_OFFSET_FIELD_POSITION)[0]
        if pe_offset + COFF_HEADER_SIZE > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return info

        machine, section_count, timestamp = struct.unpack_from(
            "<HHI", data, pe_offset + COFF_HEADER_FIELDS_OFFSET
        )
        optional_size = struct.unpack_from("<H", data, pe_offset + OPTIONAL_HEADER_SIZE_OFFSET)[0]
        optional_offset = pe_offset + OPTIONAL_HEADER_START_OFFSET
        section_offset = optional_offset + optional_size
        optional_magic = (
            struct.unpack_from("<H", data, optional_offset)[0] if optional_offset + 2 <= len(data) else 0
        )

        subsystem = None
        if optional_magic in (
            IMAGE_NT_OPTIONAL_HDR32_MAGIC,
            IMAGE_NT_OPTIONAL_HDR64_MAGIC,
        ) and optional_offset + SUBSYSTEM_FIELD_END_OFFSET <= len(data):
            subsystem = struct.unpack_from("<H", data, optional_offset + SUBSYSTEM_FIELD_OFFSET)[0]

        info.update(
            {
                "is_pe": True,
                "machine": PE_MACHINE_NAMES.get(machine, hex(machine)),
                "section_count": section_count,
                "compile_time": datetime.fromtimestamp(timestamp).isoformat() if timestamp else "",
                "pe_format": "PE32+" if optional_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC else "PE32",
                "subsystem": PE_SUBSYSTEM_NAMES.get(subsystem, str(subsystem or "")),
            }
        )

        for index in range(min(section_count, MAX_PARSED_SECTIONS)):
            offset = section_offset + index * SECTION_HEADER_SIZE
            if offset + SECTION_HEADER_SIZE > len(data):
                break
            raw_name = data[offset : offset + SECTION_NAME_SIZE].split(b"\x00", 1)[0]
            name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", data, offset + SECTION_NAME_SIZE
            )
            section_data = data[raw_pointer : raw_pointer + raw_size]
            info["sections"].append(
                {
                    "name": name,
                    "virtual_address": hex(virtual_address),
                    "virtual_size": virtual_size,
                    "raw_size": raw_size,
                    "entropy": shannon_entropy(section_data),
                }
            )
    except (struct.error, OSError, OverflowError, ValueError):
        logger.debug("Failed to fully parse PE header", exc_info=True)
        return info

    return info


def extract_strings(data: bytes, limit: int = MAX_EXTRACTED_STRINGS) -> list[str]:
    """Extract up to ``limit`` distinct printable ASCII strings from ``data``."""
    values: list[str] = []
    pattern = rb"[ -~]{%d,}" % MIN_EXTRACTED_STRING_LENGTH
    for match in re.finditer(pattern, data[:STRING_SCAN_LIMIT_BYTES]):
        text = match.group(0).decode("utf-8", errors="replace")
        if text not in values:
            values.append(text)
        if len(values) >= limit:
            break
    return values


def double_extension(filename: str) -> bool:
    """Detect a "document.pdf.exe"-style disguised double extension."""
    lower = filename.lower()
    parts = lower.split(".")
    if len(parts) < 3:
        return False
    previous = f".{parts[-2]}"
    current = f".{parts[-1]}"
    return previous in DOCUMENT_EXTENSIONS | ARCHIVE_EXTENSIONS and current in EXECUTABLE_EXTENSIONS


def risk_from_signals(
    data: bytes,
    filename: str,
    extension: str,
    file_type: str,
    entropy: float,
    pe_info: dict[str, Any],
) -> dict[str, Any]:
    """Compute a heuristic 0-100 risk score with a breakdown of contributing signals."""
    score = 0
    signals: list[dict[str, Any]] = []
    lower_data = data[:RISK_SIGNAL_SCAN_LIMIT_BYTES].lower()

    def add(points: int, title: str, description: str) -> None:
        nonlocal score
        score += points
        signals.append(
            {
                "points": points,
                "title": title,
                "description": description,
            }
        )

    if extension in EXECUTABLE_EXTENSIONS:
        add(RISK_POINTS_EXECUTABLE_EXTENSION, "Виконуване розширення", f"Файл має розширення {extension}.")

    if extension in MACRO_EXTENSIONS:
        add(RISK_POINTS_MACRO_EXTENSION, "Office-файл з макросами", "Формат може містити VBA-макроси.")

    if double_extension(filename):
        add(
            RISK_POINTS_DOUBLE_EXTENSION,
            "Подвійне розширення",
            "Файл схожий на документ, але завершується виконуваним розширенням.",
        )

    if "executable" in file_type.lower():
        add(RISK_POINTS_EXECUTABLE_FORMAT, "Виконуваний формат", f"Вміст визначено як {file_type}.")

    if entropy >= HIGH_ENTROPY_THRESHOLD:
        add(
            RISK_POINTS_HIGH_ENTROPY,
            "Висока ентропія",
            "Файл може бути стиснений, зашифрований або упакований.",
        )

    for keyword in SCRIPT_KEYWORDS:
        if keyword in lower_data:
            add(
                RISK_POINTS_SUSPICIOUS_STRING,
                "Підозрілий рядок",
                f"Знайдено фрагмент: {keyword.decode('ascii', errors='replace')}",
            )
            break

    if pe_info.get("is_pe"):
        high_entropy_sections = [
            section["name"]
            for section in pe_info.get("sections", [])
            if section.get("entropy", 0) >= HIGH_ENTROPY_THRESHOLD
        ]
        if high_entropy_sections:
            add(
                RISK_POINTS_HIGH_ENTROPY_PE_SECTIONS,
                "PE-секції з високою ентропією",
                ", ".join(high_entropy_sections[:MAX_REPORTED_HIGH_ENTROPY_SECTIONS]),
            )

    if not data:
        add(RISK_POINTS_EMPTY_FILE, "Порожній файл", "Файл не містить даних.")

    score = min(score, 100)
    risk_level = risk_level_for_score(score)

    return {
        "score": score,
        "level": RISK_LEVEL_LABELS[risk_level],
        "signals": signals,
    }


def analyze_file_bytes(data: bytes, filename: str) -> dict[str, Any]:
    """Run the full static analysis pipeline over ``data`` and build a report.

    The file is never executed, opened by an external program, or
    interpreted as anything other than a passive byte buffer.
    """
    filename = os.path.basename(filename or "uploaded.bin")
    extension = os.path.splitext(filename)[1].lower()
    hashes = sha_values(data)
    mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    entropy = shannon_entropy(data)
    file_type = guess_file_type(data, extension)
    pe_info = parse_pe(data)
    risk = risk_from_signals(data, filename, extension, file_type, entropy, pe_info)

    logger.info(
        "Analyzed %s (%d bytes): risk=%s score=%d",
        filename,
        len(data),
        risk["level"],
        risk["score"],
    )

    metadata = {
        "filename": filename,
        "extension": extension,
        "size_bytes": len(data),
        "mime_type": mime_type,
        "file_type": file_type,
        "entropy": entropy,
        "printable_ratio": printable_ratio(data[:PRINTABLE_RATIO_SAMPLE_BYTES]),
        "magic": magic_info(data),
        "hashes": hashes,
        "pe": pe_info,
        "strings_preview": extract_strings(data),
    }

    return {
        "filename": filename,
        "extension": extension,
        "size_bytes": len(data),
        "mime_type": mime_type,
        "file_type": file_type,
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
        "entropy": entropy,
        "risk_level": risk["level"],
        "risk_score": risk["score"],
        "signals": risk["signals"],
        "metadata": metadata,
    }


def report_to_json(report: dict[str, Any]) -> str:
    """Serialize an analysis report to a pretty-printed JSON string."""
    return json.dumps(report, ensure_ascii=False, indent=2)
