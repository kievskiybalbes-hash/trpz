import hashlib
import json
import math
import mimetypes
import os
import re
import struct
from datetime import datetime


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


def sha_values(data):
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def shannon_entropy(data):
    if not data:
        return 0.0

    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    entropy = 0.0
    length = len(data)
    for count in counts:
        if count:
            probability = count / length
            entropy -= probability * math.log2(probability)
    return round(entropy, 3)


def printable_ratio(data):
    if not data:
        return 0.0
    printable = sum(1 for byte in data if byte in (9, 10, 13) or 32 <= byte <= 126)
    return round(printable / len(data), 3)


def magic_info(data):
    prefix = data[:32]
    ascii_preview = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in prefix)
    return {
        "hex": prefix.hex(" "),
        "ascii": ascii_preview,
    }


def guess_file_type(data, extension):
    lowered = data[:4096].lower()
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
    if printable_ratio(data[:8192]) > 0.85:
        return "Text"
    return "Unknown binary"


def parse_pe(data):
    info = {"is_pe": False, "sections": []}
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return info

    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return info

        machine, section_count, timestamp = struct.unpack_from("<HHI", data, pe_offset + 4)
        optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
        optional_offset = pe_offset + 24
        section_offset = optional_offset + optional_size
        optional_magic = (
            struct.unpack_from("<H", data, optional_offset)[0]
            if optional_offset + 2 <= len(data)
            else 0
        )

        machine_names = {
            0x014C: "x86",
            0x8664: "x64",
            0x01C0: "ARM",
            0xAA64: "ARM64",
        }
        subsystem_names = {
            1: "Native",
            2: "Windows GUI",
            3: "Windows CUI",
            9: "Windows CE GUI",
            10: "EFI application",
        }
        subsystem = None
        if optional_magic == 0x10B and optional_offset + 70 <= len(data):
            subsystem = struct.unpack_from("<H", data, optional_offset + 68)[0]
        elif optional_magic == 0x20B and optional_offset + 70 <= len(data):
            subsystem = struct.unpack_from("<H", data, optional_offset + 68)[0]

        info.update(
            {
                "is_pe": True,
                "machine": machine_names.get(machine, hex(machine)),
                "section_count": section_count,
                "compile_time": datetime.fromtimestamp(timestamp).isoformat()
                if timestamp
                else "",
                "pe_format": "PE32+" if optional_magic == 0x20B else "PE32",
                "subsystem": subsystem_names.get(subsystem, str(subsystem or "")),
            }
        )

        for index in range(min(section_count, 32)):
            offset = section_offset + index * 40
            if offset + 40 > len(data):
                break
            raw_name = data[offset : offset + 8].split(b"\x00", 1)[0]
            name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", data, offset + 8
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
        return info

    return info


def extract_strings(data, limit=20):
    values = []
    for match in re.finditer(rb"[ -~]{5,}", data[:128 * 1024]):
        text = match.group(0).decode("utf-8", errors="replace")
        if text not in values:
            values.append(text)
        if len(values) >= limit:
            break
    return values


def double_extension(filename):
    lower = filename.lower()
    parts = lower.split(".")
    if len(parts) < 3:
        return False
    previous = f".{parts[-2]}"
    current = f".{parts[-1]}"
    return previous in DOCUMENT_EXTENSIONS | ARCHIVE_EXTENSIONS and current in EXECUTABLE_EXTENSIONS


def risk_from_signals(data, filename, extension, file_type, entropy, pe_info):
    score = 0
    signals = []
    lower_data = data[:256 * 1024].lower()

    def add(points, title, description):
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
        add(20, "Виконуване розширення", f"Файл має розширення {extension}.")

    if extension in MACRO_EXTENSIONS:
        add(18, "Office-файл з макросами", "Формат може містити VBA-макроси.")

    if double_extension(filename):
        add(25, "Подвійне розширення", "Файл схожий на документ, але завершується виконуваним розширенням.")

    if "executable" in file_type.lower():
        add(25, "Виконуваний формат", f"Вміст визначено як {file_type}.")

    if entropy >= 7.2:
        add(15, "Висока ентропія", "Файл може бути стиснений, зашифрований або упакований.")

    for keyword in SCRIPT_KEYWORDS:
        if keyword in lower_data:
            add(12, "Підозрілий рядок", f"Знайдено фрагмент: {keyword.decode('ascii', errors='replace')}")
            break

    if pe_info.get("is_pe"):
        high_entropy_sections = [
            section["name"]
            for section in pe_info.get("sections", [])
            if section.get("entropy", 0) >= 7.2
        ]
        if high_entropy_sections:
            add(
                12,
                "PE-секції з високою ентропією",
                ", ".join(high_entropy_sections[:5]),
            )

    if not data:
        add(5, "Порожній файл", "Файл не містить даних.")

    score = min(score, 100)
    if score >= 60:
        risk_level = "Високий ризик"
    elif score >= 25:
        risk_level = "Середній ризик"
    else:
        risk_level = "Низький ризик"

    return {
        "score": score,
        "level": risk_level,
        "signals": signals,
    }


def analyze_file_bytes(data, filename):
    filename = os.path.basename(filename or "uploaded.bin")
    extension = os.path.splitext(filename)[1].lower()
    hashes = sha_values(data)
    mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    entropy = shannon_entropy(data)
    file_type = guess_file_type(data, extension)
    pe_info = parse_pe(data)
    risk = risk_from_signals(data, filename, extension, file_type, entropy, pe_info)

    metadata = {
        "filename": filename,
        "extension": extension,
        "size_bytes": len(data),
        "mime_type": mime_type,
        "file_type": file_type,
        "entropy": entropy,
        "printable_ratio": printable_ratio(data[:128 * 1024]),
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


def report_to_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2)
