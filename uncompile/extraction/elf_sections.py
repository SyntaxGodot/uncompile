"""Bounded ELF section inspection and extraction."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from uncompile.extraction import (
    ExtractedResource,
    ExtractionError,
    ExtractionResult,
    ResourceType,
)


DEFAULT_MAX_INPUT_SIZE = 512 * 1024 * 1024
DEFAULT_MAX_SECTIONS = 65_536
DEFAULT_MAX_SECTION_SIZE = 128 * 1024 * 1024
DEFAULT_MAX_TOTAL_SIZE = 512 * 1024 * 1024

SHT_NOBITS = 8
SHT_STRTAB = 3


def _read_input(
    source: bytes | bytearray | memoryview | str | Path,
    max_input_size: int,
) -> bytes:
    if max_input_size < 1:
        raise ValueError("max_input_size must be positive")

    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()

        if not path.is_file():
            raise FileNotFoundError(path)

        if path.stat().st_size > max_input_size:
            raise ExtractionError("ELF input exceeds configured size limit")

        with path.open("rb") as stream:
            data = stream.read(max_input_size + 1)

        if len(data) > max_input_size:
            raise ExtractionError("ELF input exceeds configured size limit")

        return data

    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)

        if len(data) > max_input_size:
            raise ExtractionError("ELF input exceeds configured size limit")

        return data

    raise TypeError("source must be bytes-like data or a filesystem path")


def _resource_type(name: str) -> ResourceType:
    if name in {".text", ".init", ".fini"}:
        return ResourceType.EXECUTABLE

    if name in {".rodata", ".data", ".bss", ".data.rel.ro"}:
        return ResourceType.OTHER

    if name.startswith((".debug_", ".zdebug_")):
        return ResourceType.OTHER

    if name in {".comment", ".note", ".interp"}:
        return ResourceType.TEXT

    if name in {".strtab", ".dynstr", ".shstrtab"}:
        return ResourceType.TEXT

    return ResourceType.OTHER


def _cstring(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        return ""

    end = table.find(b"\0", offset)

    if end < 0:
        end = len(table)

    return table[offset:end].decode("utf-8", errors="replace")


def inspect_elf_sections(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_input_size: int = DEFAULT_MAX_INPUT_SIZE,
    max_sections: int = DEFAULT_MAX_SECTIONS,
) -> list[dict[str, Any]]:
    """Return ELF section metadata without extracting section contents."""
    data = _read_input(source, max_input_size)

    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ExtractionError("Input is not an ELF file")

    elf_class = data[4]
    encoding = data[5]

    if elf_class not in (1, 2):
        raise ExtractionError("Unsupported ELF class")

    if encoding not in (1, 2):
        raise ExtractionError("Unsupported ELF byte order")

    endian = "<" if encoding == 1 else ">"
    is_64 = elf_class == 2

    header_format = endian + (
        "HHIQQQIHHHHHH" if is_64 else "HHIIIIIHHHHHH"
    )
    header_size = struct.calcsize(header_format)

    if len(data) < 16 + header_size:
        raise ExtractionError("Truncated ELF header")

    header = struct.unpack_from(header_format, data, 16)

    if is_64:
        section_offset = header[5]
        section_entry_size = header[10]
        section_count = header[11]
        string_table_index = header[12]
        expected_entry_size = 64
    else:
        section_offset = header[5]
        section_entry_size = header[10]
        section_count = header[11]
        string_table_index = header[12]
        expected_entry_size = 40

    if section_count == 0:
        return []

    if section_count > max_sections:
        raise ExtractionError("ELF contains too many sections")

    if section_entry_size < expected_entry_size:
        raise ExtractionError("Invalid ELF section-header entry size")

    table_end = section_offset + section_count * section_entry_size

    if section_offset < 0 or table_end > len(data):
        raise ExtractionError("ELF section table exceeds file bounds")

    section_format = endian + (
        "IIQQQQIIQQ" if is_64 else "IIIIIIIIII"
    )

    sections: list[dict[str, Any]] = []

    for index in range(section_count):
        offset = section_offset + index * section_entry_size
        values = struct.unpack_from(section_format, data, offset)

        if is_64:
            (
                name_index, section_type, flags, address,
                file_offset, size, link, info, alignment, entry_size,
            ) = values
        else:
            (
                name_index, section_type, flags, address,
                file_offset, size, link, info, alignment, entry_size,
            ) = values

        if section_type != SHT_NOBITS:
            if file_offset > len(data) or size > len(data) - file_offset:
                raise ExtractionError(
                    f"ELF section {index} exceeds file bounds"
                )

        sections.append(
            {
                "index": index,
                "name_index": name_index,
                "name": "",
                "type": section_type,
                "flags": flags,
                "virtual_address": address,
                "file_offset": file_offset,
                "size": size,
                "link": link,
                "info": info,
                "alignment": alignment,
                "entry_size": entry_size,
                "is_nobits": section_type == SHT_NOBITS,
            }
        )

    if string_table_index >= len(sections):
        raise ExtractionError("Invalid ELF section-name string-table index")

    string_section = sections[string_table_index]

    if string_section["type"] != SHT_STRTAB:
        raise ExtractionError("ELF section-name table is not a string table")

    start = string_section["file_offset"]
    end = start + string_section["size"]
    name_table = data[start:end]

    for section in sections:
        section["name"] = _cstring(
            name_table,
            section["name_index"],
        )

    return sections


def extract_elf_sections(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_input_size: int = DEFAULT_MAX_INPUT_SIZE,
    max_sections: int = DEFAULT_MAX_SECTIONS,
    max_section_size: int = DEFAULT_MAX_SECTION_SIZE,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
) -> ExtractionResult:
    """Extract bounded file-backed ELF sections into memory."""
    if min(max_sections, max_section_size, max_total_size) < 1:
        raise ValueError("Extraction limits must be positive")

    data = _read_input(source, max_input_size)

    sections = inspect_elf_sections(
        data,
        max_input_size=max_input_size,
        max_sections=max_sections,
    )

    resources: list[ExtractedResource] = []
    warnings: list[str] = []
    total_size = 0

    for section in sections:
        name = section["name"] or f"section_{section['index']}"

        if section["is_nobits"]:
            warnings.append(
                f"Skipped memory-only section: {name}"
            )
            continue

        size = section["size"]

        if size == 0:
            continue

        if size > max_section_size:
            warnings.append(f"Skipped oversized section: {name}")
            continue

        if total_size + size > max_total_size:
            warnings.append("Total ELF section extraction limit reached")
            break

        offset = section["file_offset"]
        payload = data[offset:offset + size]

        resources.append(
            ExtractedResource(
                name=name,
                resource_type=_resource_type(name),
                data=payload,
                source_offset=offset,
                original_path=name,
            )
        )

        total_size += len(payload)

    return ExtractionResult(
        source_format="elf",
        resources=tuple(resources),
        warnings=tuple(warnings),
    )


__all__ = [
    "inspect_elf_sections",
    "extract_elf_sections",
]
