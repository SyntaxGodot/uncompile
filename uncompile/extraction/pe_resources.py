"""Bounded extraction of embedded Windows PE resources."""

from __future__ import annotations

import struct
from pathlib import Path

from uncompile.extraction import (
    ExtractedResource,
    ExtractionError,
    ExtractionResult,
    ResourceType,
)


DEFAULT_MAX_INPUT_SIZE = 512 * 1024 * 1024
DEFAULT_MAX_RESOURCES = 10_000
DEFAULT_MAX_RESOURCE_SIZE = 64 * 1024 * 1024
DEFAULT_MAX_TOTAL_SIZE = 512 * 1024 * 1024


_RESOURCE_NAMES = {
    1: "cursor",
    2: "bitmap",
    3: "icon",
    4: "menu",
    5: "dialog",
    6: "string_table",
    7: "font_directory",
    8: "font",
    9: "accelerator",
    10: "raw_data",
    11: "message_table",
    12: "group_cursor",
    14: "group_icon",
    16: "version",
    17: "dialog_include",
    19: "plug_and_play",
    20: "vxd",
    21: "animated_cursor",
    22: "animated_icon",
    23: "html",
    24: "manifest",
}


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ExtractionError("Truncated PE resource structure")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ExtractionError("Truncated PE resource structure")
    return struct.unpack_from("<I", data, offset)[0]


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
            raise ExtractionError("PE input exceeds configured size limit")

        with path.open("rb") as stream:
            data = stream.read(max_input_size + 1)

        if len(data) > max_input_size:
            raise ExtractionError("PE input exceeds configured size limit")

        return data

    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)

        if len(data) > max_input_size:
            raise ExtractionError("PE input exceeds configured size limit")

        return data

    raise TypeError("source must be bytes-like data or a filesystem path")


def _parse_sections(
    data: bytes,
    section_table: int,
    count: int,
) -> list[tuple[int, int, int, int]]:
    if count > 4096:
        raise ExtractionError("Unreasonable PE section count")

    sections = []

    for index in range(count):
        offset = section_table + index * 40

        if offset + 40 > len(data):
            raise ExtractionError("Truncated PE section table")

        virtual_size = _u32(data, offset + 8)
        virtual_address = _u32(data, offset + 12)
        raw_size = _u32(data, offset + 16)
        raw_pointer = _u32(data, offset + 20)

        if raw_size and raw_pointer + raw_size > len(data):
            raise ExtractionError("PE section raw data exceeds file bounds")

        sections.append(
            (virtual_address, virtual_size, raw_pointer, raw_size)
        )

    return sections


def _rva_to_offset(
    rva: int,
    size: int,
    sections: list[tuple[int, int, int, int]],
    file_size: int,
    headers_size: int,
) -> int:
    if rva < 0 or size < 0:
        raise ExtractionError("Negative PE resource address or size")

    if rva < headers_size and rva + size <= min(headers_size, file_size):
        return rva

    for virtual_address, virtual_size, raw_pointer, raw_size in sections:
        span = max(virtual_size, raw_size)

        if virtual_address <= rva < virtual_address + span:
            delta = rva - virtual_address

            if delta + size > raw_size:
                raise ExtractionError(
                    "PE resource points outside section raw data"
                )

            offset = raw_pointer + delta

            if offset + size > file_size:
                raise ExtractionError("PE resource exceeds file bounds")

            return offset

    raise ExtractionError(f"Unmapped PE RVA: 0x{rva:x}")


def _resource_label(value: int, data: bytes, base: int) -> str:
    if value & 0x80000000:
        name_offset = base + (value & 0x7FFFFFFF)
        length = _u16(data, name_offset)

        if length > 1024:
            raise ExtractionError("PE resource name is too long")

        start = name_offset + 2
        end = start + length * 2

        if end > len(data):
            raise ExtractionError("Truncated PE resource name")

        try:
            return data[start:end].decode("utf-16le")
        except UnicodeDecodeError as exc:
            raise ExtractionError("Invalid PE resource name") from exc

    identifier = value & 0xFFFF
    return _RESOURCE_NAMES.get(identifier, f"id_{identifier}")


def _resource_type(label: str) -> ResourceType:
    normalized = label.lower()

    if normalized in {"icon", "group_icon", "bitmap"}:
        return ResourceType.IMAGE
    if normalized in {"font", "font_directory"}:
        return ResourceType.FONT
    if normalized == "manifest":
        return ResourceType.CONFIGURATION
    if normalized in {"html", "string_table", "message_table"}:
        return ResourceType.TEXT

    return ResourceType.OTHER


def extract_pe_resources(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_input_size: int = DEFAULT_MAX_INPUT_SIZE,
    max_resources: int = DEFAULT_MAX_RESOURCES,
    max_resource_size: int = DEFAULT_MAX_RESOURCE_SIZE,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
) -> ExtractionResult:
    """Extract bounded leaf resources from a PE resource directory."""
    if min(max_resources, max_resource_size, max_total_size) < 1:
        raise ValueError("Resource limits must be positive")

    data = _read_input(source, max_input_size)

    if len(data) < 64 or data[:2] != b"MZ":
        raise ExtractionError("Input is not a valid PE image")

    pe_offset = _u32(data, 0x3C)

    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ExtractionError("Invalid PE signature")

    coff = pe_offset + 4
    section_count = _u16(data, coff + 2)
    optional_size = _u16(data, coff + 16)
    optional = coff + 20

    if optional + optional_size > len(data):
        raise ExtractionError("Truncated PE optional header")

    magic = _u16(data, optional)

    if magic == 0x10B:
        directory_offset = optional + 96
        number_directories_offset = optional + 92
    elif magic == 0x20B:
        directory_offset = optional + 112
        number_directories_offset = optional + 108
    else:
        raise ExtractionError("Unsupported PE optional-header format")

    number_directories = _u32(data, number_directories_offset)

    if number_directories <= 2 or directory_offset + 24 > optional + optional_size:
        return ExtractionResult(
            source_format="pe",
            resources=(),
            warnings=("PE image has no resource data directory",),
        )

    resource_rva = _u32(data, directory_offset + 16)
    resource_size = _u32(data, directory_offset + 20)

    if resource_rva == 0 or resource_size == 0:
        return ExtractionResult(
            source_format="pe",
            resources=(),
            warnings=("PE resource directory is empty",),
        )

    headers_size = _u32(data, optional + 60)
    section_table = optional + optional_size
    sections = _parse_sections(data, section_table, section_count)

    resource_base = _rva_to_offset(
        resource_rva,
        min(resource_size, 16),
        sections,
        len(data),
        headers_size,
    )

    resources: list[ExtractedResource] = []
    warnings: list[str] = []
    total_size = 0
    visited: set[int] = set()

    def walk(relative_offset: int, depth: int, labels: tuple[str, ...]) -> None:
        nonlocal total_size

        if depth > 3:
            warnings.append("Resource directory nesting exceeds supported depth")
            return

        if relative_offset in visited:
            warnings.append("Repeated or cyclic resource directory entry skipped")
            return

        visited.add(relative_offset)
        directory = resource_base + relative_offset

        if directory < resource_base or directory + 16 > len(data):
            warnings.append("Resource directory entry exceeds file bounds")
            return

        named_count = _u16(data, directory + 12)
        id_count = _u16(data, directory + 14)
        entry_count = named_count + id_count

        if entry_count > max_resources:
            warnings.append("Resource directory contains too many entries")
            return

        entries_start = directory + 16
        entries_end = entries_start + entry_count * 8

        if entries_end > len(data):
            warnings.append("Truncated resource directory entries")
            return

        for index in range(entry_count):
            if len(resources) >= max_resources:
                warnings.append("Maximum resource count reached")
                return

            entry_offset = entries_start + index * 8
            name_value = _u32(data, entry_offset)
            target_value = _u32(data, entry_offset + 4)

            try:
                label = _resource_label(name_value, data, resource_base)
            except ExtractionError as exc:
                warnings.append(str(exc))
                continue

            current_labels = labels + (label,)
            relative_target = target_value & 0x7FFFFFFF

            if target_value & 0x80000000:
                walk(relative_target, depth + 1, current_labels)
                continue

            data_entry = resource_base + relative_target

            if data_entry < resource_base or data_entry + 16 > len(data):
                warnings.append("Resource data entry exceeds file bounds")
                continue

            payload_rva = _u32(data, data_entry)
            payload_size = _u32(data, data_entry + 4)

            if payload_size > max_resource_size:
                warnings.append(
                    f"Skipped oversized resource: {'/'.join(current_labels)}"
                )
                continue

            if total_size + payload_size > max_total_size:
                warnings.append("Total resource extraction size limit reached")
                return

            try:
                payload_offset = _rva_to_offset(
                    payload_rva,
                    payload_size,
                    sections,
                    len(data),
                    headers_size,
                )
            except ExtractionError as exc:
                warnings.append(str(exc))
                continue

            payload = data[payload_offset:payload_offset + payload_size]
            name = "/".join(current_labels)

            resources.append(
                ExtractedResource(
                    name=name,
                    resource_type=_resource_type(current_labels[0]),
                    data=payload,
                    source_offset=payload_offset,
                    original_path=name,
                )
            )

            total_size += len(payload)

    walk(0, 0, ())

    return ExtractionResult(
        source_format="pe",
        resources=tuple(resources),
        warnings=tuple(warnings),
    )


__all__ = ["extract_pe_resources"]
