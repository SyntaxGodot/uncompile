"""Normalized binary metadata extraction."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from uncompile.analysis.detector import detect_binary
from uncompile.models import (
    Architecture,
    BinaryFormat,
    BinaryKind,
    BinaryMetadataModel,
    Endianness,
)


class MetadataExtractionError(ValueError):
    """Raised when binary metadata cannot be extracted."""


def _read_input(
    source: bytes | bytearray | memoryview | str | Path,
    max_size_bytes: int,
) -> tuple[bytes, str]:
    if max_size_bytes < 1:
        raise ValueError("max_size_bytes must be positive")

    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()

        if not path.is_file():
            raise FileNotFoundError(path)

        size = path.stat().st_size

        if size > max_size_bytes:
            raise MetadataExtractionError("Binary exceeds configured size limit")

        with path.open("rb") as stream:
            data = stream.read(max_size_bytes + 1)

        if len(data) > max_size_bytes:
            raise MetadataExtractionError("Binary exceeds configured size limit")

        return data, path.name

    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)

        if len(data) > max_size_bytes:
            raise MetadataExtractionError("Binary exceeds configured size limit")

        return data, "memory.bin"

    raise TypeError("source must be bytes-like data or a filesystem path")


def _elf_metadata(data: bytes) -> dict[str, object]:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return {}

    elf_class = data[4]
    encoding = data[5]

    if elf_class not in (1, 2) or encoding not in (1, 2):
        return {}

    endian = "<" if encoding == 1 else ">"
    machine = struct.unpack_from(endian + "H", data, 18)[0]

    architecture_map = {
        3: Architecture.X86,
        40: Architecture.ARM,
        62: Architecture.X86_64,
        183: Architecture.ARM64,
        8: Architecture.MIPS,
        20: Architecture.POWERPC,
        21: Architecture.POWERPC,
        243: Architecture.RISCV,
    }

    metadata: dict[str, object] = {
        "architecture": architecture_map.get(machine, Architecture.UNKNOWN),
        "endianness": (
            Endianness.LITTLE if encoding == 1 else Endianness.BIG
        ),
        "bitness": 32 if elf_class == 1 else 64,
    }

    if len(data) >= 18:
        elf_type = struct.unpack_from(endian + "H", data, 16)[0]

        kind_map = {
            1: BinaryKind.OBJECT,
            2: BinaryKind.EXECUTABLE,
            3: BinaryKind.SHARED_LIBRARY,
        }

        metadata["kind"] = kind_map.get(elf_type, BinaryKind.UNKNOWN)

    if elf_class == 1 and len(data) >= 28:
        metadata["entry_point"] = struct.unpack_from(
            endian + "I", data, 24
        )[0]
    elif elf_class == 2 and len(data) >= 32:
        metadata["entry_point"] = struct.unpack_from(
            endian + "Q", data, 24
        )[0]

    return metadata


def _pe_metadata(data: bytes) -> dict[str, object]:
    if len(data) < 64 or data[:2] != b"MZ":
        return {}

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]

    if pe_offset > len(data) - 24:
        return {}

    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        return {}

    coff_offset = pe_offset + 4
    machine, section_count = struct.unpack_from("<HH", data, coff_offset)
    optional_size = struct.unpack_from("<H", data, coff_offset + 16)[0]

    architecture_map = {
        0x014C: Architecture.X86,
        0x8664: Architecture.X86_64,
        0x01C0: Architecture.ARM,
        0x01C4: Architecture.ARM,
        0xAA64: Architecture.ARM64,
    }

    result: dict[str, object] = {
        "architecture": architecture_map.get(machine, Architecture.UNKNOWN),
        "endianness": Endianness.LITTLE,
        "sections_count": section_count,
        "kind": BinaryKind.EXECUTABLE,
    }

    optional_offset = coff_offset + 20

    if optional_size < 2 or optional_offset + optional_size > len(data):
        return result

    magic = struct.unpack_from("<H", data, optional_offset)[0]

    if magic == 0x10B:
        bitness = 32
        entry_offset = 16
        image_base_offset = 28
        image_base_format = "I"
    elif magic == 0x20B:
        bitness = 64
        entry_offset = 16
        image_base_offset = 24
        image_base_format = "Q"
    else:
        return result

    result["bitness"] = bitness

    if optional_size >= entry_offset + 4:
        result["entry_point"] = struct.unpack_from(
            "<I", data, optional_offset + entry_offset
        )[0]

    base_size = struct.calcsize("<" + image_base_format)

    if optional_size >= image_base_offset + base_size:
        result["image_base"] = struct.unpack_from(
            "<" + image_base_format,
            data,
            optional_offset + image_base_offset,
        )[0]

    return result


def _wasm_metadata(data: bytes) -> dict[str, object]:
    if not data.startswith(b"\x00asm\x01\x00\x00\x00"):
        return {}

    return {
        "architecture": Architecture.WASM32,
        "endianness": Endianness.LITTLE,
        "bitness": 32,
        "kind": BinaryKind.EXECUTABLE,
    }


def extract_metadata(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_size_bytes: int = 512 * 1024 * 1024,
) -> BinaryMetadataModel:
    """Extract normalized metadata without executing the input binary."""
    data, file_name = _read_input(source, max_size_bytes)

    if not data:
        raise MetadataExtractionError("Cannot analyze an empty binary")

    binary_format = detect_binary(data, max_size_bytes=max_size_bytes)

    if binary_format == BinaryFormat.UNKNOWN:
        raise MetadataExtractionError("Unsupported or unrecognized binary format")

    metadata: dict[str, object] = {}

    if binary_format == BinaryFormat.ELF:
        metadata = _elf_metadata(data)
    elif binary_format == BinaryFormat.PE:
        metadata = _pe_metadata(data)
    elif binary_format == BinaryFormat.WASM:
        metadata = _wasm_metadata(data)

    return BinaryMetadataModel(
        file_name=file_name,
        file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        format=binary_format,
        **metadata,
    )


__all__ = [
    "MetadataExtractionError",
    "extract_metadata",
]
