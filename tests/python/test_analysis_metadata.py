"""Tests for binary metadata extraction."""

import struct

import pytest

from uncompile.analysis.metadata import extract_metadata


def make_elf64() -> bytes:
    """Create a minimal ELF64 little-endian executable header."""
    data = bytearray(64)
    data[:16] = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0])
        + bytes(7)
    )

    struct.pack_into(
        "<HHIQQQIHHHHHH",
        data,
        16,
        2,       # ET_EXEC
        62,      # x86-64
        1,
        0x400000,
        0,
        0,
        0,
        64,
        0,
        0,
        0,
        0,
        0,
    )
    return bytes(data)


def make_pe32() -> bytes:
    """Create a minimal PE32 image with one section."""
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"

    struct.pack_into(
        "<HHIIIHH",
        data,
        0x84,
        0x14C,
        1,
        0,
        0,
        0,
        224,
        0x0102,
    )

    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<I", data, optional + 28, 0x400000)
    struct.pack_into("<I", data, optional + 56, 0x2000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<I", data, optional + 92, 16)

    section = optional + 224
    data[section:section + 8] = b".text\x00\x00\x00"
    struct.pack_into(
        "<IIII",
        data,
        section + 8,
        0x100,
        0x1000,
        0x200,
        0x200,
    )
    struct.pack_into("<I", data, section + 36, 0x60000020)

    return bytes(data)


def test_extracts_elf64_metadata() -> None:
    metadata = extract_metadata(make_elf64())

    assert metadata.format.value.lower() == "elf"
    assert metadata.architecture is not None
    assert metadata.entry_point == 0x400000


def test_extracts_pe32_metadata() -> None:
    metadata = extract_metadata(make_pe32())

    assert metadata.format.value.lower() == "pe"
    assert metadata.entry_point == 0x1000
    assert metadata.bitness == 32


def test_extracts_wasm_metadata() -> None:
    metadata = extract_metadata(b"\x00asm\x01\x00\x00\x00")

    assert metadata.format.value.lower() in {"wasm", "webassembly"}


def test_rejects_unknown_binary_format() -> None:
    with pytest.raises((ValueError, RuntimeError)):
        extract_metadata(b"not an executable")


def test_rejects_truncated_elf_header() -> None:
    with pytest.raises((ValueError, RuntimeError)):
        extract_metadata(b"\x7fELF" + bytes(8))


def test_rejects_invalid_pe_offset() -> None:
    data = bytearray(make_pe32())
    struct.pack_into("<I", data, 0x3C, 0x7FFFFFFF)

    with pytest.raises((ValueError, RuntimeError)):
        extract_metadata(bytes(data))


def test_rejects_unsupported_elf_class() -> None:
    data = bytearray(make_elf64())
    data[4] = 3

    with pytest.raises((ValueError, RuntimeError)):
        extract_metadata(bytes(data))


def test_rejects_input_over_configured_limit(tmp_path) -> None:
    source = tmp_path / "large.bin"
    source.write_bytes(b"A" * 128)

    with pytest.raises((ValueError, RuntimeError)):
        extract_metadata(source, max_input_size=32)


def test_metadata_contains_source_size() -> None:
    data = make_elf64()
    metadata = extract_metadata(data)

    assert metadata.file_size == len(data)


def test_metadata_contains_sha256() -> None:
    import hashlib

    data = make_elf64()
    metadata = extract_metadata(data)

    assert metadata.sha256 == hashlib.sha256(data).hexdigest()
