"""Tests for PE resource directory extraction."""

import struct

import pytest

from uncompile.extraction.pe_resources import (
    extract_pe_resources,
)


def make_pe_with_resource() -> bytes:
    """Build a minimal PE32 image with one resource directory and payload."""
    data = bytearray(0x800)

    # DOS header and PE signature.
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"

    # COFF header: i386, one section, 224-byte optional header.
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
    struct.pack_into("<H", data, optional, 0x10B)  # PE32
    struct.pack_into("<I", data, optional + 92, 16)  # NumberOfRvaAndSizes

    # Resource directory data directory: RVA 0x1000, size 0x100.
    struct.pack_into("<II", data, optional + 96 + 2 * 8, 0x1000, 0x100)

    # One section maps RVA 0x1000 to file offset 0x200.
    section = optional + 224
    data[section:section + 8] = b".rsrc\x00\x00\x00"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x40000040)

    # Root resource directory: one ID entry.
    resource = 0x200
    struct.pack_into("<IIHHHH", data, resource, 0, 0, 0, 0, 0, 1)

    # Entry ID 10, points to a data entry at relative offset 0x20.
    struct.pack_into("<II", data, resource + 16, 10, 0x20)

    # IMAGE_RESOURCE_DATA_ENTRY: payload RVA 0x1080, size 4.
    struct.pack_into("<IIII", data, resource + 0x20, 0x1080, 4, 0, 0)

    # Resource payload.
    data[0x280:0x284] = b"ICON"

    return bytes(data)


def test_extracts_pe_resource_payload() -> None:
    result = extract_pe_resources(make_pe_with_resource())

    assert result is not None
    assert result.resources
    assert any(resource.data == b"ICON" for resource in result.resources)


def test_returns_empty_for_pe_without_resource_directory() -> None:
    data = bytearray(make_pe_with_resource())

    # Clear the resource data-directory entry.
    struct.pack_into("<II", data, 0x98 + 96 + 2 * 8, 0, 0)

    result = extract_pe_resources(bytes(data))

    assert result.resources == []


def test_rejects_invalid_dos_signature() -> None:
    data = bytearray(make_pe_with_resource())
    data[:2] = b"ZZ"

    result = extract_pe_resources(bytes(data))

    assert not result.success or result.resources == []


def test_rejects_invalid_pe_offset() -> None:
    data = bytearray(make_pe_with_resource())
    struct.pack_into("<I", data, 0x3C, 0x7FFFFFFF)

    result = extract_pe_resources(bytes(data))

    assert not result.success or result.resources == []


def test_handles_truncated_input() -> None:
    data = make_pe_with_resource()[:120]

    result = extract_pe_resources(data)

    assert not result.success or result.resources == []


def test_rejects_input_over_configured_limit() -> None:
    data = make_pe_with_resource()

    with pytest.raises((ValueError, OSError)):
        extract_pe_resources(data, max_input_size=64)


def test_does_not_read_payload_beyond_file_bounds() -> None:
    data = bytearray(make_pe_with_resource())

    # Point the resource data entry beyond the end of the file.
    struct.pack_into("<I", data, 0x220, 0x1FFF)
    struct.pack_into("<I", data, 0x224, 0x100)

    result = extract_pe_resources(bytes(data))

    assert not any(
        resource.data == bytes(0x100)
        for resource in result.resources
    )


def test_handles_resource_directory_with_no_entries() -> None:
    data = bytearray(make_pe_with_resource())

    # Set the root directory's ID and named entry counts to zero.
    struct.pack_into("<HH", data, 0x20C, 0, 0)

    result = extract_pe_resources(bytes(data))

    assert result.resources == []
