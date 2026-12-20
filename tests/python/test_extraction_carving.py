"""Tests for bounded embedded-file carving."""

import hashlib
import struct

from uncompile.extraction.carving import (
    CarvingOptions,
    carve_embedded_files,
)


def make_png() -> bytes:
    """Create a minimal structurally recognizable PNG candidate."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = (
        struct.pack(">I", 13)
        + b"IHDR"
        + struct.pack(">II", 1, 1)
        + bytes([8, 2, 0, 0, 0])
        + b"\x00\x00\x00\x00"
    )
    iend = b"\x00\x00\x00\x00IEND\xaeB`\x82"
    return signature + ihdr + iend


def test_carves_embedded_png() -> None:
    png = make_png()
    source = b"prefix-data" + png + b"trailing-data"

    result = carve_embedded_files(source)

    assert len(result.resources) == 1
    resource = result.resources[0]
    assert resource.name.endswith(".png")
    assert resource.data == png
    assert resource.offset == len(b"prefix-data")


def test_ignores_unknown_data() -> None:
    result = carve_embedded_files(b"ordinary binary data without signatures")

    assert result.resources == []


def test_rejects_truncated_png() -> None:
    source = b"prefix" + b"\x89PNG\r\n\x1a\n" + b"short"

    result = carve_embedded_files(source)

    assert result.resources == []
    assert any("Rejected" in warning for warning in result.warnings)


def test_scan_limit_is_reported() -> None:
    result = carve_embedded_files(
        b"A" * 100 + b"\x89PNG\r\n\x1a\n",
        CarvingOptions(
            max_input_size=1024,
            max_scan_bytes=32,
        ),
    )

    assert any("Scanning stopped" in warning for warning in result.warnings)


def test_input_size_limit_raises() -> None:
    try:
        carve_embedded_files(
            b"A" * 100,
            CarvingOptions(max_input_size=32),
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Expected input size limit error")


def test_max_file_count_is_respected() -> None:
    png = make_png()
    source = png + b"\x00" + png + b"\x00" + png

    result = carve_embedded_files(
        source,
        CarvingOptions(max_files=2),
    )

    assert len(result.resources) <= 2
    assert any("Maximum carved-file count" in warning for warning in result.warnings)


def test_sha256_matches_extracted_payload() -> None:
    png = make_png()
    result = carve_embedded_files(png)

    assert len(result.resources) == 1

    resource = result.resources[0]
    expected = hashlib.sha256(resource.data).hexdigest()

    assert resource.metadata["sha256"] == expected


def test_multiple_signatures_are_ordered_by_offset() -> None:
    png = make_png()
    source = b"A" * 10 + png + b"B" * 20 + png

    result = carve_embedded_files(source)

    offsets = [resource.offset for resource in result.resources]

    assert offsets == sorted(offsets)
    assert len(offsets) == 2


def test_empty_input_is_supported() -> None:
    result = carve_embedded_files(b"")

    assert result.resources == []
    assert result.warnings == []


def test_invalid_input_type_is_rejected() -> None:
    try:
        carve_embedded_files(123)  # type: ignore[arg-type]
    except ValueError:
        pass
    else:
        raise AssertionError("Expected invalid input error")
