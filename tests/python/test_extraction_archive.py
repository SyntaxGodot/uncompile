"""Tests for bounded ZIP archive inspection and extraction."""

import io
import zipfile

import pytest

from uncompile.extraction.archive import (
    ArchiveError,
    inspect_zip,
    extract_zip_to_directory,
)


def make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)

    return buffer.getvalue()


def test_inspects_zip_entries() -> None:
    data = make_zip({
        "assets/config.json": b'{"enabled":true}',
        "textures/readme.txt": b"texture metadata",
    })

    result = inspect_zip(data)

    names = {resource.name for resource in result.resources}
    assert "assets/config.json" in names
    assert "textures/readme.txt" in names


def test_inspection_records_resource_sizes() -> None:
    payload = b"archive payload"
    result = inspect_zip(make_zip({"data.bin": payload}))

    resource = next(
        item for item in result.resources
        if item.name == "data.bin"
    )

    assert resource.size == len(payload)


def test_extracts_files_into_destination(tmp_path) -> None:
    data = make_zip({
        "assets/config.json": b'{"version":1}',
        "data.bin": b"\x00\x01\x02",
    })

    result = extract_zip_to_directory(data, tmp_path)

    assert result.success
    assert (tmp_path / "assets" / "config.json").read_bytes() == b'{"version":1}'
    assert (tmp_path / "data.bin").read_bytes() == b"\x00\x01\x02"


@pytest.mark.parametrize(
    "name",
    [
        "../outside.txt",
        "/absolute.txt",
        "C:/outside.txt",
        "assets/../../outside.txt",
    ],
)
def test_rejects_path_traversal(name: str) -> None:
    data = make_zip({name: b"unsafe"})

    with pytest.raises((ArchiveError, ValueError)):
        inspect_zip(data)


def test_rejects_invalid_zip_data() -> None:
    with pytest.raises((ArchiveError, ValueError)):
        inspect_zip(b"not a ZIP archive")


def test_rejects_archive_entry_count_limit() -> None:
    data = make_zip({
        "one.txt": b"1",
        "two.txt": b"2",
        "three.txt": b"3",
    })

    with pytest.raises((ArchiveError, ValueError)):
        inspect_zip(data, max_entries=2)


def test_rejects_oversized_entry() -> None:
    data = make_zip({"large.bin": b"A" * 1024})

    with pytest.raises((ArchiveError, ValueError)):
        inspect_zip(data, max_entry_size=100)


def test_rejects_total_uncompressed_size_limit() -> None:
    data = make_zip({
        "one.bin": b"A" * 80,
        "two.bin": b"B" * 80,
    })

    with pytest.raises((ArchiveError, ValueError)):
        inspect_zip(data, max_total_size=100)


def test_empty_archive_is_inspected() -> None:
    data = make_zip({})

    result = inspect_zip(data)

    assert result.resources == []


def test_extraction_does_not_overwrite_existing_file(tmp_path) -> None:
    destination = tmp_path / "existing.txt"
    destination.write_bytes(b"original")

    data = make_zip({"existing.txt": b"replacement"})

    result = extract_zip_to_directory(data, tmp_path)

    assert destination.read_bytes() == b"original"
    assert not result.success or result.warnings


def test_rejects_non_zip_file_path(tmp_path) -> None:
    source = tmp_path / "not_archive.bin"
    source.write_bytes(b"plain bytes")

    with pytest.raises((ArchiveError, ValueError)):
        inspect_zip(source)
