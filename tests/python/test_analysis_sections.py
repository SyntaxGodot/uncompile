"""Tests for binary section extraction."""

import pytest

from uncompile.analysis import sections


def make_elf() -> bytes:
    """Create a minimal ELF64 header without a section table."""
    data = bytearray(64)
    data[:16] = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0])
        + bytes(7)
    )
    data[16:64] = (
        b"\x02\x00"
        b"\x3e\x00"
        b"\x01\x00\x00\x00"
        + bytes(36)
    )
    return bytes(data)


def test_rejects_unknown_binary_format() -> None:
    with pytest.raises((ValueError, RuntimeError)):
        sections.extract_sections(b"ordinary text")


def test_handles_elf_without_section_table() -> None:
    result = sections.extract_sections(make_elf())

    assert isinstance(result, list)
    assert result == []


def test_handles_empty_input() -> None:
    with pytest.raises((ValueError, RuntimeError)):
        sections.extract_sections(b"")


def test_handles_truncated_elf_input() -> None:
    with pytest.raises((ValueError, RuntimeError)):
        sections.extract_sections(b"\x7fELF" + bytes(8))


def test_extracts_sections_from_metadata(monkeypatch) -> None:
    fake_section = {
        "name": ".text",
        "virtual_address": 4096,
        "file_offset": 512,
        "size": 128,
        "section_type": "program",
        "executable": True,
        "writable": False,
    }

    class FakeMetadata:
        sections = [fake_section]

    monkeypatch.setattr(
        sections,
        "extract_metadata",
        lambda *args, **kwargs: FakeMetadata(),
    )

    result = sections.extract_sections(make_elf())

    assert result
    first = result[0]
    assert getattr(first, "name", None) == ".text"


def test_handles_metadata_without_sections(monkeypatch) -> None:
    class FakeMetadata:
        sections = []

    monkeypatch.setattr(
        sections,
        "extract_metadata",
        lambda *args, **kwargs: FakeMetadata(),
    )

    result = sections.extract_sections(make_elf())

    assert result == []


def test_handles_metadata_with_missing_sections_attribute(monkeypatch) -> None:
    class FakeMetadata:
        pass

    monkeypatch.setattr(
        sections,
        "extract_metadata",
        lambda *args, **kwargs: FakeMetadata(),
    )

    result = sections.extract_sections(make_elf())

    assert result == []


def test_rejects_input_over_configured_limit(tmp_path) -> None:
    source = tmp_path / "large.bin"
    source.write_bytes(b"A" * 128)

    with pytest.raises((ValueError, RuntimeError)):
        sections.extract_sections(source, max_input_size=32)
