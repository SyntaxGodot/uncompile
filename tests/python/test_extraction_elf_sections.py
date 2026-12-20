"""Tests for ELF section inspection and extraction."""

import struct

import pytest

from uncompile.extraction.elf_sections import (
    ELFSectionError,
    extract_elf_sections,
    inspect_elf_sections,
)


def make_elf(
    *,
    is_64: bool = True,
    endian: str = "<",
    include_payload: bool = True,
) -> bytes:
    """Construct a minimal ELF with a section-name table and .text section."""

    elf_class = 2 if is_64 else 1
    encoding = 1 if endian == "<" else 2

    ident = (
        b"\x7fELF"
        + bytes([elf_class, encoding, 1, 0, 0])
        + bytes(7)
    )

    names = b"\x00.shstrtab\x00.text\x00"
    text = b"\x90\x90\xc3" if include_payload else b""

    if is_64:
        header_format = endian + "HHIQQQIHHHHHH"
        section_format = endian + "IIQQQQIIQQ"
        header_size = 64
        section_size = 64
    else:
        header_format = endian + "HHIIIIIHHHHHH"
        section_format = endian + "IIIIIIIIII"
        header_size = 52
        section_size = 40

    header = struct.pack(
        header_format,
        2,  # ET_EXEC
        62 if is_64 else 3,
        1,
        0,
        0,
        0,
        0,
        header_size,
        0,
        0,
        section_size,
        3,
        1,
    )

    payload_offset = 0x100
    names_offset = payload_offset + len(text)
    section_offset = (names_offset + len(names) + 7) & ~7

    if is_64:
        null_section = struct.pack(section_format, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        names_section = struct.pack(
            section_format, 1, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0
        )
        text_section = struct.pack(
            section_format, 11, 1, 6, 0, payload_offset, len(text), 0, 0, 16, 0
        )
    else:
        null_section = struct.pack(section_format, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        names_section = struct.pack(
            section_format, 1, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0
        )
        text_section = struct.pack(
            section_format, 11, 1, 6, 0, payload_offset, len(text), 0, 0, 16, 0
        )

    result = bytearray(section_offset + section_size * 3)
    result[:16] = ident
    result[16:16 + len(header)] = header
    result[payload_offset:payload_offset + len(text)] = text
    result[names_offset:names_offset + len(names)] = names
    result[section_offset:section_offset + section_size] = null_section
    result[section_offset + section_size:section_offset + section_size * 2] = names_section
    result[section_offset + section_size * 2:section_offset + section_size * 3] = text_section

    return bytes(result)


def test_inspects_elf64_little_endian_sections() -> None:
    sections = inspect_elf_sections(make_elf())

    assert len(sections) == 2
    assert sections[0].name == ".shstrtab"
    assert sections[1].name == ".text"


def test_inspects_elf32_little_endian_sections() -> None:
    sections = inspect_elf_sections(make_elf(is_64=False))

    assert len(sections) == 2
    assert sections[1].name == ".text"


def test_inspects_elf64_big_endian_sections() -> None:
    sections = inspect_elf_sections(make_elf(endian=">"))

    assert len(sections) == 2
    assert sections[1].name == ".text"


def test_extracts_text_section_payload() -> None:
    data = make_elf()

    result = extract_elf_sections(data)

    text_resources = [
        resource for resource in result.resources
        if resource.name.endswith(".text")
    ]

    assert len(text_resources) == 1
    assert text_resources[0].data == b"\x90\x90\xc3"


def test_rejects_invalid_elf_magic() -> None:
    with pytest.raises(ELFSectionError):
        inspect_elf_sections(b"not an ELF file")


def test_rejects_truncated_elf_header() -> None:
    with pytest.raises(ELFSectionError):
        inspect_elf_sections(b"\x7fELF" + bytes(20))


def test_rejects_unsupported_elf_class() -> None:
    data = bytearray(make_elf())
    data[4] = 3

    with pytest.raises(ELFSectionError):
        inspect_elf_sections(bytes(data))


def test_rejects_unsupported_elf_encoding() -> None:
    data = bytearray(make_elf())
    data[5] = 3

    with pytest.raises(ELFSectionError):
        inspect_elf_sections(bytes(data))


def test_rejects_truncated_section_table() -> None:
    data = make_elf()[:-10]

    with pytest.raises(ELFSectionError):
        inspect_elf_sections(data)


def test_extracts_empty_text_section_without_payload() -> None:
    result = extract_elf_sections(make_elf(include_payload=False))

    assert all(
        not resource.name.endswith(".text")
        for resource in result.resources
    )
