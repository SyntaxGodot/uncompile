#!/usr/bin/env python3
"""Validate RVA-to-file-offset calculations for synthetic PE fixtures."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Section:
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


def rva_to_offset(rva: int, section: Section) -> int:
    if rva < section.virtual_address:
        raise ValueError("RVA precedes section")

    delta = rva - section.virtual_address

    if delta >= section.raw_size:
        raise ValueError("RVA is not backed by raw section data")

    return section.raw_offset + delta


def validate_thunk_table(
    start_offset: int,
    entry_width: int,
    entry_count: int,
    file_size: int,
) -> None:
    if entry_width not in (4, 8):
        raise ValueError("Thunk width must be 4 or 8 bytes")

    if min(start_offset, entry_count, file_size) < 0:
        raise ValueError("Offsets and sizes must be non-negative")

    if start_offset > file_size:
        raise ValueError("Thunk table starts beyond the file")

    required = (entry_count + 1) * entry_width

    if required > file_size - start_offset:
        raise ValueError("Thunk table and terminator exceed file bounds")


def validate_ordinal(value: int, entry_width: int) -> bool:
    if entry_width == 4:
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("Invalid PE32 thunk value")
        return bool(value & 0x80000000)

    if entry_width == 8:
        if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError("Invalid PE32+ thunk value")
        return bool(value & 0x8000000000000000)

    raise ValueError("Thunk width must be 4 or 8 bytes")


def self_test() -> None:
    section = Section(
        virtual_address=0x1000,
        virtual_size=0x1000,
        raw_offset=0x200,
        raw_size=0x1000,
    )

    assert rva_to_offset(0x1000, section) == 0x200
    assert rva_to_offset(0x10C0, section) == 0x2C0
    assert validate_ordinal(0x80000007, 4)
    assert validate_ordinal(0x8000000000000007, 8)
    assert not validate_ordinal(0x10C0, 4)

    validate_thunk_table(
        start_offset=0x400,
        entry_width=4,
        entry_count=2,
        file_size=0x500,
    )

    try:
        rva_to_offset(0x2000, section)
    except ValueError:
        pass
    else:
        raise AssertionError("Out-of-section RVA was accepted")

    try:
        validate_thunk_table(0x4F8, 8, 2, 0x500)
    except ValueError:
        pass
    else:
        raise AssertionError("Out-of-bounds thunk table was accepted")

    print("All PE fixture validation checks passed.")


if __name__ == "__main__":
    self_test()
