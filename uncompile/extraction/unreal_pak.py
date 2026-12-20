"""Bounded Unreal Engine PAK footer inspection.

This module identifies PAK files and reads their footer metadata. It does
not decrypt archives, decompress entries, or reconstruct Unreal packages.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


PAK_MAGIC = 0x5A6F12E1
DEFAULT_MAX_INPUT_SIZE = 2 * 1024 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class PakFooter:
    """Metadata from a recognized Unreal PAK footer."""

    version: int
    index_offset: int
    index_size: int
    encrypted_index: bool
    compression_methods: tuple[str, ...]
    footer_offset: int
    footer_size: int


@dataclass(frozen=True, slots=True)
class PakInspectionResult:
    """Result of inspecting a potential Unreal PAK file."""

    is_pak: bool
    file_size: int
    footer: PakFooter | None = None
    warnings: tuple[str, ...] = ()
    error: str | None = None


class PakFormatError(ValueError):
    """Raised when a PAK footer is malformed."""


def _read_source(
    source: bytes | bytearray | memoryview | str | Path,
    max_input_size: int,
) -> bytes:
    if isinstance(source, (str, Path)):
        path = Path(source)
        size = path.stat().st_size
        if size > max_input_size:
            raise PakFormatError("PAK file exceeds configured input limit")
        with path.open("rb") as stream:
            data = stream.read(max_input_size + 1)
    else:
        view = memoryview(source)
        if view.nbytes > max_input_size:
            raise PakFormatError("PAK data exceeds configured input limit")
        data = bytes(view)

    if len(data) > max_input_size:
        raise PakFormatError("PAK data exceeds configured input limit")

    return data


def inspect_pak(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_input_size: int = DEFAULT_MAX_INPUT_SIZE,
) -> PakInspectionResult:
    """Inspect common Unreal PAK footer layouts.

    Footer layouts differ by PAK version. This implementation deliberately
    recognizes only the common fixed-footer layout and reports unsupported
    versions instead of guessing their structure.
    """

    if max_input_size <= 0:
        raise ValueError("max_input_size must be positive")

    try:
        data = _read_source(source, max_input_size)
    except (OSError, TypeError, ValueError) as exc:
        return PakInspectionResult(
            is_pak=False,
            file_size=0,
            error=str(exc),
        )

    file_size = len(data)

    # The common footer contains:
    # magic (4), version (4), index offset (8), index size (8),
    # encrypted flag (1), compression method names (fixed 160 bytes).
    footer_size = 4 + 4 + 8 + 8 + 1 + 160

    if file_size < footer_size:
        return PakInspectionResult(
            is_pak=False,
            file_size=file_size,
            error="File is too small for a recognized PAK footer",
        )

    footer_offset = file_size - footer_size
    footer = data[footer_offset:]

    magic = int.from_bytes(footer[0:4], "little")
    if magic != PAK_MAGIC:
        return PakInspectionResult(
            is_pak=False,
            file_size=file_size,
        )

    version = int.from_bytes(footer[4:8], "little")
    index_offset = int.from_bytes(footer[8:16], "little")
    index_size = int.from_bytes(footer[16:24], "little")
    encrypted_index = footer[24] != 0

    warnings: list[str] = []

    if version < 1 or version > 11:
        return PakInspectionResult(
            is_pak=True,
            file_size=file_size,
            error=f"Unsupported or suspicious PAK version: {version}",
        )

    if index_offset > file_size or index_size > file_size:
        return PakInspectionResult(
            is_pak=True,
            file_size=file_size,
            error="PAK index range exceeds file boundaries",
        )

    if index_offset + index_size > file_size:
        return PakInspectionResult(
            is_pak=True,
            file_size=file_size,
            error="PAK index extends beyond end of file",
        )

    methods_data = footer[25:185]
    methods: list[str] = []

    for position in range(0, len(methods_data), 32):
        chunk = methods_data[position:position + 32]
        name = chunk.split(b"\x00", 1)[0]
        if not name:
            continue
        try:
            decoded = name.decode("ascii", errors="strict")
        except UnicodeDecodeError:
            warnings.append("Invalid compression method name in footer")
            continue
        methods.append(decoded)

    if encrypted_index:
        warnings.append(
            "The archive index is encrypted; entry enumeration is unavailable"
        )

    if not methods:
        warnings.append("No named compression methods were found in the footer")

    result = PakFooter(
        version=version,
        index_offset=index_offset,
        index_size=index_size,
        encrypted_index=encrypted_index,
        compression_methods=tuple(methods),
        footer_offset=footer_offset,
        footer_size=footer_size,
    )

    return PakInspectionResult(
        is_pak=True,
        file_size=file_size,
        footer=result,
        warnings=tuple(warnings),
    )


__all__ = [
    "DEFAULT_MAX_INPUT_SIZE",
    "PAK_MAGIC",
    "PakFooter",
    "PakFormatError",
    "PakInspectionResult",
    "inspect_pak",
]
