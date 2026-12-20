"""Binary section inspection and entropy analysis."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Any

from uncompile.analysis.detector import detect_binary
from uncompile.analysis.metadata import extract_metadata
from uncompile.models import BinaryFormat


class SectionAnalysisError(ValueError):
    """Raised when section analysis fails."""


def _read_input(
    source: bytes | bytearray | memoryview | str | Path,
    max_size_bytes: int,
) -> bytes:
    if max_size_bytes < 1:
        raise ValueError("max_size_bytes must be positive")

    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()

        if not path.is_file():
            raise FileNotFoundError(path)

        if path.stat().st_size > max_size_bytes:
            raise SectionAnalysisError("Input exceeds configured size limit")

        with path.open("rb") as stream:
            data = stream.read(max_size_bytes + 1)

        if len(data) > max_size_bytes:
            raise SectionAnalysisError("Input exceeds configured size limit")

        return data

    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)

        if len(data) > max_size_bytes:
            raise SectionAnalysisError("Input exceeds configured size limit")

        return data

    raise TypeError("source must be bytes-like data or a filesystem path")


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte."""
    if not data:
        return 0.0

    counts = Counter(data)
    length = len(data)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _permissions(section: Any) -> list[str]:
    flags = getattr(section, "flags", None)

    if isinstance(flags, int):
        permissions: list[str] = []

        # ELF: SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR.
        if flags & 0x1:
            permissions.append("WRITE")
        if flags & 0x2:
            permissions.append("ALLOC")
        if flags & 0x4:
            permissions.append("EXECUTE")

        # PE section characteristics.
        if flags & 0x80000000:
            permissions.append("READ")
        if flags & 0x40000000:
            permissions.append("WRITE")
        if flags & 0x20000000:
            permissions.append("EXECUTE")

        return list(dict.fromkeys(permissions))

    return []


def analyze_sections(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_size_bytes: int = 512 * 1024 * 1024,
) -> list[dict[str, Any]]:
    """Return normalized section information and entropy measurements."""
    data = _read_input(source, max_size_bytes)
    binary_format = detect_binary(data, max_size_bytes=max_size_bytes)

    if binary_format not in (BinaryFormat.ELF, BinaryFormat.PE):
        raise SectionAnalysisError(
            f"Section analysis is not supported for {binary_format.value}"
        )

    metadata = extract_metadata(data, max_size_bytes=max_size_bytes)
    raw_sections = getattr(metadata, "sections", None)

    if raw_sections is None:
        raise SectionAnalysisError(
            "Metadata model does not expose section information yet"
        )

    results: list[dict[str, Any]] = []

    for section in raw_sections:
        name = str(getattr(section, "name", ""))
        offset = int(getattr(section, "file_offset", 0))
        size = int(getattr(section, "file_size", 0))
        virtual_address = int(getattr(section, "virtual_address", 0))
        virtual_size = int(getattr(section, "virtual_size", size))
        flags = getattr(section, "flags", 0)

        if offset < 0 or size < 0 or offset > len(data):
            raise SectionAnalysisError(
                f"Invalid section bounds for section {name!r}"
            )

        end = min(offset + size, len(data))
        section_data = data[offset:end]

        results.append(
            {
                "name": name,
                "file_offset": offset,
                "file_size": size,
                "virtual_address": virtual_address,
                "virtual_size": virtual_size,
                "flags": flags,
                "permissions": _permissions(section),
                "entropy": calculate_entropy(section_data),
                "available_bytes": len(section_data),
                "truncated": len(section_data) != size,
            }
        )

    return results


__all__ = [
    "SectionAnalysisError",
    "analyze_sections",
    "calculate_entropy",
]
