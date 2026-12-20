"""ELF and PE symbol extraction with native-engine integration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from uncompile import get_native_module, native_available
from uncompile.analysis.detector import detect_binary
from uncompile.models import (
    BinaryFormat,
    ConfidenceLevel,
    SymbolModel,
)


class SymbolExtractionError(ValueError):
    """Raised when symbol extraction cannot be completed."""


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
            raise SymbolExtractionError("Input exceeds configured size limit")

        with path.open("rb") as stream:
            data = stream.read(max_size_bytes + 1)

        if len(data) > max_size_bytes:
            raise SymbolExtractionError("Input exceeds configured size limit")

        return data

    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)

        if len(data) > max_size_bytes:
            raise SymbolExtractionError("Input exceeds configured size limit")

        return data

    raise TypeError("source must be bytes-like data or a filesystem path")


def _normalize_symbol(item: dict[str, Any]) -> SymbolModel:
    """Convert a native symbol dictionary into a normalized model."""
    symbol_type = str(item.get("type", "unknown"))
    binding = str(item.get("binding", "unknown"))
    visibility = str(item.get("visibility", "unknown"))

    return SymbolModel(
        name=str(item.get("name", "")),
        demangled_name=item.get("demangled_name") or None,
        address=int(item.get("address", 0)),
        size=int(item.get("size", 0)),
        symbol_type=symbol_type,
        binding=binding,
        visibility=visibility,
        section_index=(
            int(item["section_index"])
            if item.get("section_index") is not None
            else None
        ),
        is_imported=bool(item.get("imported", False)),
        is_exported=bool(item.get("exported", False)),
        is_undefined=bool(item.get("undefined", False)),
        confidence=ConfidenceLevel.MEDIUM,
    )


def extract_symbols(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_size_bytes: int = 512 * 1024 * 1024,
    use_native: bool = True,
) -> list[SymbolModel]:
    """Extract normalized symbols from an ELF or PE binary.

    This operation parses binary structures and does not execute the input.
    """
    data = _read_input(source, max_size_bytes)
    binary_format = detect_binary(data, max_size_bytes=max_size_bytes)

    if binary_format not in (BinaryFormat.ELF, BinaryFormat.PE):
        raise SymbolExtractionError(
            f"Symbol extraction is not supported for {binary_format.value}"
        )

    if not use_native or not native_available():
        raise SymbolExtractionError(
            "Native symbol extraction is unavailable. "
            "Build and install the uncompile_native extension."
        )

    native = get_native_module()

    try:
        if binary_format == BinaryFormat.ELF:
            raw_symbols = native.extract_elf_symbols(data)
        else:
            raw_symbols = native.extract_pe_symbols(data)

        return [
            _normalize_symbol(item)
            for item in raw_symbols
        ]

    except (RuntimeError, ValueError, TypeError, KeyError) as exc:
        raise SymbolExtractionError(
            f"Native symbol extraction failed: {exc}"
        ) from exc


__all__ = [
    "SymbolExtractionError",
    "extract_symbols",
]
