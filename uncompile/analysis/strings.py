"""Binary string extraction with native-engine integration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from uncompile import get_native_module, native_available
from uncompile.models import StringModel


class StringExtractionError(ValueError):
    """Raised when string extraction fails."""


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
            raise StringExtractionError("Input exceeds configured size limit")

        with path.open("rb") as stream:
            data = stream.read(max_size_bytes + 1)

        if len(data) > max_size_bytes:
            raise StringExtractionError("Input exceeds configured size limit")

        return data

    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)

        if len(data) > max_size_bytes:
            raise StringExtractionError("Input exceeds configured size limit")

        return data

    raise TypeError("source must be bytes-like data or a filesystem path")


def _fallback_extract(
    data: bytes,
    *,
    min_length: int,
    max_results: int,
) -> list[StringModel]:
    """Extract conservative printable ASCII strings."""
    results: list[StringModel] = []
    start: int | None = None
    buffer = bytearray()

    def flush() -> None:
        nonlocal start, buffer

        if start is None or len(buffer) < min_length:
            start = None
            buffer = bytearray()
            return

        results.append(
            StringModel(
                value=buffer.decode("ascii"),
                file_offset=start,
                byte_length=len(buffer),
                encoding="ascii",
                printable=True,
                null_terminated=False,
            )
        )

        start = None
        buffer = bytearray()

    for offset, byte in enumerate(data):
        if 32 <= byte <= 126:
            if start is None:
                start = offset

            buffer.append(byte)

        else:
            flush()

            if len(results) >= max_results:
                break

    if len(results) < max_results:
        flush()

    return results[:max_results]


def extract_strings(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    min_length: int = 4,
    max_results: int = 100_000,
    max_size_bytes: int = 512 * 1024 * 1024,
    use_native: bool = True,
) -> list[StringModel]:
    """Extract printable strings and their binary offsets."""
    if min_length < 1:
        raise ValueError("min_length must be positive")

    if max_results < 1:
        raise ValueError("max_results must be positive")

    data = _read_input(source, max_size_bytes)

    if use_native and native_available():
        try:
            native = get_native_module()
            raw_results: Any = native.extract_strings(data)

            results = [
                StringModel(
                    value=item["value"],
                    file_offset=item["offset"],
                    byte_length=item["byte_length"],
                    encoding=item["encoding"],
                    printable=item["printable"],
                    null_terminated=item["null_terminated"],
                )
                for item in raw_results
                if len(item["value"]) >= min_length
            ]

            return results[:max_results]

        except (RuntimeError, ValueError, TypeError, KeyError):
            # Keep analysis usable if the native extension is unavailable
            # or returns an incompatible result.
            pass

    return _fallback_extract(
        data,
        min_length=min_length,
        max_results=max_results,
    )


__all__ = [
    "StringExtractionError",
    "extract_strings",
]
