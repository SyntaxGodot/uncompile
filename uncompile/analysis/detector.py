"""Python binary format detection with native and fallback engines."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

from uncompile import get_native_module, native_available
from uncompile.models import BinaryFormat


class BinaryDetectionError(ValueError):
    """Raised when binary format detection cannot be completed."""


MACH_O_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}


def _fallback_detect(data: bytes) -> BinaryFormat:
    """Perform conservative signature-based format detection."""
    if len(data) >= 2 and data[:2] == b"MZ":
        if len(data) < 64:
            return BinaryFormat.UNKNOWN

        pe_offset = int.from_bytes(data[0x3C:0x40], "little")

        if (
            pe_offset >= 64
            and pe_offset <= len(data) - 4
            and data[pe_offset:pe_offset + 4] == b"PE\0\0"
        ):
            return BinaryFormat.PE

        return BinaryFormat.UNKNOWN

    if data.startswith(b"\x7fELF"):
        if len(data) < 16:
            return BinaryFormat.UNKNOWN

        elf_class = data[4]
        encoding = data[5]

        if elf_class not in (1, 2) or encoding not in (1, 2):
            return BinaryFormat.UNKNOWN

        return BinaryFormat.ELF

    if data[:4] in MACH_O_MAGICS:
        return BinaryFormat.MACH_O

    if data.startswith(b"\x00asm\x01\x00\x00\x00"):
        return BinaryFormat.WASM

    if data.startswith(b"PK\x03\x04"):
        # ZIP signature alone is insufficient to establish that a file is APK.
        try:
            import io

            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = set(archive.namelist())

            if "AndroidManifest.xml" in names:
                return BinaryFormat.APK

        except (zipfile.BadZipFile, OSError, ValueError):
            pass

    return BinaryFormat.UNKNOWN


def detect_binary(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    use_native: bool = True,
    max_size_bytes: int = 512 * 1024 * 1024,
) -> BinaryFormat:
    """Detect a binary format from bytes or a filesystem path.

    The function only reads input bytes. It never executes the binary.
    """
    if max_size_bytes < 1:
        raise ValueError("max_size_bytes must be positive")

    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()

        if not path.exists():
            raise FileNotFoundError(path)

        if not path.is_file():
            raise BinaryDetectionError(f"Not a regular file: {path}")

        size = path.stat().st_size

        if size > max_size_bytes:
            raise BinaryDetectionError(
                f"Input exceeds the configured size limit: {size} bytes"
            )

        with path.open("rb") as stream:
            data = stream.read(max_size_bytes + 1)

    elif isinstance(source, (bytes, bytearray, memoryview)):
        if len(source) > max_size_bytes:
            raise BinaryDetectionError(
                "Input exceeds the configured size limit"
            )

        data = bytes(source)

    else:
        raise TypeError("source must be bytes-like data or a filesystem path")

    if len(data) > max_size_bytes:
        raise BinaryDetectionError("Input exceeds the configured size limit")

    if use_native and native_available():
        try:
            native = get_native_module()
            result: Any = native.detect_binary(data)

            if isinstance(result, dict):
                value = result.get("format", "unknown")
            else:
                value = result

            normalized = str(value).lower()

            aliases = {
                "macho": "mach_o",
                "mach-o": "mach_o",
                "unknown": "unknown",
            }

            normalized = aliases.get(normalized, normalized)

            try:
                return BinaryFormat(normalized)
            except ValueError:
                pass

        except (RuntimeError, ValueError, TypeError):
            # The fallback is deliberately retained when native detection
            # is unavailable or returns an unsupported representation.
            pass

    return _fallback_detect(data)


__all__ = [
    "BinaryDetectionError",
    "detect_binary",
]
