"""Bounded inspection of UnityFS AssetBundle headers.

This module performs metadata inspection only. It does not decompress,
deserialize, or execute Unity bundle contents.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class UnityBundleInfo:
    """Metadata recovered from a UnityFS bundle header."""

    signature: str
    format_version: int
    unity_version: str
    unity_revision: str
    declared_size: int
    compressed_blocks_info_size: int
    uncompressed_blocks_info_size: int
    flags: int
    header_size: int
    actual_size: int

    @property
    def compression_mode(self) -> int:
        """Return the compression mode encoded in the low six flag bits."""
        return self.flags & 0x3F

    @property
    def blocks_info_at_end(self) -> bool:
        """Whether the blocks information is stored at the end."""
        return bool(self.flags & 0x80)


@dataclass(frozen=True, slots=True)
class UnityInspectionResult:
    """Result of inspecting a potential UnityFS bundle."""

    is_unity_bundle: bool
    info: UnityBundleInfo | None
    warnings: tuple[str, ...] = ()
    error: str | None = None


class UnityBundleError(ValueError):
    """Raised when a UnityFS header is malformed or exceeds limits."""


def _read_cstring(data: bytes, offset: int, max_length: int) -> tuple[str, int]:
    """Read a bounded null-terminated UTF-8 string."""

    if offset < 0 or offset >= len(data):
        raise UnityBundleError("String offset is outside the input")

    end_limit = min(len(data), offset + max_length)
    end = data.find(b"\x00", offset, end_limit)

    if end < 0:
        raise UnityBundleError("Unterminated UnityFS header string")

    try:
        value = data[offset:end].decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UnityBundleError("Invalid UTF-8 in UnityFS header") from exc

    return value, end + 1


def inspect_unityfs(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_input_size: int = 512 * 1024 * 1024,
    max_header_string: int = 4096,
) -> UnityInspectionResult:
    """Inspect a UnityFS header without parsing bundle payloads."""

    if max_input_size <= 0 or max_header_string <= 0:
        raise ValueError("Inspection limits must be positive")

    try:
        if isinstance(source, (str, Path)):
            path = Path(source)
            actual_size = path.stat().st_size
            if actual_size > max_input_size:
                return UnityInspectionResult(
                    False, None, error="Input exceeds configured size limit"
                )
            with path.open("rb") as stream:
                data = stream.read(max_input_size + 1)
        else:
            view = memoryview(source)
            actual_size = view.nbytes
            if actual_size > max_input_size:
                return UnityInspectionResult(
                    False, None, error="Input exceeds configured size limit"
                )
            data = bytes(view)

    except (OSError, TypeError, ValueError) as exc:
        return UnityInspectionResult(False, None, error=str(exc))

    signature = b"UnityFS\x00"
    if not data.startswith(signature):
        return UnityInspectionResult(False, None)

    try:
        offset = len(signature)

        if len(data) < offset + 4:
            raise UnityBundleError("Truncated UnityFS format version")

        format_version = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4

        if format_version < 6 or format_version > 100:
            raise UnityBundleError(
                f"Unsupported or suspicious UnityFS version: {format_version}"
            )

        unity_version, offset = _read_cstring(
            data, offset, max_header_string
        )
        unity_revision, offset = _read_cstring(
            data, offset, max_header_string
        )

        fixed_header_size = 8 + 4 + 4 + 4
        if len(data) < offset + fixed_header_size:
            raise UnityBundleError("Truncated UnityFS size and flags fields")

        declared_size = int.from_bytes(data[offset:offset + 8], "big")
        offset += 8

        compressed_size = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4

        uncompressed_size = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4

        flags = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4

        if declared_size < offset:
            raise UnityBundleError("Declared bundle size is smaller than its header")

        if declared_size > max_input_size:
            raise UnityBundleError(
                "Declared bundle size exceeds configured inspection limit"
            )

        if compressed_size > max_input_size:
            raise UnityBundleError("Compressed metadata size exceeds configured limit")

        if uncompressed_size > max_input_size:
            raise UnityBundleError(
                "Uncompressed metadata size exceeds configured limit"
            )

        if declared_size != actual_size:
            warning = (
                f"Declared size ({declared_size}) differs from actual size "
                f"({actual_size})"
            )
            warnings = (warning,)
        else:
            warnings = ()

        info = UnityBundleInfo(
            signature="UnityFS",
            format_version=format_version,
            unity_version=unity_version,
            unity_revision=unity_revision,
            declared_size=declared_size,
            compressed_blocks_info_size=compressed_size,
            uncompressed_blocks_info_size=uncompressed_size,
            flags=flags,
            header_size=offset,
            actual_size=actual_size,
        )

        return UnityInspectionResult(
            is_unity_bundle=True,
            info=info,
            warnings=warnings,
        )

    except UnityBundleError as exc:
        return UnityInspectionResult(
            is_unity_bundle=True,
            info=None,
            error=str(exc),
        )


__all__ = [
    "UnityBundleError",
    "UnityBundleInfo",
    "UnityInspectionResult",
    "inspect_unityfs",
]
