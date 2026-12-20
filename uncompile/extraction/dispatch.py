"""Unified dispatch for supported binary extraction operations."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .apk import inspect_apk
from .archive import inspect_zip
from .carving import CarvingOptions, carve_embedded_files
from .elf_sections import extract_elf_sections
from .pe_resources import extract_pe_resources
from .unity_assets import inspect_unityfs
from .unreal_pak import inspect_pak


@dataclass(frozen=True, slots=True)
class DispatchResult:
    """Normalized result from an extraction operation."""

    format: str
    operation: str
    success: bool
    result: Any = None
    warnings: tuple[str, ...] = ()
    error: str | None = None


def _read_input(
    source: bytes | bytearray | memoryview | str | Path,
    max_input_size: int,
) -> bytes:
    if max_input_size <= 0:
        raise ValueError("max_input_size must be positive")

    if isinstance(source, (str, Path)):
        path = Path(source)
        size = path.stat().st_size
        if size > max_input_size:
            raise ValueError("Input exceeds configured size limit")
        with path.open("rb") as stream:
            data = stream.read(max_input_size + 1)
    else:
        view = memoryview(source)
        if view.nbytes > max_input_size:
            raise ValueError("Input exceeds configured size limit")
        data = bytes(view)

    if len(data) > max_input_size:
        raise ValueError("Input exceeds configured size limit")

    return data


def extract_resources(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    operation: str = "auto",
    max_input_size: int = 512 * 1024 * 1024,
) -> DispatchResult:
    """Dispatch a binary input to a supported extraction or inspection path.

    Supported operations:
      auto, apk, zip, pe, elf, unity, unreal, carve

    This dispatcher does not execute the input binary.
    """

    try:
        data = _read_input(source, max_input_size)
    except (OSError, TypeError, ValueError) as exc:
        return DispatchResult(
            format="unknown",
            operation=operation,
            success=False,
            error=str(exc),
        )

    selected = operation.lower().strip()

    if selected == "auto":
        if data.startswith(b"PK\x03\x04"):
            try:
                import zipfile
                from io import BytesIO

                with zipfile.ZipFile(BytesIO(data)) as archive:
                    names = set(archive.namelist())

                selected = (
                    "apk"
                    if "AndroidManifest.xml" in names
                    else "zip"
                )
            except (OSError, ValueError, zipfile.BadZipFile):
                selected = "carve"
        elif data.startswith(b"\x7fELF"):
            selected = "elf"
        elif data.startswith(b"MZ"):
            selected = "pe"
        elif data.startswith(b"UnityFS\x00"):
            selected = "unity"
        elif len(data) >= 4 and int.from_bytes(data[-4:], "little") == 0x5A6F12E1:
            selected = "unreal"
        else:
            selected = "carve"

    try:
        if selected == "apk":
            result = inspect_apk(data)
        elif selected == "zip":
            result = inspect_zip(data)
        elif selected == "pe":
            result = extract_pe_resources(data)
        elif selected == "elf":
            result = extract_elf_sections(data)
        elif selected == "unity":
            result = inspect_unityfs(data)
        elif selected == "unreal":
            result = inspect_pak(data)
        elif selected == "carve":
            result = carve_embedded_files(
                data,
                CarvingOptions(
                    max_input_size=max_input_size,
                    max_scan_bytes=max_input_size,
                ),
            )
        else:
            return DispatchResult(
                format=selected,
                operation=selected,
                success=False,
                error=f"Unsupported extraction operation: {selected}",
            )

        error = getattr(result, "error", None)
        warnings = tuple(getattr(result, "warnings", ()) or ())

        return DispatchResult(
            format=selected,
            operation=selected,
            success=error is None,
            result=result,
            warnings=warnings,
            error=str(error) if error else None,
        )

    except Exception as exc:
        return DispatchResult(
            format=selected,
            operation=selected,
            success=False,
            error=f"{type(exc).__name__}: {exc}",
        )


__all__ = ["DispatchResult", "extract_resources"]
