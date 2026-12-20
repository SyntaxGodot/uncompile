"""Bounded ZIP archive inspection and safe resource extraction."""

from __future__ import annotations

import mimetypes
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

from uncompile.extraction import (
    ExtractedResource,
    ExtractionError,
    ExtractionResult,
    ResourceType,
    validate_output_directory,
)


DEFAULT_MAX_ENTRIES = 20_000
DEFAULT_MAX_ENTRY_SIZE = 256 * 1024 * 1024
DEFAULT_MAX_TOTAL_SIZE = 1024 * 1024 * 1024
DEFAULT_MAX_RATIO = 200.0


def _resource_type(name: str) -> ResourceType:
    suffix = Path(name).suffix.lower()

    if suffix in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg"}:
        return ResourceType.IMAGE
    if suffix in {".mp3", ".wav", ".ogg", ".flac", ".aac"}:
        return ResourceType.AUDIO
    if suffix in {".mp4", ".avi", ".mkv", ".webm"}:
        return ResourceType.VIDEO
    if suffix in {".txt", ".xml", ".json", ".csv", ".md", ".html"}:
        return ResourceType.TEXT
    if suffix in {".ini", ".cfg", ".conf", ".toml", ".yaml", ".yml"}:
        return ResourceType.CONFIGURATION
    if suffix in {".zip", ".jar", ".apk", ".pak"}:
        return ResourceType.ARCHIVE
    if suffix in {".exe", ".dll", ".so", ".elf", ".bin"}:
        return ResourceType.EXECUTABLE
    if suffix in {".onnx", ".pt", ".pth", ".safetensors"}:
        return ResourceType.MODEL
    if suffix in {".ttf", ".otf", ".woff", ".woff2"}:
        return ResourceType.FONT

    return ResourceType.OTHER


def _safe_relative_path(name: str) -> Path:
    """Reject absolute paths, traversal, and Windows drive paths."""
    normalized = name.replace("\\", "/")
    posix_path = PurePosixPath(normalized)
    windows_path = PureWindowsPath(name)

    if (
        not name
        or "\x00" in name
        or posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or any(part in {"..", ""} for part in normalized.split("/"))
    ):
        raise ExtractionError(f"Unsafe archive path: {name!r}")

    if any(part == "." for part in posix_path.parts):
        raise ExtractionError(f"Unsafe archive path: {name!r}")

    return Path(*posix_path.parts)


def inspect_zip(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_entry_size: int = DEFAULT_MAX_ENTRY_SIZE,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
    max_compression_ratio: float = DEFAULT_MAX_RATIO,
) -> ExtractionResult:
    """Inspect a ZIP archive and extract bounded file contents into memory."""
    if min(max_entries, max_entry_size, max_total_size) < 1:
        raise ValueError("Archive limits must be positive")

    if max_compression_ratio < 1:
        raise ValueError("max_compression_ratio must be at least 1")

    if isinstance(source, (str, Path)):
        archive_path = Path(source).expanduser()

        if not archive_path.is_file():
            raise FileNotFoundError(archive_path)

        archive = zipfile.ZipFile(archive_path, "r")
    elif isinstance(source, (bytes, bytearray, memoryview)):
        import io

        archive = zipfile.ZipFile(io.BytesIO(bytes(source)), "r")
    else:
        raise TypeError("source must be bytes-like data or a filesystem path")

    resources: list[ExtractedResource] = []
    warnings: list[str] = []
    total_size = 0

    with archive:
        entries = archive.infolist()

        if len(entries) > max_entries:
            raise ExtractionError("Archive contains too many entries")

        for entry in entries:
            if entry.is_dir():
                continue

            try:
                _safe_relative_path(entry.filename)
            except ExtractionError as exc:
                warnings.append(str(exc))
                continue

            if entry.file_size > max_entry_size:
                warnings.append(
                    f"Skipped oversized entry: {entry.filename}"
                )
                continue

            if entry.file_size > 0 and entry.compress_size == 0:
                warnings.append(
                    f"Skipped suspicious entry: {entry.filename}"
                )
                continue

            ratio = (
                entry.file_size / max(entry.compress_size, 1)
            )

            if ratio > max_compression_ratio:
                warnings.append(
                    f"Skipped high-compression-ratio entry: {entry.filename}"
                )
                continue

            if total_size + entry.file_size > max_total_size:
                warnings.append(
                    f"Total extraction size limit reached at: {entry.filename}"
                )
                break

            try:
                with archive.open(entry, "r") as stream:
                    chunks: list[bytes] = []
                    actual_size = 0

                    while True:
                        chunk = stream.read(1024 * 1024)

                        if not chunk:
                            break

                        actual_size += len(chunk)

                        if actual_size > max_entry_size:
                            raise ExtractionError(
                                f"Entry exceeded size limit: {entry.filename}"
                            )

                        if total_size + actual_size > max_total_size:
                            raise ExtractionError(
                                "Archive exceeded total extraction size limit"
                            )

                        chunks.append(chunk)

                    content = b"".join(chunks)

                total_size += len(content)

                resources.append(
                    ExtractedResource(
                        name=Path(entry.filename).name,
                        resource_type=_resource_type(entry.filename),
                        data=content,
                        media_type=mimetypes.guess_type(entry.filename)[0],
                        original_path=entry.filename,
                    )
                )

            except (zipfile.BadZipFile, RuntimeError, OSError, ExtractionError) as exc:
                warnings.append(
                    f"Could not extract {entry.filename}: {exc}"
                )

    return ExtractionResult(
        source_format="zip",
        resources=tuple(resources),
        warnings=tuple(warnings),
    )


def extract_zip_to_directory(
    source: bytes | bytearray | memoryview | str | Path,
    destination: str | Path,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_entry_size: int = DEFAULT_MAX_ENTRY_SIZE,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
    max_compression_ratio: float = DEFAULT_MAX_RATIO,
) -> ExtractionResult:
    """Extract accepted ZIP resources without trusting archive paths."""
    result = inspect_zip(
        source,
        max_entries=max_entries,
        max_entry_size=max_entry_size,
        max_total_size=max_total_size,
        max_compression_ratio=max_compression_ratio,
    )

    root = validate_output_directory(destination).resolve()

    for resource in result.resources:
        relative = _safe_relative_path(resource.original_path or resource.name)
        target = (root / relative).resolve()

        if not target.is_relative_to(root):
            raise ExtractionError(
                f"Extraction path escapes destination: {relative}"
            )

        target.parent.mkdir(parents=True, exist_ok=True)

        # Recheck after directory creation to reduce symlink-related risk.
        resolved_parent = target.parent.resolve()

        if not resolved_parent.is_relative_to(root):
            raise ExtractionError(
                f"Extraction path escapes destination: {relative}"
            )

        with target.open("xb") as stream:
            stream.write(resource.data)

    return result


__all__ = [
    "inspect_zip",
    "extract_zip_to_directory",
]
