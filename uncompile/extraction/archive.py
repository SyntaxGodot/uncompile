"""Secure extraction utilities for ZIP and TAR archives."""

from __future__ import annotations

import os
import shutil
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable


class ArchiveError(Exception):
    """Raised when an archive cannot be safely extracted."""


@dataclass(frozen=True)
class ExtractionLimits:
    """Resource limits applied during archive extraction."""

    max_files: int = 100_000
    max_total_size: int = 4 * 1024 * 1024 * 1024
    max_file_size: int = 1024 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.max_files < 1:
            raise ValueError("max_files must be positive")
        if self.max_total_size < 1:
            raise ValueError("max_total_size must be positive")
        if self.max_file_size < 1:
            raise ValueError("max_file_size must be positive")


@dataclass(frozen=True)
class ExtractionResult:
    """Summary of an archive extraction operation."""

    destination: Path
    extracted_files: int
    extracted_bytes: int


def _safe_target(root: Path, member_name: str) -> Path:
    """Resolve an archive member beneath the extraction root."""
    normalized = member_name.replace("\\", "/")
    relative = PurePosixPath(normalized)

    if not normalized or relative.is_absolute():
        raise ArchiveError(f"Unsafe archive path: {member_name!r}")

    if any(part in ("", ".", "..") for part in relative.parts):
        raise ArchiveError(f"Unsafe archive path: {member_name!r}")

    if relative.parts and ":" in relative.parts[0]:
        raise ArchiveError(f"Drive-qualified archive path: {member_name!r}")

    target = root.joinpath(*relative.parts)

    try:
        target.resolve(strict=False).relative_to(root.resolve())
    except ValueError as exc:
        raise ArchiveError(
            f"Archive member escapes destination: {member_name!r}"
        ) from exc

    return target


def _validate_limits(
    file_count: int,
    total_size: int,
    member_size: int,
    limits: ExtractionLimits,
) -> None:
    if member_size < 0:
        raise ArchiveError("Archive contains a negative file size")

    if member_size > limits.max_file_size:
        raise ArchiveError("Archive member exceeds the maximum file size")

    if file_count + 1 > limits.max_files:
        raise ArchiveError("Archive exceeds the maximum file count")

    if member_size > limits.max_total_size - total_size:
        raise ArchiveError("Archive exceeds the maximum total extraction size")


def _copy_member(source: object, target: Path, expected_size: int) -> int:
    """Copy one member while enforcing its declared size."""
    target.parent.mkdir(parents=True, exist_ok=True)

    written = 0
    with target.open("xb") as output:
        while True:
            chunk = source.read(1024 * 1024)  # type: ignore[attr-defined]
            if not chunk:
                break

            written += len(chunk)
            if written > expected_size:
                raise ArchiveError("Extracted member exceeds its declared size")

            output.write(chunk)

    if written != expected_size:
        raise ArchiveError("Extracted member size does not match archive metadata")

    return written


def _extract_zip(
    archive: zipfile.ZipFile,
    destination: Path,
    limits: ExtractionLimits,
) -> ExtractionResult:
    members = archive.infolist()
    file_count = 0
    total_size = 0

    for member in members:
        target = _safe_target(destination, member.filename)

        if member.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue

        unix_mode = member.external_attr >> 16
        file_type = unix_mode & 0o170000

        if file_type == 0o120000:
            raise ArchiveError("ZIP symbolic links are not permitted")

        _validate_limits(
            file_count,
            total_size,
            member.file_size,
            limits,
        )

        with archive.open(member, "r") as source:
            written = _copy_member(source, target, member.file_size)

        file_count += 1
        total_size += written

    return ExtractionResult(destination, file_count, total_size)


def _extract_tar(
    archive: tarfile.TarFile,
    destination: Path,
    limits: ExtractionLimits,
) -> ExtractionResult:
    file_count = 0
    total_size = 0

    for member in archive:
        target = _safe_target(destination, member.name)

        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue

        if not member.isfile():
            raise ArchiveError(
                f"Unsupported TAR member type: {member.name!r}"
            )

        _validate_limits(
            file_count,
            total_size,
            member.size,
            limits,
        )

        source = archive.extractfile(member)
        if source is None:
            raise ArchiveError(
                f"Unable to read TAR member: {member.name!r}"
            )

        with source:
            written = _copy_member(source, target, member.size)

        file_count += 1
        total_size += written

    return ExtractionResult(destination, file_count, total_size)


def extract_archive(
    archive_path: str | Path,
    destination: str | Path,
    *,
    limits: ExtractionLimits | None = None,
) -> ExtractionResult:
    """Extract a ZIP or TAR archive into a new destination directory.

    Existing destinations are rejected to avoid overwriting user files.
    Symbolic links, hard links, devices, and path traversal are rejected.

    Args:
        archive_path: Source archive.
        destination: New extraction directory.
        limits: Optional extraction resource limits.

    Returns:
        Extraction statistics.

    Raises:
        ArchiveError: If the archive is invalid or unsafe.
        FileNotFoundError: If the source archive does not exist.
        FileExistsError: If the destination already exists.
    """
    source = Path(archive_path).expanduser()
    target = Path(destination).expanduser()
    active_limits = limits or ExtractionLimits()

    if not source.is_file():
        raise FileNotFoundError(source)

    if target.exists():
        raise FileExistsError(target)

    target.parent.mkdir(parents=True, exist_ok=True)

    try:
        target.mkdir()
    except OSError as exc:
        raise ArchiveError(
            f"Cannot create extraction destination: {target}"
        ) from exc

    try:
        if zipfile.is_zipfile(source):
            with zipfile.ZipFile(source, "r") as archive:
                result = _extract_zip(archive, target, active_limits)
        elif tarfile.is_tarfile(source):
            with tarfile.open(source, "r:*") as archive:
                result = _extract_tar(archive, target, active_limits)
        else:
            raise ArchiveError(f"Unsupported archive format: {source}")

        return result

    except (ArchiveError, FileExistsError):
        shutil.rmtree(target, ignore_errors=True)
        raise
    except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
        shutil.rmtree(target, ignore_errors=True)
        raise ArchiveError(f"Archive extraction failed: {exc}") from exc
