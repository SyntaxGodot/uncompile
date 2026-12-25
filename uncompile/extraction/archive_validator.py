"""Archive integrity and safety validation."""

from __future__ import annotations

import tarfile
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal


ArchiveFormat = Literal["zip", "tar"]


@dataclass(frozen=True)
class ArchiveValidationLimits:
    """Resource limits for archive validation."""

    max_members: int = 100_000
    max_member_size: int = 1024 * 1024 * 1024
    max_total_size: int = 4 * 1024 * 1024 * 1024
    max_compression_ratio: float = 1000.0

    def __post_init__(self) -> None:
        if self.max_members < 1:
            raise ValueError("max_members must be positive")
        if self.max_member_size < 1:
            raise ValueError("max_member_size must be positive")
        if self.max_total_size < 1:
            raise ValueError("max_total_size must be positive")
        if self.max_compression_ratio <= 0:
            raise ValueError("max_compression_ratio must be positive")


@dataclass(frozen=True)
class ArchiveValidationIssue:
    """A validation problem detected in an archive."""

    code: str
    message: str
    member: str | None = None


@dataclass(frozen=True)
class ArchiveValidationResult:
    """Result of archive validation."""

    archive_format: ArchiveFormat | None
    member_count: int
    total_uncompressed_size: int
    issues: tuple[ArchiveValidationIssue, ...]

    @property
    def valid(self) -> bool:
        return not self.issues

    @property
    def issue_count(self) -> int:
        return len(self.issues)


def _suspicious_path(name: str) -> bool:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)

    return (
        not normalized
        or path.is_absolute()
        or any(part in ("..", ".") for part in path.parts)
        or (bool(path.parts) and ":" in path.parts[0])
    )


def _validate_size(
    name: str,
    size: int,
    compressed_size: int,
    count: int,
    total: int,
    limits: ArchiveValidationLimits,
    issues: list[ArchiveValidationIssue],
) -> int:
    if size < 0:
        issues.append(
            ArchiveValidationIssue(
                "negative_size",
                "Member has a negative uncompressed size.",
                name,
            )
        )
        return total

    if size > limits.max_member_size:
        issues.append(
            ArchiveValidationIssue(
                "member_too_large",
                "Member exceeds the configured size limit.",
                name,
            )
        )

    if size > limits.max_total_size - total:
        issues.append(
            ArchiveValidationIssue(
                "archive_too_large",
                "Archive exceeds the configured total size limit.",
                name,
            )
        )
    else:
        total += size

    if compressed_size == 0 and size > 0:
        issues.append(
            ArchiveValidationIssue(
                "invalid_compressed_size",
                "Non-empty member has zero compressed size.",
                name,
            )
        )
    elif compressed_size > 0:
        ratio = size / compressed_size
        if ratio > limits.max_compression_ratio:
            issues.append(
                ArchiveValidationIssue(
                    "compression_ratio_exceeded",
                    f"Compression ratio {ratio:.2f} exceeds the limit.",
                    name,
                )
            )

    return total


def _validate_zip(
    archive: zipfile.ZipFile,
    limits: ArchiveValidationLimits,
) -> ArchiveValidationResult:
    issues: list[ArchiveValidationIssue] = []
    entries = archive.infolist()
    total = 0

    if len(entries) > limits.max_members:
        issues.append(
            ArchiveValidationIssue(
                "too_many_members",
                "Archive contains too many members.",
            )
        )

    counts = Counter(entry.filename for entry in entries)
    for name, count in counts.items():
        if count > 1:
            issues.append(
                ArchiveValidationIssue(
                    "duplicate_path",
                    "Archive contains duplicate member paths.",
                    name,
                )
            )

    for entry in entries:
        if _suspicious_path(entry.filename):
            issues.append(
                ArchiveValidationIssue(
                    "unsafe_path",
                    "Member path is absolute or contains traversal components.",
                    entry.filename,
                )
            )

        total = _validate_size(
            entry.filename,
            entry.file_size,
            entry.compress_size,
            len(entries),
            total,
            limits,
            issues,
        )

    bad_member = archive.testzip()
    if bad_member is not None:
        issues.append(
            ArchiveValidationIssue(
                "crc_failure",
                "ZIP CRC validation failed.",
                bad_member,
            )
        )

    return ArchiveValidationResult(
        "zip",
        len(entries),
        total,
        tuple(issues),
    )


def _validate_tar(
    archive: tarfile.TarFile,
    limits: ArchiveValidationLimits,
) -> ArchiveValidationResult:
    issues: list[ArchiveValidationIssue] = []
    entries = archive.getmembers()
    total = 0

    if len(entries) > limits.max_members:
        issues.append(
            ArchiveValidationIssue(
                "too_many_members",
                "Archive contains too many members.",
            )
        )

    counts = Counter(entry.name for entry in entries)
    for name, count in counts.items():
        if count > 1:
            issues.append(
                ArchiveValidationIssue(
                    "duplicate_path",
                    "Archive contains duplicate member paths.",
                    name,
                )
            )

    for entry in entries:
        if _suspicious_path(entry.name):
            issues.append(
                ArchiveValidationIssue(
                    "unsafe_path",
                    "Member path is absolute or contains traversal components.",
                    entry.name,
                )
            )

        if not (entry.isdir() or entry.isfile()):
            issues.append(
                ArchiveValidationIssue(
                    "unsupported_member_type",
                    "Only regular files and directories are accepted.",
                    entry.name,
                )
            )

        if entry.isfile():
            total = _validate_size(
                entry.name,
                entry.size,
                entry.size,
                len(entries),
                total,
                limits,
                issues,
            )

    return ArchiveValidationResult(
        "tar",
        len(entries),
        total,
        tuple(issues),
    )


def validate_archive(
    archive_path: str,
    *,
    limits: ArchiveValidationLimits | None = None,
) -> ArchiveValidationResult:
    """Validate an archive without extracting it.

    ZIP members are read through testzip() to verify CRC integrity.
    TAR validation checks metadata and member types, not file payload hashes.

    An invalid or unsupported archive returns a result containing issues
    instead of raising format-related exceptions.
    """
    from pathlib import Path

    path = Path(archive_path).expanduser()
    active_limits = limits or ArchiveValidationLimits()

    if not path.is_file():
        return ArchiveValidationResult(
            None,
            0,
            0,
            (
                ArchiveValidationIssue(
                    "file_not_found",
                    f"Archive does not exist: {path}",
                ),
            ),
        )

    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as archive:
                return _validate_zip(archive, active_limits)

        if tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as archive:
                return _validate_tar(archive, active_limits)

    except (OSError, EOFError, zipfile.BadZipFile, tarfile.TarError) as exc:
        return ArchiveValidationResult(
            None,
            0,
            0,
            (
                ArchiveValidationIssue(
                    "archive_read_error",
                    str(exc),
                ),
            ),
        )

    return ArchiveValidationResult(
        None,
        0,
        0,
        (
            ArchiveValidationIssue(
                "unsupported_format",
                "File is not a supported ZIP or TAR archive.",
            ),
        ),
    )
