"""Size-based rotation for integrity audit JSONL logs."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditError,
    ArchiveBatchMetricsIntegrityAuditRecord,
    read_integrity_audit_log,
)


class ArchiveBatchMetricsIntegrityAuditRotationError(Exception):
    """Raised when audit-log rotation fails."""


@dataclass(frozen=True)
class AuditRotationPolicy:
    """Configuration for audit-log rotation."""

    max_active_bytes: int = 10 * 1024 * 1024
    max_archives: int | None = 10
    rotate_empty: bool = False

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_active_bytes, bool)
            or not isinstance(self.max_active_bytes, int)
            or self.max_active_bytes <= 0
        ):
            raise ValueError("max_active_bytes must be a positive integer.")

        if self.max_archives is not None:
            if (
                isinstance(self.max_archives, bool)
                or not isinstance(self.max_archives, int)
                or self.max_archives < 0
            ):
                raise ValueError(
                    "max_archives must be a non-negative integer or None."
                )

        if not isinstance(self.rotate_empty, bool):
            raise ValueError("rotate_empty must be a boolean.")


@dataclass(frozen=True)
class AuditRotationResult:
    """Result of an audit-log rotation operation."""

    rotated: bool
    active_path: str
    archive_path: str | None
    active_size_before: int
    active_size_after: int
    archived_size: int
    removed_archive_count: int
    archive_count: int


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_path, path)
        temporary_path = None

    except OSError as exc:
        raise ArchiveBatchMetricsIntegrityAuditRotationError(
            f"Could not atomically write {path}: {exc}"
        ) from exc

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def _archive_candidates(active_path: Path) -> list[Path]:
    pattern = f"{active_path.name}.*.archive"
    candidates = list(active_path.parent.glob(pattern))

    def sequence(path: Path) -> int:
        suffix = path.name[len(active_path.name) + 1 : -len(".archive")]
        try:
            return int(suffix)
        except ValueError:
            return -1

    return sorted(candidates, key=sequence)


def _next_archive_path(active_path: Path) -> Path:
    candidates = _archive_candidates(active_path)
    maximum = 0

    for candidate in candidates:
        suffix = candidate.name[
            len(active_path.name) + 1 : -len(".archive")
        ]
        try:
            maximum = max(maximum, int(suffix))
        except ValueError:
            continue

    return active_path.with_name(
        f"{active_path.name}.{maximum + 1:06d}.archive"
    )


def rotate_audit_log(
    active_log_path: str | Path,
    policy: AuditRotationPolicy,
) -> AuditRotationResult:
    """Rotate the active log when it reaches the configured byte limit.

    Archives are named ``<active-name>.000001.archive`` and increment
    monotonically. Existing archive files are never overwritten.

    Rotation is intended for a single writer. Callers must coordinate
    concurrent appends and rotations externally.
    """
    if not isinstance(policy, AuditRotationPolicy):
        raise TypeError("policy must be an AuditRotationPolicy instance.")

    active_path = Path(active_log_path)

    try:
        if not active_path.exists():
            return AuditRotationResult(
                rotated=False,
                active_path=str(active_path),
                archive_path=None,
                active_size_before=0,
                active_size_after=0,
                archived_size=0,
                removed_archive_count=0,
                archive_count=len(_archive_candidates(active_path)),
            )

        active_data = active_path.read_bytes()
        active_size = len(active_data)

        try:
            records = read_integrity_audit_log(active_path)
        except ArchiveBatchMetricsIntegrityAuditError as exc:
            raise ArchiveBatchMetricsIntegrityAuditRotationError(
                f"Active audit log is invalid: {exc}"
            ) from exc

        if not records and not policy.rotate_empty:
            return AuditRotationResult(
                rotated=False,
                active_path=str(active_path),
                archive_path=None,
                active_size_before=active_size,
                active_size_after=active_size,
                archived_size=0,
                removed_archive_count=0,
                archive_count=len(_archive_candidates(active_path)),
            )

        if active_size < policy.max_active_bytes:
            return AuditRotationResult(
                rotated=False,
                active_path=str(active_path),
                archive_path=None,
                active_size_before=active_size,
                active_size_after=active_size,
                archived_size=0,
                removed_archive_count=0,
                archive_count=len(_archive_candidates(active_path)),
            )

        archive_path = _next_archive_path(active_path)

        # Create the archive without replacing any existing file.
        try:
            with archive_path.open("xb") as stream:
                stream.write(active_data)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as exc:
            raise ArchiveBatchMetricsIntegrityAuditRotationError(
                f"Could not create archive {archive_path}: {exc}"
            ) from exc

        try:
            _atomic_write(active_path, b"")
        except ArchiveBatchMetricsIntegrityAuditRotationError:
            # Best-effort rollback: do not leave a duplicate archive if
            # clearing the active log failed.
            try:
                archive_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        removed_count = 0
        candidates = _archive_candidates(active_path)

        if policy.max_archives is not None:
            excess = max(0, len(candidates) - policy.max_archives)
            for old_archive in candidates[:excess]:
                try:
                    old_archive.unlink()
                    removed_count += 1
                except OSError as exc:
                    raise ArchiveBatchMetricsIntegrityAuditRotationError(
                        f"Could not remove old archive {old_archive}: {exc}"
                    ) from exc

        remaining = _archive_candidates(active_path)

        return AuditRotationResult(
            rotated=True,
            active_path=str(active_path),
            archive_path=str(archive_path),
            active_size_before=active_size,
            active_size_after=active_path.stat().st_size,
            archived_size=len(active_data),
            removed_archive_count=removed_count,
            archive_count=len(remaining),
        )

    except ArchiveBatchMetricsIntegrityAuditRotationError:
        raise
    except OSError as exc:
        raise ArchiveBatchMetricsIntegrityAuditRotationError(
            f"Audit-log rotation failed: {exc}"
        ) from exc
