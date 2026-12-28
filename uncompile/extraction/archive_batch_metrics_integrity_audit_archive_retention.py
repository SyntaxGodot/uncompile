"""Retention policies for numbered integrity audit archives."""

from __future__ import annotations

import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .archive_batch_metrics_integrity_audit_archive import (
    AuditArchiveMetadata,
    ArchiveBatchMetricsIntegrityAuditArchiveError,
    index_audit_archive,
    discover_audit_archives,
)


class AuditArchiveRetentionError(Exception):
    """Raised when audit archive retention cannot be evaluated or applied."""


@dataclass(frozen=True)
class AuditArchiveRetentionPolicy:
    """Limits for retaining numbered audit archives."""

    max_age_days: int | None = None
    max_archives: int | None = None
    max_total_bytes: int | None = None

    def __post_init__(self) -> None:
        for name in ("max_age_days", "max_archives", "max_total_bytes"):
            value = getattr(self, name)
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                raise ValueError(f"{name} must be a non-negative integer or None.")


@dataclass(frozen=True)
class AuditArchiveRetentionResult:
    """Outcome of an archive retention evaluation."""

    examined_count: int
    retained: tuple[str, ...]
    expired: tuple[str, ...]
    deleted: tuple[str, ...]
    bytes_before: int
    bytes_after: int
    dry_run: bool

    @property
    def expired_count(self) -> int:
        return len(self.expired)

    @property
    def deleted_count(self) -> int:
        return len(self.deleted)

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload.update(
            expired_count=self.expired_count,
            deleted_count=self.deleted_count,
        )
        return payload


def _archive_timestamp(metadata: AuditArchiveMetadata) -> datetime | None:
    value = metadata.last_timestamp or metadata.first_timestamp
    if value is None:
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _select_expired(
    metadata: list[AuditArchiveMetadata],
    policy: AuditArchiveRetentionPolicy,
    now: datetime,
) -> list[AuditArchiveMetadata]:
    expired: list[AuditArchiveMetadata] = []

    if policy.max_age_days is not None:
        cutoff = now - timedelta(days=policy.max_age_days)

        for item in metadata:
            timestamp = _archive_timestamp(item)
            if timestamp is not None and timestamp < cutoff:
                expired.append(item)

    remaining = [item for item in metadata if item not in expired]

    if policy.max_archives is not None:
        excess = max(0, len(remaining) - policy.max_archives)
        by_oldest = sorted(
            remaining,
            key=lambda item: (
                _archive_timestamp(item) or datetime.min.replace(
                    tzinfo=timezone.utc
                ),
                item.sequence,
            ),
        )
        selected = by_oldest[:excess]
        expired.extend(selected)
        remaining = [item for item in remaining if item not in selected]

    if policy.max_total_bytes is not None:
        total = sum(item.size_bytes for item in remaining)

        for item in sorted(
            remaining,
            key=lambda value: (
                _archive_timestamp(value) or datetime.min.replace(
                    tzinfo=timezone.utc
                ),
                value.sequence,
            ),
        ):
            if total <= policy.max_total_bytes:
                break
            expired.append(item)
            total -= item.size_bytes

    return expired


def apply_audit_archive_retention(
    active_log_path: str | Path,
    policy: AuditArchiveRetentionPolicy,
    *,
    now: datetime | None = None,
    dry_run: bool = True,
) -> AuditArchiveRetentionResult:
    """Evaluate retention and optionally delete expired archive files.

    The active audit log is never modified. Archive deletion is performed
    one file at a time; this is not a multi-file transaction.
    """
    if not isinstance(policy, AuditArchiveRetentionPolicy):
        raise TypeError("policy must be an AuditArchiveRetentionPolicy.")

    if not isinstance(dry_run, bool):
        raise TypeError("dry_run must be a boolean.")

    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        raise ValueError("now must be timezone-aware.")
    current_time = current_time.astimezone(timezone.utc)

    try:
        paths = discover_audit_archives(active_log_path)
        metadata = [index_audit_archive(path) for path in paths]
    except (OSError, ArchiveBatchMetricsIntegrityAuditArchiveError) as exc:
        raise AuditArchiveRetentionError(
            f"Could not inspect audit archives: {exc}"
        ) from exc

    expired_metadata = _select_expired(metadata, policy, current_time)
    expired_paths = {item.path for item in expired_metadata}

    retained_metadata = [
        item for item in metadata if item.path not in expired_paths
    ]

    deleted: list[str] = []

    if not dry_run:
        for item in expired_metadata:
            path = Path(item.path)
            try:
                path.unlink()
                deleted.append(item.path)
            except OSError as exc:
                raise AuditArchiveRetentionError(
                    f"Could not delete archive {path}: {exc}"
                ) from exc

    bytes_before = sum(item.size_bytes for item in metadata)
    bytes_after = (
        sum(item.size_bytes for item in retained_metadata)
        if dry_run
        else bytes_before - sum(
            item.size_bytes
            for item in expired_metadata
            if item.path in deleted
        )
    )

    return AuditArchiveRetentionResult(
        examined_count=len(metadata),
        retained=tuple(item.path for item in retained_metadata),
        expired=tuple(item.path for item in expired_metadata),
        deleted=tuple(deleted),
        bytes_before=bytes_before,
        bytes_after=bytes_after,
        dry_run=dry_run,
    )
