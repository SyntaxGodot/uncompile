"""Retention and archival operations for integrity audit records."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditError,
    ArchiveBatchMetricsIntegrityAuditRecord,
    read_integrity_audit_log,
)


class ArchiveBatchMetricsIntegrityAuditRetentionError(Exception):
    """Raised when an audit retention operation fails."""


@dataclass(frozen=True)
class AuditRetentionPolicy:
    """Age and volume limits for an audit log."""

    max_age_days: int | None = 365
    max_records: int | None = None
    archive_expired: bool = True

    def __post_init__(self) -> None:
        if self.max_age_days is not None:
            if (
                isinstance(self.max_age_days, bool)
                or not isinstance(self.max_age_days, int)
                or self.max_age_days < 0
            ):
                raise ValueError("max_age_days must be a non-negative integer or None.")

        if self.max_records is not None:
            if (
                isinstance(self.max_records, bool)
                or not isinstance(self.max_records, int)
                or self.max_records < 0
            ):
                raise ValueError("max_records must be a non-negative integer or None.")

        if not isinstance(self.archive_expired, bool):
            raise ValueError("archive_expired must be a boolean.")


@dataclass(frozen=True)
class AuditRetentionResult:
    """Summary of a retention operation."""

    original_count: int
    retained_count: int
    archived_count: int
    removed_count: int
    cutoff_timestamp: str | None
    active_log_path: str
    archive_path: str | None


def _parse_timestamp(
    record: ArchiveBatchMetricsIntegrityAuditRecord,
) -> datetime:
    try:
        parsed = datetime.fromisoformat(record.timestamp.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsIntegrityAuditRetentionError(
            f"Invalid timestamp for audit record {record.audit_id!r}."
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ArchiveBatchMetricsIntegrityAuditRetentionError(
            f"Audit record {record.audit_id!r} has a timezone-naive timestamp."
        )

    return parsed.astimezone(timezone.utc)


def _record_payload(
    record: ArchiveBatchMetricsIntegrityAuditRecord,
) -> dict[str, object]:
    return {
        "audit_id": record.audit_id,
        "timestamp": record.timestamp,
        "accepted": record.accepted,
        "cryptographic_valid": record.cryptographic_valid,
        "policy_accepted": record.policy_accepted,
        "snapshot_path": record.snapshot_path,
        "manifest_path": record.manifest_path,
        "expected_sha256": record.expected_sha256,
        "actual_sha256": record.actual_sha256,
        "reason": record.reason,
    }


def _atomic_write_records(
    path: Path,
    records: tuple[ArchiveBatchMetricsIntegrityAuditRecord, ...],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)

            for record in records:
                stream.write(
                    json.dumps(
                        _record_payload(record),
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                )
                stream.write("\n")

            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_path, path)
        temporary_path = None

    except (OSError, TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsIntegrityAuditRetentionError(
            f"Could not atomically write audit log {path}: {exc}"
        ) from exc

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def apply_audit_retention(
    active_log_path: str | Path,
    policy: AuditRetentionPolicy,
    *,
    now: datetime | None = None,
    archive_path: str | Path | None = None,
) -> AuditRetentionResult:
    """Apply age and volume limits to an audit log.

    Records are kept in their original append order. When both limits are
    configured, the age filter is applied first and the newest remaining
    records are then selected for the volume limit.

    If archival is enabled, expired records are appended to the archive
    before the active log is replaced. The operation is not a multi-file
    transaction; a crash between those writes may require manual recovery.
    """
    if not isinstance(policy, AuditRetentionPolicy):
        raise TypeError("policy must be an AuditRetentionPolicy instance.")

    selected_now = now or datetime.now(timezone.utc)
    if selected_now.tzinfo is None or selected_now.utcoffset() is None:
        raise ValueError("now must be timezone-aware.")

    selected_now = selected_now.astimezone(timezone.utc)
    cutoff = (
        selected_now - timedelta(days=policy.max_age_days)
        if policy.max_age_days is not None
        else None
    )

    active_path = Path(active_log_path)

    try:
        records = tuple(read_integrity_audit_log(active_path))
    except (OSError, ArchiveBatchMetricsIntegrityAuditError) as exc:
        raise ArchiveBatchMetricsIntegrityAuditRetentionError(
            f"Could not read active audit log: {exc}"
        ) from exc

    age_retained: list[ArchiveBatchMetricsIntegrityAuditRecord] = []
    expired: list[ArchiveBatchMetricsIntegrityAuditRecord] = []

    for record in records:
        timestamp = _parse_timestamp(record)
        if cutoff is not None and timestamp < cutoff:
            expired.append(record)
        else:
            age_retained.append(record)

    if policy.max_records is None:
        retained = age_retained
        volume_removed: list[ArchiveBatchMetricsIntegrityAuditRecord] = []
    else:
        retained = (
            age_retained[-policy.max_records :]
            if policy.max_records > 0
            else []
        )
        retained_ids = {record.audit_id for record in retained}
        volume_removed = [
            record for record in age_retained
            if record.audit_id not in retained_ids
        ]

    removed = expired + volume_removed
    selected_archive_path: Path | None = None

    if policy.archive_expired and removed:
        if archive_path is None:
            raise ValueError(
                "archive_path is required when archival is enabled and records expire."
            )

        selected_archive_path = Path(archive_path)

        if selected_archive_path.resolve() == active_path.resolve():
            raise ValueError("Archive path must differ from active log path.")

        existing_archive: tuple[ArchiveBatchMetricsIntegrityAuditRecord, ...] = ()
        if selected_archive_path.exists():
            try:
                existing_archive = tuple(
                    read_integrity_audit_log(selected_archive_path)
                )
            except (OSError, ArchiveBatchMetricsIntegrityAuditError) as exc:
                raise ArchiveBatchMetricsIntegrityAuditRetentionError(
                    f"Could not read archive log: {exc}"
                ) from exc

        existing_ids = {record.audit_id for record in existing_archive}
        duplicate_ids = [
            record.audit_id for record in removed
            if record.audit_id in existing_ids
        ]
        if duplicate_ids:
            raise ArchiveBatchMetricsIntegrityAuditRetentionError(
                f"Archive already contains audit IDs: {duplicate_ids!r}"
            )

        _atomic_write_records(
            selected_archive_path,
            existing_archive + tuple(removed),
        )

    _atomic_write_records(active_path, tuple(retained))

    return AuditRetentionResult(
        original_count=len(records),
        retained_count=len(retained),
        archived_count=len(removed) if policy.archive_expired else 0,
        removed_count=len(removed),
        cutoff_timestamp=cutoff.isoformat() if cutoff is not None else None,
        active_log_path=str(active_path),
        archive_path=(
            str(selected_archive_path)
            if selected_archive_path is not None
            else None
        ),
    )
