"""Discovery, indexing, and verification of archived integrity audit logs."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditError,
    ArchiveBatchMetricsIntegrityAuditRecord,
    read_integrity_audit_log,
)


class ArchiveBatchMetricsIntegrityAuditArchiveError(Exception):
    """Raised when an audit archive operation fails."""


_ARCHIVE_PATTERN = re.compile(r"^(?P<name>.+)\.(?P<sequence>[0-9]{6,})\.archive$")


@dataclass(frozen=True)
class AuditArchiveMetadata:
    """Metadata and content fingerprint for one audit archive."""

    path: str
    sequence: int
    size_bytes: int
    record_count: int
    sha256: str
    first_timestamp: str | None
    last_timestamp: str | None
    first_audit_id: str | None
    last_audit_id: str | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class AuditArchiveVerification:
    """Verification outcome for one archive."""

    path: str
    valid: bool
    actual_sha256: str | None
    expected_sha256: str | None
    record_count: int
    reason: str | None = None


def _sequence_for(path: Path) -> int | None:
    match = _ARCHIVE_PATTERN.match(path.name)
    if match is None:
        return None
    return int(match.group("sequence"))


def discover_audit_archives(
    active_log_path: str | Path,
) -> tuple[Path, ...]:
    """Discover numbered archives belonging to an active JSONL log."""
    active = Path(active_log_path)
    pattern = f"{active.name}.*.archive"

    try:
        candidates = list(active.parent.glob(pattern))
    except OSError as exc:
        raise ArchiveBatchMetricsIntegrityAuditArchiveError(
            f"Could not discover audit archives: {exc}"
        ) from exc

    valid = [
        (sequence, path)
        for path in candidates
        if (sequence := _sequence_for(path)) is not None
    ]

    valid.sort(key=lambda item: item[0])
    return tuple(path for _, path in valid)


def index_audit_archive(
    archive_path: str | Path,
) -> AuditArchiveMetadata:
    """Read an archive and calculate its metadata and SHA-256 fingerprint."""
    path = Path(archive_path)

    try:
        data = path.read_bytes()
        records = read_integrity_audit_log(path)
    except (OSError, ArchiveBatchMetricsIntegrityAuditError) as exc:
        raise ArchiveBatchMetricsIntegrityAuditArchiveError(
            f"Could not index archive {path}: {exc}"
        ) from exc

    sequence = _sequence_for(path)
    if sequence is None:
        raise ArchiveBatchMetricsIntegrityAuditArchiveError(
            f"Archive filename has no valid sequence number: {path.name}"
        )

    return AuditArchiveMetadata(
        path=str(path),
        sequence=sequence,
        size_bytes=len(data),
        record_count=len(records),
        sha256=hashlib.sha256(data).hexdigest(),
        first_timestamp=records[0].timestamp if records else None,
        last_timestamp=records[-1].timestamp if records else None,
        first_audit_id=records[0].audit_id if records else None,
        last_audit_id=records[-1].audit_id if records else None,
    )


def index_audit_archives(
    active_log_path: str | Path,
) -> tuple[AuditArchiveMetadata, ...]:
    """Index all discoverable archives in sequence order."""
    return tuple(
        index_audit_archive(path)
        for path in discover_audit_archives(active_log_path)
    )


def verify_audit_archive(
    archive_path: str | Path,
    *,
    expected_sha256: str | None = None,
    expected_record_count: int | None = None,
) -> AuditArchiveVerification:
    """Verify JSONL readability and optional expected metadata."""
    path = Path(archive_path)

    if expected_sha256 is not None:
        if (
            not isinstance(expected_sha256, str)
            or len(expected_sha256) != 64
            or any(character not in "0123456789abcdefABCDEF"
                   for character in expected_sha256)
        ):
            raise ValueError("expected_sha256 must be a 64-character hex digest.")

    if expected_record_count is not None:
        if (
            isinstance(expected_record_count, bool)
            or not isinstance(expected_record_count, int)
            or expected_record_count < 0
        ):
            raise ValueError("expected_record_count must be a non-negative integer.")

    try:
        metadata = index_audit_archive(path)
    except ArchiveBatchMetricsIntegrityAuditArchiveError as exc:
        return AuditArchiveVerification(
            path=str(path),
            valid=False,
            actual_sha256=None,
            expected_sha256=expected_sha256,
            record_count=0,
            reason=str(exc),
        )

    reasons: list[str] = []

    if expected_sha256 is not None:
        if metadata.sha256.lower() != expected_sha256.lower():
            reasons.append("SHA-256 digest mismatch.")

    if expected_record_count is not None:
        if metadata.record_count != expected_record_count:
            reasons.append("Record count mismatch.")

    return AuditArchiveVerification(
        path=str(path),
        valid=not reasons,
        actual_sha256=metadata.sha256,
        expected_sha256=expected_sha256,
        record_count=metadata.record_count,
        reason=" ".join(reasons) if reasons else None,
    )


def read_audit_archive(
    archive_path: str | Path,
) -> tuple[ArchiveBatchMetricsIntegrityAuditRecord, ...]:
    """Read all records from a numbered archive."""
    path = Path(archive_path)

    if _sequence_for(path) is None:
        raise ArchiveBatchMetricsIntegrityAuditArchiveError(
            f"Invalid archive filename: {path.name}"
        )

    try:
        return tuple(read_integrity_audit_log(path))
    except (OSError, ArchiveBatchMetricsIntegrityAuditError) as exc:
        raise ArchiveBatchMetricsIntegrityAuditArchiveError(
            f"Could not read archive {path}: {exc}"
        ) from exc
