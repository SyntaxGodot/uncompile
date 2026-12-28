"""Read-only catalog for integrity audit archives."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity_audit_archive import (
    AuditArchiveMetadata,
    discover_audit_archives,
    index_audit_archive,
    verify_audit_archive,
)
from .archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionPolicy,
)


class AuditArchiveCatalogError(Exception):
    """Raised when an archive catalog cannot be constructed."""


@dataclass(frozen=True)
class AuditArchiveCatalogEntry:
    """One archive's catalog metadata and evaluation results."""

    path: str
    sequence: int
    size_bytes: int
    record_count: int
    sha256: str
    first_timestamp: str | None
    last_timestamp: str | None
    first_audit_id: str | None
    last_audit_id: str | None
    verification_performed: bool
    cryptographic_valid: bool | None
    verification_reason: str | None
    retention_eligible: bool
    retention_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        payload = asdict(self)
        payload["retention_reasons"] = list(self.retention_reasons)
        return payload


@dataclass(frozen=True)
class AuditArchiveCatalog:
    """Immutable snapshot of discovered audit archive entries."""

    active_log_path: str
    generated_at: str
    archive_count: int
    total_bytes: int
    verified_count: int
    invalid_count: int
    entries: tuple[AuditArchiveCatalogEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible catalog."""
        return {
            "catalog_version": 1,
            "active_log_path": self.active_log_path,
            "generated_at": self.generated_at,
            "summary": {
                "archive_count": self.archive_count,
                "total_bytes": self.total_bytes,
                "verified_count": self.verified_count,
                "invalid_count": self.invalid_count,
            },
            "entries": [entry.to_dict() for entry in self.entries],
        }


def _parse_timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None

    if parsed.tzinfo is None:
        return None

    return parsed.astimezone(timezone.utc)


def _retention_reasons(
    metadata: AuditArchiveMetadata,
    policy: AuditArchiveRetentionPolicy | None,
    *,
    now: datetime,
) -> tuple[str, ...]:
    if policy is None:
        return ()

    reasons: list[str] = []

    timestamp = _parse_timestamp(
        metadata.last_timestamp or metadata.first_timestamp
    )

    if policy.max_age_days is not None and timestamp is not None:
        age_seconds = (now - timestamp).total_seconds()
        if age_seconds > policy.max_age_days * 86400:
            reasons.append("max_age_days")

    if policy.max_total_bytes is not None and metadata.size_bytes > policy.max_total_bytes:
        reasons.append("max_total_bytes")

    return tuple(reasons)


def build_audit_archive_catalog(
    active_log_path: str | Path,
    *,
    verify: bool = True,
    retention_policy: AuditArchiveRetentionPolicy | None = None,
    now: datetime | None = None,
) -> AuditArchiveCatalog:
    """Discover and index archives without changing their contents."""
    active_path = Path(active_log_path)

    if not isinstance(verify, bool):
        raise TypeError("verify must be a boolean.")

    if retention_policy is not None and not isinstance(
        retention_policy,
        AuditArchiveRetentionPolicy,
    ):
        raise TypeError("retention_policy must be an AuditArchiveRetentionPolicy.")

    selected_now = now or datetime.now(timezone.utc)
    if selected_now.tzinfo is None:
        raise ValueError("now must be timezone-aware.")
    selected_now = selected_now.astimezone(timezone.utc)

    try:
        archive_paths = discover_audit_archives(active_path)
        entries: list[AuditArchiveCatalogEntry] = []

        for archive_path in archive_paths:
            metadata = index_audit_archive(archive_path)

            valid: bool | None = None
            verification_reason: str | None = None

            if verify:
                verification = verify_audit_archive(archive_path)
                valid = bool(verification.valid)
                verification_reason = verification.reason

            reasons = _retention_reasons(
                metadata,
                retention_policy,
                now=selected_now,
            )

            entries.append(
                AuditArchiveCatalogEntry(
                    path=str(metadata.path),
                    sequence=metadata.sequence,
                    size_bytes=metadata.size_bytes,
                    record_count=metadata.record_count,
                    sha256=metadata.sha256,
                    first_timestamp=metadata.first_timestamp,
                    last_timestamp=metadata.last_timestamp,
                    first_audit_id=metadata.first_audit_id,
                    last_audit_id=metadata.last_audit_id,
                    verification_performed=verify,
                    cryptographic_valid=valid,
                    verification_reason=verification_reason,
                    retention_eligible=bool(reasons),
                    retention_reasons=reasons,
                )
            )

    except Exception as exc:
        raise AuditArchiveCatalogError(
            f"Could not build audit archive catalog: {exc}"
        ) from exc

    verified_count = sum(
        entry.cryptographic_valid is True for entry in entries
    )
    invalid_count = sum(
        entry.cryptographic_valid is False for entry in entries
    )

    return AuditArchiveCatalog(
        active_log_path=str(active_path),
        generated_at=selected_now.isoformat(),
        archive_count=len(entries),
        total_bytes=sum(entry.size_bytes for entry in entries),
        verified_count=verified_count,
        invalid_count=invalid_count,
        entries=tuple(entries),
    )


def get_catalog_entry(
    catalog: AuditArchiveCatalog,
    archive_path: str | Path,
) -> AuditArchiveCatalogEntry | None:
    """Find an entry by its normalized path string."""
    if not isinstance(catalog, AuditArchiveCatalog):
        raise TypeError("catalog must be an AuditArchiveCatalog.")

    selected = str(Path(archive_path))
    return next(
        (
            entry
            for entry in catalog.entries
            if str(Path(entry.path)) == selected
        ),
        None,
    )
