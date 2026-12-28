"""Append-only storage and querying for integrity audit records."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditError,
    ArchiveBatchMetricsIntegrityAuditRecord,
    append_integrity_audit_record,
    read_integrity_audit_log,
)


class ArchiveBatchMetricsIntegrityAuditStoreError(Exception):
    """Raised when an audit-store operation fails."""


@dataclass(frozen=True)
class AuditStorePage:
    """One page of audit records."""

    records: tuple[ArchiveBatchMetricsIntegrityAuditRecord, ...]
    total_records: int
    offset: int
    limit: int

    @property
    def has_more(self) -> bool:
        return self.offset + len(self.records) < self.total_records


@dataclass(frozen=True)
class AuditStoreIntegrity:
    """Integrity information for the stored audit log."""

    valid: bool
    sha256: str
    size_bytes: int
    record_count: int
    reason: str | None = None


class ArchiveBatchMetricsIntegrityAuditStore:
    """File-backed append-only audit store.

    The store uses JSON Lines records and atomic file replacement for each
    append. It is intended for a single writer; it does not provide
    cross-process locking.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def append(
        self,
        record: ArchiveBatchMetricsIntegrityAuditRecord,
    ) -> None:
        """Append a record, rejecting duplicate audit identifiers."""
        try:
            existing = read_integrity_audit_log(self.path) if self.path.exists() else []

            if any(item.audit_id == record.audit_id for item in existing):
                raise ArchiveBatchMetricsIntegrityAuditStoreError(
                    f"Duplicate audit_id: {record.audit_id}"
                )

            append_integrity_audit_record(record, self.path)
        except ArchiveBatchMetricsIntegrityAuditError as exc:
            raise ArchiveBatchMetricsIntegrityAuditStoreError(
                f"Could not append audit record: {exc}"
            ) from exc

    def records(self) -> tuple[ArchiveBatchMetricsIntegrityAuditRecord, ...]:
        """Return all stored records in append order."""
        try:
            return tuple(read_integrity_audit_log(self.path))
        except ArchiveBatchMetricsIntegrityAuditError as exc:
            raise ArchiveBatchMetricsIntegrityAuditStoreError(
                f"Could not read audit records: {exc}"
            ) from exc

    def query(
        self,
        *,
        accepted: bool | None = None,
        cryptographic_valid: bool | None = None,
        policy_accepted: bool | None = None,
        audit_id: str | None = None,
    ) -> tuple[ArchiveBatchMetricsIntegrityAuditRecord, ...]:
        """Filter records by decision attributes or exact audit identifier."""
        result = self.records()

        if accepted is not None:
            result = tuple(item for item in result if item.accepted is accepted)

        if cryptographic_valid is not None:
            result = tuple(
                item for item in result
                if item.cryptographic_valid is cryptographic_valid
            )

        if policy_accepted is not None:
            result = tuple(
                item for item in result
                if item.policy_accepted is policy_accepted
            )

        if audit_id is not None:
            result = tuple(item for item in result if item.audit_id == audit_id)

        return result

    def page(self, *, offset: int = 0, limit: int = 100) -> AuditStorePage:
        """Return a bounded page of audit records."""
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")

        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer.")

        all_records = self.records()
        selected = all_records[offset : offset + limit]

        return AuditStorePage(
            records=selected,
            total_records=len(all_records),
            offset=offset,
            limit=limit,
        )

    def verify(self) -> AuditStoreIntegrity:
        """Verify that the file is readable and calculate its SHA-256."""
        if not self.path.exists():
            return AuditStoreIntegrity(
                valid=True,
                sha256=hashlib.sha256(b"").hexdigest(),
                size_bytes=0,
                record_count=0,
            )

        try:
            data = self.path.read_bytes()
            records = read_integrity_audit_log(self.path)

            return AuditStoreIntegrity(
                valid=True,
                sha256=hashlib.sha256(data).hexdigest(),
                size_bytes=len(data),
                record_count=len(records),
            )
        except (OSError, ArchiveBatchMetricsIntegrityAuditError) as exc:
            return AuditStoreIntegrity(
                valid=False,
                sha256="",
                size_bytes=0,
                record_count=0,
                reason=str(exc),
            )
