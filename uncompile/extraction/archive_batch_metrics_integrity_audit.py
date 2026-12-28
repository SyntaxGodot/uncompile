"""Structured audit records for archive metrics integrity enforcement."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementResult,
)


class ArchiveBatchMetricsIntegrityAuditError(Exception):
    """Raised when an integrity audit record cannot be created or saved."""


@dataclass(frozen=True)
class ArchiveBatchMetricsIntegrityAuditRecord:
    """Immutable record of one integrity enforcement decision."""

    audit_id: str
    timestamp: str
    accepted: bool
    cryptographic_valid: bool
    policy_accepted: bool
    snapshot_path: str
    manifest_path: str
    expected_sha256: str | None
    actual_sha256: str | None
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def create_integrity_audit_record(
    result: ArchiveBatchMetricsIntegrityEnforcementResult,
    *,
    audit_id: str | None = None,
    timestamp: datetime | None = None,
) -> ArchiveBatchMetricsIntegrityAuditRecord:
    """Create an immutable audit record from an enforcement result."""
    if not isinstance(
        result,
        ArchiveBatchMetricsIntegrityEnforcementResult,
    ):
        raise ArchiveBatchMetricsIntegrityAuditError(
            "Expected an integrity enforcement result."
        )

    selected_id = audit_id or str(uuid4())
    if not isinstance(selected_id, str) or not selected_id.strip():
        raise ValueError("audit_id must be a non-empty string.")

    selected_time = timestamp or datetime.now(timezone.utc)
    if not isinstance(selected_time, datetime):
        raise TypeError("timestamp must be a datetime.")

    if selected_time.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware.")

    normalized_time = selected_time.astimezone(timezone.utc).isoformat()

    return ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=selected_id,
        timestamp=normalized_time,
        accepted=result.accepted,
        cryptographic_valid=result.cryptographic_valid,
        policy_accepted=result.policy.accepted,
        snapshot_path=str(result.snapshot_path),
        manifest_path=str(result.manifest_path),
        expected_sha256=result.expected_sha256,
        actual_sha256=result.actual_sha256,
        reason=result.reason,
    )


def render_integrity_audit_json(
    record: ArchiveBatchMetricsIntegrityAuditRecord,
    *,
    indent: int = 2,
) -> str:
    """Serialize one audit record as deterministic JSON."""
    if not isinstance(record, ArchiveBatchMetricsIntegrityAuditRecord):
        raise ArchiveBatchMetricsIntegrityAuditError(
            "Expected an integrity audit record."
        )

    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        return json.dumps(
            record.to_dict(),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
        )
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsIntegrityAuditError(
            f"Could not serialize integrity audit record: {exc}"
        ) from exc


def append_integrity_audit_record(
    record: ArchiveBatchMetricsIntegrityAuditRecord,
    destination: str | Path,
) -> Path:
    """Append one JSON Lines audit record using an atomic replacement."""
    if not isinstance(record, ArchiveBatchMetricsIntegrityAuditRecord):
        raise ArchiveBatchMetricsIntegrityAuditError(
            "Expected an integrity audit record."
        )

    target = Path(destination)
    temporary_path: Path | None = None

    try:
        target.parent.mkdir(parents=True, exist_ok=True)

        existing = target.read_bytes() if target.exists() else b""
        if existing and not existing.endswith(b"\n"):
            raise ArchiveBatchMetricsIntegrityAuditError(
                "Existing audit log must end with a newline."
            )

        line = json.dumps(
            record.to_dict(),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"

        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            handle.write(existing)
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_path, target)
        temporary_path = None
        return target
    except OSError as exc:
        raise ArchiveBatchMetricsIntegrityAuditError(
            f"Could not append integrity audit record: {exc}"
        ) from exc
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def read_integrity_audit_log(
    source: str | Path,
) -> list[ArchiveBatchMetricsIntegrityAuditRecord]:
    """Read and validate a JSON Lines integrity audit log."""
    path = Path(source)

    try:
        records: list[ArchiveBatchMetricsIntegrityAuditRecord] = []

        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue

                try:
                    payload = json.loads(line)
                    if not isinstance(payload, dict):
                        raise ValueError("record must be a JSON object")

                    record = ArchiveBatchMetricsIntegrityAuditRecord(
                        **payload
                    )
                    if not record.audit_id.strip():
                        raise ValueError("audit_id must not be empty")

                    records.append(record)
                except (TypeError, ValueError) as exc:
                    raise ArchiveBatchMetricsIntegrityAuditError(
                        f"Invalid audit record on line {line_number}: {exc}"
                    ) from exc

        return records
    except OSError as exc:
        raise ArchiveBatchMetricsIntegrityAuditError(
            f"Could not read integrity audit log: {exc}"
        ) from exc
