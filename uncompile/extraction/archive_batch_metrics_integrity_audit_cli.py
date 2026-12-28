"""CLI helpers for archive metrics integrity auditing."""

from __future__ import annotations

from pathlib import Path

from .archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditError,
    append_integrity_audit_record,
    create_integrity_audit_record,
    read_integrity_audit_log,
)
from .archive_batch_metrics_integrity_audit_report import (
    ArchiveBatchMetricsIntegrityAuditReportError,
    write_audit_report_json,
    write_audit_report_markdown,
)
from .archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementResult,
)
from .archive_batch_metrics_integrity_enforcement_cli import (
    run_integrity_enforcement,
)
from .archive_batch_metrics_integrity_policy import (
    ArchiveBatchMetricsIntegrityPolicy,
)


class ArchiveBatchMetricsIntegrityAuditCLIError(Exception):
    """Raised when an audit CLI operation cannot complete."""


def enforce_and_audit_snapshot(
    snapshot_path: str | Path,
    audit_log_path: str | Path,
    manifest_path: str | Path | None = None,
    *,
    policy: ArchiveBatchMetricsIntegrityPolicy | None = None,
) -> ArchiveBatchMetricsIntegrityEnforcementResult:
    """Enforce integrity and append the resulting audit record."""
    try:
        result = run_integrity_enforcement(
            snapshot_path,
            manifest_path,
            policy=policy,
        )
        record = create_integrity_audit_record(result)
        append_integrity_audit_record(record, audit_log_path)
        return result
    except (
        ArchiveBatchMetricsIntegrityAuditError,
        ArchiveBatchMetricsIntegrityAuditReportError,
        Exception,
    ) as exc:
        if isinstance(exc, ArchiveBatchMetricsIntegrityAuditCLIError):
            raise
        raise ArchiveBatchMetricsIntegrityAuditCLIError(
            f"Could not enforce and audit snapshot: {exc}"
        ) from exc


def export_integrity_audit_report(
    audit_log_path: str | Path,
    report_path: str | Path,
    *,
    report_format: str = "json",
) -> Path:
    """Export an existing audit log to JSON or Markdown."""
    if report_format not in {"json", "markdown"}:
        raise ValueError("report_format must be 'json' or 'markdown'.")

    try:
        records = read_integrity_audit_log(audit_log_path)

        if report_format == "json":
            return write_audit_report_json(records, report_path)

        return write_audit_report_markdown(records, report_path)
    except (
        ArchiveBatchMetricsIntegrityAuditError,
        ArchiveBatchMetricsIntegrityAuditReportError,
        OSError,
    ) as exc:
        raise ArchiveBatchMetricsIntegrityAuditCLIError(
            f"Could not export integrity audit report: {exc}"
        ) from exc


def run_enforce_and_audit_command(
    snapshot_path: str | Path,
    audit_log_path: str | Path,
    manifest_path: str | Path | None = None,
    *,
    policy: ArchiveBatchMetricsIntegrityPolicy | None = None,
) -> int:
    """Return 0 for accepted, 1 for rejected, and 2 for operational errors."""
    try:
        result = enforce_and_audit_snapshot(
            snapshot_path,
            audit_log_path,
            manifest_path,
            policy=policy,
        )
    except ArchiveBatchMetricsIntegrityAuditCLIError:
        return 2

    return 0 if result.accepted else 1


def run_export_audit_report_command(
    audit_log_path: str | Path,
    report_path: str | Path,
    *,
    report_format: str = "json",
) -> int:
    """Return 0 on export success and 2 on errors."""
    try:
        export_integrity_audit_report(
            audit_log_path,
            report_path,
            report_format=report_format,
        )
    except (
        ArchiveBatchMetricsIntegrityAuditCLIError,
        ValueError,
    ):
        return 2

    return 0
