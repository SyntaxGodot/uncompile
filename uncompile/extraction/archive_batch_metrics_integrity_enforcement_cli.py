"""CLI helpers for archive metrics integrity enforcement."""

from __future__ import annotations

from pathlib import Path

from .archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementError,
    ArchiveBatchMetricsIntegrityEnforcementResult,
    enforce_metrics_snapshot_integrity,
)
from .archive_batch_metrics_integrity_enforcement_report import (
    write_enforcement_report_json,
    write_enforcement_report_markdown,
)
from .archive_batch_metrics_integrity_policy import (
    ArchiveBatchMetricsIntegrityPolicy,
)


class ArchiveBatchMetricsIntegrityEnforcementCLIError(Exception):
    """Raised when an enforcement CLI operation cannot complete."""


def run_integrity_enforcement(
    snapshot_path: str | Path,
    manifest_path: str | Path | None = None,
    *,
    policy: ArchiveBatchMetricsIntegrityPolicy | None = None,
    report_path: str | Path | None = None,
    report_format: str = "json",
) -> ArchiveBatchMetricsIntegrityEnforcementResult:
    """Enforce snapshot integrity and optionally save a report."""
    if report_format not in {"json", "markdown"}:
        raise ValueError("report_format must be 'json' or 'markdown'.")

    try:
        result = enforce_metrics_snapshot_integrity(
            snapshot_path,
            manifest_path,
            policy=policy,
        )

        if report_path is not None:
            if report_format == "json":
                write_enforcement_report_json(result, report_path)
            else:
                write_enforcement_report_markdown(result, report_path)

        return result
    except (
        ArchiveBatchMetricsIntegrityEnforcementError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        raise ArchiveBatchMetricsIntegrityEnforcementCLIError(
            f"Integrity enforcement CLI failed: {exc}"
        ) from exc


def run_integrity_enforcement_command(
    snapshot_path: str | Path,
    manifest_path: str | Path | None = None,
    *,
    policy: ArchiveBatchMetricsIntegrityPolicy | None = None,
    report_path: str | Path | None = None,
    report_format: str = "json",
) -> int:
    """Return 0 for accepted snapshots, 1 for rejected, and 2 for errors."""
    try:
        result = run_integrity_enforcement(
            snapshot_path,
            manifest_path,
            policy=policy,
            report_path=report_path,
            report_format=report_format,
        )
    except ArchiveBatchMetricsIntegrityEnforcementCLIError:
        return 2

    return 0 if result.accepted else 1
