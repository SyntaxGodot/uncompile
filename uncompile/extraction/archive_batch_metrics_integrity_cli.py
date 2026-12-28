"""Command-level helpers for archive metrics snapshot integrity."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .archive_batch_metrics_integrity import (
    ArchiveBatchMetricsIntegrityError,
    save_metrics_snapshot_with_integrity,
    verify_metrics_snapshot_integrity,
)
from .archive_batch_metrics_integrity_report import (
    ArchiveBatchMetricsIntegrityReportError,
    write_integrity_report_json,
    write_integrity_report_markdown,
)
from .archive_batch_metrics_serialization import snapshot_from_json


class ArchiveBatchMetricsIntegrityCLIError(Exception):
    """Raised when an integrity CLI operation fails."""


def _write_report(
    result: Any,
    report_path: str | Path | None,
    report_format: str | None,
) -> Path | None:
    if report_path is None and report_format is None:
        return None
    if report_path is None or report_format is None:
        raise ArchiveBatchMetricsIntegrityCLIError(
            "Both report_path and report_format are required."
        )

    normalized = report_format.strip().lower()
    if normalized == "json":
        return write_integrity_report_json(result, report_path)
    if normalized in {"md", "markdown"}:
        return write_integrity_report_markdown(result, report_path)

    raise ArchiveBatchMetricsIntegrityCLIError(
        f"Unsupported report format: {report_format}"
    )


def create_integrity_protected_snapshot(
    source_snapshot_path: str | Path,
    destination_snapshot_path: str | Path,
    *,
    manifest_path: str | Path | None = None,
    report_path: str | Path | None = None,
    report_format: str | None = None,
) -> dict[str, Any]:
    """Load a snapshot, write it to a destination, and create its manifest."""
    source = Path(source_snapshot_path)

    try:
        snapshot = snapshot_from_json(source.read_text(encoding="utf-8"))
        result = save_metrics_snapshot_with_integrity(
            snapshot,
            destination_snapshot_path,
            manifest_path,
        )
        report = _write_report(result, report_path, report_format)

        payload = result.to_dict()
        payload["report_path"] = str(report) if report else None
        return payload
    except (
        OSError,
        ValueError,
        ArchiveBatchMetricsIntegrityError,
        ArchiveBatchMetricsIntegrityReportError,
    ) as exc:
        raise ArchiveBatchMetricsIntegrityCLIError(
            f"Could not create integrity-protected snapshot: {exc}"
        ) from exc


def verify_integrity_protected_snapshot(
    snapshot_path: str | Path,
    *,
    manifest_path: str | Path | None = None,
    report_path: str | Path | None = None,
    report_format: str | None = None,
) -> dict[str, Any]:
    """Verify a snapshot and optionally persist a verification report."""
    try:
        result = verify_metrics_snapshot_integrity(
            snapshot_path,
            manifest_path,
        )
        report = _write_report(result, report_path, report_format)

        payload = result.to_dict()
        payload["report_path"] = str(report) if report else None
        return payload
    except (
        OSError,
        ValueError,
        ArchiveBatchMetricsIntegrityError,
        ArchiveBatchMetricsIntegrityReportError,
    ) as exc:
        raise ArchiveBatchMetricsIntegrityCLIError(
            f"Could not verify metrics snapshot: {exc}"
        ) from exc


def run_integrity_create(
    source_snapshot_path: str | Path,
    destination_snapshot_path: str | Path,
    *,
    manifest_path: str | Path | None = None,
    report_path: str | Path | None = None,
    report_format: str | None = None,
    output: Callable[[str], Any] = print,
) -> int:
    """Run snapshot creation and return a process-style exit code."""
    try:
        result = create_integrity_protected_snapshot(
            source_snapshot_path,
            destination_snapshot_path,
            manifest_path=manifest_path,
            report_path=report_path,
            report_format=report_format,
        )
        output(f"Integrity-protected snapshot created: {result['snapshot_path']}")
        output(f"Manifest written: {result['manifest_path']}")
        if result["report_path"]:
            output(f"Report written: {result['report_path']}")
        return 0
    except ArchiveBatchMetricsIntegrityCLIError as exc:
        output(f"Error: {exc}")
        return 1


def run_integrity_verify(
    snapshot_path: str | Path,
    *,
    manifest_path: str | Path | None = None,
    report_path: str | Path | None = None,
    report_format: str | None = None,
    output: Callable[[str], Any] = print,
) -> int:
    """Run integrity verification and return a process-style exit code."""
    try:
        result = verify_integrity_protected_snapshot(
            snapshot_path,
            manifest_path=manifest_path,
            report_path=report_path,
            report_format=report_format,
        )
        if result["valid"]:
            output("Snapshot integrity verification successful.")
            return 0

        output("Snapshot integrity verification failed.")
        if result["reason"]:
            output(f"Reason: {result['reason']}")
        return 1
    except ArchiveBatchMetricsIntegrityCLIError as exc:
        output(f"Error: {exc}")
        return 1
