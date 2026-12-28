"""Unified export interface for archive batch metrics."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsSnapshot,
)
from uncompile.extraction.archive_batch_metrics_csv import (
    render_archive_batch_metrics_csv,
    render_archive_batch_metrics_summary_csv,
    save_archive_batch_metrics_csv,
    save_archive_batch_metrics_summary_csv,
)
from uncompile.extraction.archive_batch_metrics_report import (
    render_archive_batch_metrics_json,
    render_archive_batch_metrics_markdown,
    save_archive_batch_metrics_json,
    save_archive_batch_metrics_markdown,
)


MetricsFormat = Literal["json", "markdown", "csv", "csv-summary"]


class ArchiveBatchMetricsExportError(Exception):
    """Raised when a metrics export request is invalid."""


def _validate_snapshot(snapshot: ArchiveBatchMetricsSnapshot) -> None:
    if not isinstance(snapshot, ArchiveBatchMetricsSnapshot):
        raise ArchiveBatchMetricsExportError(
            "snapshot must be an ArchiveBatchMetricsSnapshot"
        )


def render_archive_batch_metrics(
    snapshot: ArchiveBatchMetricsSnapshot,
    format: MetricsFormat,
) -> str:
    """Render a snapshot using the requested format."""
    _validate_snapshot(snapshot)

    renderers = {
        "json": render_archive_batch_metrics_json,
        "markdown": render_archive_batch_metrics_markdown,
        "csv": render_archive_batch_metrics_csv,
        "csv-summary": render_archive_batch_metrics_summary_csv,
    }

    if format not in renderers:
        raise ArchiveBatchMetricsExportError(
            f"Unsupported metrics format: {format!r}"
        )

    try:
        return renderers[format](snapshot)
    except Exception as exc:
        if isinstance(exc, ArchiveBatchMetricsExportError):
            raise
        raise ArchiveBatchMetricsExportError(
            f"Could not render {format} metrics: {exc}"
        ) from exc


def save_archive_batch_metrics(
    snapshot: ArchiveBatchMetricsSnapshot,
    destination: str | Path,
    format: MetricsFormat,
) -> Path:
    """Save a snapshot using the requested format."""
    _validate_snapshot(snapshot)
    destination = Path(destination)

    savers = {
        "json": save_archive_batch_metrics_json,
        "markdown": save_archive_batch_metrics_markdown,
        "csv": save_archive_batch_metrics_csv,
        "csv-summary": save_archive_batch_metrics_summary_csv,
    }

    if format not in savers:
        raise ArchiveBatchMetricsExportError(
            f"Unsupported metrics format: {format!r}"
        )

    try:
        return savers[format](snapshot, destination)
    except Exception as exc:
        if isinstance(exc, ArchiveBatchMetricsExportError):
            raise
        raise ArchiveBatchMetricsExportError(
            f"Could not save {format} metrics to {destination}: {exc}"
        ) from exc
