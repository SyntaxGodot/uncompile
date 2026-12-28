"""CLI helpers for importing and exporting archive batch metrics."""

from __future__ import annotations

import json
from pathlib import Path

from uncompile.extraction.archive_batch_metrics_export import (
    ArchiveBatchMetricsExportError,
    save_archive_batch_metrics,
)
from uncompile.extraction.archive_batch_metrics_serialization import (
    ArchiveBatchMetricsSerializationError,
    snapshot_from_dict,
)


class ArchiveBatchMetricsCLIError(Exception):
    """Raised when a metrics CLI operation fails."""


SUPPORTED_FORMATS = ("json", "markdown", "csv", "csv-summary")


def load_archive_batch_metrics_snapshot(
    source: str | Path,
):
    """Load and validate a previously serialized metrics snapshot."""
    source = Path(source)

    try:
        with source.open("r", encoding="utf-8") as stream:
            payload = json.load(stream)
    except OSError as exc:
        raise ArchiveBatchMetricsCLIError(
            f"Could not read metrics snapshot {source}: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ArchiveBatchMetricsCLIError(
            f"Invalid JSON metrics snapshot {source}: {exc}"
        ) from exc

    if not isinstance(payload, dict):
        raise ArchiveBatchMetricsCLIError(
            "Metrics snapshot root must be a JSON object"
        )

    try:
        return snapshot_from_dict(payload)
    except ArchiveBatchMetricsSerializationError as exc:
        raise ArchiveBatchMetricsCLIError(
            f"Invalid metrics snapshot structure: {exc}"
        ) from exc


def export_archive_batch_metrics_file(
    source: str | Path,
    destination: str | Path,
    format: str,
) -> Path:
    """Load a snapshot and export it to the selected format."""
    if format not in SUPPORTED_FORMATS:
        raise ArchiveBatchMetricsCLIError(
            f"Unsupported format {format!r}. "
            f"Supported formats: {', '.join(SUPPORTED_FORMATS)}"
        )

    snapshot = load_archive_batch_metrics_snapshot(source)

    try:
        return save_archive_batch_metrics(
            snapshot,
            destination,
            format,
        )
    except ArchiveBatchMetricsExportError as exc:
        raise ArchiveBatchMetricsCLIError(
            f"Metrics export failed: {exc}"
        ) from exc


def run_archive_batch_metrics_export(
    source: str | Path,
    destination: str | Path,
    format: str = "markdown",
) -> int:
    """Run an export operation and return a process-style exit code."""
    try:
        result = export_archive_batch_metrics_file(
            source,
            destination,
            format,
        )
    except ArchiveBatchMetricsCLIError as exc:
        print(f"Error: {exc}")
        return 1

    print(f"Metrics report written to: {result}")
    return 0
