"""CSV export for archive batch execution metrics."""

from __future__ import annotations

import csv
import io
import os
import tempfile
from pathlib import Path
from typing import Any

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsSnapshot,
)


class ArchiveBatchMetricsCSVError(Exception):
    """Raised when CSV metrics export fails."""


ARCHIVE_COLUMNS = (
    "archive_path",
    "succeeded",
    "started_at",
    "finished_at",
    "duration_seconds",
    "bytes_processed",
    "members_processed",
    "throughput_bytes_per_second",
    "throughput_members_per_second",
    "error",
)

SUMMARY_COLUMNS = (
    "total",
    "succeeded",
    "failed",
    "success_rate",
    "total_duration_seconds",
    "average_duration_seconds",
    "median_duration_seconds",
    "minimum_duration_seconds",
    "maximum_duration_seconds",
    "total_bytes_processed",
    "total_members_processed",
    "throughput_bytes_per_second",
    "throughput_members_per_second",
)


def _payload(snapshot: ArchiveBatchMetricsSnapshot) -> dict[str, Any]:
    if not isinstance(snapshot, ArchiveBatchMetricsSnapshot):
        raise ArchiveBatchMetricsCSVError(
            "snapshot must be an ArchiveBatchMetricsSnapshot"
        )

    result = snapshot.to_dict()
    if not isinstance(result, dict):
        raise ArchiveBatchMetricsCSVError(
            "snapshot.to_dict() must return a dictionary"
        )
    return result


def _csv_text(
    columns: tuple[str, ...],
    rows: list[dict[str, Any]],
) -> str:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(
        stream,
        fieldnames=columns,
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def render_archive_batch_metrics_csv(
    snapshot: ArchiveBatchMetricsSnapshot,
) -> str:
    """Render one CSV row per archive."""
    payload = _payload(snapshot)
    archives = payload.get("archives", [])

    if not isinstance(archives, list):
        raise ArchiveBatchMetricsCSVError(
            "snapshot archives field must be a list"
        )

    rows: list[dict[str, Any]] = []
    for index, archive in enumerate(archives):
        if not isinstance(archive, dict):
            raise ArchiveBatchMetricsCSVError(
                f"archive metric at index {index} must be a dictionary"
            )

        rows.append({
            column: archive.get(column, "")
            for column in ARCHIVE_COLUMNS
        })

    return _csv_text(ARCHIVE_COLUMNS, rows)


def render_archive_batch_metrics_summary_csv(
    snapshot: ArchiveBatchMetricsSnapshot,
) -> str:
    """Render aggregate batch statistics as a single CSV row."""
    payload = _payload(snapshot)
    row = {
        column: payload.get(column, "")
        for column in SUMMARY_COLUMNS
    }
    return _csv_text(SUMMARY_COLUMNS, [row])


def _atomic_write(destination: Path, content: str) -> Path:
    temporary_path: str | None = None

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = stream.name
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_path, destination)
        return destination

    except OSError as exc:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass

        raise ArchiveBatchMetricsCSVError(
            f"Could not write CSV report to {destination}: {exc}"
        ) from exc


def save_archive_batch_metrics_csv(
    snapshot: ArchiveBatchMetricsSnapshot,
    destination: str | Path,
) -> Path:
    """Save per-archive metrics as CSV."""
    content = render_archive_batch_metrics_csv(snapshot)
    return _atomic_write(Path(destination), content)


def save_archive_batch_metrics_summary_csv(
    snapshot: ArchiveBatchMetricsSnapshot,
    destination: str | Path,
) -> Path:
    """Save aggregate metrics as a one-row CSV file."""
    content = render_archive_batch_metrics_summary_csv(snapshot)
    return _atomic_write(Path(destination), content)
