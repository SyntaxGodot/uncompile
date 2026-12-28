"""Validated serialization helpers for archive batch metrics."""

from __future__ import annotations

import json
import math
from typing import Any

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
    ArchiveBatchMetricsSnapshot,
)


class ArchiveBatchMetricsSerializationError(ValueError):
    """Raised when archive metrics cannot be serialized or reconstructed."""


def snapshot_to_dict(
    snapshot: ArchiveBatchMetricsSnapshot,
) -> dict[str, Any]:
    """Return a JSON-compatible representation of a metrics snapshot."""
    if not isinstance(snapshot, ArchiveBatchMetricsSnapshot):
        raise ArchiveBatchMetricsSerializationError(
            "snapshot must be an ArchiveBatchMetricsSnapshot"
        )

    try:
        payload = snapshot.to_dict()
        json.dumps(payload, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Snapshot is not JSON serializable: {exc}"
        ) from exc

    if not isinstance(payload, dict):
        raise ArchiveBatchMetricsSerializationError(
            "Snapshot serialization must produce a dictionary"
        )

    return payload


def snapshot_to_json(
    snapshot: ArchiveBatchMetricsSnapshot,
    *,
    indent: int = 2,
) -> str:
    """Serialize a snapshot to deterministic JSON."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ArchiveBatchMetricsSerializationError(
            "indent must be a non-negative integer"
        )

    try:
        return json.dumps(
            snapshot_to_dict(snapshot),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n"
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Could not serialize snapshot: {exc}"
        ) from exc


def _require_number(
    value: Any,
    field: str,
    *,
    minimum: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ArchiveBatchMetricsSerializationError(
            f"{field} must be a number"
        )

    result = float(value)

    if not math.isfinite(result):
        raise ArchiveBatchMetricsSerializationError(
            f"{field} must be finite"
        )

    if minimum is not None and result < minimum:
        raise ArchiveBatchMetricsSerializationError(
            f"{field} must be at least {minimum}"
        )

    return result


def snapshot_from_dict(
    payload: dict[str, Any],
) -> ArchiveBatchMetricsSnapshot:
    """Reconstruct a snapshot by validating and replaying archive metrics."""
    if not isinstance(payload, dict):
        raise ArchiveBatchMetricsSerializationError(
            "Snapshot payload must be a dictionary"
        )

    archives = payload.get("archives")
    if not isinstance(archives, list):
        raise ArchiveBatchMetricsSerializationError(
            "Snapshot archives must be a list"
        )

    collector = ArchiveBatchMetricsCollector()

    for index, archive in enumerate(archives):
        if not isinstance(archive, dict):
            raise ArchiveBatchMetricsSerializationError(
                f"Archive entry {index} must be a dictionary"
            )

        path = archive.get("archive_path")
        if not isinstance(path, str) or not path.strip():
            raise ArchiveBatchMetricsSerializationError(
                f"Archive entry {index} has an invalid archive_path"
            )

        started_at = _require_number(
            archive.get("started_at"),
            f"archives[{index}].started_at",
        )
        finished_at = _require_number(
            archive.get("finished_at"),
            f"archives[{index}].finished_at",
            minimum=started_at,
        )

        bytes_processed = archive.get("bytes_processed", 0)
        members_processed = archive.get("members_processed", 0)

        for field, value in (
            ("bytes_processed", bytes_processed),
            ("members_processed", members_processed),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ArchiveBatchMetricsSerializationError(
                    f"archives[{index}].{field} must be a non-negative integer"
                )

        succeeded = archive.get("succeeded")
        if not isinstance(succeeded, bool):
            raise ArchiveBatchMetricsSerializationError(
                f"archives[{index}].succeeded must be a boolean"
            )

        error = archive.get("error")
        if error is not None and not isinstance(error, str):
            raise ArchiveBatchMetricsSerializationError(
                f"archives[{index}].error must be a string or null"
            )

        try:
            collector.record(
                archive_path=path,
                started_at=started_at,
                finished_at=finished_at,
                succeeded=succeeded,
                bytes_processed=bytes_processed,
                members_processed=members_processed,
                error=error,
            )
        except (TypeError, ValueError) as exc:
            raise ArchiveBatchMetricsSerializationError(
                f"Invalid archive entry {index}: {exc}"
            ) from exc

    snapshot = collector.snapshot()

    # Verify aggregate fields when present. They are derived from the
    # individual records and must not be trusted independently.
    derived = snapshot.to_dict()
    for field in (
        "total",
        "succeeded",
        "failed",
        "total_bytes_processed",
        "total_members_processed",
    ):
        if field in payload and payload[field] != derived[field]:
            raise ArchiveBatchMetricsSerializationError(
                f"Aggregate field {field!r} does not match archive entries"
            )

    return snapshot


def snapshot_from_json(content: str) -> ArchiveBatchMetricsSnapshot:
    """Parse and validate a JSON metrics snapshot."""
    if not isinstance(content, str):
        raise ArchiveBatchMetricsSerializationError(
            "JSON content must be a string"
        )

    try:
        payload = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Invalid JSON: {exc}"
        ) from exc

    if not isinstance(payload, dict):
        raise ArchiveBatchMetricsSerializationError(
            "JSON snapshot root must be an object"
        )

    return snapshot_from_dict(payload)
