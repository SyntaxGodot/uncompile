"""Version-aware serialization for archive batch metrics snapshots."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_schema import (
    CURRENT_SCHEMA_VERSION,
    ArchiveBatchMetricsSchemaError,
    add_schema_version,
    validate_archive_batch_metrics_snapshot,
)


class ArchiveBatchMetricsSerializationError(ValueError):
    """Raised when metrics data cannot be serialized or reconstructed."""


def snapshot_to_dict(snapshot: Any) -> dict[str, Any]:
    """Convert a metrics snapshot into a validated, versioned dictionary."""
    to_dict = getattr(snapshot, "to_dict", None)
    if not callable(to_dict):
        raise ArchiveBatchMetricsSerializationError(
            "Snapshot must provide a to_dict() method"
        )

    try:
        payload = to_dict()
    except Exception as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Could not serialize metrics snapshot: {exc}"
        ) from exc

    if not isinstance(payload, Mapping):
        raise ArchiveBatchMetricsSerializationError(
            "Snapshot to_dict() must return a mapping"
        )

    normalized = dict(payload)

    if "schema_version" not in normalized:
        normalized["schema_version"] = CURRENT_SCHEMA_VERSION

    try:
        return validate_archive_batch_metrics_snapshot(normalized)
    except ArchiveBatchMetricsSchemaError as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Snapshot violates schema: {exc}"
        ) from exc


def snapshot_to_json(
    snapshot: Any,
    *,
    indent: int | None = 2,
) -> str:
    """Serialize a snapshot to JSON."""
    payload = snapshot_to_dict(snapshot)

    try:
        return json.dumps(
            payload,
            indent=indent,
            sort_keys=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Could not encode metrics snapshot as JSON: {exc}"
        ) from exc


def snapshot_from_dict(
    payload: Mapping[str, Any],
) -> Any:
    """Validate a dictionary and reconstruct its metrics snapshot."""
    if not isinstance(payload, Mapping):
        raise ArchiveBatchMetricsSerializationError(
            "Metrics snapshot must be a mapping"
        )

    try:
        normalized = (
            dict(payload)
            if "schema_version" in payload
            else add_schema_version(payload)
        )
        validated = validate_archive_batch_metrics_snapshot(normalized)
    except ArchiveBatchMetricsSchemaError as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Invalid metrics snapshot schema: {exc}"
        ) from exc

    collector = ArchiveBatchMetricsCollector()

    for index, item in enumerate(validated["archives"]):
        try:
            collector.record(
                archive_path=item["archive_path"],
                started_at=item["started_at"],
                finished_at=item["finished_at"],
                succeeded=item["succeeded"],
                bytes_processed=item["bytes_processed"],
                members_processed=item["members_processed"],
                error=item.get("error"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ArchiveBatchMetricsSerializationError(
                f"Invalid archive record at index {index}: {exc}"
            ) from exc

    snapshot = collector.snapshot()

    # Verify the reconstructed model agrees with the persisted totals
    # when the corresponding aggregate fields are present.
    checks = {
        "total": getattr(snapshot, "total", None),
        "succeeded": getattr(snapshot, "succeeded", None),
        "failed": getattr(snapshot, "failed", None),
        "total_bytes_processed": getattr(
            snapshot,
            "total_bytes_processed",
            None,
        ),
        "total_members_processed": getattr(
            snapshot,
            "total_members_processed",
            None,
        ),
    }

    for field, actual in checks.items():
        if field in validated and actual is not None:
            if validated[field] != actual:
                raise ArchiveBatchMetricsSerializationError(
                    f"Reconstructed {field} does not match persisted value"
                )

    return snapshot


def snapshot_from_json(source: str) -> Any:
    """Parse JSON text and reconstruct a validated metrics snapshot."""
    try:
        payload = json.loads(source)
    except json.JSONDecodeError as exc:
        raise ArchiveBatchMetricsSerializationError(
            f"Invalid metrics JSON: {exc}"
        ) from exc

    if not isinstance(payload, Mapping):
        raise ArchiveBatchMetricsSerializationError(
            "Metrics JSON root must be an object"
        )

    return snapshot_from_dict(payload)
