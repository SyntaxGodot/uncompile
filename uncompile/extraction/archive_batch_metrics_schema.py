"""Versioned schema validation for archive batch metrics snapshots."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


CURRENT_SCHEMA_VERSION = 1
SUPPORTED_SCHEMA_VERSIONS = frozenset({1})


class ArchiveBatchMetricsSchemaError(ValueError):
    """Raised when a snapshot violates its persisted schema."""


def _require_mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ArchiveBatchMetricsSchemaError(
            f"{field} must be an object"
        )
    return value


def _require_non_negative_integer(
    value: Any,
    field: str,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ArchiveBatchMetricsSchemaError(
            f"{field} must be an integer"
        )
    if value < 0:
        raise ArchiveBatchMetricsSchemaError(
            f"{field} must not be negative"
        )
    return value


def validate_archive_batch_metrics_snapshot(
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate and normalize a versioned metrics snapshot."""
    root = _require_mapping(payload, "snapshot")
    version = root.get("schema_version")

    if version is None:
        raise ArchiveBatchMetricsSchemaError(
            "Missing required field: schema_version"
        )

    version = _require_non_negative_integer(
        version,
        "schema_version",
    )

    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ArchiveBatchMetricsSchemaError(
            f"Unsupported schema version: {version}"
        )

    archives = root.get("archives")
    if not isinstance(archives, list):
        raise ArchiveBatchMetricsSchemaError(
            "archives must be a list"
        )

    normalized_archives: list[dict[str, Any]] = []

    for index, archive in enumerate(archives):
        item = _require_mapping(
            archive,
            f"archives[{index}]",
        )

        archive_path = item.get("archive_path")
        if not isinstance(archive_path, str) or not archive_path.strip():
            raise ArchiveBatchMetricsSchemaError(
                f"archives[{index}].archive_path must be a non-empty string"
            )

        for field in (
            "bytes_processed",
            "members_processed",
        ):
            _require_non_negative_integer(
                item.get(field),
                f"archives[{index}].{field}",
            )

        normalized_archives.append(dict(item))

    for field in (
        "total",
        "succeeded",
        "failed",
        "total_bytes_processed",
        "total_members_processed",
    ):
        if field in root:
            _require_non_negative_integer(root[field], field)

    if "total" in root and root["total"] != len(archives):
        raise ArchiveBatchMetricsSchemaError(
            "total does not match the number of archive records"
        )

    if "succeeded" in root and "failed" in root:
        if root["succeeded"] + root["failed"] != len(archives):
            raise ArchiveBatchMetricsSchemaError(
                "succeeded + failed does not match archive count"
            )

    normalized = dict(root)
    normalized["schema_version"] = version
    normalized["archives"] = normalized_archives
    return normalized


def migrate_archive_batch_metrics_snapshot(
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate a supported snapshot and return its current schema form.

    Future schema upgrades should add explicit version-to-version
    migration functions here. Unknown versions are rejected rather
    than silently interpreted.
    """
    return validate_archive_batch_metrics_snapshot(payload)


def add_schema_version(
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Add the current version to a legacy unversioned snapshot.

    This helper only labels a legacy payload; it does not claim to
    migrate incompatible field layouts.
    """
    root = _require_mapping(payload, "snapshot")

    if "schema_version" in root:
        raise ArchiveBatchMetricsSchemaError(
            "Snapshot already contains schema_version"
        )

    upgraded = dict(root)
    upgraded["schema_version"] = CURRENT_SCHEMA_VERSION
    return validate_archive_batch_metrics_snapshot(upgraded)
