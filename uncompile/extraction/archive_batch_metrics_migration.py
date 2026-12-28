"""Versioned migrations for archive batch metrics snapshots."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from uncompile.extraction.archive_batch_metrics_schema import (
    CURRENT_SCHEMA_VERSION,
    ArchiveBatchMetricsSchemaError,
    add_schema_version,
    validate_archive_batch_metrics_snapshot,
)


class ArchiveBatchMetricsMigrationError(ValueError):
    """Raised when a snapshot cannot be migrated safely."""


Migration = Callable[[dict[str, Any]], dict[str, Any]]


class ArchiveBatchMetricsMigrationRegistry:
    """Registry of explicit schema-version migration functions."""

    def __init__(self) -> None:
        self._migrations: dict[int, Migration] = {}

    def register(
        self,
        source_version: int,
        migration: Migration,
        *,
        replace: bool = False,
    ) -> None:
        if (
            isinstance(source_version, bool)
            or not isinstance(source_version, int)
            or source_version < 1
        ):
            raise ArchiveBatchMetricsMigrationError(
                "source_version must be a positive integer"
            )

        if source_version >= CURRENT_SCHEMA_VERSION:
            raise ArchiveBatchMetricsMigrationError(
                "A migration source version must be older than the current version"
            )

        if not callable(migration):
            raise ArchiveBatchMetricsMigrationError(
                "migration must be callable"
            )

        if source_version in self._migrations and not replace:
            raise ArchiveBatchMetricsMigrationError(
                f"Migration from version {source_version} is already registered"
            )

        self._migrations[source_version] = migration

    def migrate(
        self,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ArchiveBatchMetricsMigrationError(
                "Snapshot must be a mapping"
            )

        candidate = dict(payload)
        version = candidate.get("schema_version")

        if version is None:
            try:
                candidate = add_schema_version(candidate)
            except ArchiveBatchMetricsSchemaError as exc:
                raise ArchiveBatchMetricsMigrationError(
                    f"Cannot version legacy snapshot: {exc}"
                ) from exc
            return candidate

        if isinstance(version, bool) or not isinstance(version, int):
            raise ArchiveBatchMetricsMigrationError(
                "schema_version must be an integer"
            )

        if version > CURRENT_SCHEMA_VERSION:
            raise ArchiveBatchMetricsMigrationError(
                f"Snapshot version {version} is newer than supported "
                f"version {CURRENT_SCHEMA_VERSION}"
            )

        if version < 1:
            raise ArchiveBatchMetricsMigrationError(
                f"Unsupported schema version: {version}"
            )

        while version < CURRENT_SCHEMA_VERSION:
            migration = self._migrations.get(version)
            if migration is None:
                raise ArchiveBatchMetricsMigrationError(
                    f"No migration registered from schema version {version}"
                )

            try:
                candidate = migration(dict(candidate))
            except Exception as exc:
                raise ArchiveBatchMetricsMigrationError(
                    f"Migration from schema version {version} failed: {exc}"
                ) from exc

            if not isinstance(candidate, dict):
                raise ArchiveBatchMetricsMigrationError(
                    "Migration must return a dictionary"
                )

            next_version = candidate.get("schema_version")
            if next_version != version + 1:
                raise ArchiveBatchMetricsMigrationError(
                    "Migration must advance schema_version by exactly one"
                )

            version = next_version

        try:
            return validate_archive_batch_metrics_snapshot(candidate)
        except ArchiveBatchMetricsSchemaError as exc:
            raise ArchiveBatchMetricsMigrationError(
                f"Migrated snapshot violates current schema: {exc}"
            ) from exc


def migrate_archive_batch_metrics_snapshot(
    payload: Mapping[str, Any],
    registry: ArchiveBatchMetricsMigrationRegistry | None = None,
) -> dict[str, Any]:
    """Migrate a snapshot to the current schema version."""
    active_registry = (
        registry
        if registry is not None
        else ArchiveBatchMetricsMigrationRegistry()
    )

    try:
        return active_registry.migrate(payload)
    except ArchiveBatchMetricsMigrationError:
        raise
    except Exception as exc:
        raise ArchiveBatchMetricsMigrationError(
            f"Unexpected migration failure: {exc}"
        ) from exc
