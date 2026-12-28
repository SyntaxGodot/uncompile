"""Tests for archive batch metrics schema migrations."""

from __future__ import annotations

import pytest

from uncompile.extraction.archive_batch_metrics_migration import (
    ArchiveBatchMetricsMigrationError,
    ArchiveBatchMetricsMigrationRegistry,
    migrate_archive_batch_metrics_snapshot,
)
from uncompile.extraction.archive_batch_metrics_schema import (
    CURRENT_SCHEMA_VERSION,
)


@pytest.fixture
def legacy_snapshot():
    return {
        "total": 0,
        "succeeded": 0,
        "failed": 0,
        "archives": [],
    }


def test_migrates_unversioned_legacy_snapshot(legacy_snapshot):
    result = migrate_archive_batch_metrics_snapshot(legacy_snapshot)

    assert result["schema_version"] == CURRENT_SCHEMA_VERSION
    assert result["archives"] == []
    assert "schema_version" not in legacy_snapshot


def test_rejects_non_mapping_payload():
    with pytest.raises(ArchiveBatchMetricsMigrationError):
        migrate_archive_batch_metrics_snapshot([])


def test_rejects_future_version():
    payload = {
        "schema_version": CURRENT_SCHEMA_VERSION + 1,
        "archives": [],
    }

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        migrate_archive_batch_metrics_snapshot(payload)


def test_rejects_invalid_version_type():
    payload = {"schema_version": True, "archives": []}

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        migrate_archive_batch_metrics_snapshot(payload)


def test_rejects_version_zero():
    payload = {"schema_version": 0, "archives": []}

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        migrate_archive_batch_metrics_snapshot(payload)


def test_register_rejects_invalid_source_versions():
    registry = ArchiveBatchMetricsMigrationRegistry()

    for version in (0, -1, True, 1.5, "1"):
        with pytest.raises(ArchiveBatchMetricsMigrationError):
            registry.register(version, lambda payload: payload)


def test_register_rejects_current_version():
    registry = ArchiveBatchMetricsMigrationRegistry()

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.register(
            CURRENT_SCHEMA_VERSION,
            lambda payload: payload,
        )


def test_register_rejects_non_callable():
    registry = ArchiveBatchMetricsMigrationRegistry()

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.register(1, None)


def test_register_rejects_duplicate_migration():
    registry = ArchiveBatchMetricsMigrationRegistry()
    migration = lambda payload: payload

    registry.register(1, migration)

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.register(1, migration)


def test_register_can_explicitly_replace_migration():
    registry = ArchiveBatchMetricsMigrationRegistry()

    registry.register(1, lambda payload: payload)
    replacement = lambda payload: payload

    registry.register(1, replacement, replace=True)

    assert registry._migrations[1] is replacement


def test_requires_migration_for_intermediate_version():
    registry = ArchiveBatchMetricsMigrationRegistry()
    payload = {
        "schema_version": 1,
        "archives": [],
    }

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.migrate(payload)


def test_runs_sequential_migrations():
    registry = ArchiveBatchMetricsMigrationRegistry()

    registry.register(
        1,
        lambda payload: {
            **payload,
            "schema_version": 2,
        },
    )
    registry.register(
        2,
        lambda payload: {
            **payload,
            "schema_version": 3,
        },
    )

    original_version = CURRENT_SCHEMA_VERSION
    if original_version != 3:
        pytest.skip("Sequential three-version migration requires schema version 3")

    result = registry.migrate({
        "schema_version": 1,
        "total": 0,
        "succeeded": 0,
        "failed": 0,
        "archives": [],
    })

    assert result["schema_version"] == 3


def test_rejects_migration_that_does_not_advance_version():
    registry = ArchiveBatchMetricsMigrationRegistry()
    registry.register(1, lambda payload: dict(payload))

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.migrate({
            "schema_version": 1,
            "archives": [],
        })


def test_rejects_migration_that_skips_version():
    registry = ArchiveBatchMetricsMigrationRegistry()
    registry.register(
        1,
        lambda payload: {
            **payload,
            "schema_version": 3,
        },
    )

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.migrate({
            "schema_version": 1,
            "archives": [],
        })


def test_rejects_migration_returning_non_dictionary():
    registry = ArchiveBatchMetricsMigrationRegistry()
    registry.register(1, lambda payload: [])

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.migrate({
            "schema_version": 1,
            "archives": [],
        })


def test_wraps_migration_exception():
    def broken_migration(payload):
        raise RuntimeError("migration failure")

    registry = ArchiveBatchMetricsMigrationRegistry()
    registry.register(1, broken_migration)

    with pytest.raises(
        ArchiveBatchMetricsMigrationError,
        match="migration failure",
    ):
        registry.migrate({
            "schema_version": 1,
            "archives": [],
        })


def test_rejects_invalid_final_schema():
    registry = ArchiveBatchMetricsMigrationRegistry()
    registry.register(
        1,
        lambda payload: {
            **payload,
            "schema_version": CURRENT_SCHEMA_VERSION,
            "archives": "invalid",
        },
    )

    with pytest.raises(ArchiveBatchMetricsMigrationError):
        registry.migrate({
            "schema_version": 1,
            "archives": [],
        })
