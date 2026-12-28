"""Tests for versioned archive batch metrics schemas."""

from __future__ import annotations

import copy

import pytest

from uncompile.extraction.archive_batch_metrics_schema import (
    CURRENT_SCHEMA_VERSION,
    ArchiveBatchMetricsSchemaError,
    add_schema_version,
    migrate_archive_batch_metrics_snapshot,
    validate_archive_batch_metrics_snapshot,
)


@pytest.fixture
def valid_snapshot():
    return {
        "schema_version": CURRENT_SCHEMA_VERSION,
        "total": 2,
        "succeeded": 1,
        "failed": 1,
        "total_bytes_processed": 2560,
        "total_members_processed": 10,
        "archives": [
            {
                "archive_path": "sample.zip",
                "bytes_processed": 2048,
                "members_processed": 8,
            },
            {
                "archive_path": "failed.tar",
                "bytes_processed": 512,
                "members_processed": 2,
            },
        ],
    }


def test_accepts_current_schema(valid_snapshot):
    result = validate_archive_batch_metrics_snapshot(valid_snapshot)

    assert result["schema_version"] == CURRENT_SCHEMA_VERSION
    assert result["total"] == 2
    assert len(result["archives"]) == 2


def test_validation_does_not_mutate_input(valid_snapshot):
    original = copy.deepcopy(valid_snapshot)

    validate_archive_batch_metrics_snapshot(valid_snapshot)

    assert valid_snapshot == original


def test_rejects_missing_schema_version(valid_snapshot):
    del valid_snapshot["schema_version"]

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        validate_archive_batch_metrics_snapshot(valid_snapshot)


@pytest.mark.parametrize("version", [0, 2, 999, -1, True, 1.0])
def test_rejects_unsupported_or_invalid_versions(
    valid_snapshot,
    version,
):
    valid_snapshot["schema_version"] = version

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        validate_archive_batch_metrics_snapshot(valid_snapshot)


@pytest.mark.parametrize(
    "archives",
    [None, {}, "archive.zip", 12],
)
def test_rejects_invalid_archives_container(valid_snapshot, archives):
    valid_snapshot["archives"] = archives

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        validate_archive_batch_metrics_snapshot(valid_snapshot)


@pytest.mark.parametrize(
    "archive",
    [
        None,
        [],
        "archive.zip",
        {},
        {"archive_path": "", "bytes_processed": 0, "members_processed": 0},
        {
            "archive_path": "sample.zip",
            "bytes_processed": -1,
            "members_processed": 0,
        },
        {
            "archive_path": "sample.zip",
            "bytes_processed": 0,
            "members_processed": True,
        },
    ],
)
def test_rejects_invalid_archive_records(valid_snapshot, archive):
    valid_snapshot["archives"] = [archive]
    valid_snapshot["total"] = 1
    valid_snapshot["succeeded"] = 1
    valid_snapshot["failed"] = 0

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        validate_archive_batch_metrics_snapshot(valid_snapshot)


@pytest.mark.parametrize(
    "field",
    [
        "total",
        "succeeded",
        "failed",
        "total_bytes_processed",
        "total_members_processed",
    ],
)
@pytest.mark.parametrize("value", [-1, True, 1.5, "2"])
def test_rejects_invalid_aggregate_values(
    valid_snapshot,
    field,
    value,
):
    valid_snapshot[field] = value

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        validate_archive_batch_metrics_snapshot(valid_snapshot)


def test_rejects_total_mismatch(valid_snapshot):
    valid_snapshot["total"] = 3

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        validate_archive_batch_metrics_snapshot(valid_snapshot)


def test_rejects_success_failure_mismatch(valid_snapshot):
    valid_snapshot["succeeded"] = 2
    valid_snapshot["failed"] = 0

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        validate_archive_batch_metrics_snapshot(valid_snapshot)


def test_accepts_empty_snapshot():
    payload = {
        "schema_version": CURRENT_SCHEMA_VERSION,
        "total": 0,
        "succeeded": 0,
        "failed": 0,
        "archives": [],
    }

    result = validate_archive_batch_metrics_snapshot(payload)

    assert result["archives"] == []
    assert result["total"] == 0


def test_adds_version_to_legacy_snapshot():
    legacy = {
        "total": 0,
        "succeeded": 0,
        "failed": 0,
        "archives": [],
    }

    result = add_schema_version(legacy)

    assert result["schema_version"] == CURRENT_SCHEMA_VERSION
    assert result["archives"] == []


def test_legacy_versioning_preserves_original_payload(valid_snapshot):
    legacy = dict(valid_snapshot)
    del legacy["schema_version"]
    original = copy.deepcopy(legacy)

    add_schema_version(legacy)

    assert legacy == original


def test_refuses_to_relabel_already_versioned_snapshot(valid_snapshot):
    with pytest.raises(ArchiveBatchMetricsSchemaError):
        add_schema_version(valid_snapshot)


def test_migration_entry_point_accepts_current_version(valid_snapshot):
    result = migrate_archive_batch_metrics_snapshot(valid_snapshot)

    assert result == valid_snapshot


def test_migration_entry_point_rejects_future_version(valid_snapshot):
    valid_snapshot["schema_version"] = 42

    with pytest.raises(ArchiveBatchMetricsSchemaError):
        migrate_archive_batch_metrics_snapshot(valid_snapshot)
