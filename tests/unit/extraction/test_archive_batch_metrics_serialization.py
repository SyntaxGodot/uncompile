"""Tests for version-aware archive batch metrics serialization."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_schema import (
    CURRENT_SCHEMA_VERSION,
)
from uncompile.extraction.archive_batch_metrics_serialization import (
    ArchiveBatchMetricsSerializationError,
    snapshot_from_dict,
    snapshot_from_json,
    snapshot_to_dict,
    snapshot_to_json,
)


@pytest.fixture
def snapshot():
    collector = ArchiveBatchMetricsCollector()
    collector.record(
        archive_path="sample.zip",
        started_at=10.0,
        finished_at=12.0,
        succeeded=True,
        bytes_processed=2048,
        members_processed=8,
    )
    collector.record(
        archive_path="failed.tar",
        started_at=12.0,
        finished_at=15.0,
        succeeded=False,
        bytes_processed=512,
        members_processed=2,
        error="Invalid archive",
    )
    return collector.snapshot()


def test_to_dict_includes_schema_version(snapshot):
    payload = snapshot_to_dict(snapshot)

    assert payload["schema_version"] == CURRENT_SCHEMA_VERSION
    assert isinstance(payload["archives"], list)


def test_to_json_emits_valid_json(snapshot):
    encoded = snapshot_to_json(snapshot)
    payload = json.loads(encoded)

    assert payload["schema_version"] == CURRENT_SCHEMA_VERSION
    assert payload["total"] == 2


def test_json_round_trip_preserves_aggregate_metrics(snapshot):
    restored = snapshot_from_json(snapshot_to_json(snapshot))

    assert restored.total == snapshot.total
    assert restored.succeeded == snapshot.succeeded
    assert restored.failed == snapshot.failed
    assert restored.total_bytes_processed == snapshot.total_bytes_processed
    assert restored.total_members_processed == snapshot.total_members_processed


def test_dict_round_trip_preserves_archive_count(snapshot):
    restored = snapshot_from_dict(snapshot_to_dict(snapshot))

    assert restored.total == snapshot.total


def test_legacy_unversioned_snapshot_is_accepted(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload.pop("schema_version")

    restored = snapshot_from_dict(payload)

    assert restored.total == snapshot.total


def test_future_schema_version_is_rejected(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["schema_version"] = 999

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_missing_schema_version_is_added_on_serialization(snapshot):
    class LegacySnapshot:
        def to_dict(self):
            payload = snapshot_to_dict(snapshot)
            payload.pop("schema_version")
            return payload

    encoded = snapshot_to_json(LegacySnapshot())

    assert json.loads(encoded)["schema_version"] == CURRENT_SCHEMA_VERSION


def test_non_mapping_snapshot_is_rejected():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict([])


def test_non_object_json_is_rejected():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_json("[]")


def test_invalid_json_is_rejected():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_json("{invalid")


def test_missing_archive_fields_are_rejected(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["archives"][0].pop("started_at")

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_invalid_archive_timestamp_is_rejected(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["archives"][0]["started_at"] = "not-a-number"

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_inconsistent_aggregate_total_is_rejected(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["total"] += 1

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_inconsistent_byte_total_is_rejected(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["total_bytes_processed"] += 1

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_non_finite_json_values_are_rejected(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["archives"][0]["started_at"] = float("nan")

    class InvalidSnapshot:
        def to_dict(self):
            return payload

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_to_json(InvalidSnapshot())


def test_to_dict_requires_snapshot_method():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_to_dict(object())
