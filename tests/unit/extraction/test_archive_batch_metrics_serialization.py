"""Tests for archive batch metrics serialization."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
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
        archive_path="first.zip",
        started_at=10.0,
        finished_at=12.0,
        succeeded=True,
        bytes_processed=2048,
        members_processed=8,
    )
    collector.record(
        archive_path="second.tar",
        started_at=12.0,
        finished_at=15.0,
        succeeded=False,
        bytes_processed=512,
        members_processed=2,
        error="Invalid archive",
    )
    return collector.snapshot()


def test_snapshot_to_dict_returns_complete_payload(snapshot):
    payload = snapshot_to_dict(snapshot)

    assert payload["total"] == 2
    assert payload["succeeded"] == 1
    assert payload["failed"] == 1
    assert len(payload["archives"]) == 2


def test_snapshot_json_is_valid_and_deterministic(snapshot):
    first = snapshot_to_json(snapshot)
    second = snapshot_to_json(snapshot)

    assert first == second
    assert first.endswith("\n")
    assert json.loads(first)["total"] == 2


def test_snapshot_json_supports_custom_indentation(snapshot):
    rendered = snapshot_to_json(snapshot, indent=4)

    assert json.loads(rendered)["total"] == 2
    assert "    " in rendered


@pytest.mark.parametrize("indent", [-1, True, 1.5, "2", None])
def test_snapshot_json_rejects_invalid_indentation(snapshot, indent):
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_to_json(snapshot, indent=indent)


def test_dict_round_trip_preserves_archive_metrics(snapshot):
    reconstructed = snapshot_from_dict(snapshot_to_dict(snapshot))

    assert reconstructed.total == snapshot.total
    assert reconstructed.succeeded == snapshot.succeeded
    assert reconstructed.failed == snapshot.failed
    assert reconstructed.total_bytes_processed == snapshot.total_bytes_processed
    assert reconstructed.total_members_processed == snapshot.total_members_processed

    original_archives = snapshot.to_dict()["archives"]
    restored_archives = reconstructed.to_dict()["archives"]

    assert restored_archives == original_archives


def test_json_round_trip_preserves_archive_metrics(snapshot):
    reconstructed = snapshot_from_json(snapshot_to_json(snapshot))

    assert reconstructed.to_dict() == snapshot.to_dict()


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        "invalid",
        123,
    ],
)
def test_from_dict_rejects_non_dictionary_payload(payload):
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_from_dict_rejects_missing_archives():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict({"total": 0})


@pytest.mark.parametrize(
    "archive",
    [
        None,
        [],
        {},
        {"archive_path": ""},
        {"archive_path": "sample.zip", "started_at": 1},
        {
            "archive_path": "sample.zip",
            "started_at": 2,
            "finished_at": 1,
            "succeeded": True,
        },
        {
            "archive_path": "sample.zip",
            "started_at": float("nan"),
            "finished_at": 2,
            "succeeded": True,
        },
        {
            "archive_path": "sample.zip",
            "started_at": 1,
            "finished_at": 2,
            "succeeded": 1,
        },
        {
            "archive_path": "sample.zip",
            "started_at": 1,
            "finished_at": 2,
            "succeeded": True,
            "bytes_processed": -1,
        },
        {
            "archive_path": "sample.zip",
            "started_at": 1,
            "finished_at": 2,
            "succeeded": True,
            "members_processed": True,
        },
        {
            "archive_path": "sample.zip",
            "started_at": 1,
            "finished_at": 2,
            "succeeded": True,
            "error": 123,
        },
    ],
)
def test_from_dict_rejects_invalid_archive_entries(archive):
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict({"archives": [archive]})


def test_from_dict_rejects_inconsistent_aggregate_counts(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["total"] = 999

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_from_dict_rejects_inconsistent_byte_totals(snapshot):
    payload = snapshot_to_dict(snapshot)
    payload["total_bytes_processed"] = 999

    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_dict(payload)


def test_from_json_rejects_invalid_json():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_json("{broken")


@pytest.mark.parametrize("content", [None, 123, {}, []])
def test_from_json_rejects_non_string_content(content):
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_json(content)


def test_from_json_rejects_non_object_root():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_from_json(json.dumps([1, 2, 3]))


def test_to_dict_rejects_invalid_snapshot():
    with pytest.raises(ArchiveBatchMetricsSerializationError):
        snapshot_to_dict(None)
