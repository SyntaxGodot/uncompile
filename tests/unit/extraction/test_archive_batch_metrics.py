"""Tests for archive batch performance metrics."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
    ArchiveMetricsError,
)


def test_record_calculates_duration_and_throughput():
    collector = ArchiveBatchMetricsCollector()

    metric = collector.record(
        archive_path="sample.zip",
        started_at=10.0,
        finished_at=12.0,
        succeeded=True,
        bytes_processed=2000,
        members_processed=10,
    )

    assert metric.duration_seconds == 2.0
    assert metric.throughput_bytes_per_second == 1000.0
    assert metric.throughput_members_per_second == 5.0


def test_record_duration_creates_metric():
    collector = ArchiveBatchMetricsCollector()

    metric = collector.record_duration(
        "sample.zip",
        2.5,
        succeeded=True,
        bytes_processed=500,
        members_processed=5,
    )

    assert metric.duration_seconds == 2.5
    assert metric.bytes_processed == 500


def test_snapshot_aggregates_success_and_failure():
    collector = ArchiveBatchMetricsCollector()

    collector.record(
        archive_path="one.zip",
        started_at=0,
        finished_at=2,
        succeeded=True,
        bytes_processed=1000,
        members_processed=10,
    )
    collector.record(
        archive_path="two.zip",
        started_at=2,
        finished_at=6,
        succeeded=False,
        bytes_processed=2000,
        members_processed=20,
        error="Invalid archive",
    )

    snapshot = collector.snapshot()

    assert snapshot.total == 2
    assert snapshot.succeeded == 1
    assert snapshot.failed == 1
    assert snapshot.success_rate == 0.5
    assert snapshot.total_bytes_processed == 3000
    assert snapshot.total_members_processed == 30
    assert snapshot.total_duration_seconds == 6.0
    assert snapshot.average_duration_seconds == 3.0
    assert snapshot.median_duration_seconds == 3.0
    assert snapshot.minimum_duration_seconds == 2.0
    assert snapshot.maximum_duration_seconds == 4.0
    assert snapshot.throughput_bytes_per_second == 500.0
    assert snapshot.throughput_members_per_second == 5.0


def test_empty_snapshot_has_zero_values():
    snapshot = ArchiveBatchMetricsCollector().snapshot()

    assert snapshot.total == 0
    assert snapshot.succeeded == 0
    assert snapshot.failed == 0
    assert snapshot.success_rate == 0.0
    assert snapshot.total_duration_seconds == 0.0
    assert snapshot.throughput_bytes_per_second == 0.0


def test_snapshot_to_dict_contains_archive_details():
    collector = ArchiveBatchMetricsCollector()

    collector.record(
        archive_path="sample.zip",
        started_at=1,
        finished_at=2,
        succeeded=True,
    )

    payload = collector.snapshot().to_dict()

    assert payload["total"] == 1
    assert payload["succeeded"] == 1
    assert len(payload["archives"]) == 1
    assert payload["archives"][0]["archive_path"] == "sample.zip"


def test_clear_removes_all_metrics():
    collector = ArchiveBatchMetricsCollector()

    collector.record_duration("sample.zip", 1, succeeded=True)
    assert len(collector) == 1

    collector.clear()

    assert len(collector) == 0
    assert collector.snapshot().total == 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"archive_path": ""},
        {"started_at": float("nan")},
        {"finished_at": float("inf")},
        {"started_at": 5, "finished_at": 4},
        {"bytes_processed": -1},
        {"members_processed": -1},
        {"bytes_processed": True},
        {"succeeded": 1},
        {"error": 123},
    ],
)
def test_record_rejects_invalid_input(kwargs):
    arguments = {
        "archive_path": "sample.zip",
        "started_at": 1.0,
        "finished_at": 2.0,
        "succeeded": True,
    }
    arguments.update(kwargs)

    with pytest.raises(ArchiveMetricsError):
        ArchiveBatchMetricsCollector().record(**arguments)


@pytest.mark.parametrize(
    "duration",
    [-1, float("nan"), float("inf"), True, "invalid"],
)
def test_record_duration_rejects_invalid_duration(duration):
    with pytest.raises(ArchiveMetricsError):
        ArchiveBatchMetricsCollector().record_duration(
            "sample.zip",
            duration,
            succeeded=True,
        )


def test_concurrent_recording_is_thread_safe():
    collector = ArchiveBatchMetricsCollector()

    def record(index):
        collector.record_duration(
            f"archive-{index}.zip",
            0.5,
            succeeded=index % 2 == 0,
            bytes_processed=100,
            members_processed=2,
        )

    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(record, range(100)))

    snapshot = collector.snapshot()

    assert snapshot.total == 100
    assert snapshot.succeeded == 50
    assert snapshot.failed == 50
    assert len(collector) == 100


def test_zero_duration_has_zero_individual_throughput():
    collector = ArchiveBatchMetricsCollector()

    metric = collector.record_duration(
        "empty.zip",
        0,
        succeeded=True,
        bytes_processed=100,
        members_processed=10,
    )

    assert metric.throughput_bytes_per_second == 0.0
    assert metric.throughput_members_per_second == 0.0
