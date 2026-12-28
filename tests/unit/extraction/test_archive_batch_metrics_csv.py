"""Tests for archive batch metrics CSV exports."""

from __future__ import annotations

import csv
import io

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_csv import (
    ARCHIVE_COLUMNS,
    SUMMARY_COLUMNS,
    ArchiveBatchMetricsCSVError,
    render_archive_batch_metrics_csv,
    render_archive_batch_metrics_summary_csv,
    save_archive_batch_metrics_csv,
    save_archive_batch_metrics_summary_csv,
)


@pytest.fixture
def snapshot():
    collector = ArchiveBatchMetricsCollector()
    collector.record(
        archive_path="archives/first.zip",
        started_at=10.0,
        finished_at=12.0,
        succeeded=True,
        bytes_processed=2048,
        members_processed=8,
    )
    collector.record(
        archive_path="archives/second,backup.tar",
        started_at=12.0,
        finished_at=16.0,
        succeeded=False,
        bytes_processed=1024,
        members_processed=4,
        error="Invalid archive",
    )
    return collector.snapshot()


def parse_csv(content: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(content)))


def test_archive_csv_has_expected_header(snapshot):
    rows = parse_csv(render_archive_batch_metrics_csv(snapshot))

    assert len(rows) == 2
    assert tuple(rows[0].keys()) == ARCHIVE_COLUMNS


def test_archive_csv_preserves_metric_values(snapshot):
    rows = parse_csv(render_archive_batch_metrics_csv(snapshot))

    assert rows[0]["archive_path"] == "archives/first.zip"
    assert rows[0]["succeeded"] == "True"
    assert float(rows[0]["duration_seconds"]) == 2.0
    assert rows[0]["bytes_processed"] == "2048"
    assert rows[0]["members_processed"] == "8"

    assert rows[1]["archive_path"] == "archives/second,backup.tar"
    assert rows[1]["succeeded"] == "False"


def test_archive_csv_escapes_commas_and_quotes():
    collector = ArchiveBatchMetricsCollector()
    collector.record(
        archive_path='archives/"special",file.zip',
        started_at=1,
        finished_at=2,
        succeeded=True,
    )

    content = render_archive_batch_metrics_csv(collector.snapshot())
    rows = parse_csv(content)

    assert rows[0]["archive_path"] == 'archives/"special",file.zip'


def test_empty_snapshot_produces_header_only_csv():
    collector = ArchiveBatchMetricsCollector()

    content = render_archive_batch_metrics_csv(collector.snapshot())

    assert tuple(next(csv.reader(io.StringIO(content)))) == ARCHIVE_COLUMNS
    assert parse_csv(content) == []


def test_summary_csv_contains_one_aggregate_row(snapshot):
    content = render_archive_batch_metrics_summary_csv(snapshot)
    rows = parse_csv(content)

    assert len(rows) == 1
    assert tuple(rows[0].keys()) == SUMMARY_COLUMNS
    assert rows[0]["total"] == "2"
    assert rows[0]["succeeded"] == "1"
    assert rows[0]["failed"] == "1"
    assert rows[0]["total_bytes_processed"] == "3072"


def test_empty_snapshot_summary_has_zero_counts():
    collector = ArchiveBatchMetricsCollector()

    rows = parse_csv(
        render_archive_batch_metrics_summary_csv(collector.snapshot())
    )

    assert len(rows) == 1
    assert rows[0]["total"] == "0"
    assert rows[0]["succeeded"] == "0"
    assert rows[0]["failed"] == "0"


def test_save_archive_csv_creates_parent_directories(snapshot, tmp_path):
    destination = tmp_path / "reports" / "archive_metrics.csv"

    result = save_archive_batch_metrics_csv(snapshot, destination)

    assert result == destination
    assert destination.is_file()
    assert len(parse_csv(destination.read_text(encoding="utf-8"))) == 2


def test_save_summary_csv_creates_file(snapshot, tmp_path):
    destination = tmp_path / "summary.csv"

    result = save_archive_batch_metrics_summary_csv(snapshot, destination)

    assert result == destination
    rows = parse_csv(destination.read_text(encoding="utf-8"))
    assert rows[0]["total"] == "2"


def test_save_replaces_existing_csv_atomically(snapshot, tmp_path):
    destination = tmp_path / "metrics.csv"
    destination.write_text("old content\n", encoding="utf-8")

    save_archive_batch_metrics_csv(snapshot, destination)

    rows = parse_csv(destination.read_text(encoding="utf-8"))
    assert len(rows) == 2
    assert not list(tmp_path.glob(".metrics.csv.*.tmp"))


@pytest.mark.parametrize("invalid_snapshot", [None, {}, "invalid"])
def test_invalid_snapshot_is_rejected(invalid_snapshot):
    with pytest.raises(ArchiveBatchMetricsCSVError):
        render_archive_batch_metrics_csv(invalid_snapshot)

    with pytest.raises(ArchiveBatchMetricsCSVError):
        render_archive_batch_metrics_summary_csv(invalid_snapshot)


def test_invalid_archive_rows_are_rejected(monkeypatch, snapshot):
    monkeypatch.setattr(
        type(snapshot),
        "to_dict",
        lambda self: {"archives": ["not-a-dictionary"]},
    )

    with pytest.raises(ArchiveBatchMetricsCSVError):
        render_archive_batch_metrics_csv(snapshot)


def test_invalid_archives_collection_is_rejected(monkeypatch, snapshot):
    monkeypatch.setattr(
        type(snapshot),
        "to_dict",
        lambda self: {"archives": None},
    )

    with pytest.raises(ArchiveBatchMetricsCSVError):
        render_archive_batch_metrics_csv(snapshot)


def test_existing_file_is_preserved_when_rendering_fails(
    monkeypatch,
    snapshot,
    tmp_path,
):
    destination = tmp_path / "metrics.csv"
    destination.write_text("preserve this\n", encoding="utf-8")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_csv.render_archive_batch_metrics_csv",
        lambda value: (_ for _ in ()).throw(
            ArchiveBatchMetricsCSVError("simulated failure")
        ),
    )

    with pytest.raises(ArchiveBatchMetricsCSVError):
        save_archive_batch_metrics_csv(snapshot, destination)

    assert destination.read_text(encoding="utf-8") == "preserve this\n"
