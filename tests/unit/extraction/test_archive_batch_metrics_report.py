"""Tests for archive batch metrics reports."""

import json

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_report import (
    ArchiveBatchMetricsReportError,
    render_archive_batch_metrics_json,
    render_archive_batch_metrics_markdown,
    save_archive_batch_metrics_json,
    save_archive_batch_metrics_markdown,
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
        finished_at=16.0,
        succeeded=False,
        bytes_processed=1024,
        members_processed=4,
        error="Invalid archive",
    )
    return collector.snapshot()


def test_json_report_is_valid_and_deterministic(snapshot):
    first = render_archive_batch_metrics_json(snapshot)
    second = render_archive_batch_metrics_json(snapshot)

    assert first == second
    assert first.endswith("\n")

    payload = json.loads(first)
    assert payload["total"] == 2
    assert payload["succeeded"] == 1
    assert payload["failed"] == 1
    assert len(payload["archives"]) == 2


def test_json_report_supports_custom_indentation(snapshot):
    rendered = render_archive_batch_metrics_json(snapshot, indent=4)

    assert json.loads(rendered)["total"] == 2
    assert "    " in rendered


@pytest.mark.parametrize("indent", [-1, 1.5, True, "2", None])
def test_json_report_rejects_invalid_indentation(snapshot, indent):
    with pytest.raises(ArchiveBatchMetricsReportError):
        render_archive_batch_metrics_json(snapshot, indent=indent)


def test_markdown_report_contains_summary_and_archive_rows(snapshot):
    rendered = render_archive_batch_metrics_markdown(snapshot)

    assert "# Archive Batch Performance Report" in rendered
    assert "## Summary" in rendered
    assert "## Per-Archive Results" in rendered
    assert "first.zip" in rendered
    assert "second.tar" in rendered
    assert "Success" in rendered
    assert "Failed" in rendered
    assert "2048" in rendered
    assert "1024" in rendered


def test_markdown_report_escapes_table_delimiters():
    collector = ArchiveBatchMetricsCollector()
    collector.record(
        archive_path="folder/archive|special.zip",
        started_at=0,
        finished_at=1,
        succeeded=True,
    )

    rendered = render_archive_batch_metrics_markdown(collector.snapshot())

    assert r"archive\|special.zip" in rendered


def test_markdown_report_handles_empty_snapshot():
    snapshot = ArchiveBatchMetricsCollector().snapshot()

    rendered = render_archive_batch_metrics_markdown(snapshot)

    assert "Total archives | 0" in rendered
    assert "No archive metrics recorded" in rendered


def test_json_save_creates_parent_directories(snapshot, tmp_path):
    destination = tmp_path / "reports" / "nested" / "metrics.json"

    result = save_archive_batch_metrics_json(snapshot, destination)

    assert result == destination
    assert destination.is_file()

    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["total"] == 2


def test_markdown_save_creates_report(snapshot, tmp_path):
    destination = tmp_path / "metrics.md"

    result = save_archive_batch_metrics_markdown(snapshot, destination)

    assert result == destination
    assert destination.is_file()
    assert "# Archive Batch Performance Report" in (
        destination.read_text(encoding="utf-8")
    )


def test_save_replaces_existing_report(snapshot, tmp_path):
    destination = tmp_path / "metrics.json"
    destination.write_text("old content", encoding="utf-8")

    save_archive_batch_metrics_json(snapshot, destination)

    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["total"] == 2
    assert not list(tmp_path.glob(".metrics.json.*.tmp"))


def test_invalid_snapshot_is_rejected():
    with pytest.raises(ArchiveBatchMetricsReportError):
        render_archive_batch_metrics_json(None)

    with pytest.raises(ArchiveBatchMetricsReportError):
        render_archive_batch_metrics_markdown({})
