"""Tests for unified archive batch metrics export."""

from __future__ import annotations

import csv
import io
import json

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_export import (
    ArchiveBatchMetricsExportError,
    render_archive_batch_metrics,
    save_archive_batch_metrics,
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


@pytest.mark.parametrize(
    ("format_name", "expected"),
    [
        ("json", '"total": 2'),
        ("markdown", "# Archive Batch Performance Report"),
        ("csv", "archive_path"),
        ("csv-summary", "total,succeeded,failed"),
    ],
)
def test_render_dispatches_to_requested_format(
    snapshot,
    format_name,
    expected,
):
    rendered = render_archive_batch_metrics(snapshot, format_name)

    assert expected in rendered


def test_json_output_is_valid(snapshot):
    payload = json.loads(render_archive_batch_metrics(snapshot, "json"))

    assert payload["total"] == 2
    assert payload["succeeded"] == 1
    assert payload["failed"] == 1


def test_csv_output_contains_per_archive_rows(snapshot):
    content = render_archive_batch_metrics(snapshot, "csv")
    rows = list(csv.DictReader(io.StringIO(content)))

    assert len(rows) == 2
    assert rows[0]["archive_path"] == "sample.zip"


def test_csv_summary_contains_one_row(snapshot):
    content = render_archive_batch_metrics(snapshot, "csv-summary")
    rows = list(csv.DictReader(io.StringIO(content)))

    assert len(rows) == 1
    assert rows[0]["total"] == "2"


@pytest.mark.parametrize(
    "format_name",
    ["", "yaml", "html", "CSV", None, 123],
)
def test_render_rejects_unsupported_format(snapshot, format_name):
    with pytest.raises(ArchiveBatchMetricsExportError):
        render_archive_batch_metrics(snapshot, format_name)


def test_save_dispatches_to_json(snapshot, tmp_path):
    destination = tmp_path / "reports" / "metrics.json"

    result = save_archive_batch_metrics(snapshot, destination, "json")

    assert result == destination
    assert json.loads(destination.read_text(encoding="utf-8"))["total"] == 2


def test_save_dispatches_to_markdown(snapshot, tmp_path):
    destination = tmp_path / "metrics.md"

    result = save_archive_batch_metrics(snapshot, destination, "markdown")

    assert result == destination
    assert "# Archive Batch Performance Report" in destination.read_text(
        encoding="utf-8"
    )


def test_save_dispatches_to_csv(snapshot, tmp_path):
    destination = tmp_path / "metrics.csv"

    result = save_archive_batch_metrics(snapshot, destination, "csv")

    assert result == destination
    rows = list(
        csv.DictReader(io.StringIO(destination.read_text(encoding="utf-8")))
    )
    assert len(rows) == 2


def test_save_dispatches_to_csv_summary(snapshot, tmp_path):
    destination = tmp_path / "summary.csv"

    result = save_archive_batch_metrics(
        snapshot,
        destination,
        "csv-summary",
    )

    assert result == destination
    rows = list(
        csv.DictReader(io.StringIO(destination.read_text(encoding="utf-8")))
    )
    assert len(rows) == 1
    assert rows[0]["total"] == "2"


def test_save_rejects_unsupported_format(snapshot, tmp_path):
    with pytest.raises(ArchiveBatchMetricsExportError):
        save_archive_batch_metrics(
            snapshot,
            tmp_path / "unsupported.out",
            "yaml",
        )

    assert not (tmp_path / "unsupported.out").exists()


def test_invalid_snapshot_is_rejected():
    with pytest.raises(ArchiveBatchMetricsExportError):
        render_archive_batch_metrics(None, "json")

    with pytest.raises(ArchiveBatchMetricsExportError):
        save_archive_batch_metrics(None, "unused.json", "json")


def test_existing_report_is_preserved_when_rendering_fails(
    snapshot,
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "metrics.json"
    destination.write_text("original content", encoding="utf-8")

    def fail_render(*args, **kwargs):
        raise ValueError("simulated rendering failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_export.render_archive_batch_metrics_json",
        fail_render,
    )

    with pytest.raises(ArchiveBatchMetricsExportError):
        save_archive_batch_metrics(snapshot, destination, "json")

    assert destination.read_text(encoding="utf-8") == "original content"


def test_renderer_failure_is_wrapped(snapshot, monkeypatch):
    def fail_render(*args, **kwargs):
        raise RuntimeError("renderer failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_export.render_archive_batch_metrics_json",
        fail_render,
    )

    with pytest.raises(ArchiveBatchMetricsExportError):
        render_archive_batch_metrics(snapshot, "json")
