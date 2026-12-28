"""Tests for archive batch metrics CLI helpers."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_cli import (
    ArchiveBatchMetricsCLIError,
    export_archive_batch_metrics_file,
    load_archive_batch_metrics_snapshot,
    run_archive_batch_metrics_export,
)


@pytest.fixture
def snapshot_file(tmp_path):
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

    destination = tmp_path / "snapshot.json"
    destination.write_text(
        json.dumps(collector.snapshot().to_dict()),
        encoding="utf-8",
    )
    return destination


def test_load_snapshot_uses_validated_deserializer(snapshot_file):
    loaded = load_archive_batch_metrics_snapshot(snapshot_file)

    assert loaded.total == 2
    assert loaded.succeeded == 1
    assert loaded.failed == 1
    assert loaded.total_bytes_processed == 2560


def test_load_rejects_missing_file(tmp_path):
    with pytest.raises(ArchiveBatchMetricsCLIError):
        load_archive_batch_metrics_snapshot(tmp_path / "missing.json")


def test_load_rejects_invalid_json(tmp_path):
    source = tmp_path / "invalid.json"
    source.write_text("{invalid", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsCLIError):
        load_archive_batch_metrics_snapshot(source)


@pytest.mark.parametrize("payload", [[], None, "text", 123])
def test_load_rejects_non_object_json(tmp_path, payload):
    source = tmp_path / "snapshot.json"
    source.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsCLIError):
        load_archive_batch_metrics_snapshot(source)


def test_load_rejects_invalid_archive_structure(tmp_path):
    source = tmp_path / "snapshot.json"
    source.write_text(
        json.dumps({"archives": [{"archive_path": "bad.zip"}]}),
        encoding="utf-8",
    )

    with pytest.raises(ArchiveBatchMetricsCLIError):
        load_archive_batch_metrics_snapshot(source)


def test_load_rejects_inconsistent_aggregate_data(snapshot_file):
    payload = json.loads(snapshot_file.read_text(encoding="utf-8"))
    payload["total"] = 999
    snapshot_file.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsCLIError):
        load_archive_batch_metrics_snapshot(snapshot_file)


@pytest.mark.parametrize(
    "format_name",
    ["yaml", "html", "", "CSV", None],
)
def test_export_rejects_unsupported_format(
    snapshot_file,
    tmp_path,
    format_name,
):
    with pytest.raises(ArchiveBatchMetricsCLIError):
        export_archive_batch_metrics_file(
            snapshot_file,
            tmp_path / "output",
            format_name,
        )


@pytest.mark.parametrize(
    ("format_name", "suffix"),
    [
        ("json", ".json"),
        ("markdown", ".md"),
        ("csv", ".csv"),
        ("csv-summary", ".csv"),
    ],
)
def test_export_writes_requested_format(
    snapshot_file,
    tmp_path,
    format_name,
    suffix,
):
    destination = tmp_path / f"report{suffix}"

    result = export_archive_batch_metrics_file(
        snapshot_file,
        destination,
        format_name,
    )

    assert result == destination
    assert destination.is_file()
    assert destination.stat().st_size > 0


def test_run_returns_zero_on_success(snapshot_file, tmp_path, capsys):
    destination = tmp_path / "report.md"

    result = run_archive_batch_metrics_export(
        snapshot_file,
        destination,
        "markdown",
    )

    assert result == 0
    assert destination.is_file()
    assert "Metrics report written to:" in capsys.readouterr().out


def test_run_returns_one_on_failure(
    snapshot_file,
    tmp_path,
    capsys,
):
    result = run_archive_batch_metrics_export(
        snapshot_file,
        tmp_path / "report.out",
        "unsupported",
    )

    assert result == 1
    assert "Error:" in capsys.readouterr().out


def test_run_returns_one_for_missing_snapshot(tmp_path):
    result = run_archive_batch_metrics_export(
        tmp_path / "missing.json",
        tmp_path / "report.md",
    )

    assert result == 1


def test_invalid_source_does_not_replace_existing_destination(tmp_path):
    source = tmp_path / "invalid.json"
    destination = tmp_path / "report.md"

    source.write_text("{broken", encoding="utf-8")
    destination.write_text("preserve this", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsCLIError):
        export_archive_batch_metrics_file(
            source,
            destination,
            "markdown",
        )

    assert destination.read_text(encoding="utf-8") == "preserve this"
