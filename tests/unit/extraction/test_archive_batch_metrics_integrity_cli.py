"""Tests for archive batch metrics integrity CLI helpers."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_serialization import (
    snapshot_to_json,
)
from uncompile.extraction.archive_batch_metrics_integrity_cli import (
    ArchiveBatchMetricsIntegrityCLIError,
    create_integrity_protected_snapshot,
    run_integrity_create,
    run_integrity_verify,
    verify_integrity_protected_snapshot,
)


@pytest.fixture
def source_snapshot(tmp_path):
    path = tmp_path / "source.json"
    path.write_text(
        snapshot_to_json(ArchiveBatchMetricsCollector().snapshot()) + "\n",
        encoding="utf-8",
    )
    return path


def test_create_integrity_protected_snapshot(source_snapshot, tmp_path):
    destination = tmp_path / "output" / "metrics.json"

    result = create_integrity_protected_snapshot(
        source_snapshot,
        destination,
    )

    assert destination.is_file()
    assert result["snapshot_path"] == str(destination)
    assert result["manifest_path"] == str(
        destination.with_suffix(".json.manifest.json")
    )
    assert result["report_path"] is None


def test_create_with_custom_manifest_and_json_report(
    source_snapshot,
    tmp_path,
):
    destination = tmp_path / "metrics.json"
    manifest = tmp_path / "custom-manifest.json"
    report = tmp_path / "reports" / "create.json"

    result = create_integrity_protected_snapshot(
        source_snapshot,
        destination,
        manifest_path=manifest,
        report_path=report,
        report_format="json",
    )

    assert result["manifest_path"] == str(manifest)
    assert result["report_path"] == str(report)
    assert json.loads(report.read_text(encoding="utf-8"))["manifest"]


def test_create_with_markdown_report(source_snapshot, tmp_path):
    destination = tmp_path / "metrics.json"
    report = tmp_path / "create.md"

    create_integrity_protected_snapshot(
        source_snapshot,
        destination,
        report_path=report,
        report_format="markdown",
    )

    assert "# Archive Metrics Integrity Artifacts" in (
        report.read_text(encoding="utf-8")
    )


def test_create_rejects_missing_source(tmp_path):
    with pytest.raises(ArchiveBatchMetricsIntegrityCLIError):
        create_integrity_protected_snapshot(
            tmp_path / "missing.json",
            tmp_path / "output.json",
        )


def test_create_rejects_malformed_source(tmp_path):
    source = tmp_path / "source.json"
    source.write_text("{broken", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityCLIError):
        create_integrity_protected_snapshot(
            source,
            tmp_path / "output.json",
        )


@pytest.mark.parametrize(
    ("report_path", "report_format"),
    [
        (None, "json"),
        ("report.json", None),
    ],
)
def test_create_rejects_incomplete_report_options(
    source_snapshot,
    tmp_path,
    report_path,
    report_format,
):
    with pytest.raises(ArchiveBatchMetricsIntegrityCLIError):
        create_integrity_protected_snapshot(
            source_snapshot,
            tmp_path / "output.json",
            report_path=report_path,
            report_format=report_format,
        )


def test_create_rejects_unsupported_report_format(
    source_snapshot,
    tmp_path,
):
    with pytest.raises(ArchiveBatchMetricsIntegrityCLIError):
        create_integrity_protected_snapshot(
            source_snapshot,
            tmp_path / "output.json",
            report_path=tmp_path / "report.txt",
            report_format="text",
        )


def test_verify_integrity_protected_snapshot(source_snapshot, tmp_path):
    destination = tmp_path / "metrics.json"
    create_integrity_protected_snapshot(source_snapshot, destination)

    result = verify_integrity_protected_snapshot(destination)

    assert result["valid"] is True
    assert result["actual_sha256"] == result["expected_sha256"]
    assert result["report_path"] is None


def test_verify_with_json_report(source_snapshot, tmp_path):
    destination = tmp_path / "metrics.json"
    report = tmp_path / "verify.json"
    create_integrity_protected_snapshot(source_snapshot, destination)

    result = verify_integrity_protected_snapshot(
        destination,
        report_path=report,
        report_format="json",
    )

    assert result["valid"] is True
    assert json.loads(report.read_text(encoding="utf-8"))["valid"] is True


def test_verify_with_markdown_report(source_snapshot, tmp_path):
    destination = tmp_path / "metrics.json"
    report = tmp_path / "verify.md"
    create_integrity_protected_snapshot(source_snapshot, destination)
    destination.write_text("tampered", encoding="utf-8")

    result = verify_integrity_protected_snapshot(
        destination,
        report_path=report,
        report_format="md",
    )

    assert result["valid"] is False
    assert "**Status:** FAILED" in report.read_text(encoding="utf-8")


def test_verify_detects_tampered_snapshot(source_snapshot, tmp_path):
    destination = tmp_path / "metrics.json"
    create_integrity_protected_snapshot(source_snapshot, destination)
    destination.write_text("tampered", encoding="utf-8")

    result = verify_integrity_protected_snapshot(destination)

    assert result["valid"] is False
    assert result["reason"]


def test_verify_rejects_missing_manifest(tmp_path):
    with pytest.raises(ArchiveBatchMetricsIntegrityCLIError):
        verify_integrity_protected_snapshot(tmp_path / "missing.json")


def test_run_create_returns_zero(source_snapshot, tmp_path):
    output = []
    result = run_integrity_create(
        source_snapshot,
        tmp_path / "metrics.json",
        output=output.append,
    )

    assert result == 0
    assert any("Manifest written:" in line for line in output)


def test_run_create_returns_one_for_invalid_source(tmp_path):
    output = []
    result = run_integrity_create(
        tmp_path / "missing.json",
        tmp_path / "metrics.json",
        output=output.append,
    )

    assert result == 1
    assert any(line.startswith("Error:") for line in output)


def test_run_verify_returns_zero_for_valid_snapshot(
    source_snapshot,
    tmp_path,
):
    destination = tmp_path / "metrics.json"
    create_integrity_protected_snapshot(source_snapshot, destination)

    output = []
    result = run_integrity_verify(
        destination,
        output=output.append,
    )

    assert result == 0
    assert any("successful" in line.lower() for line in output)


def test_run_verify_returns_one_for_tampering(
    source_snapshot,
    tmp_path,
):
    destination = tmp_path / "metrics.json"
    create_integrity_protected_snapshot(source_snapshot, destination)
    destination.write_text("tampered", encoding="utf-8")

    output = []
    result = run_integrity_verify(
        destination,
        output=output.append,
    )

    assert result == 1
    assert any("failed" in line.lower() for line in output)


def test_run_verify_returns_one_for_missing_manifest(tmp_path):
    output = []
    result = run_integrity_verify(
        tmp_path / "missing.json",
        output=output.append,
    )

    assert result == 1
    assert any(line.startswith("Error:") for line in output)
