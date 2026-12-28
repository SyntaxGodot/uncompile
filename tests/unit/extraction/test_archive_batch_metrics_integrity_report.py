"""Tests for archive batch metrics integrity reports."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_integrity import (
    save_metrics_snapshot_with_integrity,
    verify_metrics_snapshot_integrity,
)
from uncompile.extraction.archive_batch_metrics_integrity_report import (
    ArchiveBatchMetricsIntegrityReportError,
    render_integrity_report_json,
    render_integrity_report_markdown,
    save_integrity_report,
    write_integrity_report_json,
    write_integrity_report_markdown,
)


def make_snapshot():
    return ArchiveBatchMetricsCollector().snapshot()


def make_artifacts(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    return save_metrics_snapshot_with_integrity(
        make_snapshot(),
        snapshot_path,
    )


def test_render_artifact_json(tmp_path):
    result = make_artifacts(tmp_path)

    payload = json.loads(render_integrity_report_json(result))

    assert payload["snapshot_path"] == str(result.snapshot_path)
    assert payload["manifest"]["sha256"] == result.manifest.sha256


def test_render_verification_json(tmp_path):
    artifacts = make_artifacts(tmp_path)
    verification = verify_metrics_snapshot_integrity(
        artifacts.snapshot_path,
        artifacts.manifest_path,
    )

    payload = json.loads(render_integrity_report_json(verification))

    assert payload["valid"] is True
    assert payload["expected_sha256"] == payload["actual_sha256"]


def test_json_render_is_deterministic(tmp_path):
    result = make_artifacts(tmp_path)

    first = render_integrity_report_json(result)
    second = render_integrity_report_json(result)

    assert first == second


def test_json_rejects_negative_indent(tmp_path):
    result = make_artifacts(tmp_path)

    with pytest.raises(ValueError):
        render_integrity_report_json(result, indent=-1)


def test_json_rejects_unsupported_object():
    with pytest.raises(ArchiveBatchMetricsIntegrityReportError):
        render_integrity_report_json(object())


def test_render_verified_markdown(tmp_path):
    artifacts = make_artifacts(tmp_path)
    verification = verify_metrics_snapshot_integrity(
        artifacts.snapshot_path,
        artifacts.manifest_path,
    )

    report = render_integrity_report_markdown(verification)

    assert "# Archive Metrics Integrity Report" in report
    assert "**Status:** VERIFIED" in report
    assert verification.expected_sha256 in report


def test_render_failed_markdown_includes_reason(tmp_path):
    artifacts = make_artifacts(tmp_path)
    artifacts.snapshot_path.write_text("tampered", encoding="utf-8")

    verification = verify_metrics_snapshot_integrity(
        artifacts.snapshot_path,
        artifacts.manifest_path,
    )
    report = render_integrity_report_markdown(verification)

    assert "**Status:** FAILED" in report
    assert verification.reason in report


def test_render_artifact_markdown(tmp_path):
    result = make_artifacts(tmp_path)

    report = render_integrity_report_markdown(result)

    assert "# Archive Metrics Integrity Artifacts" in report
    assert result.manifest.sha256 in report
    assert "bytes" in report


def test_save_integrity_report_creates_parent_directories(tmp_path):
    destination = tmp_path / "nested" / "reports" / "report.md"

    saved = save_integrity_report("report\n", destination)

    assert saved == destination
    assert destination.read_text(encoding="utf-8") == "report\n"


def test_write_json_report(tmp_path):
    result = make_artifacts(tmp_path)
    destination = tmp_path / "report.json"

    saved = write_integrity_report_json(result, destination)

    assert saved == destination
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["manifest"]["sha256"] == result.manifest.sha256


def test_write_markdown_report(tmp_path):
    result = make_artifacts(tmp_path)
    destination = tmp_path / "report.md"

    saved = write_integrity_report_markdown(result, destination)

    assert saved == destination
    assert "# Archive Metrics Integrity Artifacts" in (
        destination.read_text(encoding="utf-8")
    )


def test_failed_save_preserves_existing_destination(tmp_path):
    destination = tmp_path / "report.md"
    destination.write_text("original\n", encoding="utf-8")

    # A directory at the temporary path forces the temporary file open to fail.
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.mkdir()

    with pytest.raises(ArchiveBatchMetricsIntegrityReportError):
        save_integrity_report("replacement\n", destination)

    assert destination.read_text(encoding="utf-8") == "original\n"
    assert temporary.is_dir()
