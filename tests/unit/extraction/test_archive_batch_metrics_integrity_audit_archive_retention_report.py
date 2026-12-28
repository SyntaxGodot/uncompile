"""Tests for audit archive retention reports."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionResult,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention_report import (
    AuditArchiveRetentionReportError,
    build_retention_report,
    render_retention_report_json,
    render_retention_report_markdown,
    save_retention_report,
    write_retention_report_json,
    write_retention_report_markdown,
)


def make_result(*, dry_run: bool = True) -> AuditArchiveRetentionResult:
    return AuditArchiveRetentionResult(
        examined_count=3,
        retained=("audit.000003.archive",),
        expired=("audit.000001.archive", "audit.000002.archive"),
        deleted=() if dry_run else (
            "audit.000001.archive",
            "audit.000002.archive",
        ),
        bytes_before=900,
        bytes_after=300,
        dry_run=dry_run,
    )


def test_build_report_calculates_counts_and_reclaimed_bytes():
    report = build_retention_report(make_result())

    assert report["report_version"] == 1
    assert report["summary"] == {
        "examined_count": 3,
        "retained_count": 1,
        "expired_count": 2,
        "deleted_count": 0,
        "bytes_before": 900,
        "bytes_after": 300,
        "bytes_reclaimed": 600,
        "dry_run": True,
    }


def test_build_report_rejects_wrong_result_type():
    with pytest.raises(TypeError):
        build_retention_report({})


def test_json_report_is_deterministic():
    result = make_result()

    assert render_retention_report_json(result) == (
        render_retention_report_json(result)
    )


def test_json_report_round_trips():
    payload = json.loads(render_retention_report_json(make_result()))

    assert payload["summary"]["examined_count"] == 3
    assert payload["summary"]["bytes_reclaimed"] == 600
    assert payload["retained"] == ["audit.000003.archive"]


@pytest.mark.parametrize("indent", [-1, True, 1.5])
def test_json_rejects_invalid_indent(indent):
    with pytest.raises(ValueError):
        render_retention_report_json(make_result(), indent=indent)


def test_json_wraps_invalid_result():
    with pytest.raises(AuditArchiveRetentionReportError):
        render_retention_report_json(object())


def test_markdown_labels_dry_run():
    content = render_retention_report_markdown(make_result())

    assert "DRY RUN" in content
    assert "no files were deleted" in content
    assert "Deleted: 0" in content


def test_markdown_labels_applied_retention():
    content = render_retention_report_markdown(
        make_result(dry_run=False)
    )

    assert "**Mode:** APPLIED" in content
    assert "Deleted: 2" in content


def test_markdown_lists_retained_expired_and_deleted_archives():
    content = render_retention_report_markdown(
        make_result(dry_run=False)
    )

    assert "## Retained Archives" in content
    assert "## Expired Archives" in content
    assert "## Deleted Archives" in content
    assert "`audit.000001.archive`" in content
    assert "`audit.000003.archive`" in content


def test_markdown_handles_empty_archive_lists():
    result = AuditArchiveRetentionResult(
        examined_count=0,
        retained=(),
        expired=(),
        deleted=(),
        bytes_before=0,
        bytes_after=0,
        dry_run=True,
    )

    content = render_retention_report_markdown(result)

    assert content.count("None.") == 3


def test_save_report_creates_parent_directory(tmp_path):
    destination = tmp_path / "reports" / "retention.md"

    result = save_retention_report("# Retention\n", destination)

    assert result == destination
    assert destination.read_text(encoding="utf-8") == "# Retention\n"


def test_save_report_replaces_existing_file(tmp_path):
    destination = tmp_path / "retention.json"
    destination.write_text("old", encoding="utf-8")

    save_retention_report("new", destination)

    assert destination.read_text(encoding="utf-8") == "new"


def test_save_report_rejects_non_string_content(tmp_path):
    with pytest.raises(TypeError):
        save_retention_report(None, tmp_path / "retention.md")


def test_save_report_preserves_existing_file_on_replace_failure(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "retention.md"
    destination.write_text("original", encoding="utf-8")

    def fail_replace(source, target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention_report.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveRetentionReportError):
        save_retention_report("replacement", destination)

    assert destination.read_text(encoding="utf-8") == "original"


def test_save_report_cleans_temporary_file_after_failure(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "retention.md"

    def fail_replace(source, target):
        raise OSError("simulated failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention_report.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveRetentionReportError):
        save_retention_report("content", destination)

    assert list(tmp_path.iterdir()) == []


def test_write_json_report(tmp_path):
    destination = tmp_path / "retention.json"

    result = write_retention_report_json(make_result(), destination)

    assert result == destination
    assert json.loads(destination.read_text(encoding="utf-8"))["summary"][
        "dry_run"
    ] is True


def test_write_markdown_report(tmp_path):
    destination = tmp_path / "retention.md"

    result = write_retention_report_markdown(
        make_result(dry_run=False),
        destination,
    )

    assert result == destination
    assert "APPLIED" in destination.read_text(encoding="utf-8")
