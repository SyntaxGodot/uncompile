"""Tests for integrity audit archive inventory reports."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive import (
    AuditArchiveMetadata,
    AuditArchiveVerification,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_report import (
    AuditArchiveReportError,
    build_audit_archive_report,
    render_audit_archive_json,
    render_audit_archive_markdown,
    save_audit_archive_report,
)


def metadata(sequence: int = 1) -> AuditArchiveMetadata:
    return AuditArchiveMetadata(
        path=f"audit.jsonl.{sequence:06d}.archive",
        sequence=sequence,
        size_bytes=128 * sequence,
        record_count=2 * sequence,
        sha256=f"{sequence:064x}",
        first_timestamp="2026-12-28T00:00:00+00:00",
        last_timestamp="2026-12-28T01:00:00+00:00",
        first_audit_id=f"first-{sequence}",
        last_audit_id=f"last-{sequence}",
    )


def verification(valid: bool = True) -> AuditArchiveVerification:
    return AuditArchiveVerification(
        path="audit.jsonl.000001.archive",
        valid=valid,
        actual_sha256="a" * 64,
        expected_sha256="a" * 64,
        record_count=2,
        reason=None if valid else "Digest mismatch.",
    )


def test_build_report_calculates_summary():
    report = build_audit_archive_report(
        [metadata(1), metadata(2)],
        [verification(True), verification(False)],
    )

    assert report["report_version"] == 1
    assert report["summary"] == {
        "archive_count": 2,
        "total_size_bytes": 384,
        "total_record_count": 6,
        "first_sequence": 1,
        "last_sequence": 2,
        "verified_count": 1,
        "failed_verification_count": 1,
    }
    assert len(report["archives"]) == 2
    assert len(report["verifications"]) == 2


def test_build_report_handles_empty_inventory():
    report = build_audit_archive_report([])

    assert report["summary"]["archive_count"] == 0
    assert report["summary"]["total_size_bytes"] == 0
    assert report["summary"]["first_sequence"] is None
    assert report["summary"]["last_sequence"] is None


def test_build_report_rejects_invalid_metadata():
    with pytest.raises(TypeError):
        build_audit_archive_report([{"sequence": 1}])


def test_build_report_rejects_invalid_verification():
    with pytest.raises(TypeError):
        build_audit_archive_report([metadata()], [{"valid": True}])


def test_json_report_is_valid_and_deterministic():
    items = [metadata(1), metadata(2)]

    first = render_audit_archive_json(items)
    second = render_audit_archive_json(items)

    assert first == second

    payload = json.loads(first)
    assert payload["summary"]["archive_count"] == 2
    assert payload["archives"][0]["sequence"] == 1


@pytest.mark.parametrize("indent", [-1, True, 1.5])
def test_json_rejects_invalid_indent(indent):
    with pytest.raises(ValueError):
        render_audit_archive_json([], indent=indent)


def test_json_wraps_invalid_metadata():
    with pytest.raises(AuditArchiveReportError):
        render_audit_archive_json([object()])


def test_markdown_contains_archive_inventory():
    content = render_audit_archive_markdown(
        [metadata(1), metadata(2)],
        [verification(True)],
    )

    assert "# Integrity Audit Archive Report" in content
    assert "## Summary" in content
    assert "## Archives" in content
    assert "## Verification Results" in content
    assert "audit.jsonl.000001.archive" in content
    assert "| PASS |" in content


def test_markdown_reports_failed_verification():
    content = render_audit_archive_markdown(
        [metadata()],
        [verification(False)],
    )

    assert "| FAIL |" in content
    assert "Digest mismatch." in content


def test_markdown_handles_missing_verification_results():
    content = render_audit_archive_markdown([metadata()])

    assert "No verification results were supplied." in content


def test_markdown_escapes_table_pipe_characters():
    item = AuditArchiveMetadata(
        path="audit|special.archive",
        sequence=1,
        size_bytes=10,
        record_count=1,
        sha256="b" * 64,
        first_timestamp=None,
        last_timestamp=None,
        first_audit_id=None,
        last_audit_id=None,
    )

    content = render_audit_archive_markdown([item])

    assert r"audit\|special.archive" in content


def test_save_report_creates_parent_directories(tmp_path):
    destination = tmp_path / "nested" / "reports" / "audit.md"

    result = save_audit_archive_report("# Audit\n", destination)

    assert result == destination
    assert destination.read_text(encoding="utf-8") == "# Audit\n"


def test_save_report_replaces_existing_content(tmp_path):
    destination = tmp_path / "audit.json"
    destination.write_text("old", encoding="utf-8")

    save_audit_archive_report("new", destination)

    assert destination.read_text(encoding="utf-8") == "new"


def test_save_report_rejects_non_string_content(tmp_path):
    with pytest.raises(TypeError):
        save_audit_archive_report(None, tmp_path / "audit.md")


def test_save_report_preserves_existing_file_when_replace_fails(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "audit.md"
    destination.write_text("original", encoding="utf-8")

    def fail_replace(source, target):
        raise OSError("simulated replacement failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_report.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveReportError):
        save_audit_archive_report("replacement", destination)

    assert destination.read_text(encoding="utf-8") == "original"


def test_save_report_cleans_temporary_file_after_failure(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "audit.md"

    def fail_replace(source, target):
        raise OSError("simulated failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_report.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveReportError):
        save_audit_archive_report("content", destination)

    assert list(tmp_path.iterdir()) == []


def test_report_preserves_unicode():
    item = AuditArchiveMetadata(
        path="archive_é.archive",
        sequence=1,
        size_bytes=1,
        record_count=1,
        sha256="c" * 64,
        first_timestamp=None,
        last_timestamp=None,
        first_audit_id="entrée",
        last_audit_id="sortie",
    )

    content = render_audit_archive_json([item])

    assert "archive_é.archive" in content
    assert json.loads(content)["archives"][0]["first_audit_id"] == "entrée"
