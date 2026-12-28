"""Tests for archive batch metrics integrity audit reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_report import (
    ArchiveBatchMetricsIntegrityAuditReportError,
    render_audit_report_json,
    render_audit_report_markdown,
    save_audit_report,
    write_audit_report_json,
    write_audit_report_markdown,
)


def make_record(
    audit_id: str,
    *,
    accepted: bool,
    cryptographic_valid: bool,
    policy_accepted: bool,
    reason: str | None = None,
) -> ArchiveBatchMetricsIntegrityAuditRecord:
    return ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=audit_id,
        timestamp=datetime(
            2026, 12, 28, tzinfo=timezone.utc
        ).isoformat(),
        accepted=accepted,
        cryptographic_valid=cryptographic_valid,
        policy_accepted=policy_accepted,
        snapshot_path=f"{audit_id}.json",
        manifest_path=f"{audit_id}.manifest.json",
        expected_sha256="a" * 64,
        actual_sha256=(
            "a" * 64 if cryptographic_valid else "b" * 64
        ),
        reason=reason,
    )


def sample_records():
    return [
        make_record(
            "accepted-1",
            accepted=True,
            cryptographic_valid=True,
            policy_accepted=True,
        ),
        make_record(
            "rejected-1",
            accepted=False,
            cryptographic_valid=False,
            policy_accepted=True,
            reason="Digest mismatch.",
        ),
        make_record(
            "rejected-2",
            accepted=False,
            cryptographic_valid=True,
            policy_accepted=False,
            reason="Unsupported schema version.",
        ),
    ]


def test_json_report_contains_aggregate_counts():
    payload = json.loads(render_audit_report_json(sample_records()))

    assert payload["total_records"] == 3
    assert payload["accepted"] == 1
    assert payload["rejected"] == 2
    assert payload["cryptographic_failures"] == 1
    assert payload["policy_rejections"] == 1


def test_json_report_calculates_acceptance_rate():
    payload = json.loads(render_audit_report_json(sample_records()))

    assert payload["acceptance_rate"] == pytest.approx(1 / 3)


def test_json_report_groups_rejection_reasons():
    payload = json.loads(render_audit_report_json(sample_records()))

    assert payload["rejection_reasons"] == {
        "Digest mismatch.": 1,
        "Unsupported schema version.": 1,
    }


def test_json_report_is_deterministic():
    records = sample_records()

    assert render_audit_report_json(records) == (
        render_audit_report_json(records)
    )


def test_json_report_handles_empty_records():
    payload = json.loads(render_audit_report_json([]))

    assert payload["total_records"] == 0
    assert payload["accepted"] == 0
    assert payload["rejected"] == 0
    assert payload["acceptance_rate"] == 0.0
    assert payload["records"] == []


@pytest.mark.parametrize("indent", [-1, 1.5, True])
def test_json_report_rejects_invalid_indent(indent):
    with pytest.raises(ValueError):
        render_audit_report_json(sample_records(), indent=indent)


def test_json_report_rejects_invalid_record_type():
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditReportError):
        render_audit_report_json([object()])


def test_markdown_report_contains_summary():
    report = render_audit_report_markdown(sample_records())

    assert "# Archive Metrics Integrity Audit Report" in report
    assert "- Total records: 3" in report
    assert "- Accepted: 1" in report
    assert "- Rejected: 2" in report
    assert "- Acceptance rate: 33.33%" in report


def test_markdown_report_contains_individual_entries():
    report = render_audit_report_markdown(sample_records())

    assert "### accepted-1" in report
    assert "### rejected-1" in report
    assert "Digest mismatch." in report
    assert "Unsupported schema version." in report


def test_markdown_report_handles_empty_records():
    report = render_audit_report_markdown([])

    assert "No audit records available." in report
    assert "No rejection reasons recorded." in report


def test_markdown_report_rejects_invalid_record_type():
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditReportError):
        render_audit_report_markdown([object()])


def test_save_report_creates_parent_directories(tmp_path):
    destination = tmp_path / "nested" / "audit.md"

    saved = save_audit_report("audit report\n", destination)

    assert saved == destination
    assert destination.read_text(encoding="utf-8") == "audit report\n"


def test_save_report_rejects_non_string_content(tmp_path):
    with pytest.raises(TypeError):
        save_audit_report(object(), tmp_path / "audit.md")


def test_write_json_report(tmp_path):
    destination = tmp_path / "audit.json"

    saved = write_audit_report_json(sample_records(), destination)

    assert saved == destination
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["total_records"] == 3


def test_write_markdown_report(tmp_path):
    destination = tmp_path / "audit.md"

    saved = write_audit_report_markdown(sample_records(), destination)

    assert saved == destination
    assert "- Total records: 3" in (
        destination.read_text(encoding="utf-8")
    )


def test_failed_atomic_save_preserves_existing_report(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "audit.md"
    destination.write_text("original\n", encoding="utf-8")

    def fail_replace(source, target):
        raise OSError("simulated replacement failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_report.os.replace",
        fail_replace,
    )

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditReportError):
        save_audit_report("replacement\n", destination)

    assert destination.read_text(encoding="utf-8") == "original\n"
