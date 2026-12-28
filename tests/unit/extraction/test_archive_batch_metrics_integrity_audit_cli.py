"""Tests for archive batch metrics integrity audit CLI."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_manifest import (
    create_archive_batch_metrics_manifest,
    save_archive_batch_metrics_manifest,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    read_integrity_audit_log,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_cli import (
    ArchiveBatchMetricsIntegrityAuditCLIError,
    enforce_and_audit_snapshot,
    export_integrity_audit_report,
    run_enforce_and_audit_command,
    run_export_audit_report_command,
)


def create_artifacts(tmp_path):
    snapshot = tmp_path / "metrics.json"
    snapshot.write_text(
        '{"schema_version": 1, "archives": []}',
        encoding="utf-8",
    )

    manifest = create_archive_batch_metrics_manifest(
        snapshot,
        schema_version=1,
    )
    manifest_path = tmp_path / "metrics.manifest.json"
    save_archive_batch_metrics_manifest(manifest, manifest_path)

    return snapshot, manifest_path


def test_enforce_and_audit_records_accepted_snapshot(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    audit_log = tmp_path / "audit.jsonl"

    result = enforce_and_audit_snapshot(
        snapshot,
        audit_log,
        manifest,
    )

    records = read_integrity_audit_log(audit_log)

    assert result.accepted is True
    assert len(records) == 1
    assert records[0].accepted is True
    assert records[0].cryptographic_valid is True


def test_enforce_and_audit_records_rejected_snapshot(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    snapshot.write_text('{"tampered": true}', encoding="utf-8")
    audit_log = tmp_path / "audit.jsonl"

    result = enforce_and_audit_snapshot(
        snapshot,
        audit_log,
        manifest,
    )

    records = read_integrity_audit_log(audit_log)

    assert result.accepted is False
    assert len(records) == 1
    assert records[0].accepted is False
    assert records[0].cryptographic_valid is False


def test_repeated_enforcement_appends_records(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    audit_log = tmp_path / "audit.jsonl"

    enforce_and_audit_snapshot(snapshot, audit_log, manifest)
    enforce_and_audit_snapshot(snapshot, audit_log, manifest)

    records = read_integrity_audit_log(audit_log)

    assert len(records) == 2
    assert records[0].audit_id != records[1].audit_id


def test_missing_manifest_raises_cli_error(tmp_path):
    snapshot = tmp_path / "metrics.json"
    snapshot.write_text("{}", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditCLIError):
        enforce_and_audit_snapshot(
            snapshot,
            tmp_path / "audit.jsonl",
        )


def test_export_json_report(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    audit_log = tmp_path / "audit.jsonl"
    report = tmp_path / "reports" / "audit.json"

    enforce_and_audit_snapshot(snapshot, audit_log, manifest)
    saved = export_integrity_audit_report(
        audit_log,
        report,
        report_format="json",
    )

    payload = json.loads(saved.read_text(encoding="utf-8"))

    assert saved == report
    assert payload["total_records"] == 1
    assert payload["accepted"] == 1


def test_export_markdown_report(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    audit_log = tmp_path / "audit.jsonl"
    report = tmp_path / "audit.md"

    enforce_and_audit_snapshot(snapshot, audit_log, manifest)
    export_integrity_audit_report(
        audit_log,
        report,
        report_format="markdown",
    )

    assert "# Archive Metrics Integrity Audit Report" in (
        report.read_text(encoding="utf-8")
    )


def test_export_rejects_invalid_format(tmp_path):
    audit_log = tmp_path / "audit.jsonl"
    audit_log.write_text("", encoding="utf-8")

    with pytest.raises(ValueError):
        export_integrity_audit_report(
            audit_log,
            tmp_path / "audit.xml",
            report_format="xml",
        )


def test_export_missing_log_raises_cli_error(tmp_path):
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditCLIError):
        export_integrity_audit_report(
            tmp_path / "missing.jsonl",
            tmp_path / "audit.json",
        )


def test_enforce_command_returns_zero_for_accepted_snapshot(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)

    code = run_enforce_and_audit_command(
        snapshot,
        tmp_path / "audit.jsonl",
        manifest,
    )

    assert code == 0


def test_enforce_command_returns_one_for_rejected_snapshot(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    snapshot.write_text('{"tampered": true}', encoding="utf-8")

    code = run_enforce_and_audit_command(
        snapshot,
        tmp_path / "audit.jsonl",
        manifest,
    )

    assert code == 1


def test_enforce_command_returns_two_for_operational_error(tmp_path):
    code = run_enforce_and_audit_command(
        tmp_path / "missing.json",
        tmp_path / "audit.jsonl",
    )

    assert code == 2


def test_export_command_returns_zero_on_success(tmp_path):
    audit_log = tmp_path / "audit.jsonl"
    audit_log.write_text("", encoding="utf-8")

    code = run_export_audit_report_command(
        audit_log,
        tmp_path / "audit.json",
    )

    assert code == 0


def test_export_command_returns_two_for_invalid_format(tmp_path):
    audit_log = tmp_path / "audit.jsonl"
    audit_log.write_text("", encoding="utf-8")

    code = run_export_audit_report_command(
        audit_log,
        tmp_path / "audit.xml",
        report_format="xml",
    )

    assert code == 2


def test_failed_audit_log_write_does_not_report_success(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    audit_log = tmp_path / "audit.jsonl"
    audit_log.mkdir()

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditCLIError):
        enforce_and_audit_snapshot(snapshot, audit_log, manifest)
