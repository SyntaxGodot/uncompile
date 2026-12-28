"""Tests for archive metrics integrity enforcement CLI."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementError,
)
from uncompile.extraction.archive_batch_metrics_integrity_enforcement_cli import (
    ArchiveBatchMetricsIntegrityEnforcementCLIError,
    run_integrity_enforcement,
    run_integrity_enforcement_command,
)
from uncompile.extraction.archive_batch_metrics_integrity_manifest import (
    create_archive_batch_metrics_manifest,
    save_archive_batch_metrics_manifest,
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


def test_run_returns_accepted_result(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)

    result = run_integrity_enforcement(snapshot, manifest)

    assert result.accepted is True
    assert result.cryptographic_valid is True


def test_command_returns_zero_for_accepted_snapshot(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)

    assert run_integrity_enforcement_command(snapshot, manifest) == 0


def test_command_returns_one_for_tampered_snapshot(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    snapshot.write_text('{"tampered": true}', encoding="utf-8")

    assert run_integrity_enforcement_command(snapshot, manifest) == 1


def test_command_returns_two_for_missing_manifest(tmp_path):
    snapshot = tmp_path / "metrics.json"
    snapshot.write_text("{}", encoding="utf-8")

    assert run_integrity_enforcement_command(snapshot) == 2


def test_json_report_is_written(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    report = tmp_path / "reports" / "integrity.json"

    result = run_integrity_enforcement(
        snapshot,
        manifest,
        report_path=report,
        report_format="json",
    )

    payload = json.loads(report.read_text(encoding="utf-8"))
    assert result.accepted is True
    assert payload["accepted"] is True


def test_markdown_report_is_written(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    report = tmp_path / "integrity.md"

    run_integrity_enforcement(
        snapshot,
        manifest,
        report_path=report,
        report_format="markdown",
    )

    assert "**Overall status:** ACCEPTED" in (
        report.read_text(encoding="utf-8")
    )


def test_rejected_result_still_writes_report(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    snapshot.write_text('{"tampered": true}', encoding="utf-8")
    report = tmp_path / "rejected.json"

    result = run_integrity_enforcement(
        snapshot,
        manifest,
        report_path=report,
    )

    assert result.accepted is False
    assert json.loads(report.read_text(encoding="utf-8"))["accepted"] is False


def test_invalid_report_format_raises_value_error(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)

    with pytest.raises(ValueError):
        run_integrity_enforcement(
            snapshot,
            manifest,
            report_format="xml",
        )


def test_enforcement_failure_is_wrapped(tmp_path):
    snapshot = tmp_path / "missing.json"

    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementCLIError):
        run_integrity_enforcement(snapshot)


def test_command_returns_two_for_invalid_report_format(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)

    assert run_integrity_enforcement_command(
        snapshot,
        manifest,
        report_format="xml",
    ) == 2


def test_command_returns_two_when_report_cannot_be_saved(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    report_directory = tmp_path / "reports"
    report_directory.mkdir()

    assert run_integrity_enforcement_command(
        snapshot,
        manifest,
        report_path=report_directory,
    ) == 2


def test_cli_error_preserves_original_exception(tmp_path):
    snapshot = tmp_path / "missing.json"

    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementCLIError) as exc:
        run_integrity_enforcement(snapshot)

    assert exc.value.__cause__ is not None
