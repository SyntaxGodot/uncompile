"""Tests for integrity audit rotation CLI helpers."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
    append_integrity_audit_record,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_rotation_cli import (
    ArchiveBatchMetricsIntegrityAuditRotationCLIError,
    render_rotation_result_json,
    rotate_audit_log_command,
    run_rotation_command,
    run_rotation_json_command,
    write_rotation_result,
)


def create_log(path):
    record = ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id="audit-001",
        timestamp=datetime(2026, 12, 28, tzinfo=timezone.utc).isoformat(),
        accepted=True,
        cryptographic_valid=True,
        policy_accepted=True,
        snapshot_path="metrics.json",
        manifest_path="metrics.manifest.json",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        reason=None,
    )
    append_integrity_audit_record(record, path)


def test_rotation_command_rotates_oversized_log(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)

    result = rotate_audit_log_command(
        active,
        max_active_bytes=1,
    )

    assert result.rotated is True
    assert result.active_size_after == 0
    assert result.archive_path is not None


def test_rotation_command_leaves_small_log_unchanged(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)

    result = rotate_audit_log_command(
        active,
        max_active_bytes=active.stat().st_size + 1,
    )

    assert result.rotated is False
    assert result.archive_path is None


def test_rotation_command_rejects_invalid_policy(tmp_path):
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditRotationCLIError):
        rotate_audit_log_command(
            tmp_path / "audit.jsonl",
            max_active_bytes=0,
        )


def test_rotation_command_rejects_invalid_archive_limit(tmp_path):
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditRotationCLIError):
        rotate_audit_log_command(
            tmp_path / "audit.jsonl",
            max_archives=-1,
        )


def test_render_rotation_result_json(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)
    result = rotate_audit_log_command(active, max_active_bytes=1)

    rendered = render_rotation_result_json(result)
    payload = json.loads(rendered)

    assert payload["rotated"] is True
    assert payload["active_size_after"] == 0
    assert payload["archive_path"] is not None


@pytest.mark.parametrize("indent", [-1, True, 1.5])
def test_render_json_rejects_invalid_indent(tmp_path, indent):
    active = tmp_path / "audit.jsonl"
    result = rotate_audit_log_command(active)

    with pytest.raises(ValueError):
        render_rotation_result_json(result, indent=indent)


def test_render_json_rejects_invalid_result():
    with pytest.raises(TypeError):
        render_rotation_result_json(object())


def test_write_rotation_result_outputs_summary(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)
    result = rotate_audit_log_command(active, max_active_bytes=1)
    output = io.StringIO()

    write_rotation_result(result, output)

    rendered = output.getvalue()
    assert "Audit log: rotated" in rendered
    assert "Active size after: 0" in rendered
    assert "Archive path:" in rendered


def test_write_rotation_result_rejects_invalid_result():
    with pytest.raises(TypeError):
        write_rotation_result(object(), io.StringIO())


def test_run_rotation_command_returns_zero(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)
    output = io.StringIO()

    code = run_rotation_command(
        active,
        max_active_bytes=1,
        output=output,
    )

    assert code == 0
    assert "Audit log: rotated" in output.getvalue()


def test_run_rotation_command_supports_json_output(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)
    output = io.StringIO()

    code = run_rotation_command(
        active,
        max_active_bytes=1,
        output=output,
        json_output=True,
    )

    assert code == 0
    assert json.loads(output.getvalue())["rotated"] is True


def test_run_rotation_json_command(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)
    output = io.StringIO()

    code = run_rotation_json_command(
        active,
        max_active_bytes=1,
        output=output,
    )

    assert code == 0
    assert json.loads(output.getvalue())["rotated"] is True


def test_run_rotation_command_returns_two_for_invalid_policy(tmp_path):
    output = io.StringIO()

    code = run_rotation_command(
        tmp_path / "audit.jsonl",
        max_active_bytes=0,
        output=output,
    )

    assert code == 2
    assert "Error:" in output.getvalue()


def test_run_rotation_command_returns_two_for_corrupted_log(tmp_path):
    active = tmp_path / "audit.jsonl"
    active.write_text("{invalid-json}\n", encoding="utf-8")
    output = io.StringIO()

    code = run_rotation_command(
        active,
        max_active_bytes=1,
        output=output,
    )

    assert code == 2
    assert "Error:" in output.getvalue()


def test_run_rotation_command_returns_zero_for_missing_log(tmp_path):
    output = io.StringIO()

    code = run_rotation_command(
        tmp_path / "missing.jsonl",
        output=output,
    )

    assert code == 0
    assert "unchanged" in output.getvalue()
