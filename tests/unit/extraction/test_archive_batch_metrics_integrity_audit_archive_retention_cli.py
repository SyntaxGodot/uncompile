"""Tests for audit archive retention CLI operations."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionPolicy,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention_cli import (
    AuditArchiveRetentionCLIError,
    execute_archive_retention_command,
    render_retention_cli_json,
    run_archive_retention,
    run_retention_apply,
    run_retention_dry_run,
)


def create_archive(active_log, name, content):
    archive = active_log.parent / f"{active_log.name}.{name}.archive"
    archive.write_text(content, encoding="utf-8")
    return archive


def create_active_log(tmp_path):
    active_log = tmp_path / "audit.jsonl"
    active_log.write_text(
        '{"audit_id":"active","timestamp":"2026-01-01T00:00:00+00:00"}\n',
        encoding="utf-8",
    )
    return active_log


def test_run_archive_retention_defaults_to_dry_run(tmp_path):
    active_log = create_active_log(tmp_path)
    archive = create_archive(
        active_log,
        "000001",
        '{"audit_id":"old","timestamp":"2020-01-01T00:00:00+00:00"}\n',
    )
    policy = AuditArchiveRetentionPolicy(max_archives=0)

    payload = run_archive_retention(active_log, policy)

    assert payload["dry_run"] is True
    assert archive.exists()


def test_run_archive_retention_can_apply_deletion(tmp_path):
    active_log = create_active_log(tmp_path)
    archive = create_archive(
        active_log,
        "000001",
        '{"audit_id":"old","timestamp":"2020-01-01T00:00:00+00:00"}\n',
    )
    policy = AuditArchiveRetentionPolicy(max_archives=0)

    payload = run_archive_retention(
        active_log,
        policy,
        dry_run=False,
    )

    assert payload["dry_run"] is False
    assert not archive.exists()


def test_run_archive_retention_wraps_errors(tmp_path):
    policy = AuditArchiveRetentionPolicy()

    with pytest.raises(AuditArchiveRetentionCLIError):
        run_archive_retention(
            tmp_path / "missing.jsonl",
            policy,
        )


def test_render_retention_cli_json_is_deterministic():
    payload = {
        "dry_run": True,
        "examined_count": 2,
        "retained": ["a.archive"],
    }

    first = render_retention_cli_json(payload)
    second = render_retention_cli_json(payload)

    assert first == second
    assert json.loads(first) == payload


@pytest.mark.parametrize("indent", [-1, True, 1.5])
def test_render_retention_cli_json_rejects_invalid_indent(indent):
    with pytest.raises(ValueError):
        render_retention_cli_json({}, indent=indent)


def test_render_retention_cli_json_rejects_non_dictionary():
    with pytest.raises(TypeError):
        render_retention_cli_json([])


def test_render_retention_cli_json_rejects_nan():
    with pytest.raises(AuditArchiveRetentionCLIError):
        render_retention_cli_json({"value": float("nan")})


def test_dry_run_command_preserves_archive(tmp_path, capsys):
    active_log = create_active_log(tmp_path)
    archive = create_archive(
        active_log,
        "000001",
        '{"audit_id":"old","timestamp":"2020-01-01T00:00:00+00:00"}\n',
    )
    policy = AuditArchiveRetentionPolicy(max_archives=0)

    exit_code = run_retention_dry_run(active_log, policy)

    output = capsys.readouterr().out

    assert exit_code == 0
    assert archive.exists()
    assert json.loads(output)["dry_run"] is True


def test_apply_requires_explicit_confirmation(tmp_path, capsys):
    active_log = create_active_log(tmp_path)
    archive = create_archive(
        active_log,
        "000001",
        '{"audit_id":"old","timestamp":"2020-01-01T00:00:00+00:00"}\n',
    )
    policy = AuditArchiveRetentionPolicy(max_archives=0)

    exit_code = run_retention_apply(
        active_log,
        policy,
        confirm=False,
    )

    assert exit_code == 2
    assert archive.exists()
    assert "not applied" in capsys.readouterr().out


def test_apply_deletes_only_after_confirmation(tmp_path, capsys):
    active_log = create_active_log(tmp_path)
    archive = create_archive(
        active_log,
        "000001",
        '{"audit_id":"old","timestamp":"2020-01-01T00:00:00+00:00"}\n',
    )
    policy = AuditArchiveRetentionPolicy(max_archives=0)

    exit_code = run_retention_apply(
        active_log,
        policy,
        confirm=True,
    )

    output = capsys.readouterr().out

    assert exit_code == 0
    assert not archive.exists()
    assert json.loads(output)["dry_run"] is False


def test_apply_can_save_report_to_file(tmp_path):
    active_log = create_active_log(tmp_path)
    archive = create_archive(
        active_log,
        "000001",
        '{"audit_id":"old","timestamp":"2020-01-01T00:00:00+00:00"}\n',
    )
    output_path = tmp_path / "reports" / "retention.json"
    policy = AuditArchiveRetentionPolicy(max_archives=0)

    exit_code = run_retention_apply(
        active_log,
        policy,
        output_path=output_path,
        confirm=True,
    )

    assert exit_code == 0
    assert output_path.exists()
    assert json.loads(output_path.read_text(encoding="utf-8"))["dry_run"] is False
    assert not archive.exists()


def test_execute_command_returns_error_for_missing_log(tmp_path, capsys):
    exit_code = execute_archive_retention_command(
        tmp_path / "missing.jsonl",
        AuditArchiveRetentionPolicy(),
    )

    assert exit_code == 2
    assert "failed" in capsys.readouterr().out.lower()


def test_execute_command_returns_error_for_invalid_policy_type(tmp_path, capsys):
    active_log = create_active_log(tmp_path)

    exit_code = execute_archive_retention_command(
        active_log,
        object(),
    )

    assert exit_code == 2
    assert "failed" in capsys.readouterr().out.lower()
