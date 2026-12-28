"""Tests for integrity audit archive CLI operations."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
    append_integrity_audit_record,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_cli import (
    AuditArchiveCLIError,
    inspect_audit_archives,
    list_audit_archives,
    render_audit_archive_cli_json,
    run_inspect_audit_archives,
    run_list_audit_archives,
    run_verify_audit_archives,
    verify_audit_archives,
)


def make_record(audit_id: str) -> ArchiveBatchMetricsIntegrityAuditRecord:
    return ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=audit_id,
        timestamp="2026-12-28T00:00:00+00:00",
        accepted=True,
        cryptographic_valid=True,
        policy_accepted=True,
        snapshot_path="snapshot.json",
        manifest_path="snapshot.manifest.json",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        reason=None,
    )


def create_archive(path, *audit_ids):
    for audit_id in audit_ids:
        append_integrity_audit_record(make_record(audit_id), path)


def test_list_archives_returns_metadata_in_sequence_order(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_archive(tmp_path / "audit.jsonl.000002.archive", "two")
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one")

    result = list_audit_archives(active)

    assert [item["sequence"] for item in result] == [1, 2]
    assert [item["record_count"] for item in result] == [1, 1]


def test_list_archives_returns_empty_list(tmp_path):
    assert list_audit_archives(tmp_path / "audit.jsonl") == []


def test_inspect_archives_calculates_summary(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one", "two")
    create_archive(tmp_path / "audit.jsonl.000002.archive", "three")

    result = inspect_audit_archives(active)

    assert result["archive_count"] == 2
    assert result["total_record_count"] == 3
    assert result["total_size_bytes"] > 0
    assert result["first_sequence"] == 1
    assert result["last_sequence"] == 2


def test_verify_archives_accepts_valid_jsonl(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one")

    result = verify_audit_archives(active)

    assert result["valid"] is True
    assert result["archive_count"] == 1
    assert result["valid_count"] == 1
    assert result["invalid_count"] == 0


def test_verify_archives_rejects_corrupted_jsonl(tmp_path):
    active = tmp_path / "audit.jsonl"
    archive = tmp_path / "audit.jsonl.000001.archive"
    archive.write_text("{invalid-json}\n", encoding="utf-8")

    result = verify_audit_archives(active)

    assert result["valid"] is False
    assert result["invalid_count"] == 1
    assert result["results"][0]["reason"]


def test_render_json_is_deterministic():
    payload = {"archives": [{"sequence": 1}], "count": 1}

    first = render_audit_archive_cli_json(payload)
    second = render_audit_archive_cli_json(payload)

    assert first == second
    assert json.loads(first) == payload


def test_render_json_supports_unicode():
    content = render_audit_archive_cli_json({"label": "entrée"})

    assert "entrée" in content


def test_render_json_rejects_non_dictionary():
    with pytest.raises(TypeError):
        render_audit_archive_cli_json([])


@pytest.mark.parametrize("indent", [-1, True, 1.5])
def test_render_json_rejects_invalid_indent(indent):
    with pytest.raises(ValueError):
        render_audit_archive_cli_json({}, indent=indent)


def test_render_json_rejects_nan():
    with pytest.raises(AuditArchiveCLIError):
        render_audit_archive_cli_json({"value": float("nan")})


def test_list_command_prints_json(tmp_path, capsys):
    active = tmp_path / "audit.jsonl"
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one")

    code = run_list_audit_archives(active)

    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert len(output["archives"]) == 1


def test_inspect_command_writes_output_file(tmp_path):
    active = tmp_path / "audit.jsonl"
    output = tmp_path / "reports" / "inventory.json"
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one")

    code = run_inspect_audit_archives(active, output_path=output)

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert code == 0
    assert payload["archive_count"] == 1


def test_verify_command_returns_success_for_valid_archive(tmp_path, capsys):
    active = tmp_path / "audit.jsonl"
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one")

    code = run_verify_audit_archives(active)

    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output["valid"] is True


def test_verify_command_returns_one_for_invalid_archive(tmp_path, capsys):
    active = tmp_path / "audit.jsonl"
    archive = tmp_path / "audit.jsonl.000001.archive"
    archive.write_text("{invalid-json}\n", encoding="utf-8")

    code = run_verify_audit_archives(active)

    output = json.loads(capsys.readouterr().out)
    assert code == 1
    assert output["valid"] is False


def test_list_command_returns_two_for_discovery_failure(tmp_path, monkeypatch):
    def fail(_path):
        raise OSError("simulated failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_cli.index_audit_archives",
        fail,
    )

    code = run_list_audit_archives(tmp_path / "audit.jsonl")

    assert code == 2


def test_inspect_command_returns_two_for_failure(tmp_path, monkeypatch):
    def fail(_path):
        raise AuditArchiveCLIError("simulated failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_cli.inspect_audit_archives",
        fail,
    )

    code = run_inspect_audit_archives(tmp_path / "audit.jsonl")

    assert code == 2


def test_verify_command_returns_two_for_failure(tmp_path, monkeypatch):
    def fail(_path):
        raise AuditArchiveCLIError("simulated failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_cli.verify_audit_archives",
        fail,
    )

    code = run_verify_audit_archives(tmp_path / "audit.jsonl")

    assert code == 2


def test_list_command_writes_output_file(tmp_path):
    active = tmp_path / "audit.jsonl"
    output = tmp_path / "output" / "archives.json"
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one")

    code = run_list_audit_archives(active, output_path=output)

    assert code == 0
    assert json.loads(output.read_text(encoding="utf-8"))["archives"]


def test_verify_command_writes_failed_result_and_returns_one(tmp_path):
    active = tmp_path / "audit.jsonl"
    output = tmp_path / "verify.json"
    archive = tmp_path / "audit.jsonl.000001.archive"
    archive.write_text("{invalid-json}\n", encoding="utf-8")

    code = run_verify_audit_archives(active, output_path=output)

    assert code == 1
    assert json.loads(output.read_text(encoding="utf-8"))["valid"] is False
