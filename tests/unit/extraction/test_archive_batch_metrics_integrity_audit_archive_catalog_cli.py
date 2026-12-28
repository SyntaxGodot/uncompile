"""Tests for audit archive catalog CLI operations."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_cli import (
    AuditArchiveCatalogCLIError,
    inspect_audit_archive_catalog,
    render_catalog_cli_output,
    run_catalog_command,
    run_catalog_json_command,
    run_catalog_markdown_command,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionPolicy,
)


def create_active_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text(
        '{"audit_id":"active","timestamp":"2026-01-01T00:00:00+00:00"}\n',
        encoding="utf-8",
    )
    return path


def create_archive(active_path, sequence=1):
    path = active_path.parent / (
        f"{active_path.name}.{sequence:06d}.archive"
    )
    path.write_text(
        json.dumps({
            "audit_id": f"audit-{sequence}",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "accepted": True,
        }) + "\n",
        encoding="utf-8",
    )
    return path


def test_inspect_returns_catalog(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active)

    catalog = inspect_audit_archive_catalog(active)

    assert isinstance(catalog, AuditArchiveCatalog)
    assert catalog.archive_count == 1


def test_inspect_can_disable_verification(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active)

    catalog = inspect_audit_archive_catalog(active, verify=False)

    assert catalog.entries[0].verification_performed is False
    assert catalog.entries[0].cryptographic_valid is None


def test_inspect_accepts_retention_policy(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active)

    catalog = inspect_audit_archive_catalog(
        active,
        retention_policy=AuditArchiveRetentionPolicy(max_total_bytes=0),
    )

    assert catalog.entries[0].retention_eligible is True


def test_inspect_wraps_catalog_errors(tmp_path):
    with pytest.raises(AuditArchiveCatalogCLIError):
        inspect_audit_archive_catalog(tmp_path / "missing.jsonl")


def test_render_json_output():
    catalog = AuditArchiveCatalog(
        active_log_path="audit.jsonl",
        generated_at="2026-01-01T00:00:00+00:00",
        archive_count=0,
        total_bytes=0,
        verified_count=0,
        invalid_count=0,
        entries=(),
    )

    payload = json.loads(render_catalog_cli_output(catalog))

    assert payload["summary"]["archive_count"] == 0


def test_render_markdown_output():
    catalog = AuditArchiveCatalog(
        active_log_path="audit.jsonl",
        generated_at="2026-01-01T00:00:00+00:00",
        archive_count=0,
        total_bytes=0,
        verified_count=0,
        invalid_count=0,
        entries=(),
    )

    content = render_catalog_cli_output(
        catalog,
        output_format="markdown",
    )

    assert "# Audit Archive Catalog" in content


def test_render_rejects_unsupported_format():
    with pytest.raises(ValueError):
        render_catalog_cli_output(object(), output_format="xml")


def test_run_json_command_prints_report(tmp_path, capsys):
    active = create_active_log(tmp_path)
    create_archive(active)

    exit_code = run_catalog_json_command(active)

    output = capsys.readouterr().out

    assert exit_code == 0
    assert json.loads(output)["summary"]["archive_count"] == 1


def test_run_markdown_command_prints_report(tmp_path, capsys):
    active = create_active_log(tmp_path)
    create_archive(active)

    exit_code = run_catalog_markdown_command(active)

    output = capsys.readouterr().out

    assert exit_code == 0
    assert "# Audit Archive Catalog" in output


def test_run_command_saves_json_report(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active)
    destination = tmp_path / "reports" / "catalog.json"

    exit_code = run_catalog_json_command(
        active,
        output_path=destination,
    )

    assert exit_code == 0
    assert destination.exists()
    assert json.loads(destination.read_text(encoding="utf-8"))[
        "summary"
    ]["archive_count"] == 1


def test_run_command_saves_markdown_report(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active)
    destination = tmp_path / "reports" / "catalog.md"

    exit_code = run_catalog_markdown_command(
        active,
        output_path=destination,
    )

    assert exit_code == 0
    assert "# Audit Archive Catalog" in destination.read_text(
        encoding="utf-8"
    )


def test_run_command_returns_error_for_missing_log(tmp_path, capsys):
    exit_code = run_catalog_command(tmp_path / "missing.jsonl")

    assert exit_code == 2
    assert "failed" in capsys.readouterr().out.lower()


def test_run_command_returns_error_for_invalid_format(tmp_path, capsys):
    active = create_active_log(tmp_path)

    exit_code = run_catalog_command(
        active,
        output_format="xml",
    )

    assert exit_code == 2
    assert "failed" in capsys.readouterr().out.lower()


def test_run_command_returns_error_for_invalid_policy_type(
    tmp_path,
    capsys,
):
    active = create_active_log(tmp_path)

    exit_code = run_catalog_command(
        active,
        retention_policy=object(),
    )

    assert exit_code == 2
    assert "failed" in capsys.readouterr().out.lower()


def test_run_command_returns_error_when_report_cannot_be_saved(
    tmp_path,
    capsys,
):
    active = create_active_log(tmp_path)
    destination = tmp_path / "missing-parent" / "catalog.json"

    def fail_mkdir(*args, **kwargs):
        raise OSError("simulated directory creation failure")

    import uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_report as report_module

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(report_module.Path, "mkdir", fail_mkdir)

    try:
        exit_code = run_catalog_json_command(
            active,
            output_path=destination,
        )
    finally:
        monkeypatch.undo()

    assert exit_code == 2
    assert "failed" in capsys.readouterr().out.lower()
