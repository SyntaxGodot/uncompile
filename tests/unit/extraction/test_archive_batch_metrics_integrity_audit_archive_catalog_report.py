"""Tests for audit archive catalog reports."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
    AuditArchiveCatalogEntry,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_report import (
    AuditArchiveCatalogReportError,
    build_catalog_report,
    render_catalog_report_json,
    render_catalog_report_markdown,
    save_catalog_report,
    write_catalog_report_json,
    write_catalog_report_markdown,
)


def make_entry(
    sequence: int,
    *,
    verified: bool | None = True,
    retention_eligible: bool = False,
    path: str | None = None,
) -> AuditArchiveCatalogEntry:
    return AuditArchiveCatalogEntry(
        path=path or f"audit.{sequence:06d}.archive",
        sequence=sequence,
        size_bytes=100 * sequence,
        record_count=sequence * 2,
        sha256=f"{sequence:064x}",
        first_timestamp="2026-01-01T00:00:00+00:00",
        last_timestamp="2026-01-02T00:00:00+00:00",
        first_audit_id=f"first-{sequence}",
        last_audit_id=f"last-{sequence}",
        verification_performed=verified is not None,
        cryptographic_valid=verified,
        verification_reason=None if verified else "Digest mismatch",
        retention_eligible=retention_eligible,
        retention_reasons=("max_age_days",) if retention_eligible else (),
    )


def make_catalog(entries=None):
    selected = tuple(entries or ())
    return AuditArchiveCatalog(
        active_log_path="audit.jsonl",
        generated_at="2026-01-03T00:00:00+00:00",
        archive_count=len(selected),
        total_bytes=sum(entry.size_bytes for entry in selected),
        verified_count=sum(
            entry.cryptographic_valid is True for entry in selected
        ),
        invalid_count=sum(
            entry.cryptographic_valid is False for entry in selected
        ),
        entries=selected,
    )


def test_build_report_summarizes_catalog():
    catalog = make_catalog([
        make_entry(1, verified=True),
        make_entry(2, verified=False, retention_eligible=True),
        make_entry(3, verified=None),
    ])

    report = build_catalog_report(catalog)

    assert report["report_version"] == 1
    assert report["summary"] == {
        "archive_count": 3,
        "total_bytes": 600,
        "verified_count": 1,
        "invalid_count": 1,
        "unverified_count": 1,
        "retention_eligible_count": 1,
        "retention_ineligible_count": 2,
    }


def test_build_report_rejects_wrong_type():
    with pytest.raises(TypeError):
        build_catalog_report({})


def test_json_report_is_deterministic():
    catalog = make_catalog([make_entry(1)])

    assert render_catalog_report_json(catalog) == (
        render_catalog_report_json(catalog)
    )


def test_json_report_round_trips():
    catalog = make_catalog([make_entry(1), make_entry(2)])
    payload = json.loads(render_catalog_report_json(catalog))

    assert payload["summary"]["archive_count"] == 2
    assert len(payload["entries"]) == 2


@pytest.mark.parametrize("indent", [-1, True, 1.5])
def test_json_rejects_invalid_indent(indent):
    with pytest.raises(ValueError):
        render_catalog_report_json(make_catalog(), indent=indent)


def test_json_wraps_invalid_catalog():
    with pytest.raises(AuditArchiveCatalogReportError):
        render_catalog_report_json(object())


def test_markdown_contains_summary_and_archive_table():
    catalog = make_catalog([
        make_entry(1, verified=True),
        make_entry(2, verified=False, retention_eligible=True),
        make_entry(3, verified=None),
    ])

    content = render_catalog_report_markdown(catalog)

    assert "# Audit Archive Catalog" in content
    assert "## Summary" in content
    assert "## Archives" in content
    assert "Verified: 1" in content
    assert "Invalid: 1" in content
    assert "Unverified: 1" in content
    assert "Retention eligible: 1" in content
    assert "Valid" in content
    assert "Invalid" in content
    assert "Not checked" in content
    assert "max_age_days" in content


def test_markdown_escapes_table_pipes_in_paths():
    catalog = make_catalog([
        make_entry(1, path="folder/a|b.archive"),
    ])

    content = render_catalog_report_markdown(catalog)

    assert r"a\|b.archive" in content


def test_markdown_handles_empty_catalog():
    content = render_catalog_report_markdown(make_catalog())

    assert "No archives found" in content
    assert "Archives: 0" in content


def test_markdown_includes_verification_reason():
    catalog = make_catalog([make_entry(1, verified=False)])

    content = render_catalog_report_markdown(catalog)

    assert "Verification detail" in content
    assert "Digest mismatch" in content


def test_save_report_creates_parent_directories(tmp_path):
    destination = tmp_path / "reports" / "catalog.md"

    result = save_catalog_report("# Catalog\n", destination)

    assert result == destination
    assert destination.read_text(encoding="utf-8") == "# Catalog\n"


def test_save_report_replaces_existing_file(tmp_path):
    destination = tmp_path / "catalog.json"
    destination.write_text("old", encoding="utf-8")

    save_catalog_report("new", destination)

    assert destination.read_text(encoding="utf-8") == "new"


def test_save_report_rejects_non_string_content(tmp_path):
    with pytest.raises(TypeError):
        save_catalog_report(None, tmp_path / "catalog.md")


def test_save_report_preserves_existing_file_on_replace_failure(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "catalog.md"
    destination.write_text("original", encoding="utf-8")

    def fail_replace(source, target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_report.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveCatalogReportError):
        save_catalog_report("replacement", destination)

    assert destination.read_text(encoding="utf-8") == "original"


def test_save_report_cleans_temporary_file_after_failure(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "catalog.md"

    def fail_replace(source, target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_report.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveCatalogReportError):
        save_catalog_report("content", destination)

    assert list(tmp_path.iterdir()) == []


def test_write_json_report(tmp_path):
    destination = tmp_path / "reports" / "catalog.json"

    result = write_catalog_report_json(
        make_catalog([make_entry(1)]),
        destination,
    )

    assert result == destination
    assert json.loads(destination.read_text(encoding="utf-8"))[
        "summary"
    ]["archive_count"] == 1


def test_write_markdown_report(tmp_path):
    destination = tmp_path / "reports" / "catalog.md"

    result = write_catalog_report_markdown(
        make_catalog([make_entry(1)]),
        destination,
    )

    assert result == destination
    assert "# Audit Archive Catalog" in destination.read_text(
        encoding="utf-8"
    )
