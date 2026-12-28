"""Tests for persistent audit archive catalog snapshots."""

from __future__ import annotations

import copy
import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
    AuditArchiveCatalogEntry,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_store import (
    CATALOG_STORE_VERSION,
    AuditArchiveCatalogStoreError,
    catalog_to_store_payload,
    load_catalog_snapshot,
    save_catalog_snapshot,
    validate_catalog_store_payload,
)


def make_entry(
    sequence: int,
    *,
    valid: bool | None = True,
) -> AuditArchiveCatalogEntry:
    return AuditArchiveCatalogEntry(
        path=f"audit.{sequence:06d}.archive",
        sequence=sequence,
        size_bytes=sequence * 100,
        record_count=sequence * 2,
        sha256=f"{sequence:064x}",
        first_timestamp="2026-01-01T00:00:00+00:00",
        last_timestamp="2026-01-02T00:00:00+00:00",
        first_audit_id=f"first-{sequence}",
        last_audit_id=f"last-{sequence}",
        verification_performed=valid is not None,
        cryptographic_valid=valid,
        verification_reason=None if valid else "Digest mismatch",
        retention_eligible=False,
        retention_reasons=(),
    )


def make_catalog():
    entries = (
        make_entry(1, valid=True),
        make_entry(2, valid=False),
        make_entry(3, valid=None),
    )
    return AuditArchiveCatalog(
        active_log_path="audit.jsonl",
        generated_at="2026-01-03T00:00:00+00:00",
        archive_count=3,
        total_bytes=600,
        verified_count=1,
        invalid_count=1,
        entries=entries,
    )


def make_payload():
    return catalog_to_store_payload(make_catalog())


def test_catalog_to_store_payload_has_version():
    payload = make_payload()

    assert payload["store_version"] == CATALOG_STORE_VERSION
    assert payload["catalog"]["catalog_version"] == 1


def test_save_and_load_round_trip(tmp_path):
    destination = tmp_path / "snapshots" / "catalog.json"

    saved = save_catalog_snapshot(make_catalog(), destination)
    loaded = load_catalog_snapshot(destination)

    assert saved == destination
    assert loaded == make_payload()


def test_save_is_deterministic(tmp_path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"

    save_catalog_snapshot(make_catalog(), first)
    save_catalog_snapshot(make_catalog(), second)

    assert first.read_bytes() == second.read_bytes()


def test_save_replaces_existing_snapshot(tmp_path):
    destination = tmp_path / "catalog.json"
    destination.write_text("old", encoding="utf-8")

    save_catalog_snapshot(make_catalog(), destination)

    assert json.loads(destination.read_text(encoding="utf-8"))[
        "store_version"
    ] == CATALOG_STORE_VERSION


@pytest.mark.parametrize("indent", [-1, True, 1.5])
def test_save_rejects_invalid_indent(tmp_path, indent):
    with pytest.raises(ValueError):
        save_catalog_snapshot(make_catalog(), tmp_path / "catalog.json", indent=indent)


def test_save_rejects_wrong_catalog_type(tmp_path):
    with pytest.raises(TypeError):
        save_catalog_snapshot({}, tmp_path / "catalog.json")


def test_load_rejects_missing_file(tmp_path):
    with pytest.raises(AuditArchiveCatalogStoreError):
        load_catalog_snapshot(tmp_path / "missing.json")


def test_load_rejects_invalid_json(tmp_path):
    source = tmp_path / "catalog.json"
    source.write_text("{invalid", encoding="utf-8")

    with pytest.raises(AuditArchiveCatalogStoreError):
        load_catalog_snapshot(source)


def test_validate_rejects_non_dictionary_payload():
    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload([])


def test_validate_rejects_unknown_store_version():
    payload = make_payload()
    payload["store_version"] = 999

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


def test_validate_rejects_unknown_catalog_version():
    payload = make_payload()
    payload["catalog"]["catalog_version"] = 999

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


def test_validate_rejects_missing_catalog_fields():
    payload = make_payload()
    del payload["catalog"]["generated_at"]

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


def test_validate_rejects_non_list_entries():
    payload = make_payload()
    payload["catalog"]["entries"] = {}

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


def test_validate_rejects_missing_entry_fields():
    payload = make_payload()
    del payload["catalog"]["entries"][0]["sha256"]

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("path", ""),
        ("sequence", -1),
        ("size_bytes", -1),
        ("record_count", True),
        ("sha256", "not-a-digest"),
        ("verification_performed", "yes"),
        ("cryptographic_valid", "valid"),
        ("retention_eligible", 1),
        ("retention_reasons", "max_age_days"),
    ],
)
def test_validate_rejects_invalid_entry_values(field, value):
    payload = make_payload()
    payload["catalog"]["entries"][0][field] = value

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("first_timestamp", 123),
        ("last_timestamp", False),
        ("first_audit_id", []),
        ("last_audit_id", {}),
        ("verification_reason", 42),
    ],
)
def test_validate_rejects_invalid_optional_entry_values(field, value):
    payload = make_payload()
    payload["catalog"]["entries"][0][field] = value

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("archive_count", 99),
        ("total_bytes", 0),
        ("verified_count", 99),
        ("invalid_count", 0),
    ],
)
def test_validate_rejects_inconsistent_summary(field, value):
    payload = make_payload()
    payload["catalog"]["summary"][field] = value

    with pytest.raises(AuditArchiveCatalogStoreError):
        validate_catalog_store_payload(payload)


def test_validate_does_not_mutate_input():
    payload = make_payload()
    original = copy.deepcopy(payload)

    validate_catalog_store_payload(payload)

    assert payload == original


def test_save_preserves_existing_file_when_replace_fails(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "catalog.json"
    destination.write_text("original", encoding="utf-8")

    def fail_replace(source, target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_store.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveCatalogStoreError):
        save_catalog_snapshot(make_catalog(), destination)

    assert destination.read_text(encoding="utf-8") == "original"


def test_save_cleans_temporary_file_after_replace_failure(
    tmp_path,
    monkeypatch,
):
    destination = tmp_path / "catalog.json"

    def fail_replace(source, target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_store.os.replace",
        fail_replace,
    )

    with pytest.raises(AuditArchiveCatalogStoreError):
        save_catalog_snapshot(make_catalog(), destination)

    assert list(tmp_path.iterdir()) == []
