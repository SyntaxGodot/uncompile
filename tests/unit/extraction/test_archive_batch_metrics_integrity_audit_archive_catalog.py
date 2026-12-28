"""Tests for the read-only audit archive catalog."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalogError,
    build_audit_archive_catalog,
    get_catalog_entry,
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


def create_archive(active_path, sequence, *, timestamp="2026-01-01T00:00:00+00:00"):
    path = active_path.parent / (
        f"{active_path.name}.{sequence:06d}.archive"
    )
    path.write_text(
        json.dumps({
            "audit_id": f"audit-{sequence}",
            "timestamp": timestamp,
            "accepted": True,
        }) + "\n",
        encoding="utf-8",
    )
    return path


def test_empty_catalog_has_zero_counts(tmp_path):
    active = create_active_log(tmp_path)

    catalog = build_audit_archive_catalog(active)

    assert catalog.archive_count == 0
    assert catalog.total_bytes == 0
    assert catalog.verified_count == 0
    assert catalog.invalid_count == 0
    assert catalog.entries == ()


def test_catalog_discovers_archives_in_sequence_order(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active, 3)
    create_archive(active, 1)
    create_archive(active, 2)

    catalog = build_audit_archive_catalog(active)

    assert [entry.sequence for entry in catalog.entries] == [1, 2, 3]


def test_catalog_computes_summary(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active, 1)
    create_archive(active, 2)

    catalog = build_audit_archive_catalog(active)

    assert catalog.archive_count == 2
    assert catalog.total_bytes > 0
    assert catalog.verified_count == 2
    assert catalog.invalid_count == 0


def test_catalog_can_skip_verification(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active, 1)

    catalog = build_audit_archive_catalog(active, verify=False)

    entry = catalog.entries[0]
    assert entry.verification_performed is False
    assert entry.cryptographic_valid is None
    assert catalog.verified_count == 0
    assert catalog.invalid_count == 0


def test_catalog_marks_malformed_archive_invalid(tmp_path):
    active = create_active_log(tmp_path)
    malformed = active.parent / f"{active.name}.000001.archive"
    malformed.write_text("{invalid json}\n", encoding="utf-8")

    catalog = build_audit_archive_catalog(active)

    assert catalog.archive_count == 1
    assert catalog.invalid_count == 1
    assert catalog.entries[0].cryptographic_valid is False


def test_catalog_applies_age_retention_flag(tmp_path):
    active = create_active_log(tmp_path)
    old_timestamp = (
        datetime.now(timezone.utc) - timedelta(days=20)
    ).isoformat()
    create_archive(active, 1, timestamp=old_timestamp)

    policy = AuditArchiveRetentionPolicy(max_age_days=10)

    catalog = build_audit_archive_catalog(
        active,
        retention_policy=policy,
    )

    entry = catalog.entries[0]
    assert entry.retention_eligible is True
    assert "max_age_days" in entry.retention_reasons


def test_catalog_does_not_flag_recent_archive_for_age(tmp_path):
    active = create_active_log(tmp_path)
    recent = datetime.now(timezone.utc).isoformat()
    create_archive(active, 1, timestamp=recent)

    catalog = build_audit_archive_catalog(
        active,
        retention_policy=AuditArchiveRetentionPolicy(max_age_days=10),
    )

    assert catalog.entries[0].retention_eligible is False


def test_catalog_applies_size_retention_flag(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active, 1)

    catalog = build_audit_archive_catalog(
        active,
        retention_policy=AuditArchiveRetentionPolicy(max_total_bytes=0),
    )

    assert catalog.entries[0].retention_eligible is True
    assert "max_total_bytes" in catalog.entries[0].retention_reasons


def test_catalog_without_policy_has_no_retention_flags(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active, 1)

    catalog = build_audit_archive_catalog(active)

    assert catalog.entries[0].retention_eligible is False
    assert catalog.entries[0].retention_reasons == ()


def test_catalog_to_dict_is_json_serializable(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active, 1)

    catalog = build_audit_archive_catalog(active)
    payload = catalog.to_dict()

    assert payload["catalog_version"] == 1
    assert payload["summary"]["archive_count"] == 1
    assert json.loads(json.dumps(payload)) == payload


def test_catalog_entry_to_dict_converts_reasons_to_list(tmp_path):
    active = create_active_log(tmp_path)
    create_archive(active, 1)

    catalog = build_audit_archive_catalog(
        active,
        retention_policy=AuditArchiveRetentionPolicy(max_total_bytes=0),
    )

    payload = catalog.entries[0].to_dict()
    assert isinstance(payload["retention_reasons"], list)


def test_get_catalog_entry_finds_archive(tmp_path):
    active = create_active_log(tmp_path)
    archive = create_archive(active, 1)
    catalog = build_audit_archive_catalog(active)

    entry = get_catalog_entry(catalog, archive)

    assert entry is not None
    assert entry.sequence == 1


def test_get_catalog_entry_returns_none_for_unknown_path(tmp_path):
    active = create_active_log(tmp_path)
    catalog = build_audit_archive_catalog(active)

    assert get_catalog_entry(catalog, tmp_path / "unknown.archive") is None


def test_get_catalog_entry_rejects_wrong_catalog_type():
    with pytest.raises(TypeError):
        get_catalog_entry({}, "archive")


@pytest.mark.parametrize("verify", [None, 1, "yes"])
def test_catalog_rejects_non_boolean_verify(tmp_path, verify):
    active = create_active_log(tmp_path)

    with pytest.raises(TypeError):
        build_audit_archive_catalog(active, verify=verify)


def test_catalog_rejects_wrong_policy_type(tmp_path):
    active = create_active_log(tmp_path)

    with pytest.raises(TypeError):
        build_audit_archive_catalog(active, retention_policy={})


def test_catalog_rejects_naive_now(tmp_path):
    active = create_active_log(tmp_path)

    with pytest.raises(ValueError):
        build_audit_archive_catalog(
            active,
            now=datetime(2026, 1, 1),
        )


def test_catalog_does_not_modify_archive_files(tmp_path):
    active = create_active_log(tmp_path)
    archive = create_archive(active, 1)
    before = archive.read_bytes()

    build_audit_archive_catalog(
        active,
        retention_policy=AuditArchiveRetentionPolicy(max_total_bytes=0),
    )

    assert archive.read_bytes() == before
    assert archive.exists()


def test_catalog_does_not_modify_active_log(tmp_path):
    active = create_active_log(tmp_path)
    before = active.read_bytes()
    create_archive(active, 1)

    build_audit_archive_catalog(active)

    assert active.read_bytes() == before


def test_catalog_wraps_discovery_errors(tmp_path, monkeypatch):
    active = create_active_log(tmp_path)

    def fail_discovery(path):
        raise OSError("simulated discovery failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog.discover_audit_archives",
        fail_discovery,
    )

    with pytest.raises(AuditArchiveCatalogError):
        build_audit_archive_catalog(active)
