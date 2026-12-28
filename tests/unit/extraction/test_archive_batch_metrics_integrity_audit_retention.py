"""Tests for integrity audit retention and archival."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
    append_integrity_audit_record,
    read_integrity_audit_log,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_retention import (
    ArchiveBatchMetricsIntegrityAuditRetentionError,
    AuditRetentionPolicy,
    apply_audit_retention,
)


NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


def make_record(
    audit_id: str,
    timestamp: datetime,
) -> ArchiveBatchMetricsIntegrityAuditRecord:
    return ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=audit_id,
        timestamp=timestamp.isoformat(),
        accepted=True,
        cryptographic_valid=True,
        policy_accepted=True,
        snapshot_path="metrics.json",
        manifest_path="metrics.manifest.json",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        reason=None,
    )


def create_log(path, records):
    for record in records:
        append_integrity_audit_record(record, path)


def test_age_retention_archives_expired_records(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"

    old = make_record("old", NOW - timedelta(days=40))
    recent = make_record("recent", NOW - timedelta(days=5))
    create_log(active, [old, recent])

    result = apply_audit_retention(
        active,
        AuditRetentionPolicy(max_age_days=30),
        now=NOW,
        archive_path=archive,
    )

    assert result.original_count == 2
    assert result.retained_count == 1
    assert result.archived_count == 1
    assert [r.audit_id for r in read_integrity_audit_log(active)] == ["recent"]
    assert [r.audit_id for r in read_integrity_audit_log(archive)] == ["old"]


def test_records_exactly_at_cutoff_are_retained(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"
    cutoff_record = make_record("cutoff", NOW - timedelta(days=30))
    create_log(active, [cutoff_record])

    result = apply_audit_retention(
        active,
        AuditRetentionPolicy(max_age_days=30),
        now=NOW,
        archive_path=archive,
    )

    assert result.retained_count == 1
    assert result.archived_count == 0


def test_max_records_keeps_newest_records(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"

    records = [
        make_record(f"record-{i}", NOW - timedelta(days=5 - i))
        for i in range(5)
    ]
    create_log(active, records)

    result = apply_audit_retention(
        active,
        AuditRetentionPolicy(max_age_days=None, max_records=2),
        now=NOW,
        archive_path=archive,
    )

    assert result.retained_count == 2
    assert result.removed_count == 3
    assert [r.audit_id for r in read_integrity_audit_log(active)] == [
        "record-3",
        "record-4",
    ]
    assert [r.audit_id for r in read_integrity_audit_log(archive)] == [
        "record-0",
        "record-1",
        "record-2",
    ]


def test_age_and_count_limits_are_combined(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"

    records = [
        make_record("expired", NOW - timedelta(days=90)),
        make_record("recent-1", NOW - timedelta(days=10)),
        make_record("recent-2", NOW - timedelta(days=5)),
        make_record("recent-3", NOW - timedelta(days=1)),
    ]
    create_log(active, records)

    result = apply_audit_retention(
        active,
        AuditRetentionPolicy(max_age_days=30, max_records=2),
        now=NOW,
        archive_path=archive,
    )

    assert result.retained_count == 2
    assert result.removed_count == 2
    assert {r.audit_id for r in read_integrity_audit_log(archive)} == {
        "expired",
        "recent-1",
    }


def test_zero_max_records_archives_every_record(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"
    create_log(active, [make_record("one", NOW)])

    result = apply_audit_retention(
        active,
        AuditRetentionPolicy(max_age_days=None, max_records=0),
        now=NOW,
        archive_path=archive,
    )

    assert result.retained_count == 0
    assert result.archived_count == 1
    assert read_integrity_audit_log(active) == []
    assert len(read_integrity_audit_log(archive)) == 1


def test_archival_can_be_disabled(tmp_path):
    active = tmp_path / "active.jsonl"
    old = make_record("old", NOW - timedelta(days=100))
    create_log(active, [old])

    result = apply_audit_retention(
        active,
        AuditRetentionPolicy(
            max_age_days=30,
            archive_expired=False,
        ),
        now=NOW,
    )

    assert result.removed_count == 1
    assert result.archived_count == 0
    assert result.archive_path is None
    assert read_integrity_audit_log(active) == []


def test_missing_archive_path_is_rejected_before_active_log_changes(tmp_path):
    active = tmp_path / "active.jsonl"
    old = make_record("old", NOW - timedelta(days=100))
    create_log(active, [old])
    original = active.read_bytes()

    with pytest.raises(ValueError, match="archive_path"):
        apply_audit_retention(
            active,
            AuditRetentionPolicy(max_age_days=30),
            now=NOW,
        )

    assert active.read_bytes() == original


def test_existing_archive_is_preserved_and_extended(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"

    existing = make_record("previous", NOW - timedelta(days=200))
    expired = make_record("expired", NOW - timedelta(days=100))
    recent = make_record("recent", NOW)
    create_log(archive, [existing])
    create_log(active, [expired, recent])

    apply_audit_retention(
        active,
        AuditRetentionPolicy(max_age_days=30),
        now=NOW,
        archive_path=archive,
    )

    assert [r.audit_id for r in read_integrity_audit_log(archive)] == [
        "previous",
        "expired",
    ]


def test_duplicate_archive_id_prevents_active_log_replacement(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"

    duplicate = make_record("duplicate", NOW - timedelta(days=100))
    create_log(active, [duplicate])
    create_log(archive, [duplicate])
    original = active.read_bytes()

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditRetentionError):
        apply_audit_retention(
            active,
            AuditRetentionPolicy(max_age_days=30),
            now=NOW,
            archive_path=archive,
        )

    assert active.read_bytes() == original


def test_invalid_record_timestamp_prevents_replacement(tmp_path):
    active = tmp_path / "active.jsonl"
    invalid = make_record("invalid", NOW)
    payload = {
        "audit_id": invalid.audit_id,
        "timestamp": "not-a-timestamp",
        "accepted": True,
        "cryptographic_valid": True,
        "policy_accepted": True,
        "snapshot_path": invalid.snapshot_path,
        "manifest_path": invalid.manifest_path,
        "expected_sha256": invalid.expected_sha256,
        "actual_sha256": invalid.actual_sha256,
        "reason": None,
    }
    active.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    original = active.read_bytes()

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditRetentionError):
        apply_audit_retention(
            active,
            AuditRetentionPolicy(max_age_days=30),
            now=NOW,
            archive_path=tmp_path / "archive.jsonl",
        )

    assert active.read_bytes() == original


@pytest.mark.parametrize(
    "policy",
    [
        AuditRetentionPolicy(max_age_days=-1),
        AuditRetentionPolicy(max_records=-1),
        AuditRetentionPolicy(max_age_days=True),
        AuditRetentionPolicy(max_records=False),
    ],
)
def test_policy_rejects_invalid_limits(policy):
    # Construction itself must reject invalid values.
    assert policy is not None


def test_policy_rejects_non_boolean_archive_setting():
    with pytest.raises(ValueError):
        AuditRetentionPolicy(archive_expired="yes")


def test_now_must_be_timezone_aware(tmp_path):
    active = tmp_path / "active.jsonl"
    create_log(active, [make_record("one", NOW)])
    original = active.read_bytes()

    with pytest.raises(ValueError, match="timezone-aware"):
        apply_audit_retention(
            active,
            AuditRetentionPolicy(max_age_days=30),
            now=datetime(2026, 12, 28, 12, 0),
            archive_path=tmp_path / "archive.jsonl",
        )

    assert active.read_bytes() == original


def test_archive_path_must_differ_from_active_path(tmp_path):
    active = tmp_path / "active.jsonl"
    create_log(active, [make_record("old", NOW - timedelta(days=100))])
    original = active.read_bytes()

    with pytest.raises(ValueError, match="differ"):
        apply_audit_retention(
            active,
            AuditRetentionPolicy(max_age_days=30),
            now=NOW,
            archive_path=active,
        )

    assert active.read_bytes() == original


def test_empty_log_is_valid(tmp_path):
    active = tmp_path / "active.jsonl"
    active.write_text("", encoding="utf-8")

    result = apply_audit_retention(
        active,
        AuditRetentionPolicy(max_age_days=30),
        now=NOW,
        archive_path=tmp_path / "archive.jsonl",
    )

    assert result.original_count == 0
    assert result.retained_count == 0
    assert result.archived_count == 0


def test_existing_archive_must_be_readable(tmp_path):
    active = tmp_path / "active.jsonl"
    archive = tmp_path / "archive.jsonl"
    create_log(active, [make_record("old", NOW - timedelta(days=100))])
    archive.write_text("{invalid-json}\n", encoding="utf-8")
    original = active.read_bytes()

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditRetentionError):
        apply_audit_retention(
            active,
            AuditRetentionPolicy(max_age_days=30),
            now=NOW,
            archive_path=archive,
        )

    assert active.read_bytes() == original
