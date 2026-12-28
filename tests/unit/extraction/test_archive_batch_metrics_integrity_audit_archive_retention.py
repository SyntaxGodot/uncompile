"""Tests for integrity audit archive retention."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
    append_integrity_audit_record,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionError,
    AuditArchiveRetentionPolicy,
    apply_audit_archive_retention,
)


NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


def make_record(audit_id: str, timestamp: datetime):
    return ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=audit_id,
        timestamp=timestamp.isoformat(),
        accepted=True,
        cryptographic_valid=True,
        policy_accepted=True,
        snapshot_path="snapshot.json",
        manifest_path="snapshot.manifest.json",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        reason=None,
    )


def create_archive(path, audit_id: str, timestamp: datetime):
    append_integrity_audit_record(make_record(audit_id, timestamp), path)


def test_dry_run_identifies_old_archive_without_deleting(tmp_path):
    active = tmp_path / "audit.jsonl"
    old = tmp_path / "audit.jsonl.000001.archive"
    recent = tmp_path / "audit.jsonl.000002.archive"

    create_archive(old, "old", NOW - timedelta(days=40))
    create_archive(recent, "recent", NOW - timedelta(days=2))

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_age_days=30),
        now=NOW,
    )

    assert result.dry_run is True
    assert result.examined_count == 2
    assert result.expired == (str(old),)
    assert result.deleted == ()
    assert old.exists()
    assert recent.exists()


def test_count_limit_keeps_newest_archives(tmp_path):
    active = tmp_path / "audit.jsonl"

    archives = []
    for sequence in range(1, 4):
        path = tmp_path / f"audit.jsonl.{sequence:06d}.archive"
        create_archive(
            path,
            f"record-{sequence}",
            NOW - timedelta(days=sequence),
        )
        archives.append(path)

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_archives=2),
        now=NOW,
    )

    assert result.expired == (str(archives[2]),)
    assert set(result.retained) == {str(archives[0]), str(archives[1])}


def test_size_limit_removes_oldest_until_under_limit(tmp_path):
    active = tmp_path / "audit.jsonl"
    old = tmp_path / "audit.jsonl.000001.archive"
    recent = tmp_path / "audit.jsonl.000002.archive"

    create_archive(old, "old", NOW - timedelta(days=5))
    create_archive(recent, "recent", NOW - timedelta(days=1))

    old_size = old.stat().st_size
    recent_size = recent.stat().st_size

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_total_bytes=recent_size),
        now=NOW,
    )

    assert str(old) in result.expired
    assert str(recent) in result.retained
    assert result.bytes_after <= recent_size
    assert result.bytes_before == old_size + recent_size


def test_actual_deletion_removes_expired_archive(tmp_path):
    active = tmp_path / "audit.jsonl"
    old = tmp_path / "audit.jsonl.000001.archive"
    create_archive(old, "old", NOW - timedelta(days=50))

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_age_days=10),
        now=NOW,
        dry_run=False,
    )

    assert result.dry_run is False
    assert result.deleted == (str(old),)
    assert not old.exists()


def test_retention_never_deletes_active_log(tmp_path):
    active = tmp_path / "audit.jsonl"
    active.write_text("active-data\n", encoding="utf-8")

    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "old", NOW - timedelta(days=100))

    apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_age_days=1),
        now=NOW,
        dry_run=False,
    )

    assert active.read_text(encoding="utf-8") == "active-data\n"
    assert archive.exists() is False


def test_no_limits_retain_every_archive(tmp_path):
    active = tmp_path / "audit.jsonl"
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one", NOW - timedelta(days=500))

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(),
        now=NOW,
    )

    assert result.expired == ()
    assert result.retained == (str(archive),)


def test_zero_archive_limit_expires_all_archives(tmp_path):
    active = tmp_path / "audit.jsonl"
    first = tmp_path / "audit.jsonl.000001.archive"
    second = tmp_path / "audit.jsonl.000002.archive"

    create_archive(first, "one", NOW)
    create_archive(second, "two", NOW)

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_archives=0),
        now=NOW,
    )

    assert set(result.expired) == {str(first), str(second)}
    assert result.retained == ()


def test_zero_size_limit_expires_nonempty_archives(tmp_path):
    active = tmp_path / "audit.jsonl"
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one", NOW)

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_total_bytes=0),
        now=NOW,
    )

    assert result.expired == (str(archive),)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_age_days": -1},
        {"max_archives": -1},
        {"max_total_bytes": -1},
        {"max_age_days": True},
        {"max_archives": 1.5},
        {"max_total_bytes": "100"},
    ],
)
def test_policy_rejects_invalid_limits(kwargs):
    with pytest.raises(ValueError):
        AuditArchiveRetentionPolicy(**kwargs)


def test_retention_rejects_naive_now(tmp_path):
    with pytest.raises(ValueError):
        apply_audit_archive_retention(
            tmp_path / "audit.jsonl",
            AuditArchiveRetentionPolicy(),
            now=datetime(2026, 12, 28),
        )


def test_retention_rejects_wrong_policy_type(tmp_path):
    with pytest.raises(TypeError):
        apply_audit_archive_retention(
            tmp_path / "audit.jsonl",
            {},
        )


def test_retention_rejects_non_boolean_dry_run(tmp_path):
    with pytest.raises(TypeError):
        apply_audit_archive_retention(
            tmp_path / "audit.jsonl",
            AuditArchiveRetentionPolicy(),
            dry_run=1,
        )


def test_corrupted_archive_aborts_retention_without_deletion(tmp_path):
    active = tmp_path / "audit.jsonl"
    corrupted = tmp_path / "audit.jsonl.000001.archive"
    corrupted.write_text("{invalid-json}\n", encoding="utf-8")

    with pytest.raises(AuditArchiveRetentionError):
        apply_audit_archive_retention(
            active,
            AuditArchiveRetentionPolicy(max_archives=0),
            now=NOW,
            dry_run=False,
        )

    assert corrupted.exists()


def test_result_reports_actual_remaining_bytes_after_deletion(tmp_path):
    active = tmp_path / "audit.jsonl"
    old = tmp_path / "audit.jsonl.000001.archive"
    recent = tmp_path / "audit.jsonl.000002.archive"

    create_archive(old, "old", NOW - timedelta(days=30))
    create_archive(recent, "recent", NOW)

    recent_size = recent.stat().st_size

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_age_days=10),
        now=NOW,
        dry_run=False,
    )

    assert result.bytes_after == recent_size
    assert result.deleted == (str(old),)


def test_archive_without_timestamp_is_retained_by_age_policy(tmp_path):
    active = tmp_path / "audit.jsonl"
    archive = tmp_path / "audit.jsonl.000001.archive"

    record = make_record("no-time", NOW)
    record = ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=record.audit_id,
        timestamp="invalid-timestamp",
        accepted=record.accepted,
        cryptographic_valid=record.cryptographic_valid,
        policy_accepted=record.policy_accepted,
        snapshot_path=record.snapshot_path,
        manifest_path=record.manifest_path,
        expected_sha256=record.expected_sha256,
        actual_sha256=record.actual_sha256,
        reason=record.reason,
    )
    append_integrity_audit_record(record, archive)

    result = apply_audit_archive_retention(
        active,
        AuditArchiveRetentionPolicy(max_age_days=1),
        now=NOW,
    )

    assert result.retained == (str(archive),)
    assert result.expired == ()
