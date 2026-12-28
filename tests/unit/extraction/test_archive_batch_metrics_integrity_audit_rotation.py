"""Tests for integrity audit log rotation."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
    append_integrity_audit_record,
    read_integrity_audit_log,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_rotation import (
    ArchiveBatchMetricsIntegrityAuditRotationError,
    AuditRotationPolicy,
    rotate_audit_log,
)


def make_record(audit_id: str) -> ArchiveBatchMetricsIntegrityAuditRecord:
    return ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=audit_id,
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


def create_log(path, count: int = 1) -> None:
    for index in range(count):
        append_integrity_audit_record(make_record(f"audit-{index}"), path)


def test_rotation_occurs_at_exact_size_threshold(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)
    size = active.stat().st_size

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=size),
    )

    assert result.rotated is True
    assert result.active_size_before == size
    assert result.active_size_after == 0
    assert result.archived_size == size
    assert result.archive_path is not None


def test_rotation_does_not_occur_below_threshold(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=active.stat().st_size + 1),
    )

    assert result.rotated is False
    assert result.archive_path is None
    assert len(read_integrity_audit_log(active)) == 1


def test_rotation_preserves_archived_records(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active, 3)
    expected = read_integrity_audit_log(active)

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1),
    )

    archive = result.archive_path
    assert archive is not None
    assert read_integrity_audit_log(archive) == expected
    assert read_integrity_audit_log(active) == []


def test_archive_names_increment_sequentially(tmp_path):
    active = tmp_path / "audit.jsonl"

    create_log(active)
    first = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1),
    )

    create_log(active)
    second = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1),
    )

    assert first.archive_path is not None
    assert second.archive_path is not None
    assert first.archive_path.endswith(".000001.archive")
    assert second.archive_path.endswith(".000002.archive")


def test_existing_archive_is_never_overwritten(tmp_path):
    active = tmp_path / "audit.jsonl"
    existing = tmp_path / "audit.jsonl.000001.archive"
    existing.write_text("preserve this file\n", encoding="utf-8")

    create_log(active)
    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1),
    )

    assert existing.read_text(encoding="utf-8") == "preserve this file\n"
    assert result.archive_path is not None
    assert result.archive_path.endswith(".000002.archive")


def test_max_archives_removes_oldest_archive(tmp_path):
    active = tmp_path / "audit.jsonl"

    first = tmp_path / "audit.jsonl.000001.archive"
    second = tmp_path / "audit.jsonl.000002.archive"
    first.write_bytes(b"old archive")
    second.write_bytes(b"newer archive")

    create_log(active)
    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1, max_archives=2),
    )

    assert first.exists() is False
    assert second.exists() is True
    assert result.removed_archive_count == 1
    assert result.archive_count == 2


def test_zero_archive_limit_removes_all_archives(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1, max_archives=0),
    )

    assert result.rotated is True
    assert result.archive_count == 0
    assert result.removed_archive_count == 1
    assert list(tmp_path.glob("audit.jsonl.*.archive")) == []


def test_unlimited_archives_are_preserved(tmp_path):
    active = tmp_path / "audit.jsonl"
    existing = tmp_path / "audit.jsonl.000001.archive"
    existing.write_bytes(b"old")
    create_log(active)

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1, max_archives=None),
    )

    assert existing.exists()
    assert result.archive_count == 2


def test_missing_active_log_is_not_rotated(tmp_path):
    active = tmp_path / "missing.jsonl"

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1),
    )

    assert result.rotated is False
    assert result.active_size_before == 0
    assert result.archive_count == 0


def test_empty_log_is_not_rotated_by_default(tmp_path):
    active = tmp_path / "audit.jsonl"
    active.write_bytes(b"")

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1),
    )

    assert result.rotated is False


def test_empty_log_can_be_rotated_when_enabled(tmp_path):
    active = tmp_path / "audit.jsonl"
    active.write_bytes(b"")

    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1, rotate_empty=True),
    )

    assert result.rotated is False


def test_malformed_active_log_is_rejected(tmp_path):
    active = tmp_path / "audit.jsonl"
    active.write_text("{invalid-json}\n", encoding="utf-8")
    original = active.read_bytes()

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditRotationError):
        rotate_audit_log(
            active,
            AuditRotationPolicy(max_active_bytes=1),
        )

    assert active.read_bytes() == original


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_active_bytes": 0},
        {"max_active_bytes": -1},
        {"max_active_bytes": True},
        {"max_archives": -1},
        {"max_archives": False},
        {"rotate_empty": "yes"},
    ],
)
def test_rotation_policy_rejects_invalid_values(kwargs):
    with pytest.raises(ValueError):
        AuditRotationPolicy(**kwargs)


def test_non_policy_argument_is_rejected(tmp_path):
    with pytest.raises(TypeError):
        rotate_audit_log(tmp_path / "audit.jsonl", object())


def test_archive_creation_failure_preserves_active_log(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_log(active)
    original = active.read_bytes()

    # The archive directory is deliberately made unavailable as a file.
    archive_directory = tmp_path / "audit.jsonl.000001.archive"
    archive_directory.mkdir()

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditRotationError):
        rotate_audit_log(
            active,
            AuditRotationPolicy(max_active_bytes=1),
        )

    assert active.read_bytes() == original


def test_archive_files_with_non_numeric_suffix_are_ignored(tmp_path):
    active = tmp_path / "audit.jsonl"
    malformed_name = tmp_path / "audit.jsonl.backup.archive"
    malformed_name.write_text("backup", encoding="utf-8")

    create_log(active)
    result = rotate_audit_log(
        active,
        AuditRotationPolicy(max_active_bytes=1, max_archives=None),
    )

    assert result.archive_path is not None
    assert result.archive_path.endswith(".000001.archive")
    assert malformed_name.exists()
