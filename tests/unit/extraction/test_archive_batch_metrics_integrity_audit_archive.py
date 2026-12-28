"""Tests for integrity audit archive discovery and verification."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
    append_integrity_audit_record,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive import (
    ArchiveBatchMetricsIntegrityAuditArchiveError,
    discover_audit_archives,
    index_audit_archive,
    index_audit_archives,
    read_audit_archive,
    verify_audit_archive,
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


def create_archive(path, *audit_ids):
    for audit_id in audit_ids:
        append_integrity_audit_record(make_record(audit_id), path)


def test_discover_archives_returns_sequence_order(tmp_path):
    active = tmp_path / "audit.jsonl"
    third = tmp_path / "audit.jsonl.000003.archive"
    first = tmp_path / "audit.jsonl.000001.archive"
    second = tmp_path / "audit.jsonl.000002.archive"

    create_archive(third, "three")
    create_archive(first, "one")
    create_archive(second, "two")

    assert discover_audit_archives(active) == (first, second, third)


def test_discovery_ignores_unrelated_and_invalid_names(tmp_path):
    active = tmp_path / "audit.jsonl"

    valid = tmp_path / "audit.jsonl.000001.archive"
    invalid = tmp_path / "audit.jsonl.backup.archive"
    unrelated = tmp_path / "other.jsonl.000001.archive"

    create_archive(valid, "one")
    invalid.write_text("not an archive", encoding="utf-8")
    unrelated.write_text("not related", encoding="utf-8")

    assert discover_audit_archives(active) == (valid,)


def test_discovery_returns_empty_tuple_when_no_archives_exist(tmp_path):
    assert discover_audit_archives(tmp_path / "audit.jsonl") == ()


def test_index_archive_calculates_metadata_and_digest(tmp_path):
    archive = tmp_path / "audit.jsonl.000007.archive"
    create_archive(archive, "first", "second")

    metadata = index_audit_archive(archive)
    data = archive.read_bytes()

    assert metadata.sequence == 7
    assert metadata.record_count == 2
    assert metadata.size_bytes == len(data)
    assert metadata.sha256 == hashlib.sha256(data).hexdigest()
    assert metadata.first_audit_id == "first"
    assert metadata.last_audit_id == "second"
    assert metadata.first_timestamp is not None
    assert metadata.last_timestamp is not None


def test_index_empty_archive(tmp_path):
    archive = tmp_path / "audit.jsonl.000001.archive"
    archive.write_bytes(b"")

    metadata = index_audit_archive(archive)

    assert metadata.record_count == 0
    assert metadata.first_audit_id is None
    assert metadata.last_audit_id is None
    assert metadata.size_bytes == 0


def test_index_rejects_invalid_archive_name(tmp_path):
    archive = tmp_path / "audit.backup"
    archive.write_bytes(b"")

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditArchiveError):
        index_audit_archive(archive)


def test_index_rejects_malformed_jsonl(tmp_path):
    archive = tmp_path / "audit.jsonl.000001.archive"
    archive.write_text("{invalid-json}\n", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditArchiveError):
        index_audit_archive(archive)


def test_index_archives_preserves_sequence_order(tmp_path):
    active = tmp_path / "audit.jsonl"
    create_archive(tmp_path / "audit.jsonl.000002.archive", "two")
    create_archive(tmp_path / "audit.jsonl.000001.archive", "one")

    metadata = index_audit_archives(active)

    assert [item.sequence for item in metadata] == [1, 2]


def test_verify_archive_accepts_matching_digest_and_count(tmp_path):
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one", "two")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()

    result = verify_audit_archive(
        archive,
        expected_sha256=digest,
        expected_record_count=2,
    )

    assert result.valid is True
    assert result.record_count == 2
    assert result.actual_sha256 == digest
    assert result.reason is None


def test_verify_archive_rejects_digest_mismatch(tmp_path):
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one")

    result = verify_audit_archive(
        archive,
        expected_sha256="0" * 64,
    )

    assert result.valid is False
    assert "SHA-256" in result.reason


def test_verify_archive_rejects_record_count_mismatch(tmp_path):
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one")

    result = verify_audit_archive(
        archive,
        expected_record_count=5,
    )

    assert result.valid is False
    assert "Record count" in result.reason


def test_verify_archive_reports_missing_file(tmp_path):
    result = verify_audit_archive(
        tmp_path / "audit.jsonl.000001.archive",
    )

    assert result.valid is False
    assert result.reason


@pytest.mark.parametrize(
    "digest",
    [
        "short",
        "g" * 64,
        "",
        None,
    ],
)
def test_verify_rejects_invalid_expected_digest(tmp_path, digest):
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one")

    if digest is None:
        return

    with pytest.raises(ValueError):
        verify_audit_archive(archive, expected_sha256=digest)


@pytest.mark.parametrize("count", [-1, True, 1.5])
def test_verify_rejects_invalid_expected_count(tmp_path, count):
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one")

    with pytest.raises(ValueError):
        verify_audit_archive(archive, expected_record_count=count)


def test_read_archive_returns_records(tmp_path):
    archive = tmp_path / "audit.jsonl.000001.archive"
    create_archive(archive, "one", "two")

    records = read_audit_archive(archive)

    assert [record.audit_id for record in records] == ["one", "two"]


def test_read_archive_rejects_invalid_name(tmp_path):
    archive = tmp_path / "audit.backup"
    archive.write_bytes(b"")

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditArchiveError):
        read_audit_archive(archive)


def test_read_archive_rejects_corrupted_content(tmp_path):
    archive = tmp_path / "audit.jsonl.000001.archive"
    archive.write_text("{invalid-json}\n", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditArchiveError):
        read_audit_archive(archive)
