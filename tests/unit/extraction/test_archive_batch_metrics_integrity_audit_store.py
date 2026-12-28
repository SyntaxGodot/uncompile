"""Tests for the integrity audit store."""

from __future__ import annotations

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_store import (
    ArchiveBatchMetricsIntegrityAuditStore,
    ArchiveBatchMetricsIntegrityAuditStoreError,
)


def make_record(
    audit_id: str,
    *,
    accepted: bool = True,
    cryptographic_valid: bool = True,
    policy_accepted: bool = True,
) -> ArchiveBatchMetricsIntegrityAuditRecord:
    return ArchiveBatchMetricsIntegrityAuditRecord(
        audit_id=audit_id,
        timestamp="2026-01-01T12:00:00+00:00",
        accepted=accepted,
        cryptographic_valid=cryptographic_valid,
        policy_accepted=policy_accepted,
        snapshot_path="metrics.json",
        manifest_path="metrics.manifest.json",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        reason=None,
    )


def test_append_and_read_record(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    record = make_record("audit-001")

    store.append(record)

    assert store.records() == (record,)


def test_append_preserves_record_order(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    first = make_record("audit-001")
    second = make_record("audit-002")

    store.append(first)
    store.append(second)

    assert store.records() == (first, second)


def test_duplicate_audit_id_is_rejected(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    store.append(make_record("audit-001"))

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditStoreError):
        store.append(make_record("audit-001"))


def test_query_by_acceptance(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    store.append(make_record("accepted", accepted=True))
    store.append(
        make_record(
            "rejected",
            accepted=False,
            cryptographic_valid=False,
            policy_accepted=False,
        )
    )

    assert [item.audit_id for item in store.query(accepted=True)] == ["accepted"]
    assert [item.audit_id for item in store.query(accepted=False)] == ["rejected"]


def test_query_by_cryptographic_validity(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    store.append(make_record("valid", cryptographic_valid=True))
    store.append(
        make_record(
            "invalid",
            accepted=False,
            cryptographic_valid=False,
            policy_accepted=True,
        )
    )

    assert [item.audit_id for item in store.query(
        cryptographic_valid=False
    )] == ["invalid"]


def test_query_by_policy_acceptance(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    store.append(make_record("allowed", policy_accepted=True))
    store.append(
        make_record(
            "blocked",
            accepted=False,
            cryptographic_valid=True,
            policy_accepted=False,
        )
    )

    assert [item.audit_id for item in store.query(
        policy_accepted=False
    )] == ["blocked"]


def test_query_by_audit_id(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    store.append(make_record("audit-001"))
    store.append(make_record("audit-002"))

    result = store.query(audit_id="audit-002")

    assert len(result) == 1
    assert result[0].audit_id == "audit-002"


def test_combined_filters(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    store.append(make_record("one", accepted=True))
    store.append(
        make_record(
            "two",
            accepted=False,
            cryptographic_valid=False,
            policy_accepted=False,
        )
    )
    store.append(
        make_record(
            "three",
            accepted=False,
            cryptographic_valid=True,
            policy_accepted=False,
        )
    )

    result = store.query(
        accepted=False,
        cryptographic_valid=True,
        policy_accepted=False,
    )

    assert [item.audit_id for item in result] == ["three"]


def test_page_returns_first_page(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")

    for index in range(5):
        store.append(make_record(f"audit-{index}"))

    page = store.page(offset=0, limit=2)

    assert [item.audit_id for item in page.records] == [
        "audit-0",
        "audit-1",
    ]
    assert page.total_records == 5
    assert page.has_more is True


def test_page_returns_final_page(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")

    for index in range(5):
        store.append(make_record(f"audit-{index}"))

    page = store.page(offset=4, limit=2)

    assert [item.audit_id for item in page.records] == ["audit-4"]
    assert page.has_more is False


@pytest.mark.parametrize(
    ("offset", "limit"),
    [
        (-1, 1),
        (0, 0),
        (True, 1),
        (0, False),
        (1.5, 1),
    ],
)
def test_page_rejects_invalid_bounds(tmp_path, offset, limit):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")

    with pytest.raises(ValueError):
        store.page(offset=offset, limit=limit)


def test_missing_store_is_empty_and_valid(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "missing.jsonl")

    assert store.records() == ()

    integrity = store.verify()

    assert integrity.valid is True
    assert integrity.record_count == 0
    assert integrity.size_bytes == 0


def test_verify_reports_valid_log(tmp_path):
    store = ArchiveBatchMetricsIntegrityAuditStore(tmp_path / "audit.jsonl")
    store.append(make_record("audit-001"))

    integrity = store.verify()

    assert integrity.valid is True
    assert integrity.record_count == 1
    assert integrity.size_bytes > 0
    assert len(integrity.sha256) == 64


def test_verify_reports_corrupted_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("{invalid-json}\n", encoding="utf-8")

    integrity = ArchiveBatchMetricsIntegrityAuditStore(path).verify()

    assert integrity.valid is False
    assert integrity.reason


def test_records_reject_corrupted_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("{invalid-json}\n", encoding="utf-8")
    store = ArchiveBatchMetricsIntegrityAuditStore(path)

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditStoreError):
        store.records()
