"""Tests for archive batch metrics integrity audit records."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementResult,
)
from uncompile.extraction.archive_batch_metrics_integrity_policy import (
    IntegrityPolicyEvaluation,
    IntegrityPolicyViolation,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditError,
    append_integrity_audit_record,
    create_integrity_audit_record,
    read_integrity_audit_log,
    render_integrity_audit_json,
)


def make_result(*, accepted=True, cryptographic_valid=True):
    violations = (
        ()
        if accepted
        else (
            IntegrityPolicyViolation(
                "unsupported_schema_version",
                "Unsupported schema version.",
            ),
        )
    )
    return ArchiveBatchMetricsIntegrityEnforcementResult(
        accepted=accepted,
        policy=IntegrityPolicyEvaluation(
            accepted=accepted,
            violations=violations,
        ),
        cryptographic_valid=cryptographic_valid,
        snapshot_path=Path("metrics.json"),
        manifest_path=Path("metrics.manifest.json"),
        expected_sha256="a" * 64,
        actual_sha256="a" * 64 if cryptographic_valid else "b" * 64,
        reason=None if accepted else "Integrity checks rejected the snapshot.",
    )


def test_create_audit_record_with_deterministic_values():
    timestamp = datetime(2026, 12, 28, tzinfo=timezone.utc)

    record = create_integrity_audit_record(
        make_result(),
        audit_id="audit-001",
        timestamp=timestamp,
    )

    assert record.audit_id == "audit-001"
    assert record.timestamp == "2026-12-28T00:00:00+00:00"
    assert record.accepted is True
    assert record.cryptographic_valid is True
    assert record.policy_accepted is True


def test_create_rejected_audit_record():
    record = create_integrity_audit_record(
        make_result(accepted=False, cryptographic_valid=False),
        audit_id="audit-rejected",
    )

    assert record.accepted is False
    assert record.policy_accepted is False
    assert record.cryptographic_valid is False
    assert record.reason is not None


def test_create_record_rejects_wrong_result_type():
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditError):
        create_integrity_audit_record(object())


@pytest.mark.parametrize("audit_id", ["", " ", None])
def test_create_record_rejects_invalid_audit_id(audit_id):
    if audit_id is None:
        with pytest.raises(ValueError):
            create_integrity_audit_record(
                make_result(),
                audit_id=audit_id,
            )
    else:
        with pytest.raises(ValueError):
            create_integrity_audit_record(
                make_result(),
                audit_id=audit_id,
            )


def test_create_record_rejects_naive_timestamp():
    with pytest.raises(ValueError):
        create_integrity_audit_record(
            make_result(),
            timestamp=datetime(2026, 12, 28),
        )


def test_create_record_rejects_wrong_timestamp_type():
    with pytest.raises(TypeError):
        create_integrity_audit_record(
            make_result(),
            timestamp="2026-12-28",
        )


def test_render_audit_json_is_deterministic():
    record = create_integrity_audit_record(
        make_result(),
        audit_id="audit-fixed",
        timestamp=datetime(2026, 12, 28, tzinfo=timezone.utc),
    )

    first = render_integrity_audit_json(record)
    second = render_integrity_audit_json(record)

    assert first == second
    assert json.loads(first)["audit_id"] == "audit-fixed"


@pytest.mark.parametrize("indent", [-1, 1.5, True])
def test_render_json_rejects_invalid_indent(indent):
    record = create_integrity_audit_record(make_result())

    with pytest.raises(ValueError):
        render_integrity_audit_json(record, indent=indent)


def test_render_json_rejects_wrong_record_type():
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditError):
        render_integrity_audit_json(object())


def test_append_and_read_single_record(tmp_path):
    destination = tmp_path / "audit.jsonl"
    record = create_integrity_audit_record(
        make_result(),
        audit_id="audit-one",
    )

    saved = append_integrity_audit_record(record, destination)
    records = read_integrity_audit_log(saved)

    assert saved == destination
    assert len(records) == 1
    assert records[0].audit_id == "audit-one"


def test_append_preserves_order(tmp_path):
    destination = tmp_path / "audit.jsonl"

    first = create_integrity_audit_record(
        make_result(),
        audit_id="audit-one",
    )
    second = create_integrity_audit_record(
        make_result(accepted=False),
        audit_id="audit-two",
    )

    append_integrity_audit_record(first, destination)
    append_integrity_audit_record(second, destination)

    records = read_integrity_audit_log(destination)

    assert [record.audit_id for record in records] == [
        "audit-one",
        "audit-two",
    ]


def test_append_rejects_existing_log_without_final_newline(tmp_path):
    destination = tmp_path / "audit.jsonl"
    destination.write_text('{"existing": true}', encoding="utf-8")
    record = create_integrity_audit_record(make_result())

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditError):
        append_integrity_audit_record(record, destination)

    assert destination.read_text(encoding="utf-8") == '{"existing": true}'


def test_append_rejects_wrong_record_type(tmp_path):
    with pytest.raises(ArchiveBatchMetricsIntegrityAuditError):
        append_integrity_audit_record(object(), tmp_path / "audit.jsonl")


def test_read_rejects_malformed_json_line(tmp_path):
    destination = tmp_path / "audit.jsonl"
    destination.write_text("{invalid}\n", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditError):
        read_integrity_audit_log(destination)


def test_read_rejects_missing_record_fields(tmp_path):
    destination = tmp_path / "audit.jsonl"
    destination.write_text('{"audit_id": "partial"}\n', encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditError):
        read_integrity_audit_log(destination)


def test_read_skips_blank_lines(tmp_path):
    destination = tmp_path / "audit.jsonl"
    record = create_integrity_audit_record(
        make_result(),
        audit_id="audit-one",
    )
    destination.write_text(
        "\n"
        + json.dumps(record.to_dict())
        + "\n\n",
        encoding="utf-8",
    )

    records = read_integrity_audit_log(destination)

    assert len(records) == 1
    assert records[0].audit_id == "audit-one"


def test_failed_replace_preserves_existing_log(tmp_path, monkeypatch):
    destination = tmp_path / "audit.jsonl"
    destination.write_text('{"existing": true}\n', encoding="utf-8")
    original = destination.read_bytes()

    def fail_replace(source, target):
        raise OSError("simulated replacement failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit.os.replace",
        fail_replace,
    )

    record = create_integrity_audit_record(make_result())

    with pytest.raises(ArchiveBatchMetricsIntegrityAuditError):
        append_integrity_audit_record(record, destination)

    assert destination.read_bytes() == original
