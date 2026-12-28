"""Tests for archive metrics integrity enforcement reports."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementResult,
)
from uncompile.extraction.archive_batch_metrics_integrity_policy import (
    IntegrityPolicyEvaluation,
    IntegrityPolicyViolation,
)
from uncompile.extraction.archive_batch_metrics_integrity_enforcement_report import (
    ArchiveBatchMetricsIntegrityEnforcementReportError,
    render_enforcement_report_json,
    render_enforcement_report_markdown,
    save_enforcement_report,
    write_enforcement_report_json,
    write_enforcement_report_markdown,
)


def make_result(*, accepted=True, cryptographic_valid=True):
    violations = (
        ()
        if accepted
        else (
            IntegrityPolicyViolation(
                "unsupported_schema_version",
                "The manifest schema version is unsupported.",
            ),
        )
    )
    policy = IntegrityPolicyEvaluation(
        accepted=accepted,
        violations=violations,
    )
    return ArchiveBatchMetricsIntegrityEnforcementResult(
        accepted=accepted,
        policy=policy,
        cryptographic_valid=cryptographic_valid,
        snapshot_path=__import__("pathlib").Path("metrics.json"),
        manifest_path=__import__("pathlib").Path("metrics.manifest.json"),
        expected_sha256="a" * 64,
        actual_sha256="a" * 64 if cryptographic_valid else "b" * 64,
        reason=None if accepted else "Integrity enforcement rejected the snapshot.",
    )


def test_render_accepted_json():
    report = render_enforcement_report_json(make_result())
    payload = json.loads(report)

    assert payload["accepted"] is True
    assert payload["cryptographic_valid"] is True
    assert payload["policy"]["accepted"] is True


def test_render_rejected_json():
    report = render_enforcement_report_json(
        make_result(accepted=False, cryptographic_valid=True)
    )
    payload = json.loads(report)

    assert payload["accepted"] is False
    assert payload["policy"]["accepted"] is False
    assert payload["cryptographic_valid"] is True


def test_json_is_deterministic():
    result = make_result(accepted=False)

    assert render_enforcement_report_json(result) == (
        render_enforcement_report_json(result)
    )


@pytest.mark.parametrize("indent", [-1, 1.5, True])
def test_json_rejects_invalid_indent(indent):
    with pytest.raises(ValueError):
        render_enforcement_report_json(make_result(), indent=indent)


def test_json_rejects_invalid_result():
    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementReportError):
        render_enforcement_report_json(object())


def test_render_accepted_markdown():
    report = render_enforcement_report_markdown(make_result())

    assert "**Overall status:** ACCEPTED" in report
    assert "- Policy evaluation: ACCEPTED" in report
    assert "- Cryptographic verification: VALID" in report
    assert "No policy violations were detected." in report


def test_render_rejected_markdown():
    report = render_enforcement_report_markdown(
        make_result(accepted=False, cryptographic_valid=False)
    )

    assert "**Overall status:** REJECTED" in report
    assert "- Cryptographic verification: INVALID" in report
    assert "unsupported_schema_version" in report
    assert "## Rejection reason" in report


def test_markdown_rejects_invalid_result():
    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementReportError):
        render_enforcement_report_markdown(object())


def test_save_report_creates_parent_directories(tmp_path):
    destination = tmp_path / "nested" / "report.md"

    saved = save_enforcement_report("report content\n", destination)

    assert saved == destination
    assert destination.read_text(encoding="utf-8") == "report content\n"


def test_save_report_rejects_non_string_content(tmp_path):
    with pytest.raises(TypeError):
        save_enforcement_report(object(), tmp_path / "report.md")


def test_write_json_report(tmp_path):
    destination = tmp_path / "report.json"

    saved = write_enforcement_report_json(make_result(), destination)

    assert saved == destination
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["accepted"] is True


def test_write_markdown_report(tmp_path):
    destination = tmp_path / "report.md"

    saved = write_enforcement_report_markdown(
        make_result(accepted=False),
        destination,
    )

    assert saved == destination
    assert "**Overall status:** REJECTED" in (
        destination.read_text(encoding="utf-8")
    )


def test_failed_atomic_save_preserves_existing_file(tmp_path, monkeypatch):
    destination = tmp_path / "report.md"
    destination.write_text("original\n", encoding="utf-8")

    def fail_replace(source, target):
        raise OSError("simulated replacement failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_enforcement_report.os.replace",
        fail_replace,
    )

    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementReportError):
        save_enforcement_report("replacement\n", destination)

    assert destination.read_text(encoding="utf-8") == "original\n"


def test_rejected_policy_and_valid_hash_remain_distinct():
    result = make_result(accepted=False, cryptographic_valid=True)
    payload = json.loads(render_enforcement_report_json(result))

    assert payload["accepted"] is False
    assert payload["policy"]["accepted"] is False
    assert payload["cryptographic_valid"] is True
