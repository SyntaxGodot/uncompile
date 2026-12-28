"""Tests for archive metrics integrity policy reports."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_manifest import (
    ArchiveBatchMetricsManifest,
)
from uncompile.extraction.archive_batch_metrics_integrity_policy import (
    ArchiveBatchMetricsIntegrityPolicy,
    IntegrityPolicyEvaluation,
    IntegrityPolicyViolation,
    evaluate_integrity_manifest_policy,
)
from uncompile.extraction.archive_batch_metrics_integrity_policy_report import (
    ArchiveBatchMetricsIntegrityPolicyReportError,
    render_policy_report_json,
    render_policy_report_markdown,
    save_policy_report,
    write_policy_report_json,
    write_policy_report_markdown,
)


def make_manifest(
    *,
    schema_version=1,
    manifest_version=1,
    size_bytes=128,
    sha256="a" * 64,
):
    return ArchiveBatchMetricsManifest(
        manifest_version=manifest_version,
        schema_version=schema_version,
        file_name="metrics.json",
        size_bytes=size_bytes,
        sha256=sha256,
    )


def test_render_accepted_policy_json():
    evaluation = evaluate_integrity_manifest_policy(make_manifest())

    payload = json.loads(render_policy_report_json(evaluation))

    assert payload == {"accepted": True, "violations": []}


def test_render_rejected_policy_json():
    evaluation = evaluate_integrity_manifest_policy(
        make_manifest(schema_version=99)
    )

    payload = json.loads(render_policy_report_json(evaluation))

    assert payload["accepted"] is False
    assert payload["violations"][0]["code"] == (
        "unsupported_schema_version"
    )


def test_json_render_is_deterministic():
    evaluation = evaluate_integrity_manifest_policy(
        make_manifest(schema_version=99)
    )

    assert render_policy_report_json(evaluation) == (
        render_policy_report_json(evaluation)
    )


@pytest.mark.parametrize("indent", [-1, 1.5, True])
def test_json_rejects_invalid_indent(indent):
    evaluation = evaluate_integrity_manifest_policy(make_manifest())

    with pytest.raises(ValueError):
        render_policy_report_json(evaluation, indent=indent)


def test_json_rejects_wrong_input_type():
    with pytest.raises(ArchiveBatchMetricsIntegrityPolicyReportError):
        render_policy_report_json(object())


def test_render_accepted_markdown():
    evaluation = evaluate_integrity_manifest_policy(make_manifest())

    report = render_policy_report_markdown(evaluation)

    assert "# Archive Metrics Integrity Policy Report" in report
    assert "**Status:** ACCEPTED" in report
    assert "No policy violations were detected." in report


def test_render_rejected_markdown_includes_violation_details():
    evaluation = evaluate_integrity_manifest_policy(
        make_manifest(schema_version=99)
    )

    report = render_policy_report_markdown(evaluation)

    assert "**Status:** REJECTED" in report
    assert "unsupported_schema_version" in report
    assert "not accepted" in report


def test_render_markdown_rejects_wrong_input_type():
    with pytest.raises(ArchiveBatchMetricsIntegrityPolicyReportError):
        render_policy_report_markdown(object())


def test_save_policy_report_creates_parent_directories(tmp_path):
    destination = tmp_path / "nested" / "policy.md"

    saved = save_policy_report("report\n", destination)

    assert saved == destination
    assert destination.read_text(encoding="utf-8") == "report\n"


def test_write_json_report(tmp_path):
    evaluation = evaluate_integrity_manifest_policy(make_manifest())
    destination = tmp_path / "policy.json"

    saved = write_policy_report_json(evaluation, destination)

    assert saved == destination
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["accepted"] is True


def test_write_markdown_report(tmp_path):
    evaluation = evaluate_integrity_manifest_policy(
        make_manifest(schema_version=99)
    )
    destination = tmp_path / "policy.md"

    saved = write_policy_report_markdown(evaluation, destination)

    assert saved == destination
    report = destination.read_text(encoding="utf-8")
    assert "**Status:** REJECTED" in report


def test_failed_save_preserves_existing_destination(tmp_path):
    destination = tmp_path / "policy.md"
    destination.write_text("original\n", encoding="utf-8")

    temporary = destination.with_name(destination.name + ".tmp")
    temporary.mkdir()

    with pytest.raises(ArchiveBatchMetricsIntegrityPolicyReportError):
        save_policy_report("replacement\n", destination)

    assert destination.read_text(encoding="utf-8") == "original\n"
    assert temporary.is_dir()


def test_evaluation_with_multiple_violations_renders_all_codes():
    evaluation = IntegrityPolicyEvaluation(
        accepted=False,
        violations=(
            IntegrityPolicyViolation("first", "First violation."),
            IntegrityPolicyViolation("second", "Second violation."),
        ),
    )

    report = render_policy_report_markdown(evaluation)

    assert "**Violations:** 2" in report
    assert "**first**" in report
    assert "**second**" in report
