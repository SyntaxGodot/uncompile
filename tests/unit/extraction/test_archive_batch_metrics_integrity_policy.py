"""Tests for archive batch metrics integrity policies."""

from __future__ import annotations

import pytest

from uncompile.extraction.archive_batch_metrics_manifest import (
    ArchiveBatchMetricsManifest,
)
from uncompile.extraction.archive_batch_metrics_integrity_policy import (
    ArchiveBatchMetricsIntegrityPolicy,
    ArchiveBatchMetricsIntegrityPolicyError,
    evaluate_integrity_manifest_policy,
)


def make_manifest(
    *,
    manifest_version=1,
    schema_version=1,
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


def test_default_policy_accepts_current_versions():
    policy = ArchiveBatchMetricsIntegrityPolicy()

    result = evaluate_integrity_manifest_policy(
        make_manifest(),
        policy,
    )

    assert result.accepted
    assert result.violations == ()


def test_policy_round_trip():
    policy = ArchiveBatchMetricsIntegrityPolicy(
        accepted_schema_versions=frozenset({1, 2}),
        accepted_manifest_versions=frozenset({1, 2}),
        max_snapshot_size_bytes=4096,
        accepted_hash_algorithms=frozenset({"sha256", "sha512"}),
        require_non_empty_digest=False,
    )

    restored = ArchiveBatchMetricsIntegrityPolicy.from_dict(
        policy.to_dict()
    )

    assert restored == policy


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"accepted_schema_versions": []},
        {"accepted_manifest_versions": []},
        {"accepted_schema_versions": [0]},
        {"accepted_manifest_versions": [-1]},
        {"max_snapshot_size_bytes": -1},
        {"accepted_hash_algorithms": []},
        {"accepted_hash_algorithms": ["not-a-real-hash"]},
    ],
)
def test_invalid_policy_configuration_is_rejected(payload):
    with pytest.raises(ArchiveBatchMetricsIntegrityPolicyError):
        ArchiveBatchMetricsIntegrityPolicy.from_dict(payload)


def test_non_mapping_configuration_is_rejected():
    with pytest.raises(ArchiveBatchMetricsIntegrityPolicyError):
        ArchiveBatchMetricsIntegrityPolicy.from_dict([])


def test_rejects_unsupported_schema_version():
    result = evaluate_integrity_manifest_policy(
        make_manifest(schema_version=99)
    )

    assert not result.accepted
    assert "unsupported_schema_version" in {
        item.code for item in result.violations
    }


def test_rejects_unsupported_manifest_version():
    result = evaluate_integrity_manifest_policy(
        make_manifest(manifest_version=99)
    )

    assert not result.accepted
    assert "unsupported_manifest_version" in {
        item.code for item in result.violations
    }


def test_rejects_snapshot_over_size_limit():
    policy = ArchiveBatchMetricsIntegrityPolicy(
        max_snapshot_size_bytes=100
    )

    result = evaluate_integrity_manifest_policy(
        make_manifest(size_bytes=101),
        policy,
    )

    assert not result.accepted
    assert "snapshot_too_large" in {
        item.code for item in result.violations
    }


def test_accepts_snapshot_at_exact_size_limit():
    policy = ArchiveBatchMetricsIntegrityPolicy(
        max_snapshot_size_bytes=128
    )

    result = evaluate_integrity_manifest_policy(
        make_manifest(size_bytes=128),
        policy,
    )

    assert result.accepted


def test_rejects_empty_digest_when_required():
    policy = ArchiveBatchMetricsIntegrityPolicy(
        require_non_empty_digest=True
    )

    result = evaluate_integrity_manifest_policy(
        make_manifest(sha256=""),
        policy,
    )

    assert not result.accepted
    assert "empty_digest" in {
        item.code for item in result.violations
    }


def test_accepts_empty_digest_when_not_required():
    policy = ArchiveBatchMetricsIntegrityPolicy(
        require_non_empty_digest=False
    )

    result = evaluate_integrity_manifest_policy(
        make_manifest(sha256=""),
        policy,
    )

    assert result.accepted


def test_rejects_digest_with_wrong_length():
    result = evaluate_integrity_manifest_policy(
        make_manifest(sha256="abc")
    )

    assert not result.accepted
    assert "invalid_digest_length" in {
        item.code for item in result.violations
    }


def test_rejects_non_hexadecimal_digest():
    result = evaluate_integrity_manifest_policy(
        make_manifest(sha256="g" * 64)
    )

    assert not result.accepted
    assert "invalid_digest_encoding" in {
        item.code for item in result.violations
    }


def test_reports_multiple_violations():
    result = evaluate_integrity_manifest_policy(
        make_manifest(
            manifest_version=99,
            schema_version=99,
            size_bytes=1000,
            sha256="invalid",
        ),
        ArchiveBatchMetricsIntegrityPolicy(
            max_snapshot_size_bytes=100
        ),
    )

    codes = {item.code for item in result.violations}

    assert not result.accepted
    assert {
        "unsupported_schema_version",
        "unsupported_manifest_version",
        "snapshot_too_large",
        "invalid_digest_length",
    }.issubset(codes)


def test_evaluation_serializes_violations():
    result = evaluate_integrity_manifest_policy(
        make_manifest(schema_version=99)
    )

    payload = result.to_dict()

    assert payload["accepted"] is False
    assert payload["violations"][0]["code"] == (
        "unsupported_schema_version"
    )
