"""Tests for archive batch metrics integrity enforcement."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementError,
    enforce_metrics_snapshot_integrity,
)
from uncompile.extraction.archive_batch_metrics_manifest import (
    create_archive_batch_metrics_manifest,
    save_archive_batch_metrics_manifest,
)
from uncompile.extraction.archive_batch_metrics_integrity_policy import (
    ArchiveBatchMetricsIntegrityPolicy,
)


def create_artifacts(tmp_path):
    snapshot = tmp_path / "metrics.json"
    snapshot.write_text('{"schema_version": 1, "archives": []}', encoding="utf-8")

    manifest = create_archive_batch_metrics_manifest(
        snapshot,
        schema_version=1,
    )
    manifest_path = tmp_path / "metrics.manifest.json"
    save_archive_batch_metrics_manifest(manifest, manifest_path)

    return snapshot, manifest_path


def test_accepts_valid_snapshot_and_manifest(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)

    result = enforce_metrics_snapshot_integrity(snapshot, manifest)

    assert result.accepted is True
    assert result.policy.accepted is True
    assert result.cryptographic_valid is True
    assert result.reason is None
    assert result.expected_sha256 == result.actual_sha256


def test_rejects_tampered_snapshot(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    snapshot.write_text('{"schema_version": 1, "archives": [1]}', encoding="utf-8")

    result = enforce_metrics_snapshot_integrity(snapshot, manifest)

    assert result.accepted is False
    assert result.cryptographic_valid is False
    assert result.reason is not None


def test_rejects_manifest_violating_policy(tmp_path):
    snapshot, manifest_path = create_artifacts(tmp_path)

    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload["schema_version"] = 999
    manifest_path.write_text(json.dumps(payload), encoding="utf-8")

    result = enforce_metrics_snapshot_integrity(snapshot, manifest_path)

    assert result.accepted is False
    assert result.policy.accepted is False
    assert result.cryptographic_valid is True
    assert "policy" in result.reason.lower()


def test_rejects_snapshot_exceeding_policy_size_limit(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    policy = ArchiveBatchMetricsIntegrityPolicy(max_file_size_bytes=1)

    result = enforce_metrics_snapshot_integrity(
        snapshot,
        manifest,
        policy=policy,
    )

    assert result.accepted is False
    assert result.policy.accepted is False
    assert result.cryptographic_valid is True


def test_missing_manifest_raises_enforcement_error(tmp_path):
    snapshot = tmp_path / "metrics.json"
    snapshot.write_text("{}", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementError):
        enforce_metrics_snapshot_integrity(snapshot)


def test_malformed_manifest_raises_enforcement_error(tmp_path):
    snapshot = tmp_path / "metrics.json"
    snapshot.write_text("{}", encoding="utf-8")
    manifest = tmp_path / "metrics.manifest.json"
    manifest.write_text("{invalid", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementError):
        enforce_metrics_snapshot_integrity(snapshot, manifest)


def test_missing_snapshot_raises_enforcement_error(tmp_path):
    snapshot = tmp_path / "missing.json"
    manifest = tmp_path / "metrics.manifest.json"
    manifest.write_text("{}", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityEnforcementError):
        enforce_metrics_snapshot_integrity(snapshot, manifest)


def test_result_serializes_to_dictionary(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)

    result = enforce_metrics_snapshot_integrity(snapshot, manifest)
    payload = result.to_dict()

    assert payload["accepted"] is True
    assert payload["cryptographic_valid"] is True
    assert payload["snapshot_path"] == str(snapshot)
    assert payload["manifest_path"] == str(manifest)
    assert isinstance(payload["policy"], dict)


def test_default_manifest_path_is_used(tmp_path):
    snapshot, manifest = create_artifacts(tmp_path)
    default_manifest = snapshot.with_suffix(
        snapshot.suffix + ".manifest.json"
    )
    manifest.replace(default_manifest)

    result = enforce_metrics_snapshot_integrity(snapshot)

    assert result.accepted is True
    assert result.manifest_path == default_manifest
