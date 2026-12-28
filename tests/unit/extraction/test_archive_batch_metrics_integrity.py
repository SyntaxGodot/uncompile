"""Tests for archive batch metrics integrity operations."""

from __future__ import annotations

import pytest

from uncompile.extraction.archive_batch_metrics import (
    ArchiveBatchMetricsCollector,
)
from uncompile.extraction.archive_batch_metrics_integrity import (
    ArchiveBatchMetricsIntegrityError,
    load_verified_metrics_snapshot,
    save_metrics_snapshot_with_integrity,
    verify_metrics_snapshot_integrity,
)


def make_snapshot():
    collector = ArchiveBatchMetricsCollector()
    return collector.snapshot()


def test_save_snapshot_creates_snapshot_and_manifest(tmp_path):
    snapshot_path = tmp_path / "metrics.json"

    result = save_metrics_snapshot_with_integrity(
        make_snapshot(),
        snapshot_path,
    )

    assert snapshot_path.is_file()
    assert result.manifest_path.is_file()
    assert result.manifest.file_name == snapshot_path.name
    assert result.manifest.sha256


def test_save_snapshot_supports_custom_manifest_path(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    manifest_path = tmp_path / "integrity" / "metrics-manifest.json"

    result = save_metrics_snapshot_with_integrity(
        make_snapshot(),
        snapshot_path,
        manifest_path,
    )

    assert result.manifest_path == manifest_path
    assert manifest_path.is_file()


def test_save_snapshot_result_serializes_paths(tmp_path):
    result = save_metrics_snapshot_with_integrity(
        make_snapshot(),
        tmp_path / "metrics.json",
    )

    payload = result.to_dict()

    assert payload["snapshot_path"] == str(result.snapshot_path)
    assert payload["manifest_path"] == str(result.manifest_path)
    assert payload["manifest"]["sha256"] == result.manifest.sha256


def test_verify_accepts_unchanged_snapshot(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    save_metrics_snapshot_with_integrity(make_snapshot(), snapshot_path)

    result = verify_metrics_snapshot_integrity(snapshot_path)

    assert result.valid
    assert result.actual_sha256 == result.expected_sha256
    assert result.reason is None


def test_verify_detects_tampered_snapshot(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    save_metrics_snapshot_with_integrity(make_snapshot(), snapshot_path)

    snapshot_path.write_text('{"tampered":true}\n', encoding="utf-8")

    result = verify_metrics_snapshot_integrity(snapshot_path)

    assert not result.valid
    assert result.reason is not None
    assert result.actual_sha256 != result.expected_sha256


def test_verify_rejects_missing_manifest(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    snapshot_path.write_text("{}", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityError):
        verify_metrics_snapshot_integrity(snapshot_path)


def test_verify_rejects_missing_snapshot(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    save_metrics_snapshot_with_integrity(make_snapshot(), snapshot_path)
    snapshot_path.unlink()

    with pytest.raises(ArchiveBatchMetricsIntegrityError):
        verify_metrics_snapshot_integrity(snapshot_path)


def test_verify_rejects_malformed_manifest(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    snapshot_path.write_text("{}", encoding="utf-8")

    manifest_path = tmp_path / "metrics.json.manifest.json"
    manifest_path.write_text("{invalid", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityError):
        verify_metrics_snapshot_integrity(snapshot_path, manifest_path)


def test_load_verified_snapshot_round_trip(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    original = make_snapshot()

    save_metrics_snapshot_with_integrity(original, snapshot_path)
    loaded = load_verified_metrics_snapshot(snapshot_path)

    assert loaded.total == original.total
    assert loaded.succeeded == original.succeeded
    assert loaded.failed == original.failed


def test_load_verified_snapshot_rejects_tampering(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    save_metrics_snapshot_with_integrity(make_snapshot(), snapshot_path)

    snapshot_path.write_text('{"schema_version":1}\n', encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsIntegrityError):
        load_verified_metrics_snapshot(snapshot_path)


def test_verification_result_serializes_failure(tmp_path):
    snapshot_path = tmp_path / "metrics.json"
    save_metrics_snapshot_with_integrity(make_snapshot(), snapshot_path)
    snapshot_path.write_text("changed", encoding="utf-8")

    result = verify_metrics_snapshot_integrity(snapshot_path)
    payload = result.to_dict()

    assert payload["valid"] is False
    assert payload["reason"]
