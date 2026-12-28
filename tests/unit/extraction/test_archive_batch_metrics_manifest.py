"""Tests for archive batch metrics integrity manifests."""

from __future__ import annotations

import hashlib
import json

import pytest

from uncompile.extraction.archive_batch_metrics_manifest import (
    CURRENT_SCHEMA_VERSION,
    MANIFEST_FORMAT_VERSION,
    ArchiveBatchMetricsManifest,
    ArchiveBatchMetricsManifestError,
    create_archive_batch_metrics_manifest,
    manifest_from_dict,
    manifest_from_json,
    save_archive_batch_metrics_manifest,
    verify_archive_batch_metrics_manifest,
)


@pytest.fixture
def snapshot_file(tmp_path):
    path = tmp_path / "metrics.json"
    path.write_bytes(b'{"archives":[],"total":0}\n')
    return path


def test_manifest_contains_correct_file_metadata(snapshot_file):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)

    assert manifest.manifest_version == MANIFEST_FORMAT_VERSION
    assert manifest.schema_version == CURRENT_SCHEMA_VERSION
    assert manifest.file_name == "metrics.json"
    assert manifest.size_bytes == snapshot_file.stat().st_size
    assert manifest.sha256 == hashlib.sha256(
        snapshot_file.read_bytes()
    ).hexdigest()


def test_manifest_hash_is_deterministic(snapshot_file):
    first = create_archive_batch_metrics_manifest(snapshot_file)
    second = create_archive_batch_metrics_manifest(snapshot_file)

    assert first == second
    assert first.to_json() == second.to_json()


def test_manifest_supports_small_hash_chunks(snapshot_file):
    manifest = create_archive_batch_metrics_manifest(
        snapshot_file,
        chunk_size=3,
    )

    assert manifest.sha256 == hashlib.sha256(
        snapshot_file.read_bytes()
    ).hexdigest()


@pytest.mark.parametrize("chunk_size", [0, -1, True, 1.5, "4"])
def test_rejects_invalid_chunk_sizes(snapshot_file, chunk_size):
    with pytest.raises(ArchiveBatchMetricsManifestError):
        create_archive_batch_metrics_manifest(
            snapshot_file,
            chunk_size=chunk_size,
        )


def test_rejects_missing_snapshot_file(tmp_path):
    with pytest.raises(ArchiveBatchMetricsManifestError):
        create_archive_batch_metrics_manifest(
            tmp_path / "missing.json"
        )


def test_rejects_invalid_schema_version(snapshot_file):
    for version in (0, -1, True, 1.5, "1"):
        with pytest.raises(ArchiveBatchMetricsManifestError):
            create_archive_batch_metrics_manifest(
                snapshot_file,
                schema_version=version,
            )


def test_verifies_unchanged_snapshot(snapshot_file):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)

    assert verify_archive_batch_metrics_manifest(
        snapshot_file,
        manifest,
    )


def test_detects_modified_snapshot(snapshot_file):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)
    snapshot_file.write_bytes(b'{"archives":[1],"total":1}\n')

    assert not verify_archive_batch_metrics_manifest(
        snapshot_file,
        manifest,
    )


def test_detects_file_name_mismatch(snapshot_file, tmp_path):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)
    renamed = tmp_path / "renamed.json"
    renamed.write_bytes(snapshot_file.read_bytes())

    assert not verify_archive_batch_metrics_manifest(renamed, manifest)


def test_verification_rejects_invalid_chunk_size(snapshot_file):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)

    with pytest.raises(ArchiveBatchMetricsManifestError):
        verify_archive_batch_metrics_manifest(
            snapshot_file,
            manifest,
            chunk_size=0,
        )


def test_manifest_round_trip_through_dict(snapshot_file):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)

    restored = manifest_from_dict(manifest.to_dict())

    assert restored == manifest


def test_manifest_round_trip_through_json(snapshot_file):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)

    restored = manifest_from_json(manifest.to_json())

    assert restored == manifest


def test_rejects_invalid_json():
    with pytest.raises(ArchiveBatchMetricsManifestError):
        manifest_from_json("{invalid")


@pytest.mark.parametrize(
    "payload",
    [None, [], "text", 42],
)
def test_rejects_non_object_manifest(payload):
    with pytest.raises(ArchiveBatchMetricsManifestError):
        manifest_from_dict(payload)


def test_rejects_missing_manifest_field(snapshot_file):
    payload = create_archive_batch_metrics_manifest(
        snapshot_file
    ).to_dict()
    del payload["sha256"]

    with pytest.raises(ArchiveBatchMetricsManifestError):
        manifest_from_dict(payload)


def test_rejects_extra_manifest_field(snapshot_file):
    payload = create_archive_batch_metrics_manifest(
        snapshot_file
    ).to_dict()
    payload["extra"] = "unexpected"

    with pytest.raises(ArchiveBatchMetricsManifestError):
        manifest_from_dict(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("manifest_version", 99),
        ("schema_version", 0),
        ("size_bytes", -1),
        ("sha256", "not-a-digest"),
        ("file_name", "../metrics.json"),
    ],
)
def test_rejects_invalid_manifest_fields(
    snapshot_file,
    field,
    value,
):
    payload = create_archive_batch_metrics_manifest(
        snapshot_file
    ).to_dict()
    payload[field] = value

    with pytest.raises(ArchiveBatchMetricsManifestError):
        manifest_from_dict(payload)


def test_rejects_boolean_integer_fields(snapshot_file):
    payload = create_archive_batch_metrics_manifest(
        snapshot_file
    ).to_dict()
    payload["size_bytes"] = True

    with pytest.raises(ArchiveBatchMetricsManifestError):
        manifest_from_dict(payload)


def test_saves_manifest_atomically(snapshot_file, tmp_path):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)
    destination = tmp_path / "reports" / "metrics.manifest.json"

    result = save_archive_batch_metrics_manifest(
        manifest,
        destination,
    )

    assert result == destination
    assert destination.is_file()
    assert manifest_from_json(
        destination.read_text(encoding="utf-8")
    ) == manifest
    assert not destination.with_name(
        destination.name + ".tmp"
    ).exists()


def test_save_replaces_existing_manifest(snapshot_file, tmp_path):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)
    destination = tmp_path / "manifest.json"
    destination.write_text("old content", encoding="utf-8")

    save_archive_batch_metrics_manifest(manifest, destination)

    assert manifest_from_json(
        destination.read_text(encoding="utf-8")
    ) == manifest


def test_save_failure_preserves_existing_destination(
    snapshot_file,
    tmp_path,
):
    manifest = create_archive_batch_metrics_manifest(snapshot_file)
    destination = tmp_path / "manifest.json"
    destination.write_text("preserve this", encoding="utf-8")

    # Use a directory as the temporary-file path to force replacement failure.
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.mkdir()

    with pytest.raises(ArchiveBatchMetricsManifestError):
        save_archive_batch_metrics_manifest(manifest, destination)

    assert destination.read_text(encoding="utf-8") == "preserve this"
    assert temporary.is_dir()
