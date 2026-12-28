"""Tests for archive batch metrics manifest CLI helpers."""

from __future__ import annotations

import json

import pytest

from uncompile.extraction.archive_batch_metrics_manifest_cli import (
    ArchiveBatchMetricsManifestCLIError,
    create_and_save_metrics_manifest,
    load_metrics_manifest,
    run_metrics_manifest_create,
    run_metrics_manifest_verify,
    verify_metrics_manifest_file,
)


@pytest.fixture
def snapshot_file(tmp_path):
    path = tmp_path / "metrics.json"
    path.write_text(
        '{"schema_version":1,"total":0,"succeeded":0,'
        '"failed":0,"archives":[]}\n',
        encoding="utf-8",
    )
    return path


def test_create_and_save_manifest(snapshot_file, tmp_path):
    destination = tmp_path / "manifest.json"

    manifest = create_and_save_metrics_manifest(
        snapshot_file,
        destination,
    )

    assert destination.is_file()
    assert manifest.file_name == snapshot_file.name
    assert json.loads(destination.read_text(encoding="utf-8"))[
        "sha256"
    ] == manifest.sha256


def test_load_manifest(snapshot_file, tmp_path):
    manifest_path = tmp_path / "manifest.json"
    create_and_save_metrics_manifest(snapshot_file, manifest_path)

    manifest = load_metrics_manifest(manifest_path)

    assert manifest.file_name == snapshot_file.name


def test_load_rejects_missing_manifest(tmp_path):
    with pytest.raises(ArchiveBatchMetricsManifestCLIError):
        load_metrics_manifest(tmp_path / "missing.json")


def test_load_rejects_malformed_json(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text("{broken", encoding="utf-8")

    with pytest.raises(ArchiveBatchMetricsManifestCLIError):
        load_metrics_manifest(path)


def test_load_rejects_invalid_manifest_structure(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text(
        json.dumps({"manifest_version": 1}),
        encoding="utf-8",
    )

    with pytest.raises(ArchiveBatchMetricsManifestCLIError):
        load_metrics_manifest(path)


def test_verify_accepts_unchanged_snapshot(snapshot_file, tmp_path):
    manifest_path = tmp_path / "manifest.json"
    create_and_save_metrics_manifest(snapshot_file, manifest_path)

    assert verify_metrics_manifest_file(
        snapshot_file,
        manifest_path,
    )


def test_verify_detects_tampered_snapshot(snapshot_file, tmp_path):
    manifest_path = tmp_path / "manifest.json"
    create_and_save_metrics_manifest(snapshot_file, manifest_path)

    snapshot_file.write_text(
        '{"schema_version":1,"total":1,"archives":[]}\n',
        encoding="utf-8",
    )

    assert not verify_metrics_manifest_file(
        snapshot_file,
        manifest_path,
    )


def test_verify_detects_renamed_snapshot(snapshot_file, tmp_path):
    manifest_path = tmp_path / "manifest.json"
    create_and_save_metrics_manifest(snapshot_file, manifest_path)

    renamed = tmp_path / "renamed.json"
    renamed.write_bytes(snapshot_file.read_bytes())

    assert not verify_metrics_manifest_file(
        renamed,
        manifest_path,
    )


def test_verify_rejects_missing_snapshot(snapshot_file, tmp_path):
    manifest_path = tmp_path / "manifest.json"
    create_and_save_metrics_manifest(snapshot_file, manifest_path)

    with pytest.raises(ArchiveBatchMetricsManifestCLIError):
        verify_metrics_manifest_file(
            tmp_path / "missing.json",
            manifest_path,
        )


def test_create_command_returns_zero_on_success(
    snapshot_file,
    tmp_path,
    capsys,
):
    manifest_path = tmp_path / "manifest.json"

    result = run_metrics_manifest_create(
        snapshot_file,
        manifest_path,
    )

    assert result == 0
    assert manifest_path.is_file()
    assert "Manifest written:" in capsys.readouterr().out


def test_create_command_returns_one_on_failure(tmp_path, capsys):
    result = run_metrics_manifest_create(
        tmp_path / "missing.json",
        tmp_path / "manifest.json",
    )

    assert result == 1
    assert "Error:" in capsys.readouterr().out


def test_verify_command_returns_zero_on_success(
    snapshot_file,
    tmp_path,
    capsys,
):
    manifest_path = tmp_path / "manifest.json"
    create_and_save_metrics_manifest(snapshot_file, manifest_path)

    result = run_metrics_manifest_verify(
        snapshot_file,
        manifest_path,
    )

    assert result == 0
    assert "verification successful" in capsys.readouterr().out.lower()


def test_verify_command_returns_one_for_tampering(
    snapshot_file,
    tmp_path,
    capsys,
):
    manifest_path = tmp_path / "manifest.json"
    create_and_save_metrics_manifest(snapshot_file, manifest_path)
    snapshot_file.write_text("tampered", encoding="utf-8")

    result = run_metrics_manifest_verify(
        snapshot_file,
        manifest_path,
    )

    assert result == 1
    assert "verification failed" in capsys.readouterr().out.lower()


def test_verify_command_returns_one_for_invalid_manifest(
    snapshot_file,
    tmp_path,
    capsys,
):
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text("{}", encoding="utf-8")

    result = run_metrics_manifest_verify(
        snapshot_file,
        manifest_path,
    )

    assert result == 1
    assert "Error:" in capsys.readouterr().out
