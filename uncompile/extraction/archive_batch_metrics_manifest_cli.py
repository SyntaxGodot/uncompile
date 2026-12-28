"""CLI helpers for archive batch metrics integrity manifests."""

from __future__ import annotations

import json
from pathlib import Path

from uncompile.extraction.archive_batch_metrics_manifest import (
    ArchiveBatchMetricsManifest,
    ArchiveBatchMetricsManifestError,
    create_archive_batch_metrics_manifest,
    manifest_from_dict,
    save_archive_batch_metrics_manifest,
    verify_archive_batch_metrics_manifest,
)


class ArchiveBatchMetricsManifestCLIError(Exception):
    """Raised when a metrics manifest CLI operation fails."""


def create_and_save_metrics_manifest(
    snapshot_path: str | Path,
    manifest_path: str | Path,
) -> ArchiveBatchMetricsManifest:
    """Create a manifest and persist it to disk."""
    try:
        manifest = create_archive_batch_metrics_manifest(snapshot_path)
        save_archive_batch_metrics_manifest(manifest, manifest_path)
        return manifest
    except ArchiveBatchMetricsManifestError as exc:
        raise ArchiveBatchMetricsManifestCLIError(str(exc)) from exc


def load_metrics_manifest(
    manifest_path: str | Path,
) -> ArchiveBatchMetricsManifest:
    """Load and validate a persisted manifest."""
    path = Path(manifest_path)

    try:
        with path.open("r", encoding="utf-8") as stream:
            payload = json.load(stream)
    except OSError as exc:
        raise ArchiveBatchMetricsManifestCLIError(
            f"Could not read manifest {path}: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ArchiveBatchMetricsManifestCLIError(
            f"Invalid manifest JSON: {exc}"
        ) from exc

    try:
        return manifest_from_dict(payload)
    except ArchiveBatchMetricsManifestError as exc:
        raise ArchiveBatchMetricsManifestCLIError(
            f"Invalid manifest: {exc}"
        ) from exc


def verify_metrics_manifest_file(
    snapshot_path: str | Path,
    manifest_path: str | Path,
) -> bool:
    """Verify a snapshot against a persisted manifest."""
    manifest = load_metrics_manifest(manifest_path)

    try:
        return verify_archive_batch_metrics_manifest(
            snapshot_path,
            manifest,
        )
    except ArchiveBatchMetricsManifestError as exc:
        raise ArchiveBatchMetricsManifestCLIError(
            f"Manifest verification failed: {exc}"
        ) from exc


def run_metrics_manifest_create(
    snapshot_path: str | Path,
    manifest_path: str | Path,
) -> int:
    """Create a manifest and return a process-style exit code."""
    try:
        manifest = create_and_save_metrics_manifest(
            snapshot_path,
            manifest_path,
        )
    except ArchiveBatchMetricsManifestCLIError as exc:
        print(f"Error: {exc}")
        return 1

    print(
        f"Manifest written: {manifest.file_name} "
        f"({manifest.size_bytes} bytes, SHA-256 {manifest.sha256})"
    )
    return 0


def run_metrics_manifest_verify(
    snapshot_path: str | Path,
    manifest_path: str | Path,
) -> int:
    """Verify a manifest and return a process-style exit code."""
    try:
        valid = verify_metrics_manifest_file(
            snapshot_path,
            manifest_path,
        )
    except ArchiveBatchMetricsManifestCLIError as exc:
        print(f"Error: {exc}")
        return 1

    if not valid:
        print("Manifest verification failed: snapshot does not match")
        return 1

    print("Manifest verification successful")
    return 0
