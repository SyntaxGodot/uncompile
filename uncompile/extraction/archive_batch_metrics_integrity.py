"""High-level integrity operations for archive batch metrics snapshots."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .archive_batch_metrics_manifest import (
    ArchiveBatchMetricsManifest,
    create_archive_batch_metrics_manifest,
    save_archive_batch_metrics_manifest,
    verify_archive_batch_metrics_manifest,
)
from .archive_batch_metrics_serialization import (
    snapshot_from_json,
    snapshot_to_json,
)


class ArchiveBatchMetricsIntegrityError(Exception):
    """Raised when metrics integrity operations cannot be completed."""


@dataclass(frozen=True)
class ArchiveBatchMetricsIntegrityResult:
    """Artifacts created when saving an integrity-protected snapshot."""

    snapshot_path: Path
    manifest_path: Path
    manifest: ArchiveBatchMetricsManifest

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshot_path": str(self.snapshot_path),
            "manifest_path": str(self.manifest_path),
            "manifest": {
                "manifest_version": self.manifest.manifest_version,
                "schema_version": self.manifest.schema_version,
                "file_name": self.manifest.file_name,
                "size_bytes": self.manifest.size_bytes,
                "sha256": self.manifest.sha256,
            },
        }


@dataclass(frozen=True)
class ArchiveBatchMetricsIntegrityVerification:
    """Result of verifying a snapshot against its manifest."""

    valid: bool
    snapshot_path: Path
    manifest_path: Path
    expected_sha256: str
    actual_sha256: str | None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "snapshot_path": str(self.snapshot_path),
            "manifest_path": str(self.manifest_path),
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "reason": self.reason,
        }


def save_metrics_snapshot_with_integrity(
    snapshot: Any,
    snapshot_path: str | Path,
    manifest_path: str | Path | None = None,
) -> ArchiveBatchMetricsIntegrityResult:
    """Serialize a snapshot and write a manifest for its exact bytes.

    The snapshot is written before the manifest. If manifest creation fails,
    the snapshot remains available but is not considered integrity-protected.
    """
    target = Path(snapshot_path)
    manifest_target = (
        Path(manifest_path)
        if manifest_path is not None
        else target.with_suffix(target.suffix + ".manifest.json")
    )

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        serialized = snapshot_to_json(snapshot)
        target.write_text(serialized + "\n", encoding="utf-8")

        manifest = create_archive_batch_metrics_manifest(
            target,
            schema_version=1,
        )
        save_archive_batch_metrics_manifest(manifest, manifest_target)

        return ArchiveBatchMetricsIntegrityResult(
            snapshot_path=target,
            manifest_path=manifest_target,
            manifest=manifest,
        )
    except Exception as exc:
        raise ArchiveBatchMetricsIntegrityError(
            f"Could not save integrity-protected metrics snapshot: {exc}"
        ) from exc


def verify_metrics_snapshot_integrity(
    snapshot_path: str | Path,
    manifest_path: str | Path | None = None,
) -> ArchiveBatchMetricsIntegrityVerification:
    """Verify snapshot bytes against the associated manifest."""
    target = Path(snapshot_path)
    manifest_target = (
        Path(manifest_path)
        if manifest_path is not None
        else target.with_suffix(target.suffix + ".manifest.json")
    )

    try:
        from .archive_batch_metrics_manifest import manifest_from_dict
        import json

        payload = json.loads(manifest_target.read_text(encoding="utf-8"))
        manifest = manifest_from_dict(payload)

        valid = verify_archive_batch_metrics_manifest(target, manifest)

        actual_sha256 = None
        if target.is_file():
            actual = create_archive_batch_metrics_manifest(
                target,
                schema_version=manifest.schema_version,
            )
            actual_sha256 = actual.sha256

        return ArchiveBatchMetricsIntegrityVerification(
            valid=valid,
            snapshot_path=target,
            manifest_path=manifest_target,
            expected_sha256=manifest.sha256,
            actual_sha256=actual_sha256,
            reason=None if valid else "Snapshot does not match its manifest.",
        )
    except Exception as exc:
        raise ArchiveBatchMetricsIntegrityError(
            f"Could not verify metrics snapshot integrity: {exc}"
        ) from exc


def load_verified_metrics_snapshot(
    snapshot_path: str | Path,
    manifest_path: str | Path | None = None,
) -> Any:
    """Verify integrity before deserializing a metrics snapshot."""
    target = Path(snapshot_path)
    verification = verify_metrics_snapshot_integrity(
        target,
        manifest_path,
    )

    if not verification.valid:
        raise ArchiveBatchMetricsIntegrityError(
            verification.reason or "Metrics snapshot integrity check failed."
        )

    try:
        return snapshot_from_json(target.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ArchiveBatchMetricsIntegrityError(
            f"Verified snapshot could not be deserialized: {exc}"
        ) from exc
