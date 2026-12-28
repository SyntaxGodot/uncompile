"""Deterministic integrity manifests for archive metrics snapshots."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from uncompile.extraction.archive_batch_metrics_schema import (
    CURRENT_SCHEMA_VERSION,
)


MANIFEST_FORMAT_VERSION = 1
DEFAULT_CHUNK_SIZE = 1024 * 1024


class ArchiveBatchMetricsManifestError(ValueError):
    """Raised when a metrics manifest is invalid or cannot be verified."""


@dataclass(frozen=True, slots=True)
class ArchiveBatchMetricsManifest:
    """Integrity metadata for one persisted metrics snapshot."""

    manifest_version: int
    schema_version: int
    file_name: str
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(
            self.to_dict(),
            indent=indent,
            sort_keys=True,
            allow_nan=False,
        )


def _validate_chunk_size(chunk_size: int) -> None:
    if (
        isinstance(chunk_size, bool)
        or not isinstance(chunk_size, int)
        or chunk_size <= 0
    ):
        raise ArchiveBatchMetricsManifestError(
            "chunk_size must be a positive integer"
        )


def _hash_file(
    path: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> tuple[int, str]:
    _validate_chunk_size(chunk_size)

    digest = hashlib.sha256()
    size = 0

    try:
        with path.open("rb") as stream:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                size += len(chunk)
                digest.update(chunk)
    except OSError as exc:
        raise ArchiveBatchMetricsManifestError(
            f"Could not read snapshot file {path}: {exc}"
        ) from exc

    return size, digest.hexdigest()


def create_archive_batch_metrics_manifest(
    snapshot_path: str | Path,
    *,
    schema_version: int = CURRENT_SCHEMA_VERSION,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> ArchiveBatchMetricsManifest:
    """Create a manifest for an existing snapshot file."""
    path = Path(snapshot_path)

    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version < 1
    ):
        raise ArchiveBatchMetricsManifestError(
            "schema_version must be a positive integer"
        )

    if not path.is_file():
        raise ArchiveBatchMetricsManifestError(
            f"Snapshot file does not exist: {path}"
        )

    size, digest = _hash_file(path, chunk_size)

    return ArchiveBatchMetricsManifest(
        manifest_version=MANIFEST_FORMAT_VERSION,
        schema_version=schema_version,
        file_name=path.name,
        size_bytes=size,
        sha256=digest,
    )


def manifest_from_dict(
    payload: dict[str, Any],
) -> ArchiveBatchMetricsManifest:
    """Validate and construct a manifest from a dictionary."""
    if not isinstance(payload, dict):
        raise ArchiveBatchMetricsManifestError(
            "Manifest must be a JSON object"
        )

    expected_fields = {
        "manifest_version",
        "schema_version",
        "file_name",
        "size_bytes",
        "sha256",
    }

    if set(payload) != expected_fields:
        raise ArchiveBatchMetricsManifestError(
            "Manifest fields do not match the supported format"
        )

    for field in ("manifest_version", "schema_version", "size_bytes"):
        value = payload[field]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ArchiveBatchMetricsManifestError(
                f"{field} must be an integer"
            )

    if payload["manifest_version"] != MANIFEST_FORMAT_VERSION:
        raise ArchiveBatchMetricsManifestError(
            "Unsupported manifest format version"
        )

    if payload["schema_version"] < 1:
        raise ArchiveBatchMetricsManifestError(
            "schema_version must be positive"
        )

    if payload["size_bytes"] < 0:
        raise ArchiveBatchMetricsManifestError(
            "size_bytes must not be negative"
        )

    file_name = payload["file_name"]
    if (
        not isinstance(file_name, str)
        or not file_name
        or Path(file_name).name != file_name
        or file_name in {".", ".."}
    ):
        raise ArchiveBatchMetricsManifestError(
            "file_name must be a plain file name"
        )

    digest = payload["sha256"]
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        raise ArchiveBatchMetricsManifestError(
            "sha256 must be a lowercase hexadecimal SHA-256 digest"
        )

    return ArchiveBatchMetricsManifest(**payload)


def manifest_from_json(source: str) -> ArchiveBatchMetricsManifest:
    """Parse and validate a JSON manifest."""
    try:
        payload = json.loads(source)
    except json.JSONDecodeError as exc:
        raise ArchiveBatchMetricsManifestError(
            f"Invalid manifest JSON: {exc}"
        ) from exc

    return manifest_from_dict(payload)


def verify_archive_batch_metrics_manifest(
    snapshot_path: str | Path,
    manifest: ArchiveBatchMetricsManifest | dict[str, Any],
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> bool:
    """Verify a snapshot file against its manifest."""
    if isinstance(manifest, dict):
        manifest = manifest_from_dict(manifest)

    if not isinstance(manifest, ArchiveBatchMetricsManifest):
        raise ArchiveBatchMetricsManifestError(
            "manifest must be a manifest object or dictionary"
        )

    path = Path(snapshot_path)

    if path.name != manifest.file_name:
        return False

    size, digest = _hash_file(path, chunk_size)

    return (
        size == manifest.size_bytes
        and digest == manifest.sha256
    )


def save_archive_batch_metrics_manifest(
    manifest: ArchiveBatchMetricsManifest,
    destination: str | Path,
) -> Path:
    """Write a manifest atomically to its destination."""
    path = Path(destination)
    temporary = path.with_name(path.name + ".tmp")

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(manifest.to_json())
            stream.write("\n")
            stream.flush()
        temporary.replace(path)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise ArchiveBatchMetricsManifestError(
            f"Could not save metrics manifest {path}: {exc}"
        ) from exc

    return path
