"""Deterministic JSON manifests for extracted binary resources."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


MANIFEST_VERSION = 1


@dataclass(frozen=True, slots=True)
class ManifestResource:
    """Integrity and location metadata for one extracted resource."""

    name: str
    resource_type: str
    size: int
    sha256: str
    source_offset: int | None = None
    output_path: str | None = None
    metadata: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class ExtractionManifest:
    """A reproducible record of an extraction operation."""

    manifest_version: int
    tool_name: str
    source_name: str
    source_size: int
    source_sha256: str
    operation: str
    created_utc: str
    resources: tuple[ManifestResource, ...]
    warnings: tuple[str, ...] = ()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_digest(value: str, field: str) -> None:
    if len(value) != 64:
        raise ValueError(f"{field} must be a 64-character SHA-256 digest")
    try:
        int(value, 16)
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid hexadecimal digest") from exc


def create_manifest(
    source: bytes | bytearray | memoryview,
    resources: Iterable[Any],
    *,
    source_name: str = "input.bin",
    operation: str = "extract",
    warnings: Iterable[str] = (),
) -> ExtractionManifest:
    """Build a manifest from an input buffer and extracted resources."""

    source_data = bytes(memoryview(source))
    entries: list[ManifestResource] = []

    for resource in resources:
        payload = bytes(resource.data)
        entries.append(
            ManifestResource(
                name=str(resource.name),
                resource_type=str(resource.resource_type),
                size=len(payload),
                sha256=_sha256(payload),
                source_offset=getattr(resource, "offset", None),
                output_path=getattr(resource, "output_path", None),
                metadata=getattr(resource, "metadata", None),
            )
        )

    return ExtractionManifest(
        manifest_version=MANIFEST_VERSION,
        tool_name="uncompile",
        source_name=Path(source_name).name,
        source_size=len(source_data),
        source_sha256=_sha256(source_data),
        operation=operation,
        created_utc=datetime.now(timezone.utc).isoformat(),
        resources=tuple(entries),
        warnings=tuple(str(item) for item in warnings),
    )


def manifest_to_dict(manifest: ExtractionManifest) -> dict[str, Any]:
    """Convert a manifest into a JSON-compatible dictionary."""

    return asdict(manifest)


def save_manifest(
    manifest: ExtractionManifest,
    destination: str | Path,
) -> Path:
    """Atomically save a manifest as UTF-8 JSON."""

    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)

    document = json.dumps(
        manifest_to_dict(manifest),
        indent=2,
        ensure_ascii=False,
        sort_keys=True,
    ) + "\n"

    temporary_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(document)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_path, target)
        temporary_path = None
        return target

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def load_manifest(source: str | Path) -> ExtractionManifest:
    """Load and validate a previously saved manifest."""

    path = Path(source)
    document = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(document, dict):
        raise ValueError("Manifest root must be a JSON object")

    if document.get("manifest_version") != MANIFEST_VERSION:
        raise ValueError("Unsupported extraction manifest version")

    raw_resources = document.get("resources")
    if not isinstance(raw_resources, list):
        raise ValueError("Manifest resources must be a list")

    resources: list[ManifestResource] = []

    for item in raw_resources:
        if not isinstance(item, dict):
            raise ValueError("Invalid resource entry")

        resource = ManifestResource(**item)

        if resource.size < 0:
            raise ValueError("Resource size cannot be negative")

        _validate_digest(resource.sha256, "resource.sha256")
        resources.append(resource)

    source_size = document.get("source_size")
    if not isinstance(source_size, int) or source_size < 0:
        raise ValueError("Invalid source_size")

    source_sha256 = document.get("source_sha256")
    if not isinstance(source_sha256, str):
        raise ValueError("Invalid source_sha256")
    _validate_digest(source_sha256, "source_sha256")

    return ExtractionManifest(
        manifest_version=MANIFEST_VERSION,
        tool_name=str(document["tool_name"]),
        source_name=str(document["source_name"]),
        source_size=source_size,
        source_sha256=source_sha256,
        operation=str(document["operation"]),
        created_utc=str(document["created_utc"]),
        resources=tuple(resources),
        warnings=tuple(str(item) for item in document.get("warnings", [])),
    )


__all__ = [
    "ExtractionManifest",
    "MANIFEST_VERSION",
    "ManifestResource",
    "create_manifest",
    "load_manifest",
    "manifest_to_dict",
    "save_manifest",
]
