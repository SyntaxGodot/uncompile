"""Tests for extraction manifest creation and persistence."""

import json
from dataclasses import dataclass

import pytest

from uncompile.extraction.manifest import (
    MANIFEST_VERSION,
    create_manifest,
    load_manifest,
    manifest_to_dict,
    save_manifest,
)


@dataclass
class FakeResource:
    name: str
    data: bytes
    resource_type: str = "unknown"
    offset: int | None = None
    metadata: dict | None = None


def test_create_manifest_records_source_hash() -> None:
    source = b"original executable"

    manifest = create_manifest(
        source,
        [],
        source_name="sample.exe",
    )

    import hashlib

    assert manifest.source_sha256 == hashlib.sha256(source).hexdigest()
    assert manifest.source_size == len(source)
    assert manifest.source_name == "sample.exe"


def test_create_manifest_records_resource_integrity() -> None:
    payload = b"embedded resource"

    manifest = create_manifest(
        b"source",
        [FakeResource("assets/data.bin", payload, offset=42)],
    )

    assert len(manifest.resources) == 1

    resource = manifest.resources[0]
    assert resource.size == len(payload)
    assert resource.source_offset == 42
    assert resource.sha256


def test_manifest_version_is_current() -> None:
    manifest = create_manifest(b"source", [])

    assert manifest.manifest_version == MANIFEST_VERSION


def test_manifest_to_dict_is_json_compatible() -> None:
    manifest = create_manifest(
        b"source",
        [FakeResource("file.bin", b"data")],
    )

    encoded = json.dumps(manifest_to_dict(manifest))
    decoded = json.loads(encoded)

    assert decoded["manifest_version"] == MANIFEST_VERSION
    assert decoded["resources"][0]["name"] == "file.bin"


def test_save_and_load_manifest_round_trip(tmp_path) -> None:
    manifest = create_manifest(
        b"source bytes",
        [FakeResource("assets/config.json", b'{"enabled":true}')],
        source_name="game.exe",
        operation="extract",
        warnings=["sample warning"],
    )

    destination = tmp_path / "manifest.json"
    saved_path = save_manifest(manifest, destination)

    loaded = load_manifest(saved_path)

    assert loaded.source_sha256 == manifest.source_sha256
    assert loaded.source_name == manifest.source_name
    assert loaded.operation == manifest.operation
    assert loaded.resources == manifest.resources
    assert loaded.warnings == manifest.warnings


def test_save_manifest_creates_parent_directories(tmp_path) -> None:
    manifest = create_manifest(b"source", [])
    destination = tmp_path / "nested" / "folder" / "manifest.json"

    save_manifest(manifest, destination)

    assert destination.is_file()


def test_load_manifest_rejects_wrong_version(tmp_path) -> None:
    destination = tmp_path / "manifest.json"
    destination.write_text(
        json.dumps({"manifest_version": 999}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Unsupported"):
        load_manifest(destination)


def test_load_manifest_rejects_invalid_source_digest(tmp_path) -> None:
    manifest = create_manifest(b"source", [])
    document = manifest_to_dict(manifest)
    document["source_sha256"] = "invalid"

    destination = tmp_path / "manifest.json"
    destination.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ValueError, match="source_sha256"):
        load_manifest(destination)


def test_load_manifest_rejects_invalid_resource_digest(tmp_path) -> None:
    manifest = create_manifest(
        b"source",
        [FakeResource("data.bin", b"payload")],
    )
    document = manifest_to_dict(manifest)
    document["resources"][0]["sha256"] = "invalid"

    destination = tmp_path / "manifest.json"
    destination.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ValueError, match="resource.sha256"):
        load_manifest(destination)


def test_load_manifest_rejects_negative_resource_size(tmp_path) -> None:
    manifest = create_manifest(
        b"source",
        [FakeResource("data.bin", b"payload")],
    )
    document = manifest_to_dict(manifest)
    document["resources"][0]["size"] = -1

    destination = tmp_path / "manifest.json"
    destination.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ValueError, match="non-negative"):
        load_manifest(destination)


def test_load_manifest_rejects_non_object_json(tmp_path) -> None:
    destination = tmp_path / "manifest.json"
    destination.write_text("[]", encoding="utf-8")

    with pytest.raises(ValueError, match="root"):
        load_manifest(destination)
