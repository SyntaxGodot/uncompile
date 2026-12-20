"""Tests for extraction resource and manifest validation."""

from dataclasses import dataclass

from uncompile.extraction.manifest import (
    ManifestResource,
    create_manifest,
)
from uncompile.extraction.validators import (
    validate_manifest,
    validate_resources,
)


@dataclass
class FakeResource:
    name: str
    data: bytes
    size: int | None = None
    sha256: str | None = None


def test_valid_resource_is_accepted() -> None:
    resource = FakeResource("assets/image.bin", b"sample")

    report = validate_resources([resource])

    assert report.valid
    assert report.checked_resources == 1
    assert report.error_count == 0


def test_path_traversal_is_rejected() -> None:
    resource = FakeResource("../outside.bin", b"payload")

    report = validate_resources([resource])

    assert not report.valid
    assert any(issue.code == "UNSAFE_RESOURCE_NAME" for issue in report.issues)


def test_absolute_windows_path_is_rejected() -> None:
    resource = FakeResource(r"C:\Windows\system32\file.dll", b"payload")

    report = validate_resources([resource])

    assert not report.valid
    assert any(issue.code == "UNSAFE_RESOURCE_NAME" for issue in report.issues)


def test_duplicate_resource_names_are_rejected() -> None:
    resources = [
        FakeResource("assets/data.bin", b"first"),
        FakeResource("assets/data.bin", b"second"),
    ]

    report = validate_resources(resources)

    assert not report.valid
    assert any(
        issue.code == "DUPLICATE_RESOURCE_NAME"
        for issue in report.issues
    )


def test_resource_size_limit_is_enforced() -> None:
    resource = FakeResource("large.bin", b"x" * 32)

    report = validate_resources(
        [resource],
        max_resource_size=16,
    )

    assert not report.valid
    assert any(issue.code == "RESOURCE_SIZE_LIMIT" for issue in report.issues)


def test_total_size_limit_is_enforced() -> None:
    resources = [
        FakeResource("one.bin", b"a" * 8),
        FakeResource("two.bin", b"b" * 8),
    ]

    report = validate_resources(
        resources,
        max_resource_size=16,
        max_total_size=12,
    )

    assert not report.valid
    assert any(issue.code == "TOTAL_SIZE_LIMIT" for issue in report.issues)


def test_declared_size_mismatch_is_rejected() -> None:
    resource = FakeResource(
        name="data.bin",
        data=b"actual",
        size=100,
    )

    report = validate_resources([resource])

    assert not report.valid
    assert any(issue.code == "SIZE_MISMATCH" for issue in report.issues)


def test_sha256_mismatch_is_rejected() -> None:
    resource = FakeResource(
        name="data.bin",
        data=b"actual",
        sha256="0" * 64,
    )

    report = validate_resources([resource])

    assert not report.valid
    assert any(issue.code == "DIGEST_MISMATCH" for issue in report.issues)


def test_malformed_sha256_is_rejected() -> None:
    resource = FakeResource(
        name="data.bin",
        data=b"actual",
        sha256="not-a-digest",
    )

    report = validate_resources([resource])

    assert not report.valid
    assert any(issue.code == "INVALID_DIGEST" for issue in report.issues)


def test_valid_manifest_is_accepted() -> None:
    manifest = create_manifest(
        b"original binary",
        [
            FakeResource("assets/config.bin", b"configuration"),
        ],
        source_name="sample.exe",
        operation="extract",
    )

    report = validate_manifest(manifest)

    assert report.valid
    assert report.checked_resources == 1


def test_manifest_rejects_unsafe_resource_name() -> None:
    manifest = type(
        "FakeManifest",
        (),
        {
            "resources": (
                ManifestResource(
                    name="../../escape.bin",
                    resource_type="unknown",
                    size=1,
                    sha256="a" * 64,
                ),
            ),
            "source_size": 10,
            "source_sha256": "b" * 64,
        },
    )()

    report = validate_manifest(manifest)

    assert not report.valid
    assert any(issue.code == "UNSAFE_RESOURCE_NAME" for issue in report.issues)


def test_empty_resource_collection_is_valid() -> None:
    report = validate_resources([])

    assert report.valid
    assert report.checked_resources == 0


def test_non_bytes_resource_data_is_rejected() -> None:
    resource = FakeResource("invalid.bin", None)  # type: ignore[arg-type]

    report = validate_resources([resource])

    assert not report.valid
    assert any(issue.code == "INVALID_RESOURCE_DATA" for issue in report.issues)
