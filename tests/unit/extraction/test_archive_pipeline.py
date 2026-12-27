"""Tests for archive pipeline orchestration."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from unittest.mock import Mock

import pytest

from uncompile.extraction import archive_pipeline as pipeline


@dataclass
class FakeInspection:
    member_count: int = 2


@dataclass
class FakeValidation:
    valid: bool = True
    issues: tuple[str, ...] = ()


@dataclass
class FakePolicyEvaluation:
    accepted: bool = True

    def to_dict(self):
        return {"accepted": self.accepted}


@dataclass
class FakeInventory:
    total_members: int = 2
    total_file_bytes: int = 128
    duplicate_names: tuple = ()
    duplicate_hashes: tuple = ()


def create_archive(tmp_path: Path) -> Path:
    archive = tmp_path / "sample.zip"
    archive.write_bytes(b"test archive placeholder")
    return archive


def configure_successful_stages(monkeypatch):
    inspection = FakeInspection()
    validation = FakeValidation()
    manifest = {"members": [{"name": "sample.txt", "size": 128}]}
    policy_result = FakePolicyEvaluation()
    inventory = FakeInventory()

    calls = []

    monkeypatch.setattr(
        pipeline,
        "inspect_archive",
        lambda path: calls.append("inspect") or inspection,
    )
    monkeypatch.setattr(
        pipeline,
        "validate_archive",
        lambda path, **kwargs: calls.append("validate") or validation,
    )
    monkeypatch.setattr(
        pipeline,
        "build_archive_manifest",
        lambda path, **kwargs: calls.append("manifest") or manifest,
    )
    monkeypatch.setattr(
        pipeline,
        "evaluate_archive_manifest",
        lambda value, policy: calls.append("policy") or policy_result,
    )
    monkeypatch.setattr(
        pipeline,
        "build_archive_inventory",
        lambda value: calls.append("inventory") or inventory,
    )

    return (
        calls,
        inspection,
        validation,
        manifest,
        policy_result,
        inventory,
    )


def test_pipeline_runs_all_configured_stages(
    tmp_path: Path,
    monkeypatch,
):
    archive = create_archive(tmp_path)
    (
        calls,
        inspection,
        validation,
        manifest,
        policy_result,
        inventory,
    ) = configure_successful_stages(monkeypatch)

    config = pipeline.ArchivePipelineConfig(
        policy=Mock(spec=pipeline.ArchivePolicy)
    )

    result = pipeline.run_archive_pipeline(archive, config)

    assert calls == [
        "inspect",
        "validate",
        "manifest",
        "policy",
        "inventory",
    ]
    assert result.accepted is True
    assert result.inspection is inspection
    assert result.validation is validation
    assert result.manifest is manifest
    assert result.policy_evaluation is policy_result
    assert result.inventory is inventory
    assert result.errors == ()


def test_pipeline_skips_manifest_when_validation_fails(
    tmp_path: Path,
    monkeypatch,
):
    archive = create_archive(tmp_path)
    calls = []

    monkeypatch.setattr(
        pipeline,
        "inspect_archive",
        lambda path: FakeInspection(),
    )
    monkeypatch.setattr(
        pipeline,
        "validate_archive",
        lambda path, **kwargs: (
            calls.append("validate")
            or FakeValidation(valid=False)
        ),
    )
    monkeypatch.setattr(
        pipeline,
        "build_archive_manifest",
        lambda *args, **kwargs: pytest.fail(
            "Manifest must not be generated"
        ),
    )

    result = pipeline.run_archive_pipeline(archive)

    assert result.accepted is False
    assert result.manifest is None
    assert result.inventory is None
    assert "Archive validation" in result.errors[0]


def test_pipeline_rejects_policy_failure(
    tmp_path: Path,
    monkeypatch,
):
    archive = create_archive(tmp_path)
    configure_successful_stages(monkeypatch)

    monkeypatch.setattr(
        pipeline,
        "evaluate_archive_manifest",
        lambda manifest, policy: FakePolicyEvaluation(
            accepted=False
        ),
    )
    monkeypatch.setattr(
        pipeline,
        "build_archive_inventory",
        lambda manifest: pytest.fail(
            "Inventory must not be generated after policy rejection"
        ),
    )

    config = pipeline.ArchivePipelineConfig(
        policy=Mock(spec=pipeline.ArchivePolicy)
    )

    result = pipeline.run_archive_pipeline(archive, config)

    assert result.accepted is False
    assert result.inventory is None
    assert any("policy rejected" in error for error in result.errors)


def test_pipeline_can_skip_inventory(
    tmp_path: Path,
    monkeypatch,
):
    archive = create_archive(tmp_path)
    configure_successful_stages(monkeypatch)

    monkeypatch.setattr(
        pipeline,
        "build_archive_inventory",
        lambda manifest: pytest.fail(
            "Inventory generation should have been skipped"
        ),
    )

    result = pipeline.run_archive_pipeline(
        archive,
        build_inventory=False,
    )

    assert result.accepted is True
    assert result.inventory is None


def test_pipeline_rejects_missing_archive(tmp_path: Path):
    missing = tmp_path / "missing.zip"

    with pytest.raises(pipeline.ArchivePipelineError):
        pipeline.run_archive_pipeline(missing)


def test_pipeline_wraps_inspection_errors(
    tmp_path: Path,
    monkeypatch,
):
    archive = create_archive(tmp_path)

    monkeypatch.setattr(
        pipeline,
        "inspect_archive",
        Mock(side_effect=ValueError("broken archive")),
    )

    with pytest.raises(
        pipeline.ArchivePipelineError,
        match="inspection failed",
    ):
        pipeline.run_archive_pipeline(archive)


def test_pipeline_wraps_validation_errors(
    tmp_path: Path,
    monkeypatch,
):
    archive = create_archive(tmp_path)

    monkeypatch.setattr(
        pipeline,
        "inspect_archive",
        lambda path: FakeInspection(),
    )
    monkeypatch.setattr(
        pipeline,
        "validate_archive",
        Mock(side_effect=RuntimeError("validation crash")),
    )

    with pytest.raises(
        pipeline.ArchivePipelineError,
        match="validation failed",
    ):
        pipeline.run_archive_pipeline(archive)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_members": 0},
        {"max_member_bytes": -1},
        {"max_total_bytes": 0},
        {"chunk_size": 0},
        {"max_compression_ratio": 0},
    ],
)
def test_pipeline_config_rejects_invalid_limits(kwargs):
    with pytest.raises((ValueError, TypeError)):
        pipeline.ArchivePipelineConfig(**kwargs)
