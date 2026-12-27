"""Tests for archive pipeline report generation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from uncompile.extraction.archive_pipeline import ArchivePipelineResult
from uncompile.extraction.archive_pipeline_report import (
    ArchivePipelineReportError,
    create_pipeline_reports,
    pipeline_result_to_dict,
    render_pipeline_json,
    render_pipeline_markdown,
    save_pipeline_json,
    save_pipeline_markdown,
)


@dataclass
class FakeInspection:
    member_count: int = 3
    format: str = "zip"


@dataclass
class FakeValidation:
    valid: bool = True
    issues: tuple[str, ...] = ()


@dataclass
class FakeInventory:
    total_members: int = 3
    total_file_bytes: int = 4096
    duplicate_names: tuple = ()
    duplicate_hashes: tuple = ()


@dataclass
class FakePolicy:
    accepted: bool = True
    findings: tuple = ()

    def to_dict(self):
        return {
            "accepted": self.accepted,
            "findings": list(self.findings),
        }


def make_result(
    *,
    accepted: bool = True,
    errors: tuple[str, ...] = (),
) -> ArchivePipelineResult:
    return ArchivePipelineResult(
        archive_path="sample.zip",
        inspection=FakeInspection(),
        validation=FakeValidation(valid=accepted),
        manifest={"members": []},
        policy_evaluation=FakePolicy(accepted=accepted),
        inventory=FakeInventory() if accepted else None,
        accepted=accepted,
        errors=errors,
    )


def test_pipeline_result_to_dict_contains_all_sections():
    result = make_result()

    payload = pipeline_result_to_dict(result)

    assert payload["archive_path"] == "sample.zip"
    assert payload["accepted"] is True
    assert payload["inspection"]["member_count"] == 3
    assert payload["validation"]["valid"] is True
    assert payload["manifest"] == {"members": []}
    assert payload["policy_evaluation"]["accepted"] is True
    assert payload["inventory"]["total_members"] == 3


def test_render_pipeline_json_is_valid_json():
    rendered = render_pipeline_json(make_result())

    payload = json.loads(rendered)

    assert payload["accepted"] is True
    assert payload["archive_path"] == "sample.zip"


def test_render_pipeline_json_rejects_negative_indent():
    with pytest.raises(ValueError):
        render_pipeline_json(make_result(), indent=-1)


def test_markdown_contains_pipeline_status_and_sections():
    rendered = render_pipeline_markdown(make_result())

    assert "# Archive Analysis Report" in rendered
    assert "ACCEPTED" in rendered
    assert "## Validation" in rendered
    assert "## Security Policy" in rendered
    assert "## Inventory" in rendered
    assert "No pipeline errors" in rendered


def test_markdown_reports_rejected_pipeline():
    result = make_result(
        accepted=False,
        errors=("Archive validation failed.",),
    )

    rendered = render_pipeline_markdown(result)

    assert "REJECTED" in rendered
    assert "Archive validation failed." in rendered
    assert "Inventory was not generated." in rendered


def test_save_pipeline_json_creates_file(tmp_path: Path):
    destination = tmp_path / "reports" / "result.json"

    saved = save_pipeline_json(make_result(), destination)

    assert saved == destination
    assert destination.is_file()

    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["accepted"] is True


def test_save_pipeline_markdown_creates_file(tmp_path: Path):
    destination = tmp_path / "reports" / "result.md"

    saved = save_pipeline_markdown(make_result(), destination)

    assert saved == destination
    assert destination.is_file()
    assert "Archive Analysis Report" in destination.read_text(
        encoding="utf-8"
    )


def test_save_json_wraps_serialization_errors(tmp_path: Path):
    result = make_result()
    result.manifest = {"invalid": object()}

    destination = tmp_path / "invalid.json"

    with pytest.raises(ArchivePipelineReportError):
        save_pipeline_json(result, destination)


def test_create_pipeline_reports_creates_both_formats(tmp_path: Path):
    markdown_path, json_path = create_pipeline_reports(
        make_result(),
        tmp_path,
        basename="inspection",
    )

    assert markdown_path.is_file()
    assert json_path.is_file()
    assert markdown_path.name == "inspection.md"
    assert json_path.name == "inspection.json"


@pytest.mark.parametrize(
    "basename",
    ("", "../escape", "nested/report"),
)
def test_create_pipeline_reports_rejects_invalid_basename(
    tmp_path: Path,
    basename: str,
):
    with pytest.raises(ValueError):
        create_pipeline_reports(
            make_result(),
            tmp_path,
            basename=basename,
        )
