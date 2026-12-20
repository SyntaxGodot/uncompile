"""Tests for analysis report serialization and persistence."""

import json

import pytest

from uncompile.analysis.report import (
    save_json_report,
    save_text_report,
)


def make_report() -> dict:
    return {
        "source": "sample.exe",
        "format": "pe",
        "architecture": "x86_64",
        "strings": ["hello", "world"],
        "symbols": [],
        "sections": [],
        "warnings": [],
    }


def test_saves_json_report(tmp_path) -> None:
    destination = tmp_path / "report.json"

    result = save_json_report(make_report(), destination)

    assert destination.is_file()
    assert result is not None

    document = json.loads(destination.read_text(encoding="utf-8"))
    assert document["source"] == "sample.exe"
    assert document["format"] == "pe"


def test_json_report_is_valid_json(tmp_path) -> None:
    destination = tmp_path / "report.json"

    save_json_report(make_report(), destination)

    with destination.open("r", encoding="utf-8") as file:
        document = json.load(file)

    assert isinstance(document, dict)


def test_saves_text_report(tmp_path) -> None:
    destination = tmp_path / "report.txt"

    result = save_text_report(make_report(), destination)

    assert destination.is_file()
    assert result is not None

    content = destination.read_text(encoding="utf-8")
    assert "sample.exe" in content
    assert "pe" in content


def test_creates_parent_directories(tmp_path) -> None:
    destination = tmp_path / "nested" / "reports" / "analysis.json"

    save_json_report(make_report(), destination)

    assert destination.is_file()


def test_json_report_preserves_unicode(tmp_path) -> None:
    report = make_report()
    report["strings"] = ["café", "你好"]

    destination = tmp_path / "unicode.json"
    save_json_report(report, destination)

    content = destination.read_text(encoding="utf-8")

    assert "café" in content
    assert "你好" in content


def test_text_report_handles_empty_collections(tmp_path) -> None:
    report = make_report()
    report["strings"] = []
    report["symbols"] = []
    report["sections"] = []

    destination = tmp_path / "empty.txt"
    save_text_report(report, destination)

    assert destination.is_file()


def test_json_report_rejects_invalid_destination(tmp_path) -> None:
    destination = tmp_path / "existing_directory"
    destination.mkdir()

    with pytest.raises((OSError, ValueError, IsADirectoryError)):
        save_json_report(make_report(), destination)


def test_text_report_rejects_invalid_destination(tmp_path) -> None:
    destination = tmp_path / "existing_directory"
    destination.mkdir()

    with pytest.raises((OSError, ValueError, IsADirectoryError)):
        save_text_report(make_report(), destination)


def test_json_report_does_not_modify_input() -> None:
    report = make_report()
    original = dict(report)

    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as directory:
        save_json_report(report, Path(directory) / "report.json")

    assert report == original


def test_text_report_includes_warnings(tmp_path) -> None:
    report = make_report()
    report["warnings"] = ["Unsupported section format"]

    destination = tmp_path / "warnings.txt"
    save_text_report(report, destination)

    content = destination.read_text(encoding="utf-8")
    assert "Unsupported section format" in content
