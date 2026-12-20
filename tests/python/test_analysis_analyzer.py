"""Tests for the high-level analysis facade."""

import pytest

from uncompile.analysis import analyzer


def test_analyzer_exposes_public_entry_point() -> None:
    assert callable(analyzer.analyze)


def test_analyzes_unknown_binary(tmp_path) -> None:
    source = tmp_path / "unknown.bin"
    source.write_bytes(b"ordinary data without executable signatures")

    result = analyzer.analyze(source)

    assert result is not None
    assert hasattr(result, "warnings")


def test_analyzes_empty_file(tmp_path) -> None:
    source = tmp_path / "empty.bin"
    source.write_bytes(b"")

    result = analyzer.analyze(source)

    assert result is not None


def test_rejects_missing_file(tmp_path) -> None:
    source = tmp_path / "missing.bin"

    with pytest.raises((FileNotFoundError, ValueError, OSError)):
        analyzer.analyze(source)


def test_rejects_directory_input(tmp_path) -> None:
    with pytest.raises((ValueError, OSError, IsADirectoryError)):
        analyzer.analyze(tmp_path)


def test_forwards_optional_stage_configuration(tmp_path, monkeypatch) -> None:
    source = tmp_path / "sample.bin"
    source.write_bytes(b"sample input")

    captured = {}

    def fake_pipeline(*args, **kwargs):
        captured.update(kwargs)
        return {"status": "ok"}

    monkeypatch.setattr(analyzer, "analyze_binary", fake_pipeline)

    analyzer.analyze(
        source,
        include_strings=False,
        include_symbols=False,
        include_sections=False,
    )

    assert captured["include_strings"] is False
    assert captured["include_symbols"] is False
    assert captured["include_sections"] is False


def test_analyzer_preserves_pipeline_result(tmp_path, monkeypatch) -> None:
    source = tmp_path / "sample.bin"
    source.write_bytes(b"sample")

    expected = {"analysis_id": "test-001"}

    monkeypatch.setattr(
        analyzer,
        "analyze_binary",
        lambda *args, **kwargs: expected,
    )

    result = analyzer.analyze(source)

    assert result is expected


def test_analyzer_accepts_path_object(tmp_path) -> None:
    source = tmp_path / "sample.bin"
    source.write_bytes(b"sample data")

    result = analyzer.analyze(source)

    assert result is not None


def test_analyzer_does_not_modify_source(tmp_path) -> None:
    source = tmp_path / "sample.bin"
    original = b"\x00sample\x00data\x00"
    source.write_bytes(original)

    analyzer.analyze(source)

    assert source.read_bytes() == original
