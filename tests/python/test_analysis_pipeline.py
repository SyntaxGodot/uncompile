"""Tests for the binary analysis pipeline."""

import pytest

from uncompile.analysis import pipeline


def test_pipeline_returns_report_for_unknown_binary(tmp_path) -> None:
    source = tmp_path / "unknown.bin"
    source.write_bytes(b"not a recognized executable")

    report = pipeline.analyze_binary(source)

    assert report is not None
    assert report.source is not None
    assert report.warnings is not None


def test_pipeline_handles_empty_file(tmp_path) -> None:
    source = tmp_path / "empty.bin"
    source.write_bytes(b"")

    report = pipeline.analyze_binary(source)

    assert report is not None
    assert report.warnings is not None


def test_pipeline_rejects_missing_input(tmp_path) -> None:
    source = tmp_path / "missing.exe"

    with pytest.raises((FileNotFoundError, ValueError, OSError)):
        pipeline.analyze_binary(source)


def test_pipeline_rejects_directory_as_input(tmp_path) -> None:
    with pytest.raises((ValueError, OSError, IsADirectoryError)):
        pipeline.analyze_binary(tmp_path)


def test_pipeline_rejects_oversized_input(tmp_path, monkeypatch) -> None:
    source = tmp_path / "large.bin"
    source.write_bytes(b"A" * 128)

    monkeypatch.setattr(
        pipeline,
        "MAX_INPUT_SIZE",
        32,
        raising=False,
    )

    with pytest.raises((ValueError, OSError)):
        pipeline.analyze_binary(source, max_input_size=32)


def test_pipeline_keeps_stage_failures_in_report(tmp_path, monkeypatch) -> None:
    source = tmp_path / "sample.bin"
    source.write_bytes(b"\x00" * 64)

    def fail_stage(*args, **kwargs):
        raise RuntimeError("simulated stage failure")

    monkeypatch.setattr(pipeline, "extract_strings", fail_stage)

    report = pipeline.analyze_binary(source)

    assert report is not None
    assert report.warnings is not None
    assert any(
        "string" in str(warning).lower()
        or "stage" in str(warning).lower()
        for warning in report.warnings
    )


def test_pipeline_report_contains_source_metadata(tmp_path) -> None:
    source = tmp_path / "sample.bin"
    source.write_bytes(b"\x7fELF" + bytes(128))

    report = pipeline.analyze_binary(source)

    assert report is not None
    assert report.source is not None


def test_pipeline_can_disable_optional_stages(tmp_path) -> None:
    source = tmp_path / "sample.bin"
    source.write_bytes(b"ordinary data")

    report = pipeline.analyze_binary(
        source,
        include_strings=False,
        include_symbols=False,
        include_sections=False,
    )

    assert report is not None


def test_pipeline_report_is_serializable(tmp_path) -> None:
    source = tmp_path / "sample.bin"
    source.write_bytes(b"ordinary data")

    report = pipeline.analyze_binary(source)

    if hasattr(report, "model_dump"):
        serialized = report.model_dump(mode="json")
    elif hasattr(report, "dict"):
        serialized = report.dict()
    else:
        pytest.fail("Analysis report does not expose a serialization method")

    assert isinstance(serialized, dict)


def test_pipeline_does_not_modify_source_file(tmp_path) -> None:
    source = tmp_path / "sample.bin"
    original = b"\x00\x01\x02\x03" * 32
    source.write_bytes(original)

    pipeline.analyze_binary(source)

    assert source.read_bytes() == original
