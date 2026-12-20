"""Tests for uncompile's Pydantic data models."""

import pytest
from pydantic import ValidationError

from uncompile.models import (
    BinaryMetadataModel,
    SectionModel,
    SymbolModel,
    StringModel,
    FunctionModel,
    AnalysisResultModel,
    VerificationResultModel,
    ReconstructionArtifactModel,
    ReconstructionReportModel,
)


def valid_metadata() -> dict:
    return {
        "path": "sample.exe",
        "format": "pe",
        "architecture": "x86_64",
        "bitness": 64,
        "endianness": "little",
        "file_size": 1024,
        "sha256": "a" * 64,
    }


def test_binary_metadata_accepts_valid_sha256() -> None:
    model = BinaryMetadataModel(**valid_metadata())

    assert model.sha256 == "a" * 64


def test_binary_metadata_rejects_invalid_sha256() -> None:
    data = valid_metadata()
    data["sha256"] = "invalid"

    with pytest.raises(ValidationError):
        BinaryMetadataModel(**data)


def test_section_model_accepts_basic_section() -> None:
    model = SectionModel(
        name=".text",
        virtual_address=4096,
        file_offset=512,
        size=128,
    )

    assert model.name == ".text"


def test_symbol_model_accepts_function_symbol() -> None:
    model = SymbolModel(
        name="main",
        address=4096,
        symbol_type="function",
    )

    assert model.name == "main"


def test_string_model_accepts_extracted_string() -> None:
    model = StringModel(
        value="hello world",
        offset=32,
        byte_length=11,
        encoding="ascii",
    )

    assert model.value == "hello world"


def test_function_model_accepts_function_record() -> None:
    model = FunctionModel(
        name="main",
        address=4096,
        size=64,
    )

    assert model.name == "main"


def test_analysis_result_accepts_nested_models() -> None:
    metadata = BinaryMetadataModel(**valid_metadata())

    model = AnalysisResultModel(
        source="sample.exe",
        metadata=metadata,
        sections=[],
        symbols=[],
        strings=[],
        functions=[],
        warnings=[],
    )

    assert model.source == "sample.exe"
    assert model.metadata.sha256 == "a" * 64


def test_verification_result_accepts_status() -> None:
    model = VerificationResultModel(
        success=True,
        equivalent=True,
        differences=[],
    )

    assert model.success is True


def test_reconstruction_artifact_accepts_file_record() -> None:
    model = ReconstructionArtifactModel(
        path="src/main.cpp",
        artifact_type="source",
        size=128,
        sha256="b" * 64,
    )

    assert model.path == "src/main.cpp"


def test_reconstruction_report_accepts_artifacts() -> None:
    model = ReconstructionReportModel(
        source="sample.exe",
        output_directory="reconstructed",
        artifacts=[],
        warnings=[],
    )

    assert model.source == "sample.exe"


def test_binary_metadata_serializes_to_dictionary() -> None:
    model = BinaryMetadataModel(**valid_metadata())

    result = model.model_dump()

    assert isinstance(result, dict)
    assert result["format"] == "pe"


def test_binary_metadata_rejects_negative_file_size() -> None:
    data = valid_metadata()
    data["file_size"] = -1

    with pytest.raises(ValidationError):
        BinaryMetadataModel(**data)
