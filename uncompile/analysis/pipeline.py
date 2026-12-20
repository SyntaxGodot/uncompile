"""Orchestrate the binary-analysis stages."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from uncompile.analysis.detector import detect_binary
from uncompile.analysis.metadata import extract_metadata
from uncompile.analysis.sections import analyze_sections
from uncompile.analysis.strings import extract_strings
from uncompile.analysis.symbols import (
    SymbolExtractionError,
    extract_symbols,
)
from uncompile.models import BinaryFormat

logger = logging.getLogger("uncompile.analysis.pipeline")


class AnalysisStageResult(BaseModel):
    """Result and status of one analysis stage."""

    stage: str
    success: bool
    item_count: int = 0
    error: str | None = None


class BinaryAnalysisReport(BaseModel):
    """Combined report generated from a binary analysis."""

    binary_format: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    strings: list[dict[str, Any]] = Field(default_factory=list)
    symbols: list[dict[str, Any]] = Field(default_factory=list)
    sections: list[dict[str, Any]] = Field(default_factory=list)
    stages: list[AnalysisStageResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _model_dump(value: Any) -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return value
    return {"value": str(value)}


def analyze_binary(
    source: bytes | bytearray | memoryview | str | Path,
    *,
    max_size_bytes: int = 512 * 1024 * 1024,
    include_strings: bool = True,
    include_symbols: bool = True,
    include_sections: bool = True,
    use_native: bool = True,
) -> BinaryAnalysisReport:
    """Run the available analysis stages without executing the binary."""
    if max_size_bytes < 1:
        raise ValueError("max_size_bytes must be positive")

    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()

        if not path.is_file():
            raise FileNotFoundError(path)

        if path.stat().st_size > max_size_bytes:
            raise ValueError("Input exceeds configured size limit")

        with path.open("rb") as stream:
            data = stream.read(max_size_bytes + 1)
    elif isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
    else:
        raise TypeError("source must be bytes-like data or a filesystem path")

    if len(data) > max_size_bytes:
        raise ValueError("Input exceeds configured size limit")

    binary_format = detect_binary(data, max_size_bytes=max_size_bytes)

    report = BinaryAnalysisReport(
        binary_format=binary_format.value,
    )

    def run_stage(
        name: str,
        operation: Any,
        destination: str,
    ) -> None:
        try:
            result = operation()
            normalized = [
                _model_dump(item) for item in result
            ] if isinstance(result, list) else _model_dump(result)

            if isinstance(normalized, list):
                setattr(report, destination, normalized)
                count = len(normalized)
            else:
                setattr(report, destination, normalized)
                count = 1

            report.stages.append(
                AnalysisStageResult(
                    stage=name,
                    success=True,
                    item_count=count,
                )
            )

        except Exception as exc:
            logger.warning(
                "Analysis stage %s failed: %s",
                name,
                exc,
            )
            report.warnings.append(f"{name}: {exc}")
            report.stages.append(
                AnalysisStageResult(
                    stage=name,
                    success=False,
                    error=str(exc),
                )
            )

    run_stage(
        "metadata",
        lambda: extract_metadata(data, max_size_bytes=max_size_bytes),
        "metadata",
    )

    if include_strings:
        run_stage(
            "strings",
            lambda: extract_strings(
                data,
                max_size_bytes=max_size_bytes,
                use_native=use_native,
            ),
            "strings",
        )

    if include_symbols and binary_format in (
        BinaryFormat.ELF,
        BinaryFormat.PE,
    ):
        run_stage(
            "symbols",
            lambda: extract_symbols(
                data,
                max_size_bytes=max_size_bytes,
                use_native=use_native,
            ),
            "symbols",
        )

    if include_sections and binary_format in (
        BinaryFormat.ELF,
        BinaryFormat.PE,
    ):
        run_stage(
            "sections",
            lambda: analyze_sections(
                data,
                max_size_bytes=max_size_bytes,
            ),
            "sections",
        )

    return report


__all__ = [
    "AnalysisStageResult",
    "BinaryAnalysisReport",
    "analyze_binary",
]
