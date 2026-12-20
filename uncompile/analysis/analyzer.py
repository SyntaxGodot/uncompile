"""Public high-level API for binary analysis."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from uncompile.analysis.pipeline import (
    AnalysisStageResult,
    BinaryAnalysisReport,
    analyze_binary,
)
from uncompile.analysis.report import (
    render_json,
    render_text,
    save_report,
)


class BinaryAnalyzer:
    """Reusable facade for analyzing compiled binaries."""

    def __init__(
        self,
        *,
        max_size_bytes: int = 512 * 1024 * 1024,
        use_native: bool = True,
    ) -> None:
        if max_size_bytes < 1:
            raise ValueError("max_size_bytes must be positive")

        self.max_size_bytes = max_size_bytes
        self.use_native = use_native

    def analyze(
        self,
        source: bytes | bytearray | memoryview | str | Path,
        *,
        include_strings: bool = True,
        include_symbols: bool = True,
        include_sections: bool = True,
    ) -> BinaryAnalysisReport:
        """Analyze a binary and return a structured report."""
        return analyze_binary(
            source,
            max_size_bytes=self.max_size_bytes,
            include_strings=include_strings,
            include_symbols=include_symbols,
            include_sections=include_sections,
            use_native=self.use_native,
        )

    def analyze_to_json(
        self,
        source: bytes | bytearray | memoryview | str | Path,
        **options: Any,
    ) -> str:
        """Analyze a binary and return its JSON report."""
        return render_json(self.analyze(source, **options))

    def analyze_to_text(
        self,
        source: bytes | bytearray | memoryview | str | Path,
        **options: Any,
    ) -> str:
        """Analyze a binary and return its text report."""
        return render_text(self.analyze(source, **options))

    def analyze_to_file(
        self,
        source: bytes | bytearray | memoryview | str | Path,
        destination: str | Path,
        *,
        format: str = "json",
        overwrite: bool = False,
        **options: Any,
    ) -> Path:
        """Analyze a binary and save the resulting report."""
        report = self.analyze(source, **options)

        return save_report(
            report,
            destination,
            format=format,
            overwrite=overwrite,
        )


def analyze(
    source: bytes | bytearray | memoryview | str | Path,
    **options: Any,
) -> BinaryAnalysisReport:
    """Convenience function for one-shot binary analysis."""
    analyzer_options = {
        "max_size_bytes": options.pop(
            "max_size_bytes",
            512 * 1024 * 1024,
        ),
        "use_native": options.pop("use_native", True),
    }

    return BinaryAnalyzer(**analyzer_options).analyze(
        source,
        **options,
    )


__all__ = [
    "AnalysisStageResult",
    "BinaryAnalysisReport",
    "BinaryAnalyzer",
    "analyze",
]
