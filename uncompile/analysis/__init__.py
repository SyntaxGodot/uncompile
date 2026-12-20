"""Binary analysis package for uncompile."""

from uncompile.analysis.analyzer import (
    BinaryAnalyzer,
    analyze,
)
from uncompile.analysis.detector import detect_binary
from uncompile.analysis.metadata import extract_metadata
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
from uncompile.analysis.sections import (
    analyze_sections,
    calculate_entropy,
)
from uncompile.analysis.strings import extract_strings
from uncompile.analysis.symbols import extract_symbols

__all__ = [
    "AnalysisStageResult",
    "BinaryAnalysisReport",
    "BinaryAnalyzer",
    "analyze",
    "analyze_binary",
    "analyze_sections",
    "calculate_entropy",
    "detect_binary",
    "extract_metadata",
    "extract_strings",
    "extract_symbols",
    "render_json",
    "render_text",
    "save_report",
]
