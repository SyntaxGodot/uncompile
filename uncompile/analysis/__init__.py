"""Binary analysis subsystem for uncompile.

Analysis modules are responsible for inspecting binary structure,
extracting evidence, discovering functions, and building relationships
between program components.
"""

from __future__ import annotations

from enum import Enum


class AnalysisStage(str, Enum):
    """Stages in the binary analysis pipeline."""

    INPUT_VALIDATION = "input_validation"
    HASHING = "hashing"
    FORMAT_DETECTION = "format_detection"
    METADATA_EXTRACTION = "metadata_extraction"
    SECTION_ANALYSIS = "section_analysis"
    STRING_EXTRACTION = "string_extraction"
    SYMBOL_EXTRACTION = "symbol_extraction"
    DISASSEMBLY = "disassembly"
    FUNCTION_DISCOVERY = "function_discovery"
    CALL_GRAPH = "call_graph"
    REPORT_GENERATION = "report_generation"


class AnalysisCapability(str, Enum):
    """Analysis capabilities implemented or planned for the subsystem."""

    BINARY_DETECTION = "binary_detection"
    PE_PARSING = "pe_parsing"
    ELF_PARSING = "elf_parsing"
    STRING_EXTRACTION = "string_extraction"
    SYMBOL_EXTRACTION = "symbol_extraction"
    DISASSEMBLY = "disassembly"
    FUNCTION_RECOVERY = "function_recovery"
    CALL_GRAPH_RECOVERY = "call_graph_recovery"


# Capabilities currently exposed by the native implementation.
NATIVE_ANALYSIS_CAPABILITIES = (
    AnalysisCapability.BINARY_DETECTION,
    AnalysisCapability.PE_PARSING,
    AnalysisCapability.ELF_PARSING,
    AnalysisCapability.STRING_EXTRACTION,
    AnalysisCapability.SYMBOL_EXTRACTION,
)

# Planned capabilities are deliberately not advertised as implemented.
PLANNED_ANALYSIS_CAPABILITIES = (
    AnalysisCapability.DISASSEMBLY,
    AnalysisCapability.FUNCTION_RECOVERY,
    AnalysisCapability.CALL_GRAPH_RECOVERY,
)


def get_analysis_capabilities() -> tuple[AnalysisCapability, ...]:
    """Return capabilities currently exposed by the native layer."""
    return NATIVE_ANALYSIS_CAPABILITIES


__all__ = [
    "AnalysisStage",
    "AnalysisCapability",
    "NATIVE_ANALYSIS_CAPABILITIES",
    "PLANNED_ANALYSIS_CAPABILITIES",
    "get_analysis_capabilities",
]
