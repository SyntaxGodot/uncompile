"""Shared validated data models for uncompile."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class BinaryFormat(str, Enum):
    """Supported binary container formats."""

    PE = "pe"
    ELF = "elf"
    MACH_O = "mach_o"
    WASM = "wasm"
    APK = "apk"
    UNKNOWN = "unknown"


class Architecture(str, Enum):
    """Recognized processor architectures."""

    X86 = "x86"
    X86_64 = "x86_64"
    ARM = "arm"
    ARM64 = "arm64"
    MIPS = "mips"
    POWERPC = "powerpc"
    RISCV = "riscv"
    WASM32 = "wasm32"
    WASM64 = "wasm64"
    UNKNOWN = "unknown"


class Endianness(str, Enum):
    """Byte order used by a binary."""

    LITTLE = "little"
    BIG = "big"
    UNKNOWN = "unknown"


class BinaryKind(str, Enum):
    """High-level executable or library classification."""

    EXECUTABLE = "executable"
    SHARED_LIBRARY = "shared_library"
    OBJECT = "object"
    STATIC_LIBRARY = "static_library"
    FIRMWARE = "firmware"
    UNKNOWN = "unknown"


class AnalysisStatus(str, Enum):
    """Lifecycle state of an analysis."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ConfidenceLevel(str, Enum):
    """Qualitative confidence assigned to an analysis finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    VERIFIED = "verified"


class BinaryMetadataModel(BaseModel):
    """Normalized metadata describing an input binary."""

    model_config = ConfigDict(extra="forbid")

    file_name: str
    file_size: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    format: BinaryFormat = BinaryFormat.UNKNOWN
    architecture: Architecture = Architecture.UNKNOWN
    endianness: Endianness = Endianness.UNKNOWN
    bitness: int | None = Field(default=None, ge=1, le=128)
    kind: BinaryKind = BinaryKind.UNKNOWN
    entry_point: int | None = Field(default=None, ge=0)
    image_base: int | None = Field(default=None, ge=0)
    sections_count: int = Field(default=0, ge=0)
    symbols_count: int = Field(default=0, ge=0)
    is_stripped: bool | None = None
    is_packed: bool | None = None


class SectionModel(BaseModel):
    """A binary section or segment."""

    model_config = ConfigDict(extra="forbid")

    name: str
    index: int = Field(ge=0)
    virtual_address: int = Field(default=0, ge=0)
    virtual_size: int = Field(default=0, ge=0)
    file_offset: int = Field(default=0, ge=0)
    file_size: int = Field(default=0, ge=0)
    permissions: list[str] = Field(default_factory=list)
    entropy: float | None = Field(default=None, ge=0.0, le=8.0)


class SymbolModel(BaseModel):
    """A normalized symbol recovered from a binary."""

    model_config = ConfigDict(extra="forbid")

    name: str
    demangled_name: str | None = None
    address: int = Field(default=0, ge=0)
    size: int = Field(default=0, ge=0)
    symbol_type: str = "unknown"
    binding: str = "unknown"
    visibility: str = "unknown"
    section_index: int | None = Field(default=None, ge=0)
    is_imported: bool = False
    is_exported: bool = False
    is_undefined: bool = False
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM


class StringModel(BaseModel):
    """A string extracted from binary data."""

    model_config = ConfigDict(extra="forbid")

    value: str
    file_offset: int = Field(ge=0)
    byte_length: int = Field(ge=0)
    encoding: str = "unknown"
    printable: bool = True
    null_terminated: bool = False


class FunctionModel(BaseModel):
    """A function discovered by a disassembler or analysis engine."""

    model_config = ConfigDict(extra="forbid")

    function_id: str
    name: str | None = None
    address: int = Field(ge=0)
    size: int = Field(default=0, ge=0)
    architecture: Architecture = Architecture.UNKNOWN
    calling_convention: str | None = None
    parameters: list[str] = Field(default_factory=list)
    callers: list[str] = Field(default_factory=list)
    callees: list[str] = Field(default_factory=list)
    pseudocode: str | None = None
    assembly: str | None = None
    confidence: ConfidenceLevel = ConfidenceLevel.LOW


class AnalysisWarning(BaseModel):
    """A non-fatal issue encountered during analysis."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    component: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class AnalysisResult(BaseModel):
    """Aggregate output from binary analysis."""

    model_config = ConfigDict(extra="forbid")

    analysis_id: str
    status: AnalysisStatus = AnalysisStatus.PENDING
    input_path: Path
    started_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    completed_at: datetime | None = None
    metadata: BinaryMetadataModel | None = None
    sections: list[SectionModel] = Field(default_factory=list)
    functions: list[FunctionModel] = Field(default_factory=list)
    symbols: list[SymbolModel] = Field(default_factory=list)
    strings: list[StringModel] = Field(default_factory=list)
    warnings: list[AnalysisWarning] = Field(default_factory=list)
    error: str | None = None


class ReconstructionArtifact(BaseModel):
    """A generated source or project artifact."""

    model_config = ConfigDict(extra="forbid")

    relative_path: str
    artifact_type: str
    content_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    size_bytes: int = Field(ge=0)
    generated: bool = True
    confidence: ConfidenceLevel = ConfidenceLevel.LOW


class VerificationResult(BaseModel):
    """Evidence gathered while comparing reconstructed behavior."""

    model_config = ConfigDict(extra="forbid")

    verification_id: str
    passed: bool
    test_name: str
    description: str = ""
    original_exit_code: int | None = None
    reconstructed_exit_code: int | None = None
    stdout_match: bool | None = None
    stderr_match: bool | None = None
    return_value_match: bool | None = None
    evidence: list[str] = Field(default_factory=list)


class ReconstructionReport(BaseModel):
    """Final report describing a reconstructed project."""

    model_config = ConfigDict(extra="forbid")

    reconstruction_id: str
    source_analysis_id: str
    status: AnalysisStatus = AnalysisStatus.PENDING
    output_directory: Path
    artifacts: list[ReconstructionArtifact] = Field(default_factory=list)
    verification_results: list[VerificationResult] = Field(
        default_factory=list
    )
    warnings: list[AnalysisWarning] = Field(default_factory=list)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    completed_at: datetime | None = None


__all__ = [
    "BinaryFormat",
    "Architecture",
    "Endianness",
    "BinaryKind",
    "AnalysisStatus",
    "ConfidenceLevel",
    "BinaryMetadataModel",
    "SectionModel",
    "SymbolModel",
    "StringModel",
    "FunctionModel",
    "AnalysisWarning",
    "AnalysisResult",
    "ReconstructionArtifact",
    "VerificationResult",
    "ReconstructionReport",
]
