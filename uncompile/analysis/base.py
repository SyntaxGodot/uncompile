"""Shared interfaces and result models for binary analysis stages."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Generic, TypeVar


T = TypeVar("T")


class StageStatus(str, Enum):
    """Execution status of an analysis stage."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    """Immutable input and configuration shared across analysis stages."""

    source_path: Path
    source_size: int
    sha256: str
    config: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_path(
        cls,
        path: Path,
        *,
        max_input_size: int = 512 * 1024 * 1024,
        config: Any = None,
    ) -> AnalysisContext:
        """Create an analysis context after validating and hashing a file."""
        source = path.expanduser().resolve(strict=True)

        if not source.is_file():
            raise ValueError(f"Input is not a regular file: {source}")

        size = source.stat().st_size

        if size <= 0:
            raise ValueError("Input file is empty.")

        if size > max_input_size:
            raise ValueError(
                f"Input exceeds maximum size of {max_input_size} bytes."
            )

        digest = hashlib.sha256()

        with source.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)

        return cls(
            source_path=source,
            source_size=size,
            sha256=digest.hexdigest(),
            config=config,
        )


@dataclass(slots=True)
class StageResult(Generic[T]):
    """Normalized result returned by an analysis stage."""

    stage: str
    status: StageStatus
    data: T | None = None
    duration_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    metrics: dict[str, int | float | str | bool] = field(default_factory=dict)

    @property
    def succeeded(self) -> bool:
        """Whether the stage produced a complete or partial result."""
        return self.status in {
            StageStatus.SUCCESS,
            StageStatus.PARTIAL,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the stage result into JSON-compatible data."""
        data = self.data

        if hasattr(data, "model_dump"):
            data = data.model_dump(mode="json")
        elif hasattr(data, "__dataclass_fields__"):
            from dataclasses import asdict

            data = asdict(data)

        return {
            "stage": self.stage,
            "status": self.status.value,
            "data": data,
            "duration_seconds": round(self.duration_seconds, 6),
            "warnings": list(self.warnings),
            "error": self.error,
            "metrics": dict(self.metrics),
        }


class AnalysisStage:
    """Base class for independently executable analysis stages."""

    name = "analysis_stage"

    def execute(self, context: AnalysisContext) -> StageResult[Any]:
        """Execute the stage and normalize its result and exceptions."""
        started = time.perf_counter()

        try:
            result = self.run(context)

            if isinstance(result, StageResult):
                result.duration_seconds = time.perf_counter() - started
                return result

            return StageResult(
                stage=self.name,
                status=StageStatus.SUCCESS,
                data=result,
                duration_seconds=time.perf_counter() - started,
            )

        except Exception as exc:
            return StageResult(
                stage=self.name,
                status=StageStatus.FAILED,
                duration_seconds=time.perf_counter() - started,
                error=f"{type(exc).__name__}: {exc}",
            )

    def run(self, context: AnalysisContext) -> Any:
        """Implement the actual analysis operation in subclasses."""
        raise NotImplementedError(
            f"{type(self).__name__} must implement run()."
        )


@dataclass(slots=True)
class PipelineResult:
    """Aggregate result of multiple analysis stages."""

    source_path: str
    source_sha256: str
    stages: list[StageResult[Any]] = field(default_factory=list)

    @property
    def succeeded(self) -> bool:
        """Whether at least one stage completed successfully."""
        return any(stage.succeeded for stage in self.stages)

    @property
    def failed_stages(self) -> list[str]:
        """Return the names of failed stages."""
        return [
            stage.stage
            for stage in self.stages
            if stage.status == StageStatus.FAILED
        ]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete pipeline result."""
        return {
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "succeeded": self.succeeded,
            "failed_stages": self.failed_stages,
            "stages": [stage.to_dict() for stage in self.stages],
        }


def timed_stage(
    name: str,
    operation: Callable[[], T],
) -> StageResult[T]:
    """Execute a callable and capture its duration and errors."""
    started = time.perf_counter()

    try:
        value = operation()

        return StageResult(
            stage=name,
            status=StageStatus.SUCCESS,
            data=value,
            duration_seconds=time.perf_counter() - started,
        )

    except Exception as exc:
        return StageResult(
            stage=name,
            status=StageStatus.FAILED,
            duration_seconds=time.perf_counter() - started,
            error=f"{type(exc).__name__}: {exc}",
        )
