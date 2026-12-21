"""Execution engine for registered analysis stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from time import perf_counter

from uncompile.analysis.base import (
    AnalysisContext,
    PipelineResult,
    StageResult,
    StageStatus,
)
from uncompile.analysis.registry import StageRegistry, registry


@dataclass(frozen=True, slots=True)
class EngineOptions:
    """Configuration for analysis pipeline execution."""

    stop_on_failure: bool = False
    continue_on_error: bool = True
    selected_stages: tuple[str, ...] | None = None


@dataclass
class EngineResult:
    """Detailed result of an analysis engine execution."""

    pipeline: PipelineResult
    execution_order: list[str] = field(default_factory=list)
    skipped_stages: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def succeeded(self) -> bool:
        return self.pipeline.succeeded

    @property
    def failed(self) -> bool:
        return any(
            result.status == StageStatus.FAILED
            for result in self.pipeline.stages
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "pipeline": self.pipeline.to_dict(),
            "execution_order": list(self.execution_order),
            "skipped_stages": list(self.skipped_stages),
            "duration_seconds": self.duration_seconds,
            "succeeded": self.succeeded,
            "failed": self.failed,
        }


class AnalysisEngine:
    """Execute registered analysis stages against an analysis context."""

    def __init__(
        self,
        stage_registry: StageRegistry | None = None,
        options: EngineOptions | None = None,
    ) -> None:
        self.registry = stage_registry or registry
        self.options = options or EngineOptions()

    def run(self, context: AnalysisContext) -> EngineResult:
        """Execute the selected stages in dependency order."""
        started = perf_counter()

        stages = self.registry.resolve_order(
            self.options.selected_stages
        )

        results: list[StageResult[object]] = []
        execution_order: list[str] = []
        skipped: list[str] = []
        failed = False

        for stage in stages:
            name = stage.name

            if failed and self.options.stop_on_failure:
                skipped.append(name)
                continue

            if failed and not self.options.continue_on_error:
                skipped.append(name)
                continue

            execution_order.append(name)
            result = stage.execute(context)
            results.append(result)

            if result.status == StageStatus.FAILED:
                failed = True

        pipeline = PipelineResult(
            source_path=context.source_path,
            source_sha256=context.sha256,
            stages=results,
        )

        return EngineResult(
            pipeline=pipeline,
            execution_order=execution_order,
            skipped_stages=skipped,
            duration_seconds=perf_counter() - started,
        )


def run_analysis(
    context: AnalysisContext,
    *,
    stage_registry: StageRegistry | None = None,
    options: EngineOptions | None = None,
) -> EngineResult:
    """Convenience function for running an analysis pipeline."""
    engine = AnalysisEngine(
        stage_registry=stage_registry,
        options=options,
    )
    return engine.run(context)
