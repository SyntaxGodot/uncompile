"""Tests for the analysis execution engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from uncompile.analysis.base import (
    AnalysisContext,
    AnalysisStage,
    StageStatus,
)
from uncompile.analysis.engine import (
    AnalysisEngine,
    EngineOptions,
    run_analysis,
)
from uncompile.analysis.registry import StageRegistry


class DummyStage(AnalysisStage):
    """Stage that records execution and optionally fails."""

    def __init__(
        self,
        name: str,
        events: list[str],
        *,
        should_fail: bool = False,
    ) -> None:
        self.name = name
        self.events = events
        self.should_fail = should_fail

    def run(self, context):
        self.events.append(self.name)

        if self.should_fail:
            raise RuntimeError(f"{self.name} failed")

        return {"stage": self.name, "success": True}


def make_context() -> AnalysisContext:
    return AnalysisContext(
        source_path=Path("sample.bin"),
        source_size=128,
        sha256="a" * 64,
    )


def make_registry(
    events: list[str],
    *,
    failing_stage: str | None = None,
) -> StageRegistry:
    registry = StageRegistry()

    registry.register(
        DummyStage(
            "metadata",
            events,
            should_fail=failing_stage == "metadata",
        )
    )
    registry.register(
        DummyStage(
            "strings",
            events,
            should_fail=failing_stage == "strings",
        ),
        dependencies=("metadata",),
    )
    registry.register(
        DummyStage(
            "symbols",
            events,
            should_fail=failing_stage == "symbols",
        ),
        dependencies=("metadata",),
    )

    return registry


def test_engine_executes_stages_in_dependency_order() -> None:
    events: list[str] = []
    engine = AnalysisEngine(make_registry(events))

    result = engine.run(make_context())

    assert events == ["metadata", "strings", "symbols"]
    assert result.execution_order == events
    assert result.skipped_stages == []


def test_engine_collects_successful_stage_results() -> None:
    events: list[str] = []
    engine = AnalysisEngine(make_registry(events))

    result = engine.run(make_context())

    assert result.succeeded is True
    assert result.failed is False
    assert len(result.pipeline.stages) == 3

    assert all(
        stage.status == StageStatus.SUCCESS
        for stage in result.pipeline.stages
    )


def test_engine_records_stage_failure() -> None:
    events: list[str] = []
    engine = AnalysisEngine(
        make_registry(events, failing_stage="strings")
    )

    result = engine.run(make_context())

    assert result.failed is True
    assert result.pipeline.stages[1].status == StageStatus.FAILED


def test_engine_continues_after_failure_by_default() -> None:
    events: list[str] = []
    engine = AnalysisEngine(
        make_registry(events, failing_stage="strings")
    )

    engine.run(make_context())

    assert events == ["metadata", "strings", "symbols"]


def test_stop_on_failure_skips_remaining_stages() -> None:
    events: list[str] = []
    engine = AnalysisEngine(
        make_registry(events, failing_stage="strings"),
        EngineOptions(stop_on_failure=True),
    )

    result = engine.run(make_context())

    assert events == ["metadata", "strings"]
    assert result.skipped_stages == ["symbols"]
    assert result.execution_order == ["metadata", "strings"]


def test_continue_on_error_false_stops_after_failure() -> None:
    events: list[str] = []
    engine = AnalysisEngine(
        make_registry(events, failing_stage="strings"),
        EngineOptions(continue_on_error=False),
    )

    result = engine.run(make_context())

    assert events == ["metadata", "strings"]
    assert result.skipped_stages == ["symbols"]


def test_selected_stages_include_dependencies() -> None:
    events: list[str] = []
    engine = AnalysisEngine(
        make_registry(events),
        EngineOptions(selected_stages=("strings",)),
    )

    result = engine.run(make_context())

    assert events == ["metadata", "strings"]
    assert result.execution_order == ["metadata", "strings"]


def test_engine_preserves_source_identity() -> None:
    events: list[str] = []
    context = make_context()

    result = AnalysisEngine(make_registry(events)).run(context)

    assert result.pipeline.source_path == context.source_path
    assert result.pipeline.source_sha256 == context.sha256


def test_engine_reports_duration() -> None:
    events: list[str] = []
    result = AnalysisEngine(make_registry(events)).run(make_context())

    assert result.duration_seconds >= 0


def test_engine_result_can_be_serialized() -> None:
    events: list[str] = []
    result = AnalysisEngine(make_registry(events)).run(make_context())

    serialized = result.to_dict()

    assert serialized["succeeded"] is True
    assert serialized["failed"] is False
    assert serialized["execution_order"] == events
    assert len(serialized["pipeline"]["stages"]) == 3


def test_run_analysis_convenience_function() -> None:
    events: list[str] = []
    result = run_analysis(
        make_context(),
        stage_registry=make_registry(events),
    )

    assert result.succeeded is True
    assert events == ["metadata", "strings", "symbols"]


def test_empty_registry_produces_empty_pipeline() -> None:
    result = AnalysisEngine(StageRegistry()).run(make_context())

    assert result.pipeline.stages == []
    assert result.execution_order == []
    assert result.skipped_stages == []
    assert result.succeeded is False
