"""Tests for objective-driven analysis planning."""

from __future__ import annotations

import pytest

from uncompile.analysis.base import AnalysisStage
from uncompile.analysis.planner import (
    AnalysisPlanner,
    create_analysis_plan,
)
from uncompile.analysis.registry import StageRegistry


class DummyStage(AnalysisStage):
    """Minimal stage for planner tests."""

    def __init__(self, name: str) -> None:
        self.name = name

    def run(self, context):
        return {"stage": self.name}


def make_registry() -> StageRegistry:
    registry = StageRegistry()

    registry.register(
        DummyStage("metadata"),
        description="Extract binary metadata.",
        tags=("metadata",),
    )
    registry.register(
        DummyStage("strings"),
        description="Extract embedded strings.",
        dependencies=("metadata",),
        tags=("strings",),
    )
    registry.register(
        DummyStage("symbols"),
        description="Extract binary symbols.",
        dependencies=("metadata",),
        tags=("symbols",),
    )
    registry.register(
        DummyStage("resources"),
        description="Extract embedded resources.",
        dependencies=("metadata",),
        tags=("resources",),
    )

    return registry


def test_plan_selects_matching_objective() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(["strings"])

    assert plan.stage_names == ["metadata", "strings"]
    assert plan.objectives[0].name == "strings"


def test_plan_resolves_multiple_objectives() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(["strings", "symbols"])

    assert plan.stage_names == ["metadata", "strings", "symbols"]


def test_plan_includes_shared_dependencies_only_once() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(["strings", "symbols", "resources"])

    assert plan.stage_names.count("metadata") == 1
    assert plan.stage_names == [
        "metadata",
        "resources",
        "strings",
        "symbols",
    ]


def test_plan_supports_objective_tags() -> None:
    registry = StageRegistry()
    registry.register(
        DummyStage("function_analysis"),
        tags=("objective:functions",),
    )

    plan = AnalysisPlanner(registry).plan(["functions"])

    assert plan.stage_names == ["function_analysis"]


def test_full_objective_selects_all_enabled_stages() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(["full"])

    assert plan.stage_names == [
        "metadata",
        "resources",
        "strings",
        "symbols",
    ]


def test_explicit_stages_can_be_selected_without_objectives() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan([], explicit_stages=["strings"])

    assert plan.stage_names == ["metadata", "strings"]
    assert any("Explicitly selected" in item for item in plan.warnings)


def test_explicit_and_objective_selection_are_combined() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(
        ["symbols"],
        explicit_stages=["resources"],
    )

    assert plan.stage_names == [
        "metadata",
        "resources",
        "symbols",
    ]


def test_unknown_objective_is_rejected() -> None:
    planner = AnalysisPlanner(make_registry())

    with pytest.raises(ValueError, match="Unsupported objectives"):
        planner.plan(["unknown"])


def test_missing_objective_implementation_is_rejected() -> None:
    planner = AnalysisPlanner(make_registry())

    with pytest.raises(ValueError, match="No registered stage supports"):
        planner.plan(["disassembly"])


def test_empty_request_is_rejected() -> None:
    planner = AnalysisPlanner(make_registry())

    with pytest.raises(ValueError, match="At least one objective"):
        planner.plan([])


def test_explicit_unknown_stage_is_rejected() -> None:
    planner = AnalysisPlanner(make_registry())

    with pytest.raises(ValueError, match="Unknown stages"):
        planner.plan([], explicit_stages=["missing"])


def test_plan_contains_stage_descriptions() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(["metadata"])

    metadata = next(
        stage for stage in plan.stages
        if stage.name == "metadata"
    )

    assert metadata.description == "Extract binary metadata."


def test_plan_serialization() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(["strings"])
    serialized = plan.to_dict()

    assert serialized["is_empty"] is False
    assert serialized["objectives"][0]["name"] == "strings"
    assert serialized["stages"][0]["name"] == "metadata"


def test_convenience_function() -> None:
    plan = create_analysis_plan(
        ["symbols"],
        stage_registry=make_registry(),
    )

    assert plan.stage_names == ["metadata", "symbols"]


def test_duplicate_objectives_are_removed() -> None:
    planner = AnalysisPlanner(make_registry())

    plan = planner.plan(["strings", "strings"])

    assert len(plan.objectives) == 1
    assert plan.stage_names == ["metadata", "strings"]
