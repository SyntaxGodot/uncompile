"""Tests for the analysis stage registry."""

from __future__ import annotations

import pytest

from uncompile.analysis.base import AnalysisStage
from uncompile.analysis.registry import StageRegistry


class DummyStage(AnalysisStage):
    """Minimal stage implementation for registry tests."""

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
        description="Extract symbols.",
        dependencies=("metadata",),
        tags=("symbols",),
    )
    return registry


def test_register_and_get_stage() -> None:
    registry = StageRegistry()
    stage = DummyStage("metadata")

    registry.register(stage)

    assert registry.get("metadata") is stage
    assert registry.contains("metadata")
    assert len(registry) == 1


def test_duplicate_registration_is_rejected() -> None:
    registry = StageRegistry()
    registry.register(DummyStage("metadata"))

    with pytest.raises(ValueError, match="already registered"):
        registry.register(DummyStage("metadata"))


def test_replace_registration() -> None:
    registry = StageRegistry()
    original = DummyStage("metadata")
    replacement = DummyStage("metadata")

    registry.register(original)
    registry.register(replacement, replace=True)

    assert registry.get("metadata") is replacement


def test_unknown_stage_raises_key_error() -> None:
    registry = StageRegistry()

    with pytest.raises(KeyError, match="Unknown analysis stage"):
        registry.get("missing")


def test_stage_descriptors_are_sorted() -> None:
    registry = make_registry()

    names = [item.name for item in registry.list_stages()]

    assert names == ["metadata", "strings", "symbols"]


def test_dependency_resolution() -> None:
    registry = make_registry()

    stages = registry.resolve_order(("strings", "symbols"))
    names = [stage.name for stage in stages]

    assert names == ["metadata", "strings", "symbols"]


def test_all_registered_stages_are_resolved() -> None:
    registry = make_registry()

    names = [
        stage.name
        for stage in registry.resolve_order()
    ]

    assert names == ["metadata", "strings", "symbols"]


def test_unknown_selected_stage_is_rejected() -> None:
    registry = make_registry()

    with pytest.raises(ValueError, match="Unknown stages"):
        registry.resolve_order(("unknown",))


def test_missing_dependency_is_rejected() -> None:
    registry = StageRegistry()
    registry.register(
        DummyStage("strings"),
        dependencies=("metadata",),
    )

    with pytest.raises(ValueError, match="Missing stage dependency"):
        registry.resolve_order()


def test_circular_dependency_is_rejected() -> None:
    registry = StageRegistry()
    registry.register(
        DummyStage("metadata"),
        dependencies=("strings",),
    )
    registry.register(
        DummyStage("strings"),
        dependencies=("metadata",),
    )

    with pytest.raises(ValueError, match="Circular stage dependency"):
        registry.resolve_order()


def test_unregister_stage() -> None:
    registry = StageRegistry()
    registry.register(DummyStage("metadata"))

    assert registry.unregister("metadata") is True
    assert registry.contains("metadata") is False
    assert len(registry) == 0


def test_unregister_unknown_stage_returns_false() -> None:
    registry = StageRegistry()

    assert registry.unregister("missing") is False


def test_dependency_prevents_unsafe_removal() -> None:
    registry = make_registry()

    with pytest.raises(ValueError, match="required by"):
        registry.unregister("metadata")


def test_clear_registry() -> None:
    registry = make_registry()

    registry.clear()

    assert len(registry) == 0
    assert registry.list_stages() == []


def test_empty_stage_name_is_rejected() -> None:
    registry = StageRegistry()

    with pytest.raises(ValueError, match="cannot be empty"):
        registry.register(DummyStage("   "))


def test_default_stage_name_is_rejected() -> None:
    registry = StageRegistry()

    with pytest.raises(ValueError, match="meaningful name"):
        registry.register(DummyStage("analysis_stage"))
