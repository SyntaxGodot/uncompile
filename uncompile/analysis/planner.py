"""Objective-driven planning for binary analysis pipelines."""

from __future__ import annotations

from dataclasses import dataclass, field

from uncompile.analysis.registry import StageRegistry, registry


SUPPORTED_OBJECTIVES = frozenset(
    {
        "metadata",
        "strings",
        "symbols",
        "sections",
        "resources",
        "functions",
        "disassembly",
        "control_flow",
        "security",
        "dependencies",
        "full",
    }
)


@dataclass(frozen=True, slots=True)
class AnalysisObjective:
    """A requested analysis goal."""

    name: str
    description: str = ""
    required_tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PlannedStage:
    """A stage selected for execution."""

    name: str
    description: str
    dependencies: tuple[str, ...]
    objectives: tuple[str, ...]


@dataclass
class AnalysisPlan:
    """A resolved analysis execution plan."""

    objectives: list[AnalysisObjective] = field(default_factory=list)
    stages: list[PlannedStage] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def stage_names(self) -> list[str]:
        return [stage.name for stage in self.stages]

    @property
    def is_empty(self) -> bool:
        return not self.stages

    def to_dict(self) -> dict[str, object]:
        return {
            "objectives": [
                {
                    "name": objective.name,
                    "description": objective.description,
                    "required_tags": list(objective.required_tags),
                }
                for objective in self.objectives
            ],
            "stages": [
                {
                    "name": stage.name,
                    "description": stage.description,
                    "dependencies": list(stage.dependencies),
                    "objectives": list(stage.objectives),
                }
                for stage in self.stages
            ],
            "warnings": list(self.warnings),
            "is_empty": self.is_empty,
        }


class AnalysisPlanner:
    """Build stage plans from analysis objectives and registry metadata."""

    def __init__(
        self,
        stage_registry: StageRegistry | None = None,
    ) -> None:
        self.registry = stage_registry or registry

    def plan(
        self,
        objectives: list[str] | tuple[str, ...],
        *,
        explicit_stages: list[str] | tuple[str, ...] = (),
    ) -> AnalysisPlan:
        """Resolve objectives into an ordered set of registered stages."""
        normalized = tuple(
            dict.fromkeys(name.strip().lower() for name in objectives)
        )

        if not normalized and not explicit_stages:
            raise ValueError("At least one objective or stage is required.")

        unknown = set(normalized) - SUPPORTED_OBJECTIVES
        if unknown:
            raise ValueError(
                "Unsupported objectives: " + ", ".join(sorted(unknown))
            )

        descriptors = self.registry.list_stages()
        selected: set[str] = set(explicit_stages)
        stage_objectives: dict[str, set[str]] = {}

        for objective in normalized:
            if objective == "full":
                matches = [
                    descriptor.name
                    for descriptor in descriptors
                    if descriptor.enabled
                ]
            else:
                matches = [
                    descriptor.name
                    for descriptor in descriptors
                    if descriptor.enabled
                    and (
                        objective in descriptor.tags
                        or f"objective:{objective}" in descriptor.tags
                    )
                ]

            if not matches:
                raise ValueError(
                    f"No registered stage supports objective: {objective}"
                )

            for name in matches:
                selected.add(name)
                stage_objectives.setdefault(name, set()).add(objective)

        if not selected:
            raise ValueError("No analysis stages were selected.")

        ordered_stages = self.registry.resolve_order(
            tuple(sorted(selected))
        )

        planned: list[PlannedStage] = []

        for stage in ordered_stages:
            descriptor = self.registry.describe(stage.name)

            planned.append(
                PlannedStage(
                    name=descriptor.name,
                    description=descriptor.description,
                    dependencies=descriptor.dependencies,
                    objectives=tuple(
                        sorted(stage_objectives.get(descriptor.name, set()))
                    ),
                )
            )

        plan_objectives = [
            AnalysisObjective(
                name=name,
                description=f"Analyze binary for {name.replace('_', ' ')}.",
                required_tags=(name,),
            )
            for name in normalized
        ]

        warnings: list[str] = []

        if explicit_stages:
            warnings.append(
                "Explicitly selected stages were included in the plan."
            )

        return AnalysisPlan(
            objectives=plan_objectives,
            stages=planned,
            warnings=warnings,
        )


def create_analysis_plan(
    objectives: list[str] | tuple[str, ...],
    *,
    stage_registry: StageRegistry | None = None,
    explicit_stages: list[str] | tuple[str, ...] = (),
) -> AnalysisPlan:
    """Convenience function for creating an analysis plan."""
    return AnalysisPlanner(stage_registry).plan(
        objectives,
        explicit_stages=explicit_stages,
    )
