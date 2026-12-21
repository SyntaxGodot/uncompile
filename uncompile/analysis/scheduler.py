"""Priority-based scheduling for analysis pipeline stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from uncompile.analysis.planner import AnalysisPlan
from uncompile.analysis.registry import StageRegistry, registry


class SchedulingPolicy(str, Enum):
    """Supported stage scheduling policies."""

    PRIORITY = "priority"
    FIFO = "fifo"
    REVERSE_PRIORITY = "reverse_priority"


@dataclass(frozen=True, slots=True)
class SchedulerLimits:
    """Limits applied when preparing an execution schedule."""

    max_stages: int = 256
    max_estimated_memory_mb: int = 4096
    max_concurrent_stages: int = 1

    def __post_init__(self) -> None:
        if self.max_stages < 1:
            raise ValueError("max_stages must be at least 1.")

        if self.max_estimated_memory_mb < 1:
            raise ValueError(
                "max_estimated_memory_mb must be at least 1."
            )

        if self.max_concurrent_stages < 1:
            raise ValueError(
                "max_concurrent_stages must be at least 1."
            )


@dataclass(frozen=True, slots=True)
class StageScheduleEntry:
    """A scheduled analysis stage."""

    name: str
    position: int
    priority: int
    estimated_memory_mb: int
    dependencies: tuple[str, ...] = ()


@dataclass
class ExecutionSchedule:
    """Resolved execution schedule."""

    entries: list[StageScheduleEntry] = field(default_factory=list)
    policy: SchedulingPolicy = SchedulingPolicy.PRIORITY
    warnings: list[str] = field(default_factory=list)

    @property
    def stage_names(self) -> list[str]:
        return [entry.name for entry in self.entries]

    @property
    def total_estimated_memory_mb(self) -> int:
        return sum(
            entry.estimated_memory_mb
            for entry in self.entries
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "policy": self.policy.value,
            "entries": [
                {
                    "name": entry.name,
                    "position": entry.position,
                    "priority": entry.priority,
                    "estimated_memory_mb": entry.estimated_memory_mb,
                    "dependencies": list(entry.dependencies),
                }
                for entry in self.entries
            ],
            "total_estimated_memory_mb": (
                self.total_estimated_memory_mb
            ),
            "warnings": list(self.warnings),
        }


class AnalysisScheduler:
    """Create dependency-safe execution schedules."""

    def __init__(
        self,
        stage_registry: StageRegistry | None = None,
        limits: SchedulerLimits | None = None,
    ) -> None:
        self.registry = stage_registry or registry
        self.limits = limits or SchedulerLimits()

    def schedule(
        self,
        plan: AnalysisPlan,
        *,
        policy: SchedulingPolicy = SchedulingPolicy.PRIORITY,
        priorities: dict[str, int] | None = None,
        memory_estimates: dict[str, int] | None = None,
    ) -> ExecutionSchedule:
        """Create an execution schedule from an analysis plan."""
        priorities = priorities or {}
        memory_estimates = memory_estimates or {}

        planned_names = plan.stage_names

        if len(planned_names) > self.limits.max_stages:
            raise ValueError(
                f"Plan contains {len(planned_names)} stages; "
                f"limit is {self.limits.max_stages}."
            )

        if len(set(planned_names)) != len(planned_names):
            raise ValueError("Analysis plan contains duplicate stages.")

        planned_set = set(planned_names)
        original_positions = {
            name: index for index, name in enumerate(planned_names)
        }

        metadata = {
            name: self.registry.describe(name)
            for name in planned_names
        }

        estimates: dict[str, int] = {}

        for name in planned_names:
            estimate = memory_estimates.get(name, 64)

            if estimate < 0:
                raise ValueError(
                    f"Memory estimate for {name!r} cannot be negative."
                )

            estimates[name] = estimate

        total_memory = sum(estimates.values())

        if total_memory > self.limits.max_estimated_memory_mb:
            raise ValueError(
                "Estimated memory exceeds scheduler limit: "
                f"{total_memory} MB > "
                f"{self.limits.max_estimated_memory_mb} MB."
            )

        stage_priorities = {
            name: priorities.get(name, 0)
            for name in planned_names
        }

        for name, priority in stage_priorities.items():
            if not isinstance(priority, int):
                raise TypeError(
                    f"Priority for {name!r} must be an integer."
                )

        dependencies = {
            name: tuple(
                dependency
                for dependency in metadata[name].dependencies
                if dependency in planned_set
            )
            for name in planned_names
        }

        # A dependency must always execute before its dependent stage.
        # Priorities therefore influence only currently ready stages.
        remaining = set(planned_names)
        completed: set[str] = set()
        ordered: list[str] = []

        while remaining:
            ready = [
                name
                for name in remaining
                if set(dependencies[name]).issubset(completed)
            ]

            if not ready:
                raise ValueError(
                    "Unable to schedule stages: unresolved dependencies "
                    "or a dependency cycle exists."
                )

            if policy == SchedulingPolicy.PRIORITY:
                ready.sort(
                    key=lambda name: (
                        -stage_priorities[name],
                        original_positions[name],
                        name,
                    )
                )
            elif policy == SchedulingPolicy.REVERSE_PRIORITY:
                ready.sort(
                    key=lambda name: (
                        stage_priorities[name],
                        original_positions[name],
                        name,
                    )
                )
            elif policy == SchedulingPolicy.FIFO:
                ready.sort(
                    key=lambda name: (
                        original_positions[name],
                        name,
                    )
                )
            else:
                raise ValueError(
                    f"Unsupported scheduling policy: {policy}"
                )

            selected = ready[0]
            ordered.append(selected)
            completed.add(selected)
            remaining.remove(selected)

        entries = [
            StageScheduleEntry(
                name=name,
                position=index,
                priority=stage_priorities[name],
                estimated_memory_mb=estimates[name],
                dependencies=dependencies[name],
            )
            for index, name in enumerate(ordered)
        ]

        warnings: list[str] = []

        if self.limits.max_concurrent_stages > 1:
            warnings.append(
                "Concurrency capacity is configured, but this schedule "
                "is sequential. Parallel execution is not implemented."
            )

        return ExecutionSchedule(
            entries=entries,
            policy=policy,
            warnings=warnings,
        )


def create_schedule(
    plan: AnalysisPlan,
    *,
    stage_registry: StageRegistry | None = None,
    policy: SchedulingPolicy = SchedulingPolicy.PRIORITY,
    priorities: dict[str, int] | None = None,
    memory_estimates: dict[str, int] | None = None,
    limits: SchedulerLimits | None = None,
) -> ExecutionSchedule:
    """Convenience function for creating an execution schedule."""
    scheduler = AnalysisScheduler(
        stage_registry=stage_registry,
        limits=limits,
    )

    return scheduler.schedule(
        plan,
        policy=policy,
        priorities=priorities,
        memory_estimates=memory_estimates,
    )
