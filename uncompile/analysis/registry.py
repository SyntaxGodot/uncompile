"""Registry for discovering and managing analysis stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import RLock

from uncompile.analysis.base import AnalysisStage


@dataclass(frozen=True, slots=True)
class StageDescriptor:
    """Metadata describing a registered analysis stage."""

    name: str
    description: str
    dependencies: tuple[str, ...] = ()
    enabled: bool = True
    tags: tuple[str, ...] = ()


class StageRegistry:
    """Thread-safe registry of analysis stage implementations."""

    def __init__(self) -> None:
        self._stages: dict[str, AnalysisStage] = {}
        self._descriptors: dict[str, StageDescriptor] = {}
        self._lock = RLock()

    def register(
        self,
        stage: AnalysisStage,
        *,
        description: str = "",
        dependencies: tuple[str, ...] = (),
        tags: tuple[str, ...] = (),
        replace: bool = False,
    ) -> None:
        """Register an analysis stage."""
        name = stage.name.strip()

        if not name:
            raise ValueError("Stage name cannot be empty.")

        if name == "analysis_stage":
            raise ValueError("Stage must define a meaningful name.")

        if any(not item.strip() for item in dependencies):
            raise ValueError("Dependency names cannot be empty.")

        with self._lock:
            if name in self._stages and not replace:
                raise ValueError(f"Stage already registered: {name}")

            self._stages[name] = stage
            self._descriptors[name] = StageDescriptor(
                name=name,
                description=description.strip(),
                dependencies=tuple(dependencies),
                tags=tuple(tags),
            )

    def unregister(self, name: str) -> bool:
        """Remove a registered stage."""
        with self._lock:
            if name not in self._stages:
                return False

            dependents = [
                descriptor.name
                for descriptor in self._descriptors.values()
                if name in descriptor.dependencies
                and descriptor.name != name
            ]

            if dependents:
                raise ValueError(
                    f"Cannot remove {name!r}; required by: "
                    + ", ".join(sorted(dependents))
                )

            del self._stages[name]
            del self._descriptors[name]
            return True

    def get(self, name: str) -> AnalysisStage:
        """Retrieve a stage by its registered name."""
        with self._lock:
            try:
                return self._stages[name]
            except KeyError:
                raise KeyError(f"Unknown analysis stage: {name}") from None

    def describe(self, name: str) -> StageDescriptor:
        """Retrieve metadata for a stage."""
        with self._lock:
            try:
                return self._descriptors[name]
            except KeyError:
                raise KeyError(f"Unknown analysis stage: {name}") from None

    def contains(self, name: str) -> bool:
        """Check whether a stage is registered."""
        with self._lock:
            return name in self._stages

    def list_stages(self) -> list[StageDescriptor]:
        """Return descriptors in deterministic name order."""
        with self._lock:
            return [
                self._descriptors[name]
                for name in sorted(self._descriptors)
            ]

    def resolve_order(
        self,
        selected: tuple[str, ...] | None = None,
    ) -> list[AnalysisStage]:
        """Resolve dependencies and return a deterministic execution order."""
        with self._lock:
            requested = (
                set(self._stages)
                if selected is None
                else set(selected)
            )

            unknown = requested - self._stages.keys()
            if unknown:
                raise ValueError(
                    "Unknown stages: " + ", ".join(sorted(unknown))
                )

            resolved: set[str] = set()
            visiting: set[str] = set()
            ordered: list[str] = []

            def visit(name: str) -> None:
                if name in resolved:
                    return

                if name in visiting:
                    raise ValueError(
                        f"Circular stage dependency detected at {name!r}"
                    )

                if name not in self._stages:
                    raise ValueError(
                        f"Missing stage dependency: {name!r}"
                    )

                visiting.add(name)

                descriptor = self._descriptors[name]

                if not descriptor.enabled:
                    raise ValueError(
                        f"Required stage is disabled: {name!r}"
                    )

                for dependency in sorted(descriptor.dependencies):
                    visit(dependency)

                visiting.remove(name)
                resolved.add(name)
                ordered.append(name)

            for name in sorted(requested):
                visit(name)

            return [self._stages[name] for name in ordered]

    def __len__(self) -> int:
        """Return the number of registered stages."""
        with self._lock:
            return len(self._stages)

    def clear(self) -> None:
        """Remove all registered stages."""
        with self._lock:
            self._stages.clear()
            self._descriptors.clear()


registry = StageRegistry()
"""Default process-wide analysis-stage registry."""


def register_stage(
    stage: AnalysisStage,
    **kwargs: object,
) -> None:
    """Register a stage in the default registry."""
    registry.register(stage, **kwargs)


def get_stage(name: str) -> AnalysisStage:
    """Retrieve a stage from the default registry."""
    return registry.get(name)


def list_stages() -> list[StageDescriptor]:
    """List stages in the default registry."""
    return registry.list_stages()
