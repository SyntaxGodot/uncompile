"""Reporting utilities for archive pipeline results."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from uncompile.extraction.archive_pipeline import ArchivePipelineResult


class ArchivePipelineReportError(RuntimeError):
    """Raised when an archive pipeline report cannot be generated."""


def _serialize(value: Any) -> Any:
    """Convert common Python objects into JSON-compatible values."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, Path):
        return str(value)

    if isinstance(value, Enum):
        return value.value

    if is_dataclass(value):
        return _serialize(asdict(value))

    if isinstance(value, dict):
        return {
            str(key): _serialize(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set, frozenset)):
        return [_serialize(item) for item in value]

    if hasattr(value, "to_dict"):
        return _serialize(value.to_dict())

    if hasattr(value, "model_dump"):
        return _serialize(value.model_dump())

    if hasattr(value, "__dict__"):
        return _serialize(vars(value))

    return str(value)


def pipeline_result_to_dict(
    result: ArchivePipelineResult,
) -> dict[str, Any]:
    """Return a complete JSON-compatible pipeline representation."""
    return {
        "archive_path": result.archive_path,
        "accepted": result.accepted,
        "errors": list(result.errors),
        "inspection": _serialize(result.inspection),
        "validation": _serialize(result.validation),
        "manifest": _serialize(result.manifest),
        "policy_evaluation": _serialize(result.policy_evaluation),
        "inventory": _serialize(result.inventory),
    }


def render_pipeline_json(
    result: ArchivePipelineResult,
    *,
    indent: int = 2,
) -> str:
    """Render a pipeline result as JSON."""
    if indent < 0:
        raise ValueError("indent cannot be negative")

    return json.dumps(
        pipeline_result_to_dict(result),
        indent=indent,
        ensure_ascii=False,
        sort_keys=True,
    ) + "\n"


def render_pipeline_markdown(
    result: ArchivePipelineResult,
) -> str:
    """Render a human-readable archive pipeline report."""
    status = "ACCEPTED" if result.accepted else "REJECTED"

    lines = [
        "# Archive Analysis Report",
        "",
        f"- **Archive:** `{result.archive_path}`",
        f"- **Pipeline status:** {status}",
        "",
        "## Validation",
        "",
    ]

    validation = _serialize(result.validation)

    if isinstance(validation, dict):
        for key, value in validation.items():
            lines.append(f"- **{key}:** `{value}`")
    else:
        lines.append(f"- `{validation}`")

    lines.extend(["", "## Security Policy", ""])

    if result.policy_evaluation is None:
        lines.append("No archive policy was configured.")
    else:
        policy = _serialize(result.policy_evaluation)

        if isinstance(policy, dict):
            for key, value in policy.items():
                lines.append(f"- **{key}:** `{value}`")
        else:
            lines.append(f"- `{policy}`")

    lines.extend(["", "## Inventory", ""])

    if result.inventory is None:
        lines.append("Inventory was not generated.")
    else:
        inventory = _serialize(result.inventory)

        if isinstance(inventory, dict):
            for key, value in inventory.items():
                lines.append(f"- **{key}:** `{value}`")
        else:
            lines.append(f"- `{inventory}`")

    lines.extend(["", "## Pipeline Errors", ""])

    if result.errors:
        lines.extend(f"- {error}" for error in result.errors)
    else:
        lines.append("No pipeline errors were reported.")

    lines.append("")
    return "\n".join(lines)


def _atomic_write(path: Path, content: str) -> Path:
    """Write text atomically in the destination directory."""
    path.parent.mkdir(parents=True, exist_ok=True)

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )

    try:
        with os.fdopen(
            descriptor,
            "w",
            encoding="utf-8",
            newline="\n",
        ) as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_name, path)
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise

    return path


def save_pipeline_json(
    result: ArchivePipelineResult,
    destination: str | Path,
) -> Path:
    """Save a pipeline report as JSON."""
    try:
        return _atomic_write(
            Path(destination),
            render_pipeline_json(result),
        )
    except (OSError, TypeError, ValueError) as exc:
        raise ArchivePipelineReportError(
            f"Could not save JSON report: {exc}"
        ) from exc


def save_pipeline_markdown(
    result: ArchivePipelineResult,
    destination: str | Path,
) -> Path:
    """Save a pipeline report as Markdown."""
    try:
        return _atomic_write(
            Path(destination),
            render_pipeline_markdown(result),
        )
    except OSError as exc:
        raise ArchivePipelineReportError(
            f"Could not save Markdown report: {exc}"
        ) from exc


def create_pipeline_reports(
    result: ArchivePipelineResult,
    output_directory: str | Path,
    *,
    basename: str = "archive-analysis",
) -> tuple[Path, Path]:
    """Create both Markdown and JSON reports."""
    if not basename or Path(basename).name != basename:
        raise ValueError("basename must be a plain filename stem")

    output = Path(output_directory)

    markdown_path = save_pipeline_markdown(
        result,
        output / f"{basename}.md",
    )

    json_path = save_pipeline_json(
        result,
        output / f"{basename}.json",
    )

    return markdown_path, json_path
