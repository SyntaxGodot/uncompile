"""Export binary analysis reports as JSON or human-readable text."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from uncompile.analysis.pipeline import BinaryAnalysisReport


class ReportExportError(ValueError):
    """Raised when an analysis report cannot be exported."""


def _report_dict(report: BinaryAnalysisReport) -> dict[str, Any]:
    return report.model_dump(mode="json")


def render_json(
    report: BinaryAnalysisReport,
    *,
    indent: int = 2,
) -> str:
    """Serialize an analysis report as JSON."""
    if indent < 0 or indent > 8:
        raise ValueError("indent must be between 0 and 8")

    return json.dumps(
        _report_dict(report),
        indent=indent,
        ensure_ascii=False,
        sort_keys=True,
    )


def render_text(report: BinaryAnalysisReport) -> str:
    """Render an analysis report as a readable text document."""
    lines = [
        "UNCOMPILE — BINARY ANALYSIS REPORT",
        "=" * 42,
        "",
        f"Detected format: {report.binary_format}",
        "",
        "ANALYSIS STAGES",
        "-" * 42,
    ]

    for stage in report.stages:
        status = "SUCCESS" if stage.success else "FAILED"
        lines.append(
            f"{stage.stage}: {status} "
            f"({stage.item_count} items)"
        )

        if stage.error:
            lines.append(f"  Error: {stage.error}")

    lines.extend(
        [
            "",
            "RESULT COUNTS",
            "-" * 42,
            f"Strings: {len(report.strings)}",
            f"Symbols: {len(report.symbols)}",
            f"Sections: {len(report.sections)}",
        ]
    )

    if report.metadata:
        lines.extend(
            [
                "",
                "METADATA",
                "-" * 42,
            ]
        )

        for key, value in report.metadata.items():
            if value is not None:
                lines.append(f"{key}: {value}")

    if report.warnings:
        lines.extend(
            [
                "",
                "WARNINGS",
                "-" * 42,
            ]
        )

        for warning in report.warnings:
            lines.append(f"- {warning}")

    return "\n".join(lines) + "\n"


def save_report(
    report: BinaryAnalysisReport,
    destination: str | Path,
    *,
    format: str = "json",
    overwrite: bool = False,
) -> Path:
    """Save a report to a destination file."""
    path = Path(destination).expanduser()
    normalized_format = format.lower()

    if normalized_format not in {"json", "txt"}:
        raise ReportExportError(
            "Unsupported report format. Choose 'json' or 'txt'."
        )

    if path.exists() and not overwrite:
        raise FileExistsError(
            f"Report already exists: {path}"
        )

    path.parent.mkdir(parents=True, exist_ok=True)

    content = (
        render_json(report)
        if normalized_format == "json"
        else render_text(report)
    )

    try:
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ReportExportError(
            f"Could not write report: {exc}"
        ) from exc

    return path


__all__ = [
    "ReportExportError",
    "render_json",
    "render_text",
    "save_report",
]
