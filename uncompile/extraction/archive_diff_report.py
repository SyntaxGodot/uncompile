"""Readable reports for archive manifest comparisons."""

from __future__ import annotations

import json

from pathlib import Path
from typing import Any

from uncompile.extraction.archive_diff import (
    ArchiveDiff,
    ArchiveDiffError,
    diff_archive_manifests,
)


class ArchiveDiffReportError(RuntimeError):
    """Raised when an archive diff report cannot be generated."""


def _format_bytes(value: int | None) -> str:
    if value is None:
        return "unknown"

    units = ("B", "KiB", "MiB", "GiB", "TiB")
    amount = float(value)

    for unit in units:
        if amount < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(amount)} {unit}"
            return f"{amount:.2f} {unit}"
        amount /= 1024

    return f"{value} B"


def _escape_cell(value: Any) -> str:
    text = str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _render_change_section(
    title: str,
    changes: tuple[Any, ...],
) -> list[str]:
    lines = [f"## {title}", ""]

    if not changes:
        lines.extend(["No changes.", ""])
        return lines

    lines.extend([
        "| Member | Previous name | Old size | New size | Details |",
        "|---|---|---:|---:|---|",
    ])

    for change in changes:
        details = ", ".join(change.details) if change.details else "—"

        lines.append(
            "| "
            + " | ".join(
                _escape_cell(value)
                for value in (
                    change.name,
                    change.old_name or "—",
                    _format_bytes(change.old_size),
                    _format_bytes(change.new_size),
                    details,
                )
            )
            + " |"
        )

    lines.append("")
    return lines


def render_archive_diff_markdown(
    diff: ArchiveDiff,
    *,
    include_unchanged: bool = False,
) -> str:
    """Render an ArchiveDiff as a Markdown report."""
    if not isinstance(diff, ArchiveDiff):
        raise TypeError("diff must be an ArchiveDiff instance")

    summary = diff.summary

    lines = [
        "# Archive Comparison Report",
        "",
        f"- **Previous archive:** `{_escape_cell(diff.old_archive)}`",
        f"- **New archive:** `{_escape_cell(diff.new_archive)}`",
        "",
        "## Summary",
        "",
        "| Change type | Count |",
        "|---|---:|",
    ]

    for label in ("added", "removed", "modified", "renamed", "unchanged"):
        lines.append(f"| {label.title()} | {summary[label]} |")

    lines.append("")

    sections = (
        ("Added members", diff.added),
        ("Removed members", diff.removed),
        ("Modified members", diff.modified),
        ("Renamed members", diff.renamed),
    )

    for title, changes in sections:
        lines.extend(_render_change_section(title, changes))

    if include_unchanged:
        lines.extend(
            _render_change_section("Unchanged members", diff.unchanged)
        )

    lines.extend([
        "## Interpretation",
        "",
        "- A modified member has the same archive name and occurrence "
        "but different recorded metadata or content hash.",
        "- A renamed member has a unique matching SHA-256 hash under "
        "different names.",
        "- Rename detection is evidence-based and may miss files without "
        "a computed hash.",
        "- An unchanged member has matching compared metadata.",
        "",
    ])

    return "\n".join(lines)


def render_archive_diff_json(diff: ArchiveDiff) -> str:
    """Render the complete comparison result as formatted JSON."""
    if not isinstance(diff, ArchiveDiff):
        raise TypeError("diff must be an ArchiveDiff instance")

    return json.dumps(
        diff.to_dict(),
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
    ) + "\n"


def save_archive_diff_report(
    diff: ArchiveDiff,
    output_path: str | Path,
    *,
    format: str | None = None,
    include_unchanged: bool = False,
) -> Path:
    """Save a Markdown or JSON archive comparison report atomically."""
    destination = Path(output_path)
    selected_format = (format or destination.suffix.lstrip(".")).lower()

    if selected_format in {"md", "markdown"}:
        content = render_archive_diff_markdown(
            diff,
            include_unchanged=include_unchanged,
        )
    elif selected_format == "json":
        content = render_archive_diff_json(diff)
    else:
        raise ArchiveDiffReportError(
            f"Unsupported report format: {selected_format!r}"
        )

    temporary = destination.with_name(destination.name + ".tmp")

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)

        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()

        temporary.replace(destination)

    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass

        raise ArchiveDiffReportError(
            f"Unable to write report to {destination}: {exc}"
        ) from exc

    return destination


def create_archive_diff_report(
    old_manifest_path: str | Path,
    new_manifest_path: str | Path,
    output_path: str | Path,
    *,
    format: str | None = None,
    include_unchanged: bool = False,
    detect_renames: bool = True,
) -> tuple[ArchiveDiff, Path]:
    """Compare two manifests and write the requested report."""
    try:
        diff = diff_archive_manifests(
            old_manifest_path,
            new_manifest_path,
            detect_renames=detect_renames,
        )

        report_path = save_archive_diff_report(
            diff,
            output_path,
            format=format,
            include_unchanged=include_unchanged,
        )

    except ArchiveDiffError as exc:
        raise ArchiveDiffReportError(str(exc)) from exc

    return diff, report_path
