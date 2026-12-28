"""JSON and Markdown reports for audit archive retention operations."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from .archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionResult,
)


class AuditArchiveRetentionReportError(Exception):
    """Raised when a retention report cannot be rendered or saved."""


def build_retention_report(
    result: AuditArchiveRetentionResult,
) -> dict[str, object]:
    """Build a serializable retention report."""
    if not isinstance(result, AuditArchiveRetentionResult):
        raise TypeError("result must be an AuditArchiveRetentionResult.")

    return {
        "report_version": 1,
        "summary": {
            "examined_count": result.examined_count,
            "retained_count": len(result.retained),
            "expired_count": result.expired_count,
            "deleted_count": result.deleted_count,
            "bytes_before": result.bytes_before,
            "bytes_after": result.bytes_after,
            "bytes_reclaimed": result.bytes_before - result.bytes_after,
            "dry_run": result.dry_run,
        },
        "retained": list(result.retained),
        "expired": list(result.expired),
        "deleted": list(result.deleted),
    }


def render_retention_report_json(
    result: AuditArchiveRetentionResult,
    *,
    indent: int = 2,
) -> str:
    """Render a retention result as deterministic JSON."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        payload = build_retention_report(result)
        return json.dumps(
            payload,
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n"
    except (TypeError, ValueError) as exc:
        raise AuditArchiveRetentionReportError(
            f"Could not render retention JSON: {exc}"
        ) from exc


def render_retention_report_markdown(
    result: AuditArchiveRetentionResult,
) -> str:
    """Render a retention result as Markdown."""
    try:
        payload = build_retention_report(result)
    except (TypeError, ValueError) as exc:
        raise AuditArchiveRetentionReportError(
            f"Could not build retention Markdown: {exc}"
        ) from exc

    summary = payload["summary"]
    assert isinstance(summary, dict)

    mode = "DRY RUN — no files were deleted" if summary["dry_run"] else "APPLIED"

    lines = [
        "# Audit Archive Retention Report",
        "",
        f"**Mode:** {mode}",
        "",
        "## Summary",
        "",
        f"- Examined: {summary['examined_count']}",
        f"- Retained: {summary['retained_count']}",
        f"- Expired: {summary['expired_count']}",
        f"- Deleted: {summary['deleted_count']}",
        f"- Bytes before: {summary['bytes_before']}",
        f"- Bytes after: {summary['bytes_after']}",
        f"- Bytes reclaimed: {summary['bytes_reclaimed']}",
    ]

    for title, key in (
        ("Retained Archives", "retained"),
        ("Expired Archives", "expired"),
        ("Deleted Archives", "deleted"),
    ):
        lines.extend(["", f"## {title}", ""])
        paths = payload[key]
        if not paths:
            lines.append("None.")
        else:
            lines.extend(f"- `{str(path).replace('`', '')}`" for path in paths)

    return "\n".join(lines) + "\n"


def save_retention_report(
    content: str,
    output_path: str | Path,
) -> Path:
    """Atomically save a retention report."""
    if not isinstance(content, str):
        raise TypeError("content must be a string.")

    destination = Path(output_path)
    temporary: str | None = None

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = stream.name
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary, destination)
        temporary = None
        return destination

    except OSError as exc:
        raise AuditArchiveRetentionReportError(
            f"Could not save retention report to {destination}: {exc}"
        ) from exc

    finally:
        if temporary is not None:
            try:
                Path(temporary).unlink(missing_ok=True)
            except OSError:
                pass


def write_retention_report_json(
    result: AuditArchiveRetentionResult,
    output_path: str | Path,
) -> Path:
    """Render and save a JSON retention report."""
    return save_retention_report(
        render_retention_report_json(result),
        output_path,
    )


def write_retention_report_markdown(
    result: AuditArchiveRetentionResult,
    output_path: str | Path,
) -> Path:
    """Render and save a Markdown retention report."""
    return save_retention_report(
        render_retention_report_markdown(result),
        output_path,
    )
