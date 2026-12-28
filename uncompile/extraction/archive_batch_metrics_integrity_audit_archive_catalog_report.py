"""JSON and Markdown reports for audit archive catalogs."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
)


class AuditArchiveCatalogReportError(Exception):
    """Raised when an archive catalog report cannot be generated or saved."""


def build_catalog_report(catalog: AuditArchiveCatalog) -> dict[str, Any]:
    """Build a JSON-compatible catalog report with aggregate statistics."""
    if not isinstance(catalog, AuditArchiveCatalog):
        raise TypeError("catalog must be an AuditArchiveCatalog.")

    entries = [entry.to_dict() for entry in catalog.entries]
    summary = {
        "archive_count": catalog.archive_count,
        "total_bytes": catalog.total_bytes,
        "verified_count": catalog.verified_count,
        "invalid_count": catalog.invalid_count,
        "unverified_count": sum(
            not entry.verification_performed for entry in catalog.entries
        ),
        "retention_eligible_count": sum(
            entry.retention_eligible for entry in catalog.entries
        ),
        "retention_ineligible_count": sum(
            not entry.retention_eligible for entry in catalog.entries
        ),
    }

    return {
        "report_version": 1,
        "active_log_path": catalog.active_log_path,
        "generated_at": catalog.generated_at,
        "summary": summary,
        "entries": entries,
    }


def render_catalog_report_json(
    catalog: AuditArchiveCatalog,
    *,
    indent: int = 2,
) -> str:
    """Render the catalog report as deterministic JSON."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        return json.dumps(
            build_catalog_report(catalog),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n"
    except (TypeError, ValueError) as exc:
        raise AuditArchiveCatalogReportError(
            f"Could not render catalog JSON: {exc}"
        ) from exc


def _markdown_escape(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_catalog_report_markdown(
    catalog: AuditArchiveCatalog,
) -> str:
    """Render a human-readable Markdown catalog report."""
    try:
        report = build_catalog_report(catalog)
        summary = report["summary"]
        lines = [
            "# Audit Archive Catalog",
            "",
            f"- **Active log:** `{_markdown_escape(catalog.active_log_path)}`",
            f"- **Generated:** {_markdown_escape(catalog.generated_at)}",
            "",
            "## Summary",
            "",
            f"- Archives: {summary['archive_count']}",
            f"- Total size: {summary['total_bytes']} bytes",
            f"- Verified: {summary['verified_count']}",
            f"- Invalid: {summary['invalid_count']}",
            f"- Unverified: {summary['unverified_count']}",
            f"- Retention eligible: {summary['retention_eligible_count']}",
            f"- Retention ineligible: {summary['retention_ineligible_count']}",
            "",
            "## Archives",
            "",
            "| Sequence | Archive | Records | Size (bytes) | Verification | Retention |",
            "|---:|---|---:|---:|---|---|",
        ]

        if not catalog.entries:
            lines.append("| — | No archives found | — | — | — | — |")

        for entry in catalog.entries:
            if not entry.verification_performed:
                verification = "Not checked"
            elif entry.cryptographic_valid:
                verification = "Valid"
            else:
                verification = "Invalid"

            retention = (
                ", ".join(entry.retention_reasons)
                if entry.retention_eligible
                else "Not eligible"
            )

            lines.append(
                "| "
                + " | ".join(
                    (
                        str(entry.sequence),
                        f"`{_markdown_escape(entry.path)}`",
                        str(entry.record_count),
                        str(entry.size_bytes),
                        verification,
                        _markdown_escape(retention),
                    )
                )
                + " |"
            )

            if entry.verification_reason:
                lines.append(
                    f"\n  - Verification detail: "
                    f"{_markdown_escape(entry.verification_reason)}"
                )

        lines.append("")
        return "\n".join(lines)

    except (TypeError, ValueError, KeyError) as exc:
        raise AuditArchiveCatalogReportError(
            f"Could not render catalog Markdown: {exc}"
        ) from exc


def save_catalog_report(
    content: str,
    destination: str | Path,
) -> Path:
    """Atomically save report content, preserving an existing destination."""
    if not isinstance(content, str):
        raise TypeError("content must be a string.")

    target = Path(destination)
    temporary_path: Path | None = None

    try:
        target.parent.mkdir(parents=True, exist_ok=True)

        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=target.parent,
        )
        temporary_path = Path(temporary_name)

        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_path, target)
        temporary_path = None
        return target

    except OSError as exc:
        raise AuditArchiveCatalogReportError(
            f"Could not save catalog report to {target}: {exc}"
        ) from exc

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def write_catalog_report_json(
    catalog: AuditArchiveCatalog,
    destination: str | Path,
    *,
    indent: int = 2,
) -> Path:
    """Render and save a JSON catalog report."""
    return save_catalog_report(
        render_catalog_report_json(catalog, indent=indent),
        destination,
    )


def write_catalog_report_markdown(
    catalog: AuditArchiveCatalog,
    destination: str | Path,
) -> Path:
    """Render and save a Markdown catalog report."""
    return save_catalog_report(
        render_catalog_report_markdown(catalog),
        destination,
    )
