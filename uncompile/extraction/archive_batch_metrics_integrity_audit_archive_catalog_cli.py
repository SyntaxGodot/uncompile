"""CLI operations for the read-only audit archive catalog."""

from __future__ import annotations

from pathlib import Path

from .archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
    AuditArchiveCatalogError,
    build_audit_archive_catalog,
)
from .archive_batch_metrics_integrity_audit_archive_catalog_report import (
    AuditArchiveCatalogReportError,
    render_catalog_report_json,
    render_catalog_report_markdown,
    save_catalog_report,
)
from .archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionPolicy,
)


class AuditArchiveCatalogCLIError(Exception):
    """Raised when a catalog CLI operation fails."""


def inspect_audit_archive_catalog(
    active_log_path: str | Path,
    *,
    verify: bool = True,
    retention_policy: AuditArchiveRetentionPolicy | None = None,
) -> AuditArchiveCatalog:
    """Build a read-only catalog of discovered audit archives."""
    try:
        return build_audit_archive_catalog(
            active_log_path,
            verify=verify,
            retention_policy=retention_policy,
        )
    except (AuditArchiveCatalogError, OSError, TypeError, ValueError) as exc:
        raise AuditArchiveCatalogCLIError(str(exc)) from exc


def render_catalog_cli_output(
    catalog: AuditArchiveCatalog,
    *,
    output_format: str = "json",
) -> str:
    """Render a catalog as JSON or Markdown."""
    if output_format == "json":
        try:
            return render_catalog_report_json(catalog)
        except (AuditArchiveCatalogReportError, TypeError, ValueError) as exc:
            raise AuditArchiveCatalogCLIError(str(exc)) from exc

    if output_format == "markdown":
        try:
            return render_catalog_report_markdown(catalog)
        except (AuditArchiveCatalogReportError, TypeError, ValueError) as exc:
            raise AuditArchiveCatalogCLIError(str(exc)) from exc

    raise ValueError("output_format must be 'json' or 'markdown'.")


def run_catalog_command(
    active_log_path: str | Path,
    *,
    verify: bool = True,
    retention_policy: AuditArchiveRetentionPolicy | None = None,
    output_format: str = "json",
    output_path: str | Path | None = None,
) -> int:
    """Inspect archives and write or print a catalog report.

    Exit codes:
        0: catalog generated successfully.
        2: catalog generation or output failed.
    """
    try:
        catalog = inspect_audit_archive_catalog(
            active_log_path,
            verify=verify,
            retention_policy=retention_policy,
        )
        content = render_catalog_cli_output(
            catalog,
            output_format=output_format,
        )

        if output_path is None:
            print(content, end="")
        else:
            save_catalog_report(content, output_path)

        return 0

    except (
        AuditArchiveCatalogCLIError,
        AuditArchiveCatalogReportError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        print(f"Audit archive catalog failed: {exc}")
        return 2


def run_catalog_json_command(
    active_log_path: str | Path,
    *,
    verify: bool = True,
    retention_policy: AuditArchiveRetentionPolicy | None = None,
    output_path: str | Path | None = None,
) -> int:
    """Run the catalog command with JSON output."""
    return run_catalog_command(
        active_log_path,
        verify=verify,
        retention_policy=retention_policy,
        output_format="json",
        output_path=output_path,
    )


def run_catalog_markdown_command(
    active_log_path: str | Path,
    *,
    verify: bool = True,
    retention_policy: AuditArchiveRetentionPolicy | None = None,
    output_path: str | Path | None = None,
) -> int:
    """Run the catalog command with Markdown output."""
    return run_catalog_command(
        active_log_path,
        verify=verify,
        retention_policy=retention_policy,
        output_format="markdown",
        output_path=output_path,
    )
