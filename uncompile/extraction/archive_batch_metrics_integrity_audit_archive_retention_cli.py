"""CLI operations for integrity audit archive retention."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionError,
    AuditArchiveRetentionPolicy,
    apply_audit_archive_retention,
)
from .archive_batch_metrics_integrity_audit_archive_retention_report import (
    render_retention_report_json,
    save_retention_report,
)


class AuditArchiveRetentionCLIError(Exception):
    """Raised when a retention CLI operation fails."""


def run_archive_retention(
    active_log_path: str | Path,
    policy: AuditArchiveRetentionPolicy,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Evaluate or apply archive retention and return a report payload."""
    try:
        result = apply_audit_archive_retention(
            active_log_path,
            policy,
            dry_run=dry_run,
        )
    except (AuditArchiveRetentionError, OSError, TypeError, ValueError) as exc:
        raise AuditArchiveRetentionCLIError(str(exc)) from exc

    return result.to_dict()


def render_retention_cli_json(
    payload: dict[str, Any],
    *,
    indent: int = 2,
) -> str:
    """Render a retention CLI payload as deterministic JSON."""
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dictionary.")

    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        return json.dumps(
            payload,
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n"
    except (TypeError, ValueError) as exc:
        raise AuditArchiveRetentionCLIError(
            f"Could not serialize retention result: {exc}"
        ) from exc


def execute_archive_retention_command(
    active_log_path: str | Path,
    policy: AuditArchiveRetentionPolicy,
    *,
    dry_run: bool = True,
    output_path: str | Path | None = None,
) -> int:
    """Run retention and return 0 on success or 2 on error.

    Dry-run is the default. Set dry_run=False only after explicitly
    choosing to delete expired archives.
    """
    try:
        result = apply_audit_archive_retention(
            active_log_path,
            policy,
            dry_run=dry_run,
        )
        content = render_retention_report_json(result)

        if output_path is None:
            print(content, end="")
        else:
            save_retention_report(content, output_path)

        return 0

    except (
        AuditArchiveRetentionError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        print(f"Audit archive retention failed: {exc}")
        return 2


def run_retention_dry_run(
    active_log_path: str | Path,
    policy: AuditArchiveRetentionPolicy,
    *,
    output_path: str | Path | None = None,
) -> int:
    """Run a non-destructive retention evaluation."""
    return execute_archive_retention_command(
        active_log_path,
        policy,
        dry_run=True,
        output_path=output_path,
    )


def run_retention_apply(
    active_log_path: str | Path,
    policy: AuditArchiveRetentionPolicy,
    *,
    output_path: str | Path | None = None,
    confirm: bool = False,
) -> int:
    """Apply archive deletion only after explicit confirmation."""
    if confirm is not True:
        print(
            "Retention was not applied. Pass confirm=True to authorize deletion."
        )
        return 2

    return execute_archive_retention_command(
        active_log_path,
        policy,
        dry_run=False,
        output_path=output_path,
    )
