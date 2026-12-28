"""CLI helpers for integrity audit-log rotation."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import TextIO
import sys

from .archive_batch_metrics_integrity_audit_rotation import (
    ArchiveBatchMetricsIntegrityAuditRotationError,
    AuditRotationPolicy,
    AuditRotationResult,
    rotate_audit_log,
)


class ArchiveBatchMetricsIntegrityAuditRotationCLIError(Exception):
    """Raised when a rotation CLI operation fails."""


def rotate_audit_log_command(
    active_log_path: str | Path,
    *,
    max_active_bytes: int = 10 * 1024 * 1024,
    max_archives: int | None = 10,
    rotate_empty: bool = False,
) -> AuditRotationResult:
    """Run one rotation operation using explicit policy settings."""
    try:
        policy = AuditRotationPolicy(
            max_active_bytes=max_active_bytes,
            max_archives=max_archives,
            rotate_empty=rotate_empty,
        )
        return rotate_audit_log(active_log_path, policy)
    except (
        ArchiveBatchMetricsIntegrityAuditRotationError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        raise ArchiveBatchMetricsIntegrityAuditRotationCLIError(
            f"Audit-log rotation failed: {exc}"
        ) from exc


def render_rotation_result_json(
    result: AuditRotationResult,
    *,
    indent: int = 2,
) -> str:
    """Serialize a rotation result as deterministic JSON."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    if not isinstance(result, AuditRotationResult):
        raise TypeError("result must be an AuditRotationResult.")

    return json.dumps(
        asdict(result),
        indent=indent,
        sort_keys=True,
        ensure_ascii=False,
    ) + "\n"


def write_rotation_result(
    result: AuditRotationResult,
    output: TextIO = sys.stdout,
) -> None:
    """Write a human-readable rotation summary."""
    if not isinstance(result, AuditRotationResult):
        raise TypeError("result must be an AuditRotationResult.")

    status = "rotated" if result.rotated else "unchanged"
    output.write(f"Audit log: {status}\n")
    output.write(f"Active path: {result.active_path}\n")
    output.write(f"Active size before: {result.active_size_before}\n")
    output.write(f"Active size after: {result.active_size_after}\n")
    output.write(f"Archived size: {result.archived_size}\n")
    output.write(f"Archive count: {result.archive_count}\n")

    if result.archive_path is not None:
        output.write(f"Archive path: {result.archive_path}\n")

    if result.removed_archive_count:
        output.write(
            f"Removed old archives: {result.removed_archive_count}\n"
        )


def run_rotation_command(
    active_log_path: str | Path,
    *,
    max_active_bytes: int = 10 * 1024 * 1024,
    max_archives: int | None = 10,
    rotate_empty: bool = False,
    output: TextIO = sys.stdout,
    json_output: bool = False,
) -> int:
    """Run rotation and return 0 on success or 2 on operational error."""
    try:
        result = rotate_audit_log_command(
            active_log_path,
            max_active_bytes=max_active_bytes,
            max_archives=max_archives,
            rotate_empty=rotate_empty,
        )

        if json_output:
            output.write(render_rotation_result_json(result))
        else:
            write_rotation_result(result, output)

        return 0

    except (
        ArchiveBatchMetricsIntegrityAuditRotationCLIError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        output.write(f"Error: {exc}\n")
        return 2


def run_rotation_json_command(
    active_log_path: str | Path,
    *,
    max_active_bytes: int = 10 * 1024 * 1024,
    max_archives: int | None = 10,
    rotate_empty: bool = False,
    output: TextIO = sys.stdout,
) -> int:
    """Convenience entry point for JSON-only output."""
    return run_rotation_command(
        active_log_path,
        max_active_bytes=max_active_bytes,
        max_archives=max_archives,
        rotate_empty=rotate_empty,
        output=output,
        json_output=True,
    )
