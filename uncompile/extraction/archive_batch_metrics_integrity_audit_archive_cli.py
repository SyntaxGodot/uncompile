"""CLI operations for integrity audit archive discovery and verification."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity_audit_archive import (
    ArchiveBatchMetricsIntegrityAuditArchiveError,
    discover_audit_archives,
    index_audit_archives,
    verify_audit_archive,
)


class AuditArchiveCLIError(Exception):
    """Raised when an audit archive CLI operation fails."""


def list_audit_archives(
    active_log_path: str | Path,
) -> list[dict[str, Any]]:
    """Return archive paths and metadata in sequence order."""
    try:
        metadata = index_audit_archives(active_log_path)
    except (OSError, ArchiveBatchMetricsIntegrityAuditArchiveError) as exc:
        raise AuditArchiveCLIError(str(exc)) from exc

    return [item.to_dict() for item in metadata]


def inspect_audit_archives(
    active_log_path: str | Path,
) -> dict[str, Any]:
    """Return a summary and metadata for all discovered archives."""
    try:
        paths = discover_audit_archives(active_log_path)
        metadata = index_audit_archives(active_log_path)
    except (OSError, ArchiveBatchMetricsIntegrityAuditArchiveError) as exc:
        raise AuditArchiveCLIError(str(exc)) from exc

    return {
        "archive_count": len(paths),
        "total_size_bytes": sum(item.size_bytes for item in metadata),
        "total_record_count": sum(item.record_count for item in metadata),
        "first_sequence": metadata[0].sequence if metadata else None,
        "last_sequence": metadata[-1].sequence if metadata else None,
        "archives": [item.to_dict() for item in metadata],
    }


def verify_audit_archives(
    active_log_path: str | Path,
) -> dict[str, Any]:
    """Verify JSONL readability and hashes for all discovered archives."""
    try:
        paths = discover_audit_archives(active_log_path)
        results = [verify_audit_archive(path) for path in paths]
    except (OSError, ArchiveBatchMetricsIntegrityAuditArchiveError) as exc:
        raise AuditArchiveCLIError(str(exc)) from exc

    valid_count = sum(result.valid for result in results)
    return {
        "archive_count": len(results),
        "valid_count": valid_count,
        "invalid_count": len(results) - valid_count,
        "valid": valid_count == len(results),
        "results": [
            {
                "path": result.path,
                "valid": result.valid,
                "actual_sha256": result.actual_sha256,
                "expected_sha256": result.expected_sha256,
                "record_count": result.record_count,
                "reason": result.reason,
            }
            for result in results
        ],
    }


def render_audit_archive_cli_json(
    payload: dict[str, Any],
    *,
    indent: int = 2,
) -> str:
    """Serialize a CLI result to deterministic JSON."""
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
        raise AuditArchiveCLIError(
            f"Could not serialize archive CLI output: {exc}"
        ) from exc


def run_list_audit_archives(
    active_log_path: str | Path,
    *,
    output_path: str | Path | None = None,
) -> int:
    """List archives and optionally write JSON output."""
    try:
        payload = {"archives": list_audit_archives(active_log_path)}
        content = render_audit_archive_cli_json(payload)

        if output_path is None:
            print(content, end="")
        else:
            destination = Path(output_path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")

        return 0
    except (OSError, AuditArchiveCLIError, ValueError, TypeError) as exc:
        print(f"Audit archive listing failed: {exc}")
        return 2


def run_inspect_audit_archives(
    active_log_path: str | Path,
    *,
    output_path: str | Path | None = None,
) -> int:
    """Inspect archives and optionally write JSON output."""
    try:
        payload = inspect_audit_archives(active_log_path)
        content = render_audit_archive_cli_json(payload)

        if output_path is None:
            print(content, end="")
        else:
            destination = Path(output_path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")

        return 0
    except (OSError, AuditArchiveCLIError, ValueError, TypeError) as exc:
        print(f"Audit archive inspection failed: {exc}")
        return 2


def run_verify_audit_archives(
    active_log_path: str | Path,
    *,
    output_path: str | Path | None = None,
) -> int:
    """Verify archives and return 1 if any archive is invalid."""
    try:
        payload = verify_audit_archives(active_log_path)
        content = render_audit_archive_cli_json(payload)

        if output_path is None:
            print(content, end="")
        else:
            destination = Path(output_path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")

        return 0 if payload["valid"] else 1
    except (OSError, AuditArchiveCLIError, ValueError, TypeError) as exc:
        print(f"Audit archive verification failed: {exc}")
        return 2
