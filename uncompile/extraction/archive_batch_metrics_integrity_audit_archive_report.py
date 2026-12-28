"""JSON and Markdown reports for integrity audit archive inventories."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable
from pathlib import Path

from .archive_batch_metrics_integrity_audit_archive import (
    AuditArchiveMetadata,
    AuditArchiveVerification,
    index_audit_archives,
    verify_audit_archive,
)


class AuditArchiveReportError(Exception):
    """Raised when an audit archive report cannot be generated or saved."""


def _metadata_payload(
    metadata: Iterable[AuditArchiveMetadata],
) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []

    for item in metadata:
        if not isinstance(item, AuditArchiveMetadata):
            raise TypeError("metadata must contain AuditArchiveMetadata objects.")
        result.append(item.to_dict())

    return result


def build_audit_archive_report(
    metadata: Iterable[AuditArchiveMetadata],
    verifications: Iterable[AuditArchiveVerification] = (),
) -> dict[str, object]:
    """Build a deterministic archive inventory report."""
    items = _metadata_payload(metadata)
    checks: list[dict[str, object]] = []

    for verification in verifications:
        if not isinstance(verification, AuditArchiveVerification):
            raise TypeError(
                "verifications must contain AuditArchiveVerification objects."
            )
        checks.append({
            "path": verification.path,
            "valid": verification.valid,
            "actual_sha256": verification.actual_sha256,
            "expected_sha256": verification.expected_sha256,
            "record_count": verification.record_count,
            "reason": verification.reason,
        })

    sequences = [int(item["sequence"]) for item in items]

    return {
        "report_version": 1,
        "summary": {
            "archive_count": len(items),
            "total_size_bytes": sum(int(item["size_bytes"]) for item in items),
            "total_record_count": sum(
                int(item["record_count"]) for item in items
            ),
            "first_sequence": min(sequences) if sequences else None,
            "last_sequence": max(sequences) if sequences else None,
            "verified_count": sum(1 for item in checks if item["valid"]),
            "failed_verification_count": sum(
                1 for item in checks if not item["valid"]
            ),
        },
        "archives": items,
        "verifications": checks,
    }


def render_audit_archive_json(
    metadata: Iterable[AuditArchiveMetadata],
    verifications: Iterable[AuditArchiveVerification] = (),
    *,
    indent: int = 2,
) -> str:
    """Render archive inventory and verification data as JSON."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        payload = build_audit_archive_report(metadata, verifications)
        return json.dumps(
            payload,
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n"
    except (TypeError, ValueError) as exc:
        raise AuditArchiveReportError(
            f"Could not render archive JSON report: {exc}"
        ) from exc


def render_audit_archive_markdown(
    metadata: Iterable[AuditArchiveMetadata],
    verifications: Iterable[AuditArchiveVerification] = (),
) -> str:
    """Render a readable archive inventory and verification report."""
    try:
        payload = build_audit_archive_report(metadata, verifications)
    except (TypeError, ValueError) as exc:
        raise AuditArchiveReportError(
            f"Could not build archive Markdown report: {exc}"
        ) from exc

    summary = payload["summary"]
    assert isinstance(summary, dict)

    lines = [
        "# Integrity Audit Archive Report",
        "",
        "## Summary",
        "",
        f"- Archives: {summary['archive_count']}",
        f"- Total size: {summary['total_size_bytes']} bytes",
        f"- Audit records: {summary['total_record_count']}",
        f"- First sequence: {summary['first_sequence']}",
        f"- Last sequence: {summary['last_sequence']}",
        f"- Successful verifications: {summary['verified_count']}",
        f"- Failed verifications: {summary['failed_verification_count']}",
        "",
        "## Archives",
        "",
        "| Sequence | Records | Size (bytes) | SHA-256 | Path |",
        "|---:|---:|---:|---|---|",
    ]

    for item in payload["archives"]:
        assert isinstance(item, dict)
        path = str(item["path"]).replace("|", "\\|")
        digest = str(item["sha256"])
        lines.append(
            f"| {item['sequence']} | {item['record_count']} | "
            f"{item['size_bytes']} | `{digest}` | `{path}` |"
        )

    lines.extend(["", "## Verification Results", ""])

    if not payload["verifications"]:
        lines.append("No verification results were supplied.")
    else:
        lines.extend([
            "| Status | Records | Path | Reason |",
            "|---|---:|---|---|",
        ])

        for item in payload["verifications"]:
            assert isinstance(item, dict)
            status = "PASS" if item["valid"] else "FAIL"
            path = str(item["path"]).replace("|", "\\|")
            reason = str(item["reason"] or "").replace("|", "\\|")
            lines.append(
                f"| {status} | {item['record_count']} | "
                f"`{path}` | {reason} |"
            )

    return "\n".join(lines) + "\n"


def save_audit_archive_report(
    content: str,
    output_path: str | Path,
) -> Path:
    """Save report content using a temporary file and atomic replacement."""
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
        raise AuditArchiveReportError(
            f"Could not save archive report to {destination}: {exc}"
        ) from exc

    finally:
        if temporary is not None:
            try:
                Path(temporary).unlink(missing_ok=True)
            except OSError:
                pass


def write_audit_archive_json_report(
    active_log_path: str | Path,
    output_path: str | Path,
    *,
    verify: bool = False,
) -> Path:
    """Discover archives, optionally verify them, and save a JSON report."""
    metadata = index_audit_archives(active_log_path)
    checks = (
        tuple(verify_audit_archive(item.path) for item in metadata)
        if verify
        else ()
    )
    content = render_audit_archive_json(metadata, checks)
    return save_audit_archive_report(content, output_path)


def write_audit_archive_markdown_report(
    active_log_path: str | Path,
    output_path: str | Path,
    *,
    verify: bool = False,
) -> Path:
    """Discover archives, optionally verify them, and save a Markdown report."""
    metadata = index_audit_archives(active_log_path)
    checks = (
        tuple(verify_audit_archive(item.path) for item in metadata)
        if verify
        else ()
    )
    content = render_audit_archive_markdown(metadata, checks)
    return save_audit_archive_report(content, output_path)
