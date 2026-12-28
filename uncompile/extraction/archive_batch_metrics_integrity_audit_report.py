"""JSON and Markdown reports for archive metrics integrity audit logs."""

from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from .archive_batch_metrics_integrity_audit import (
    ArchiveBatchMetricsIntegrityAuditRecord,
)


class ArchiveBatchMetricsIntegrityAuditReportError(Exception):
    """Raised when an integrity audit report cannot be generated or saved."""


def _records_payload(
    records: Iterable[ArchiveBatchMetricsIntegrityAuditRecord],
) -> list[dict[str, Any]]:
    if isinstance(records, (str, bytes)):
        raise ArchiveBatchMetricsIntegrityAuditReportError(
            "records must be an iterable of audit records."
        )

    try:
        items = list(records)
    except TypeError as exc:
        raise ArchiveBatchMetricsIntegrityAuditReportError(
            "records must be an iterable of audit records."
        ) from exc

    for index, record in enumerate(items):
        if not isinstance(record, ArchiveBatchMetricsIntegrityAuditRecord):
            raise ArchiveBatchMetricsIntegrityAuditReportError(
                f"Record at index {index} has an invalid type."
            )

    return [record.to_dict() for record in items]


def _build_payload(
    records: Iterable[ArchiveBatchMetricsIntegrityAuditRecord],
) -> dict[str, Any]:
    items = _records_payload(records)

    accepted = sum(item["accepted"] is True for item in items)
    rejected = len(items) - accepted
    crypto_failures = sum(
        item["cryptographic_valid"] is False for item in items
    )
    policy_rejections = sum(
        item["policy_accepted"] is False for item in items
    )

    reasons = Counter(
        item["reason"] for item in items if item["reason"]
    )

    return {
        "total_records": len(items),
        "accepted": accepted,
        "rejected": rejected,
        "cryptographic_failures": crypto_failures,
        "policy_rejections": policy_rejections,
        "acceptance_rate": accepted / len(items) if items else 0.0,
        "rejection_reasons": dict(sorted(reasons.items())),
        "records": items,
    }


def render_audit_report_json(
    records: Iterable[ArchiveBatchMetricsIntegrityAuditRecord],
    *,
    indent: int = 2,
) -> str:
    """Render audit records and aggregate statistics as JSON."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        return json.dumps(
            _build_payload(records),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
        )
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsIntegrityAuditReportError(
            f"Could not render audit JSON: {exc}"
        ) from exc


def render_audit_report_markdown(
    records: Iterable[ArchiveBatchMetricsIntegrityAuditRecord],
) -> str:
    """Render aggregate audit statistics and individual entries."""
    payload = _build_payload(records)

    lines = [
        "# Archive Metrics Integrity Audit Report",
        "",
        "## Summary",
        "",
        f"- Total records: {payload['total_records']}",
        f"- Accepted: {payload['accepted']}",
        f"- Rejected: {payload['rejected']}",
        f"- Cryptographic failures: {payload['cryptographic_failures']}",
        f"- Policy rejections: {payload['policy_rejections']}",
        f"- Acceptance rate: {payload['acceptance_rate']:.2%}",
        "",
        "## Rejection reasons",
        "",
    ]

    if payload["rejection_reasons"]:
        for reason, count in payload["rejection_reasons"].items():
            lines.append(f"- {reason}: {count}")
    else:
        lines.append("No rejection reasons recorded.")

    lines.extend(["", "## Audit entries", ""])

    if not payload["records"]:
        lines.append("No audit records available.")
    else:
        for item in payload["records"]:
            status = "ACCEPTED" if item["accepted"] else "REJECTED"
            crypto = (
                "VALID" if item["cryptographic_valid"] else "INVALID"
            )
            policy = "ACCEPTED" if item["policy_accepted"] else "REJECTED"

            lines.extend(
                [
                    f"### {item['audit_id']}",
                    "",
                    f"- Timestamp: {item['timestamp']}",
                    f"- Status: {status}",
                    f"- Cryptographic verification: {crypto}",
                    f"- Policy evaluation: {policy}",
                    f"- Snapshot: `{item['snapshot_path']}`",
                    f"- Manifest: `{item['manifest_path']}`",
                ]
            )

            if item["reason"]:
                lines.append(f"- Reason: {item['reason']}")

            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def save_audit_report(
    content: str,
    destination: str | Path,
) -> Path:
    """Atomically save an audit report."""
    if not isinstance(content, str):
        raise TypeError("content must be a string.")

    target = Path(destination)
    temporary_path: Path | None = None

    try:
        target.parent.mkdir(parents=True, exist_ok=True)

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_path, target)
        temporary_path = None
        return target
    except OSError as exc:
        raise ArchiveBatchMetricsIntegrityAuditReportError(
            f"Could not save audit report to {target}: {exc}"
        ) from exc
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def write_audit_report_json(
    records: Iterable[ArchiveBatchMetricsIntegrityAuditRecord],
    destination: str | Path,
    *,
    indent: int = 2,
) -> Path:
    """Render and save an audit JSON report."""
    content = render_audit_report_json(records, indent=indent)
    return save_audit_report(content, destination)


def write_audit_report_markdown(
    records: Iterable[ArchiveBatchMetricsIntegrityAuditRecord],
    destination: str | Path,
) -> Path:
    """Render and save an audit Markdown report."""
    content = render_audit_report_markdown(records)
    return save_audit_report(content, destination)
