"""JSON and Markdown reports for archive metrics integrity checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity import (
    ArchiveBatchMetricsIntegrityResult,
    ArchiveBatchMetricsIntegrityVerification,
)


class ArchiveBatchMetricsIntegrityReportError(Exception):
    """Raised when an integrity report cannot be generated or saved."""


def _result_payload(
    result: (
        ArchiveBatchMetricsIntegrityResult
        | ArchiveBatchMetricsIntegrityVerification
    ),
) -> dict[str, Any]:
    if isinstance(
        result,
        (
            ArchiveBatchMetricsIntegrityResult,
            ArchiveBatchMetricsIntegrityVerification,
        ),
    ):
        return result.to_dict()

    raise ArchiveBatchMetricsIntegrityReportError(
        "Unsupported integrity result type."
    )


def render_integrity_report_json(
    result: (
        ArchiveBatchMetricsIntegrityResult
        | ArchiveBatchMetricsIntegrityVerification
    ),
    *,
    indent: int = 2,
) -> str:
    """Render an integrity result as deterministic JSON."""
    if indent < 0:
        raise ValueError("indent must be non-negative")

    try:
        return json.dumps(
            _result_payload(result),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
        )
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsIntegrityReportError(
            f"Could not render JSON integrity report: {exc}"
        ) from exc


def render_integrity_report_markdown(
    result: (
        ArchiveBatchMetricsIntegrityResult
        | ArchiveBatchMetricsIntegrityVerification
    ),
) -> str:
    """Render an integrity result as a readable Markdown report."""
    payload = _result_payload(result)

    if "valid" in payload:
        status = "VERIFIED" if payload["valid"] else "FAILED"
        lines = [
            "# Archive Metrics Integrity Report",
            "",
            f"- **Status:** {status}",
            f"- **Snapshot:** `{payload['snapshot_path']}`",
            f"- **Manifest:** `{payload['manifest_path']}`",
            f"- **Expected SHA-256:** `{payload['expected_sha256']}`",
            f"- **Actual SHA-256:** `{payload['actual_sha256'] or 'unavailable'}`",
        ]
        if payload.get("reason"):
            lines.extend(
                [
                    "",
                    "## Failure reason",
                    "",
                    str(payload["reason"]),
                ]
            )
    else:
        manifest = payload["manifest"]
        lines = [
            "# Archive Metrics Integrity Artifacts",
            "",
            f"- **Snapshot:** `{payload['snapshot_path']}`",
            f"- **Manifest:** `{payload['manifest_path']}`",
            f"- **Manifest version:** {manifest['manifest_version']}",
            f"- **Schema version:** {manifest['schema_version']}",
            f"- **Snapshot size:** {manifest['size_bytes']} bytes",
            f"- **SHA-256:** `{manifest['sha256']}`",
        ]

    return "\n".join(lines) + "\n"


def save_integrity_report(
    content: str,
    destination: str | Path,
) -> Path:
    """Atomically save report text without overwriting on partial writes."""
    target = Path(destination)
    temporary = target.with_name(target.name + ".tmp")

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
        temporary.replace(target)
        return target
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise ArchiveBatchMetricsIntegrityReportError(
            f"Could not save integrity report to {target}: {exc}"
        ) from exc


def write_integrity_report_json(
    result: (
        ArchiveBatchMetricsIntegrityResult
        | ArchiveBatchMetricsIntegrityVerification
    ),
    destination: str | Path,
) -> Path:
    """Render and save a JSON integrity report."""
    return save_integrity_report(
        render_integrity_report_json(result) + "\n",
        destination,
    )


def write_integrity_report_markdown(
    result: (
        ArchiveBatchMetricsIntegrityResult
        | ArchiveBatchMetricsIntegrityVerification
    ),
    destination: str | Path,
) -> Path:
    """Render and save a Markdown integrity report."""
    return save_integrity_report(
        render_integrity_report_markdown(result),
        destination,
    )
