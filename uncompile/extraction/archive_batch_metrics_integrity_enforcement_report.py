"""Reports for archive batch metrics integrity enforcement."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity_enforcer import (
    ArchiveBatchMetricsIntegrityEnforcementResult,
)


class ArchiveBatchMetricsIntegrityEnforcementReportError(Exception):
    """Raised when an enforcement report cannot be rendered or saved."""


def _payload(
    result: ArchiveBatchMetricsIntegrityEnforcementResult,
) -> dict[str, Any]:
    if not isinstance(result, ArchiveBatchMetricsIntegrityEnforcementResult):
        raise ArchiveBatchMetricsIntegrityEnforcementReportError(
            "Expected an ArchiveBatchMetricsIntegrityEnforcementResult."
        )

    return result.to_dict()


def render_enforcement_report_json(
    result: ArchiveBatchMetricsIntegrityEnforcementResult,
    *,
    indent: int = 2,
) -> str:
    """Render an enforcement result as deterministic JSON."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        return json.dumps(
            _payload(result),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
        )
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsIntegrityEnforcementReportError(
            f"Could not render enforcement JSON: {exc}"
        ) from exc


def render_enforcement_report_markdown(
    result: ArchiveBatchMetricsIntegrityEnforcementResult,
) -> str:
    """Render an enforcement result as a human-readable Markdown report."""
    payload = _payload(result)
    status = "ACCEPTED" if payload["accepted"] else "REJECTED"
    crypto = (
        "VALID" if payload["cryptographic_valid"] else "INVALID"
    )
    policy = "ACCEPTED" if payload["policy"]["accepted"] else "REJECTED"

    lines = [
        "# Archive Metrics Integrity Enforcement Report",
        "",
        f"**Overall status:** {status}",
        "",
        "## Verification",
        "",
        f"- Policy evaluation: {policy}",
        f"- Cryptographic verification: {crypto}",
        f"- Snapshot: `{payload['snapshot_path']}`",
        f"- Manifest: `{payload['manifest_path']}`",
        f"- Expected SHA-256: `{payload['expected_sha256'] or 'N/A'}`",
        f"- Actual SHA-256: `{payload['actual_sha256'] or 'N/A'}`",
        "",
        "## Policy violations",
        "",
    ]

    violations = payload["policy"]["violations"]
    if violations:
        for violation in violations:
            lines.append(
                f"- **{violation['code']}**: {violation['message']}"
            )
    else:
        lines.append("No policy violations were detected.")

    if payload["reason"]:
        lines.extend(["", "## Rejection reason", "", payload["reason"]])

    return "\n".join(lines) + "\n"


def save_enforcement_report(
    content: str,
    destination: str | Path,
) -> Path:
    """Atomically save report content to a destination."""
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
        raise ArchiveBatchMetricsIntegrityEnforcementReportError(
            f"Could not save enforcement report to {target}: {exc}"
        ) from exc
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def write_enforcement_report_json(
    result: ArchiveBatchMetricsIntegrityEnforcementResult,
    destination: str | Path,
    *,
    indent: int = 2,
) -> Path:
    """Render and save a JSON enforcement report."""
    content = render_enforcement_report_json(result, indent=indent)
    return save_enforcement_report(content, destination)


def write_enforcement_report_markdown(
    result: ArchiveBatchMetricsIntegrityEnforcementResult,
    destination: str | Path,
) -> Path:
    """Render and save a Markdown enforcement report."""
    content = render_enforcement_report_markdown(result)
    return save_enforcement_report(content, destination)
