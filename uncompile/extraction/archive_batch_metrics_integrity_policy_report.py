"""JSON and Markdown reports for metrics integrity policy evaluations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity_policy import (
    IntegrityPolicyEvaluation,
)


class ArchiveBatchMetricsIntegrityPolicyReportError(Exception):
    """Raised when a policy report cannot be rendered or saved."""


def _payload(evaluation: IntegrityPolicyEvaluation) -> dict[str, Any]:
    if not isinstance(evaluation, IntegrityPolicyEvaluation):
        raise ArchiveBatchMetricsIntegrityPolicyReportError(
            "Expected an IntegrityPolicyEvaluation instance."
        )
    return evaluation.to_dict()


def render_policy_report_json(
    evaluation: IntegrityPolicyEvaluation,
    *,
    indent: int = 2,
) -> str:
    """Render a policy evaluation as deterministic JSON."""
    if not isinstance(indent, int) or isinstance(indent, bool) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    try:
        return json.dumps(
            _payload(evaluation),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
        )
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchMetricsIntegrityPolicyReportError(
            f"Could not render policy JSON: {exc}"
        ) from exc


def render_policy_report_markdown(
    evaluation: IntegrityPolicyEvaluation,
) -> str:
    """Render a policy evaluation as a Markdown report."""
    payload = _payload(evaluation)
    status = "ACCEPTED" if payload["accepted"] else "REJECTED"

    lines = [
        "# Archive Metrics Integrity Policy Report",
        "",
        f"- **Status:** {status}",
        f"- **Violations:** {len(payload['violations'])}",
    ]

    if payload["violations"]:
        lines.extend(["", "## Policy violations", ""])
        for violation in payload["violations"]:
            lines.append(
                f"- **{violation['code']}** — {violation['message']}"
            )
    else:
        lines.extend(
            [
                "",
                "No policy violations were detected.",
            ]
        )

    return "\n".join(lines) + "\n"


def save_policy_report(
    content: str,
    destination: str | Path,
) -> Path:
    """Save report text using a temporary file and atomic replacement."""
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
        raise ArchiveBatchMetricsIntegrityPolicyReportError(
            f"Could not save policy report to {target}: {exc}"
        ) from exc


def write_policy_report_json(
    evaluation: IntegrityPolicyEvaluation,
    destination: str | Path,
) -> Path:
    """Render and save a JSON policy report."""
    return save_policy_report(
        render_policy_report_json(evaluation) + "\n",
        destination,
    )


def write_policy_report_markdown(
    evaluation: IntegrityPolicyEvaluation,
    destination: str | Path,
) -> Path:
    """Render and save a Markdown policy report."""
    return save_policy_report(
        render_policy_report_markdown(evaluation),
        destination,
    )
