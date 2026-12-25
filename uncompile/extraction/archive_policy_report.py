"""Markdown and JSON reports for archive security-policy evaluations."""

from __future__ import annotations

import json
import os

from collections import Counter
from pathlib import Path

from uncompile.extraction.archive_policy import (
    PolicyEvaluation,
    PolicyFinding,
)


class ArchivePolicyReportError(RuntimeError):
    """Raised when a policy report cannot be generated."""


def _escape(value: object) -> str:
    return (
        str(value)
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _validate_evaluation(evaluation: PolicyEvaluation) -> None:
    if not isinstance(evaluation, PolicyEvaluation):
        raise TypeError("evaluation must be a PolicyEvaluation instance")

    for finding in evaluation.findings:
        if not isinstance(finding, PolicyFinding):
            raise TypeError("evaluation contains an invalid finding")

        if finding.severity not in {"error", "warning", "info"}:
            raise ArchivePolicyReportError(
                f"Unsupported finding severity: {finding.severity!r}"
            )


def _summary(evaluation: PolicyEvaluation) -> dict[str, object]:
    counts = Counter(item.severity for item in evaluation.findings)

    return {
        "accepted": evaluation.accepted,
        "total_findings": len(evaluation.findings),
        "errors": counts.get("error", 0),
        "warnings": counts.get("warning", 0),
        "informational": counts.get("info", 0),
    }


def render_policy_report_markdown(
    evaluation: PolicyEvaluation,
    *,
    archive_name: str | None = None,
) -> str:
    """Render policy findings as a readable Markdown report."""
    _validate_evaluation(evaluation)

    summary = _summary(evaluation)
    status = "ACCEPTED" if evaluation.accepted else "REJECTED"

    lines = [
        "# Archive Security Policy Report",
        "",
        f"- **Archive:** `{_escape(archive_name or 'unspecified')}`",
        f"- **Policy result:** {status}",
        f"- **Total findings:** {summary['total_findings']}",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "|---|---:|",
        f"| Errors | {summary['errors']} |",
        f"| Warnings | {summary['warnings']} |",
        f"| Informational | {summary['informational']} |",
        "",
        "## Findings",
        "",
    ]

    if not evaluation.findings:
        lines.append("No policy findings.")
    else:
        lines.extend([
            "| Severity | Code | Member | Description |",
            "|---|---|---|---|",
        ])

        ordered = sorted(
            evaluation.findings,
            key=lambda item: (
                {"error": 0, "warning": 1, "info": 2}.get(
                    item.severity, 3
                ),
                item.code,
                item.member or "",
                item.message,
            ),
        )

        for finding in ordered:
            lines.append(
                "| "
                + " | ".join(
                    _escape(value)
                    for value in (
                        finding.severity.upper(),
                        finding.code,
                        finding.member or "—",
                        finding.message,
                    )
                )
                + " |"
            )

    lines.extend([
        "",
        "## Interpretation",
        "",
        "- Errors indicate policy violations that reject the archive.",
        "- Warnings identify conditions requiring review.",
        "- A policy acceptance result is not proof that an archive is safe.",
        "- Inspect and extract untrusted archives only in an isolated environment.",
        "",
    ])

    return "\n".join(lines)


def render_policy_report_json(
    evaluation: PolicyEvaluation,
    *,
    archive_name: str | None = None,
) -> str:
    """Render policy findings as deterministic JSON."""
    _validate_evaluation(evaluation)

    payload = {
        "schema_version": 1,
        "archive": archive_name,
        "summary": _summary(evaluation),
        "findings": [
            {
                "code": finding.code,
                "severity": finding.severity,
                "member": finding.member,
                "message": finding.message,
            }
            for finding in sorted(
                evaluation.findings,
                key=lambda item: (
                    item.severity,
                    item.code,
                    item.member or "",
                    item.message,
                ),
            )
        ],
    }

    return json.dumps(
        payload,
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
    ) + "\n"


def save_policy_report(
    evaluation: PolicyEvaluation,
    output_path: str | Path,
    *,
    format: str | None = None,
    archive_name: str | None = None,
) -> Path:
    """Atomically save a Markdown or JSON policy report."""
    destination = Path(output_path)
    selected_format = (format or destination.suffix.lstrip(".")).lower()

    if selected_format in {"md", "markdown"}:
        content = render_policy_report_markdown(
            evaluation,
            archive_name=archive_name,
        )
    elif selected_format == "json":
        content = render_policy_report_json(
            evaluation,
            archive_name=archive_name,
        )
    else:
        raise ArchivePolicyReportError(
            f"Unsupported report format: {selected_format!r}"
        )

    temporary = destination.with_name(destination.name + ".tmp")

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)

        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary, destination)

    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass

        raise ArchivePolicyReportError(
            f"Unable to save policy report to {destination}: {exc}"
        ) from exc

    return destination
