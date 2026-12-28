"""Enforce archive metrics integrity policies and cryptographic verification."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .archive_batch_metrics_integrity import (
    ArchiveBatchMetricsIntegrityError,
    verify_metrics_snapshot_integrity,
)
from .archive_batch_metrics_integrity_policy import (
    ArchiveBatchMetricsIntegrityPolicy,
    IntegrityPolicyEvaluation,
    evaluate_integrity_manifest_policy,
)
from .archive_batch_metrics_manifest import manifest_from_dict


class ArchiveBatchMetricsIntegrityEnforcementError(Exception):
    """Raised when integrity enforcement cannot complete."""


@dataclass(frozen=True)
class ArchiveBatchMetricsIntegrityEnforcementResult:
    """Combined policy and cryptographic verification result."""

    accepted: bool
    policy: IntegrityPolicyEvaluation
    cryptographic_valid: bool
    snapshot_path: Path
    manifest_path: Path
    expected_sha256: str | None
    actual_sha256: str | None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "policy": self.policy.to_dict(),
            "cryptographic_valid": self.cryptographic_valid,
            "snapshot_path": str(self.snapshot_path),
            "manifest_path": str(self.manifest_path),
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "reason": self.reason,
        }


def enforce_metrics_snapshot_integrity(
    snapshot_path: str | Path,
    manifest_path: str | Path | None = None,
    *,
    policy: ArchiveBatchMetricsIntegrityPolicy | None = None,
) -> ArchiveBatchMetricsIntegrityEnforcementResult:
    """Evaluate policy and verify snapshot bytes against its manifest."""
    snapshot = Path(snapshot_path)
    manifest_file = (
        Path(manifest_path)
        if manifest_path is not None
        else snapshot.with_suffix(snapshot.suffix + ".manifest.json")
    )
    selected_policy = policy or ArchiveBatchMetricsIntegrityPolicy()

    try:
        payload = json.loads(manifest_file.read_text(encoding="utf-8"))
        manifest = manifest_from_dict(payload)

        policy_result = evaluate_integrity_manifest_policy(
            manifest,
            selected_policy,
        )

        # Perform cryptographic verification even when policy rejects the
        # manifest, so the result retains independent verification evidence.
        verification = verify_metrics_snapshot_integrity(
            snapshot,
            manifest_file,
        )

        reasons: list[str] = []
        if not policy_result.accepted:
            reasons.append("Manifest violates the configured integrity policy.")
        if not verification.valid:
            reasons.append(
                verification.reason or "Cryptographic verification failed."
            )

        accepted = policy_result.accepted and verification.valid

        return ArchiveBatchMetricsIntegrityEnforcementResult(
            accepted=accepted,
            policy=policy_result,
            cryptographic_valid=verification.valid,
            snapshot_path=snapshot,
            manifest_path=manifest_file,
            expected_sha256=verification.expected_sha256,
            actual_sha256=verification.actual_sha256,
            reason=" ".join(reasons) if reasons else None,
        )
    except (
        OSError,
        ValueError,
        TypeError,
        ArchiveBatchMetricsIntegrityError,
    ) as exc:
        raise ArchiveBatchMetricsIntegrityEnforcementError(
            f"Could not enforce metrics snapshot integrity: {exc}"
        ) from exc
