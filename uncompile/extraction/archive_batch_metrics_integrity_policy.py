"""Configurable policies for archive metrics snapshot integrity."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Mapping

from .archive_batch_metrics_manifest import ArchiveBatchMetricsManifest
from .archive_batch_metrics_schema import CURRENT_SCHEMA_VERSION


SUPPORTED_HASH_ALGORITHMS = frozenset(hashlib.algorithms_available)


class ArchiveBatchMetricsIntegrityPolicyError(Exception):
    """Raised when an integrity policy configuration is invalid."""


@dataclass(frozen=True)
class ArchiveBatchMetricsIntegrityPolicy:
    """Rules applied to metrics snapshots and their manifests."""

    accepted_schema_versions: frozenset[int] = field(
        default_factory=lambda: frozenset({CURRENT_SCHEMA_VERSION})
    )
    accepted_manifest_versions: frozenset[int] = field(
        default_factory=lambda: frozenset({1})
    )
    max_snapshot_size_bytes: int = 64 * 1024 * 1024
    accepted_hash_algorithms: frozenset[str] = field(
        default_factory=lambda: frozenset({"sha256"})
    )
    require_non_empty_digest: bool = True

    def __post_init__(self) -> None:
        if not self.accepted_schema_versions:
            raise ArchiveBatchMetricsIntegrityPolicyError(
                "At least one schema version must be accepted."
            )
        if not self.accepted_manifest_versions:
            raise ArchiveBatchMetricsIntegrityPolicyError(
                "At least one manifest version must be accepted."
            )
        if any(
            not isinstance(version, int) or isinstance(version, bool) or version < 1
            for version in self.accepted_schema_versions
        ):
            raise ArchiveBatchMetricsIntegrityPolicyError(
                "Schema versions must be positive integers."
            )
        if any(
            not isinstance(version, int) or isinstance(version, bool) or version < 1
            for version in self.accepted_manifest_versions
        ):
            raise ArchiveBatchMetricsIntegrityPolicyError(
                "Manifest versions must be positive integers."
            )
        if (
            not isinstance(self.max_snapshot_size_bytes, int)
            or isinstance(self.max_snapshot_size_bytes, bool)
            or self.max_snapshot_size_bytes < 0
        ):
            raise ArchiveBatchMetricsIntegrityPolicyError(
                "Maximum snapshot size must be a non-negative integer."
            )
        if not self.accepted_hash_algorithms:
            raise ArchiveBatchMetricsIntegrityPolicyError(
                "At least one hash algorithm must be accepted."
            )
        for algorithm in self.accepted_hash_algorithms:
            if not isinstance(algorithm, str) or algorithm not in SUPPORTED_HASH_ALGORITHMS:
                raise ArchiveBatchMetricsIntegrityPolicyError(
                    f"Unsupported hash algorithm: {algorithm!r}"
                )

    @classmethod
    def from_dict(
        cls,
        payload: Mapping[str, Any],
    ) -> "ArchiveBatchMetricsIntegrityPolicy":
        """Construct a policy from a JSON-compatible mapping."""
        if not isinstance(payload, Mapping):
            raise ArchiveBatchMetricsIntegrityPolicyError(
                "Policy payload must be a mapping."
            )

        try:
            return cls(
                accepted_schema_versions=frozenset(
                    payload.get("accepted_schema_versions", [CURRENT_SCHEMA_VERSION])
                ),
                accepted_manifest_versions=frozenset(
                    payload.get("accepted_manifest_versions", [1])
                ),
                max_snapshot_size_bytes=payload.get(
                    "max_snapshot_size_bytes",
                    64 * 1024 * 1024,
                ),
                accepted_hash_algorithms=frozenset(
                    payload.get("accepted_hash_algorithms", ["sha256"])
                ),
                require_non_empty_digest=payload.get(
                    "require_non_empty_digest",
                    True,
                ),
            )
        except (TypeError, ValueError) as exc:
            raise ArchiveBatchMetricsIntegrityPolicyError(
                f"Invalid policy configuration: {exc}"
            ) from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted_schema_versions": sorted(self.accepted_schema_versions),
            "accepted_manifest_versions": sorted(self.accepted_manifest_versions),
            "max_snapshot_size_bytes": self.max_snapshot_size_bytes,
            "accepted_hash_algorithms": sorted(self.accepted_hash_algorithms),
            "require_non_empty_digest": self.require_non_empty_digest,
        }


@dataclass(frozen=True)
class IntegrityPolicyViolation:
    """One policy violation discovered during evaluation."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class IntegrityPolicyEvaluation:
    """Immutable result of evaluating an integrity manifest."""

    accepted: bool
    violations: tuple[IntegrityPolicyViolation, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "violations": [item.to_dict() for item in self.violations],
        }


def evaluate_integrity_manifest_policy(
    manifest: ArchiveBatchMetricsManifest,
    policy: ArchiveBatchMetricsIntegrityPolicy | None = None,
) -> IntegrityPolicyEvaluation:
    """Evaluate manifest metadata against a configured integrity policy."""
    selected_policy = policy or ArchiveBatchMetricsIntegrityPolicy()
    violations: list[IntegrityPolicyViolation] = []

    if manifest.schema_version not in selected_policy.accepted_schema_versions:
        violations.append(
            IntegrityPolicyViolation(
                "unsupported_schema_version",
                f"Schema version {manifest.schema_version} is not accepted.",
            )
        )

    if manifest.manifest_version not in selected_policy.accepted_manifest_versions:
        violations.append(
            IntegrityPolicyViolation(
                "unsupported_manifest_version",
                f"Manifest version {manifest.manifest_version} is not accepted.",
            )
        )

    if manifest.size_bytes > selected_policy.max_snapshot_size_bytes:
        violations.append(
            IntegrityPolicyViolation(
                "snapshot_too_large",
                f"Snapshot size {manifest.size_bytes} exceeds "
                f"the configured limit {selected_policy.max_snapshot_size_bytes}.",
            )
        )

    if selected_policy.require_non_empty_digest and not manifest.sha256:
        violations.append(
            IntegrityPolicyViolation(
                "empty_digest",
                "Manifest digest must not be empty.",
            )
        )

    if manifest.sha256 and len(manifest.sha256) != 64:
        violations.append(
            IntegrityPolicyViolation(
                "invalid_digest_length",
                "SHA-256 digest must contain exactly 64 hexadecimal characters.",
            )
        )
    elif manifest.sha256:
        try:
            int(manifest.sha256, 16)
        except ValueError:
            violations.append(
                IntegrityPolicyViolation(
                    "invalid_digest_encoding",
                    "Digest must contain only hexadecimal characters.",
                )
            )

    return IntegrityPolicyEvaluation(
        accepted=not violations,
        violations=tuple(violations),
    )
