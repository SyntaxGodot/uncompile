"""Orchestrate archive inspection, validation, policy, and inventory."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from uncompile.extraction.archive_inspector import (
    ArchiveInspection,
    inspect_archive,
)
from uncompile.extraction.archive_manifest import (
    ArchiveManifestError,
    build_archive_manifest,
)
from uncompile.extraction.archive_inventory import (
    ArchiveInventory,
    build_archive_inventory,
)
from uncompile.extraction.archive_policy import (
    ArchivePolicy,
    PolicyEvaluation,
    evaluate_archive_manifest,
)
from uncompile.extraction.archive_validator import (
    ArchiveValidationResult,
    validate_archive,
)


class ArchivePipelineError(RuntimeError):
    """Raised when the archive pipeline cannot complete."""


@dataclass(frozen=True)
class ArchivePipelineConfig:
    """Configuration for a single archive-processing run."""

    max_members: int = 100_000
    max_member_bytes: int = 512 * 1024 * 1024
    max_total_bytes: int = 2 * 1024 * 1024 * 1024
    max_compression_ratio: float = 200.0
    chunk_size: int = 1024 * 1024
    policy: ArchivePolicy | None = None

    def __post_init__(self) -> None:
        integer_values = (
            self.max_members,
            self.max_member_bytes,
            self.max_total_bytes,
            self.chunk_size,
        )

        if any(
            not isinstance(value, int)
            or isinstance(value, bool)
            or value <= 0
            for value in integer_values
        ):
            raise ValueError("Pipeline limits must be positive integers")

        if self.max_compression_ratio <= 0:
            raise ValueError("max_compression_ratio must be positive")

        if self.policy is not None and not isinstance(
            self.policy, ArchivePolicy
        ):
            raise TypeError("policy must be an ArchivePolicy instance")


@dataclass(frozen=True)
class ArchivePipelineResult:
    """Outputs and status from a completed archive pipeline run."""

    archive_path: str
    inspection: ArchiveInspection
    validation: ArchiveValidationResult
    manifest: dict[str, Any] | None
    policy_evaluation: PolicyEvaluation | None
    inventory: ArchiveInventory | None
    accepted: bool
    errors: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "archive_path": self.archive_path,
            "accepted": self.accepted,
            "errors": list(self.errors),
            "validation": _serialize_validation(self.validation),
            "policy": (
                self.policy_evaluation.to_dict()
                if self.policy_evaluation is not None
                else None
            ),
            "inventory": (
                {
                    "total_members": self.inventory.total_members,
                    "total_file_bytes": self.inventory.total_file_bytes,
                    "duplicate_name_groups": len(
                        self.inventory.duplicate_names
                    ),
                    "duplicate_hash_groups": len(
                        self.inventory.duplicate_hashes
                    ),
                }
                if self.inventory is not None
                else None
            ),
        }


def _serialize_validation(
    validation: ArchiveValidationResult,
) -> dict[str, Any]:
    """Convert a validation result into JSON-compatible data."""
    if hasattr(validation, "to_dict"):
        return validation.to_dict()

    if hasattr(validation, "__dataclass_fields__"):
        return asdict(validation)

    if hasattr(validation, "__dict__"):
        return dict(validation.__dict__)

    return {"result": str(validation)}


def run_archive_pipeline(
    archive_path: str | Path,
    config: ArchivePipelineConfig | None = None,
    *,
    build_inventory: bool = True,
) -> ArchivePipelineResult:
    """
    Run the complete read-only archive analysis pipeline.

    Manifest hashing and inventory creation are skipped when archive
    validation fails. No files are extracted by this pipeline.
    """
    path = Path(archive_path)

    if not path.is_file():
        raise ArchivePipelineError(f"Archive does not exist: {path}")

    selected = config or ArchivePipelineConfig()
    errors: list[str] = []

    try:
        inspection = inspect_archive(path)
    except Exception as exc:
        raise ArchivePipelineError(
            f"Archive inspection failed: {exc}"
        ) from exc

    try:
        validation = validate_archive(
            path,
            max_members=selected.max_members,
            max_member_bytes=selected.max_member_bytes,
            max_total_bytes=selected.max_total_bytes,
            max_compression_ratio=selected.max_compression_ratio,
        )
    except TypeError:
        # Some validator versions expose their limits through a
        # configuration object instead of keyword arguments.
        try:
            validation = validate_archive(path)
        except Exception as exc:
            raise ArchivePipelineError(
                f"Archive validation failed: {exc}"
            ) from exc
    except Exception as exc:
        raise ArchivePipelineError(
            f"Archive validation failed: {exc}"
        ) from exc

    validation_accepted = getattr(validation, "valid", None)

    if validation_accepted is None:
        validation_accepted = getattr(validation, "accepted", None)

    if validation_accepted is None:
        validation_accepted = getattr(validation, "is_valid", None)

    if callable(validation_accepted):
        validation_accepted = validation_accepted()

    if validation_accepted is None:
        validation_accepted = bool(
            getattr(validation, "success", False)
        )

    if not validation_accepted:
        errors.append("Archive validation did not accept the archive.")

        return ArchivePipelineResult(
            archive_path=str(path),
            inspection=inspection,
            validation=validation,
            manifest=None,
            policy_evaluation=None,
            inventory=None,
            accepted=False,
            errors=tuple(errors),
        )

    try:
        manifest = build_archive_manifest(
            path,
            max_members=selected.max_members,
            max_member_bytes=selected.max_member_bytes,
            max_total_bytes=selected.max_total_bytes,
            chunk_size=selected.chunk_size,
        )
    except ArchiveManifestError as exc:
        raise ArchivePipelineError(
            f"Manifest generation failed: {exc}"
        ) from exc

    policy_evaluation = None

    if selected.policy is not None:
        policy_evaluation = evaluate_archive_manifest(
            manifest,
            selected.policy,
        )

        if not policy_evaluation.accepted:
            errors.append("Archive security policy rejected the archive.")

    inventory = None

    if build_inventory and not errors:
        inventory = build_archive_inventory(manifest)

    return ArchivePipelineResult(
        archive_path=str(path),
        inspection=inspection,
        validation=validation,
        manifest=manifest,
        policy_evaluation=policy_evaluation,
        inventory=inventory,
        accepted=not errors,
        errors=tuple(errors),
    )
