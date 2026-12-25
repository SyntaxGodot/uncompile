"""Reusable security policies for archive processing."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import PurePosixPath
from typing import Any


class ArchivePolicyError(ValueError):
    """Raised when an archive policy is invalid."""


class LinkPolicy(str, Enum):
    """How archive links should be handled."""

    REJECT = "reject"
    REPORT = "report"
    ALLOW_METADATA_ONLY = "allow_metadata_only"


class DuplicatePolicy(str, Enum):
    """How duplicate archive member names should be handled."""

    REJECT = "reject"
    REPORT = "report"
    ALLOW = "allow"


class UnsafePathPolicy(str, Enum):
    """How unsafe member paths should be handled."""

    REJECT = "reject"
    REPORT = "report"


@dataclass(frozen=True)
class ArchiveLimits:
    """Resource limits for processing untrusted archives."""

    max_members: int = 100_000
    max_member_bytes: int = 512 * 1024 * 1024
    max_total_uncompressed_bytes: int = 2 * 1024 * 1024 * 1024
    max_compression_ratio: float = 200.0
    max_path_length: int = 4096
    max_component_length: int = 255
    max_nesting_depth: int = 64
    chunk_size: int = 1024 * 1024

    def __post_init__(self) -> None:
        integer_fields = (
            "max_members",
            "max_member_bytes",
            "max_total_uncompressed_bytes",
            "max_path_length",
            "max_component_length",
            "max_nesting_depth",
            "chunk_size",
        )

        for name in integer_fields:
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ArchivePolicyError(f"{name} must be a positive integer")

        if self.max_compression_ratio <= 0:
            raise ArchivePolicyError(
                "max_compression_ratio must be positive"
            )


@dataclass(frozen=True)
class ArchivePolicy:
    """Complete policy for processing an archive."""

    limits: ArchiveLimits = field(default_factory=ArchiveLimits)
    links: LinkPolicy = LinkPolicy.REJECT
    duplicates: DuplicatePolicy = DuplicatePolicy.REJECT
    unsafe_paths: UnsafePathPolicy = UnsafePathPolicy.REJECT
    reject_encrypted_members: bool = True
    reject_special_files: bool = True
    require_hashes_for_regular_files: bool = True
    allow_empty_archives: bool = True
    allowed_extensions: tuple[str, ...] | None = None
    blocked_extensions: tuple[str, ...] = (
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".msi",
    )

    def __post_init__(self) -> None:
        if not isinstance(self.limits, ArchiveLimits):
            raise ArchivePolicyError("limits must be an ArchiveLimits instance")

        for field_name, enum_type in (
            ("links", LinkPolicy),
            ("duplicates", DuplicatePolicy),
            ("unsafe_paths", UnsafePathPolicy),
        ):
            value = getattr(self, field_name)
            if not isinstance(value, enum_type):
                try:
                    object.__setattr__(self, field_name, enum_type(value))
                except (TypeError, ValueError) as exc:
                    raise ArchivePolicyError(
                        f"Invalid {field_name} policy: {value!r}"
                    ) from exc

        for name in (
            "reject_encrypted_members",
            "reject_special_files",
            "require_hashes_for_regular_files",
            "allow_empty_archives",
        ):
            if not isinstance(getattr(self, name), bool):
                raise ArchivePolicyError(f"{name} must be a boolean")

        if self.allowed_extensions is not None:
            normalized = tuple(
                self._normalize_extension(value)
                for value in self.allowed_extensions
            )
            object.__setattr__(self, "allowed_extensions", normalized)

        blocked = tuple(
            self._normalize_extension(value)
            for value in self.blocked_extensions
        )
        object.__setattr__(self, "blocked_extensions", blocked)

    @staticmethod
    def _normalize_extension(value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ArchivePolicyError("Extensions must be non-empty strings")

        extension = value.strip().lower()
        if not extension.startswith("."):
            extension = "." + extension

        if "/" in extension or "\\" in extension:
            raise ArchivePolicyError(
                f"Invalid extension value: {value!r}"
            )

        return extension

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy settings into JSON-compatible data."""
        return {
            "limits": asdict(self.limits),
            "links": self.links.value,
            "duplicates": self.duplicates.value,
            "unsafe_paths": self.unsafe_paths.value,
            "reject_encrypted_members": self.reject_encrypted_members,
            "reject_special_files": self.reject_special_files,
            "require_hashes_for_regular_files": (
                self.require_hashes_for_regular_files
            ),
            "allow_empty_archives": self.allow_empty_archives,
            "allowed_extensions": (
                list(self.allowed_extensions)
                if self.allowed_extensions is not None
                else None
            ),
            "blocked_extensions": list(self.blocked_extensions),
        }


@dataclass(frozen=True)
class PolicyFinding:
    """A policy violation or warning."""

    code: str
    severity: str
    member: str | None
    message: str


@dataclass(frozen=True)
class PolicyEvaluation:
    """Result of evaluating a manifest against an archive policy."""

    accepted: bool
    findings: tuple[PolicyFinding, ...]

    @property
    def errors(self) -> tuple[PolicyFinding, ...]:
        return tuple(
            item for item in self.findings if item.severity == "error"
        )

    @property
    def warnings(self) -> tuple[PolicyFinding, ...]:
        return tuple(
            item for item in self.findings if item.severity == "warning"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "errors": [asdict(item) for item in self.errors],
            "warnings": [asdict(item) for item in self.warnings],
        }


def _path_findings(
    name: str,
    limits: ArchiveLimits,
) -> list[PolicyFinding]:
    findings: list[PolicyFinding] = []
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)

    if (
        normalized.startswith("/")
        or path.is_absolute()
        or (len(normalized) >= 2 and normalized[1] == ":")
        or any(part == ".." for part in normalized.split("/"))
    ):
        findings.append(
            PolicyFinding(
                "unsafe_path",
                "error",
                name,
                "Member path is absolute or contains parent traversal.",
            )
        )

    if len(normalized) > limits.max_path_length:
        findings.append(
            PolicyFinding(
                "path_too_long",
                "error",
                name,
                "Member path exceeds the configured length limit.",
            )
        )

    components = normalized.split("/")
    if len(components) > limits.max_nesting_depth:
        findings.append(
            PolicyFinding(
                "path_too_deep",
                "error",
                name,
                "Member path exceeds the configured nesting depth.",
            )
        )

    if any(
        len(component) > limits.max_component_length
        for component in components
    ):
        findings.append(
            PolicyFinding(
                "component_too_long",
                "error",
                name,
                "A path component exceeds the configured length limit.",
            )
        )

    return findings


def evaluate_archive_manifest(
    manifest: dict[str, Any],
    policy: ArchivePolicy | None = None,
) -> PolicyEvaluation:
    """Evaluate archive manifest metadata against a security policy."""
    selected = policy or ArchivePolicy()

    if not isinstance(manifest, dict):
        raise ArchivePolicyError("Manifest must be a dictionary")

    members = manifest.get("members")
    if not isinstance(members, list):
        raise ArchivePolicyError("Manifest must contain a members list")

    findings: list[PolicyFinding] = []

    if not members and not selected.allow_empty_archives:
        findings.append(
            PolicyFinding(
                "empty_archive",
                "error",
                None,
                "Empty archives are not permitted.",
            )
        )

    if len(members) > selected.limits.max_members:
        findings.append(
            PolicyFinding(
                "too_many_members",
                "error",
                None,
                "Archive exceeds the configured member count.",
            )
        )

    seen_names: set[str] = set()
    total_bytes = 0

    for index, member in enumerate(members):
        if not isinstance(member, dict):
            raise ArchivePolicyError(
                f"Manifest member {index} must be a dictionary"
            )

        name = member.get("name")
        if not isinstance(name, str) or not name:
            raise ArchivePolicyError(
                f"Manifest member {index} has an invalid name"
            )

        size = member.get("size")
        if (
            not isinstance(size, int)
            or isinstance(size, bool)
            or size < 0
        ):
            raise ArchivePolicyError(
                f"Member {name!r} has an invalid size"
            )

        member_type = str(member.get("type", "unknown")).lower()
        total_bytes += size if member_type == "file" else 0

        findings.extend(
            _path_findings(name, selected.limits)
        )

        if name in seen_names:
            if selected.duplicates == DuplicatePolicy.REJECT:
                severity = "error"
            elif selected.duplicates == DuplicatePolicy.REPORT:
                severity = "warning"
            else:
                severity = None

            if severity:
                findings.append(
                    PolicyFinding(
                        "duplicate_name",
                        severity,
                        name,
                        "Duplicate archive member name detected.",
                    )
                )
        seen_names.add(name)

        if size > selected.limits.max_member_bytes:
            findings.append(
                PolicyFinding(
                    "member_too_large",
                    "error",
                    name,
                    "Member exceeds the configured uncompressed size.",
                )
            )

        if member_type in {"symlink", "hardlink"}:
            if selected.links == LinkPolicy.REJECT:
                severity = "error"
            elif selected.links == LinkPolicy.REPORT:
                severity = "warning"
            else:
                severity = None

            if severity:
                findings.append(
                    PolicyFinding(
                        "archive_link",
                        severity,
                        name,
                        "Archive contains a symbolic or hard link.",
                    )
                )

        if member_type not in {"file", "directory", "symlink", "hardlink"}:
            if selected.reject_special_files:
                findings.append(
                    PolicyFinding(
                        "special_file",
                        "error",
                        name,
                        "Archive contains an unsupported special member.",
                    )
                )

        if member.get("encrypted") and selected.reject_encrypted_members:
            findings.append(
                PolicyFinding(
                    "encrypted_member",
                    "error",
                    name,
                    "Encrypted archive members are not permitted.",
                )
            )

        digest = member.get("sha256")
        if (
            member_type == "file"
            and selected.require_hashes_for_regular_files
            and not digest
        ):
            findings.append(
                PolicyFinding(
                    "missing_hash",
                    "error",
                    name,
                    "Regular file has no computed content hash.",
                )
            )

        extension = PurePosixPath(
            name.replace("\\", "/")
        ).suffix.lower()

        if extension in selected.blocked_extensions:
            findings.append(
                PolicyFinding(
                    "blocked_extension",
                    "error",
                    name,
                    f"Extension {extension!r} is blocked by policy.",
                )
            )

        if (
            selected.allowed_extensions is not None
            and member_type == "file"
            and extension not in selected.allowed_extensions
        ):
            findings.append(
                PolicyFinding(
                    "extension_not_allowed",
                    "error",
                    name,
                    f"Extension {extension!r} is not on the allowlist.",
                )
            )

        compressed_size = member.get("compressed_size")
        if (
            isinstance(compressed_size, int)
            and compressed_size >= 0
            and member_type == "file"
        ):
            ratio = (
                size / max(compressed_size, 1)
            )
            if ratio > selected.limits.max_compression_ratio:
                findings.append(
                    PolicyFinding(
                        "compression_ratio_exceeded",
                        "error",
                        name,
                        "Member exceeds the configured compression ratio.",
                    )
                )

    if total_bytes > selected.limits.max_total_uncompressed_bytes:
        findings.append(
            PolicyFinding(
                "archive_too_large",
                "error",
                None,
                "Archive exceeds the configured total uncompressed size.",
            )
        )

    return PolicyEvaluation(
        accepted=not any(item.severity == "error" for item in findings),
        findings=tuple(findings),
    )
