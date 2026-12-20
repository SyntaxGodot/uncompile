"""Validation utilities for extracted resources and extraction manifests."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Iterable


_SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """A validation finding associated with an optional resource."""

    code: str
    message: str
    resource_name: str | None = None
    fatal: bool = True


@dataclass(frozen=True, slots=True)
class ValidationReport:
    """Aggregated validation findings."""

    checked_resources: int
    issues: tuple[ValidationIssue, ...]

    @property
    def valid(self) -> bool:
        return not any(issue.fatal for issue in self.issues)

    @property
    def error_count(self) -> int:
        return sum(issue.fatal for issue in self.issues)

    @property
    def warning_count(self) -> int:
        return sum(not issue.fatal for issue in self.issues)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_resource_name(name: str) -> bool:
    """Reject absolute paths, traversal, drive prefixes, and control chars."""

    if not name or "\x00" in name:
        return False

    if any(ord(character) < 32 for character in name):
        return False

    posix = PurePosixPath(name.replace("\\", "/"))
    windows = PureWindowsPath(name)

    if posix.is_absolute() or windows.is_absolute() or windows.drive:
        return False

    if ".." in posix.parts:
        return False

    return True


def validate_resources(
    resources: Iterable[Any],
    *,
    max_resource_size: int = 64 * 1024 * 1024,
    max_total_size: int = 512 * 1024 * 1024,
    max_resource_count: int = 10000,
) -> ValidationReport:
    """Validate extracted resource objects and their payloads."""

    if min(max_resource_size, max_total_size, max_resource_count) <= 0:
        raise ValueError("Validation limits must be positive")

    issues: list[ValidationIssue] = []
    names: set[str] = set()
    total_size = 0
    checked = 0

    for resource in resources:
        if checked >= max_resource_count:
            issues.append(
                ValidationIssue(
                    "RESOURCE_COUNT_LIMIT",
                    "Maximum resource count exceeded",
                )
            )
            break

        checked += 1
        name = str(getattr(resource, "name", ""))
        payload_value = getattr(resource, "data", None)

        if not _safe_resource_name(name):
            issues.append(
                ValidationIssue(
                    "UNSAFE_RESOURCE_NAME",
                    "Resource name is not a safe relative path",
                    name or None,
                )
            )

        normalized_name = name.replace("\\", "/").casefold()
        if normalized_name in names:
            issues.append(
                ValidationIssue(
                    "DUPLICATE_RESOURCE_NAME",
                    "Duplicate resource output name",
                    name,
                )
            )
        names.add(normalized_name)

        try:
            payload = bytes(payload_value)
        except (TypeError, ValueError):
            issues.append(
                ValidationIssue(
                    "INVALID_RESOURCE_DATA",
                    "Resource payload is not bytes-compatible",
                    name,
                )
            )
            continue

        size = len(payload)
        total_size += size

        if size > max_resource_size:
            issues.append(
                ValidationIssue(
                    "RESOURCE_SIZE_LIMIT",
                    f"Resource exceeds {max_resource_size} bytes",
                    name,
                )
            )

        if total_size > max_total_size:
            issues.append(
                ValidationIssue(
                    "TOTAL_SIZE_LIMIT",
                    f"Total extracted data exceeds {max_total_size} bytes",
                    name,
                )
            )
            break

        declared_size = getattr(resource, "size", None)
        if declared_size is not None and declared_size != size:
            issues.append(
                ValidationIssue(
                    "SIZE_MISMATCH",
                    "Declared resource size differs from payload size",
                    name,
                )
            )

        declared_digest = getattr(resource, "sha256", None)
        if declared_digest is not None:
            if not isinstance(declared_digest, str) or not _SHA256_PATTERN.fullmatch(
                declared_digest
            ):
                issues.append(
                    ValidationIssue(
                        "INVALID_DIGEST",
                        "Resource SHA-256 digest is malformed",
                        name,
                    )
                )
            elif declared_digest.lower() != _sha256(payload):
                issues.append(
                    ValidationIssue(
                        "DIGEST_MISMATCH",
                        "Resource SHA-256 does not match its payload",
                        name,
                    )
                )

    return ValidationReport(checked, tuple(issues))


def validate_manifest(manifest: Any) -> ValidationReport:
    """Validate manifest structure and resource metadata."""

    issues: list[ValidationIssue] = []
    resources = getattr(manifest, "resources", None)

    if not isinstance(resources, (tuple, list)):
        return ValidationReport(
            checked_resources=0,
            issues=(
                ValidationIssue(
                    "INVALID_MANIFEST_RESOURCES",
                    "Manifest resources must be a list or tuple",
                ),
            ),
        )

    names: set[str] = set()

    for resource in resources:
        name = str(getattr(resource, "name", ""))

        if not _safe_resource_name(name):
            issues.append(
                ValidationIssue(
                    "UNSAFE_RESOURCE_NAME",
                    "Manifest contains an unsafe resource path",
                    name or None,
                )
            )

        key = name.replace("\\", "/").casefold()
        if key in names:
            issues.append(
                ValidationIssue(
                    "DUPLICATE_RESOURCE_NAME",
                    "Manifest contains duplicate resource names",
                    name,
                )
            )
        names.add(key)

        size = getattr(resource, "size", None)
        if not isinstance(size, int) or size < 0:
            issues.append(
                ValidationIssue(
                    "INVALID_RESOURCE_SIZE",
                    "Manifest resource size must be a non-negative integer",
                    name,
                )
            )

        digest = getattr(resource, "sha256", None)
        if not isinstance(digest, str) or not _SHA256_PATTERN.fullmatch(digest):
            issues.append(
                ValidationIssue(
                    "INVALID_DIGEST",
                    "Manifest resource SHA-256 is invalid",
                    name,
                )
            )

    source_size = getattr(manifest, "source_size", None)
    if not isinstance(source_size, int) or source_size < 0:
        issues.append(
            ValidationIssue(
                "INVALID_SOURCE_SIZE",
                "Manifest source size is invalid",
            )
        )

    source_digest = getattr(manifest, "source_sha256", None)
    if not isinstance(source_digest, str) or not _SHA256_PATTERN.fullmatch(
        source_digest
    ):
        issues.append(
            ValidationIssue(
                "INVALID_SOURCE_DIGEST",
                "Manifest source SHA-256 is invalid",
            )
        )

    return ValidationReport(len(resources), tuple(issues))


__all__ = [
    "ValidationIssue",
    "ValidationReport",
    "validate_manifest",
    "validate_resources",
]
