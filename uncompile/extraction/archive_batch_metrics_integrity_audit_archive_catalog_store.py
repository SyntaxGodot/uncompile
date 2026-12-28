"""Persistent, versioned storage for audit archive catalog snapshots."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Mapping

from .archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
)


CATALOG_STORE_VERSION = 1


class AuditArchiveCatalogStoreError(Exception):
    """Raised when a catalog snapshot cannot be stored or loaded."""


def _validate_entry(entry: Any, index: int) -> None:
    if not isinstance(entry, Mapping):
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}] must be an object."
        )

    required = {
        "path",
        "sequence",
        "size_bytes",
        "record_count",
        "sha256",
        "verification_performed",
        "cryptographic_valid",
        "retention_eligible",
        "retention_reasons",
    }
    missing = required.difference(entry)
    if missing:
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}] is missing fields: {sorted(missing)}"
        )

    if not isinstance(entry["path"], str) or not entry["path"]:
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}].path must be a non-empty string."
        )

    for field in ("sequence", "size_bytes", "record_count"):
        value = entry[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise AuditArchiveCatalogStoreError(
                f"entries[{index}].{field} must be a non-negative integer."
            )

    digest = entry["sha256"]
    if not isinstance(digest, str) or len(digest) != 64:
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}].sha256 must be a 64-character string."
        )

    try:
        int(digest, 16)
    except ValueError as exc:
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}].sha256 must be hexadecimal."
        ) from exc

    if not isinstance(entry["verification_performed"], bool):
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}].verification_performed must be boolean."
        )

    valid = entry["cryptographic_valid"]
    if valid is not None and not isinstance(valid, bool):
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}].cryptographic_valid must be boolean or null."
        )

    if not isinstance(entry["retention_eligible"], bool):
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}].retention_eligible must be boolean."
        )

    reasons = entry["retention_reasons"]
    if not isinstance(reasons, list) or not all(
        isinstance(reason, str) for reason in reasons
    ):
        raise AuditArchiveCatalogStoreError(
            f"entries[{index}].retention_reasons must be a string list."
        )

    for field in (
        "first_timestamp",
        "last_timestamp",
        "first_audit_id",
        "last_audit_id",
        "verification_reason",
    ):
        if field in entry and entry[field] is not None and not isinstance(
            entry[field], str
        ):
            raise AuditArchiveCatalogStoreError(
                f"entries[{index}].{field} must be a string or null."
            )


def validate_catalog_store_payload(
    payload: Any,
) -> dict[str, Any]:
    """Validate and return a normalized catalog store payload."""
    if not isinstance(payload, Mapping):
        raise AuditArchiveCatalogStoreError("Catalog payload must be an object.")

    if payload.get("store_version") != CATALOG_STORE_VERSION:
        raise AuditArchiveCatalogStoreError(
            f"Unsupported catalog store version: {payload.get('store_version')!r}"
        )

    catalog = payload.get("catalog")
    if not isinstance(catalog, Mapping):
        raise AuditArchiveCatalogStoreError("catalog must be an object.")

    required = {
        "catalog_version",
        "active_log_path",
        "generated_at",
        "summary",
        "entries",
    }
    missing = required.difference(catalog)
    if missing:
        raise AuditArchiveCatalogStoreError(
            f"catalog is missing fields: {sorted(missing)}"
        )

    if catalog["catalog_version"] != 1:
        raise AuditArchiveCatalogStoreError("Unsupported catalog version.")

    if not isinstance(catalog["active_log_path"], str):
        raise AuditArchiveCatalogStoreError(
            "catalog.active_log_path must be a string."
        )

    if not isinstance(catalog["generated_at"], str):
        raise AuditArchiveCatalogStoreError(
            "catalog.generated_at must be a string."
        )

    summary = catalog["summary"]
    if not isinstance(summary, Mapping):
        raise AuditArchiveCatalogStoreError("catalog.summary must be an object.")

    entries = catalog["entries"]
    if not isinstance(entries, list):
        raise AuditArchiveCatalogStoreError("catalog.entries must be a list.")

    for index, entry in enumerate(entries):
        _validate_entry(entry, index)

    count = len(entries)
    total_bytes = sum(entry["size_bytes"] for entry in entries)
    verified_count = sum(
        entry["cryptographic_valid"] is True for entry in entries
    )
    invalid_count = sum(
        entry["cryptographic_valid"] is False for entry in entries
    )

    expected_summary = {
        "archive_count": count,
        "total_bytes": total_bytes,
        "verified_count": verified_count,
        "invalid_count": invalid_count,
    }

    for field, expected in expected_summary.items():
        value = summary.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value != expected:
            raise AuditArchiveCatalogStoreError(
                f"catalog.summary.{field} does not match its entries."
            )

    return {
        "store_version": CATALOG_STORE_VERSION,
        "catalog": dict(catalog),
    }


def catalog_to_store_payload(
    catalog: AuditArchiveCatalog,
) -> dict[str, Any]:
    """Convert a catalog to a validated persistent payload."""
    if not isinstance(catalog, AuditArchiveCatalog):
        raise TypeError("catalog must be an AuditArchiveCatalog.")

    payload = {
        "store_version": CATALOG_STORE_VERSION,
        "catalog": catalog.to_dict(),
    }
    return validate_catalog_store_payload(payload)


def save_catalog_snapshot(
    catalog: AuditArchiveCatalog,
    destination: str | Path,
    *,
    indent: int = 2,
) -> Path:
    """Atomically persist a validated catalog snapshot."""
    if isinstance(indent, bool) or not isinstance(indent, int) or indent < 0:
        raise ValueError("indent must be a non-negative integer.")

    payload = catalog_to_store_payload(catalog)
    target = Path(destination)
    temporary_path: Path | None = None

    try:
        content = json.dumps(
            payload,
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n"

        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=target.parent,
        )
        temporary_path = Path(temporary_name)

        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_path, target)
        temporary_path = None
        return target

    except (OSError, TypeError, ValueError) as exc:
        raise AuditArchiveCatalogStoreError(
            f"Could not save catalog snapshot to {target}: {exc}"
        ) from exc

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def load_catalog_snapshot(
    source: str | Path,
) -> dict[str, Any]:
    """Load and validate a persisted catalog snapshot."""
    path = Path(source)

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AuditArchiveCatalogStoreError(
            f"Could not read catalog snapshot from {path}: {exc}"
        ) from exc

    return validate_catalog_store_payload(payload)
