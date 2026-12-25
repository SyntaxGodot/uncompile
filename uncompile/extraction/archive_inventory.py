"""Searchable inventory and statistics for archive manifests."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable


class ArchiveInventoryError(RuntimeError):
    """Raised when an archive inventory cannot be constructed."""


@dataclass(frozen=True)
class InventoryEntry:
    name: str
    extension: str
    member_type: str
    size: int
    sha256: str | None
    safe_path: bool
    occurrence: int


@dataclass(frozen=True)
class DuplicateGroup:
    kind: str
    value: str
    members: tuple[str, ...]


@dataclass(frozen=True)
class ArchiveInventory:
    archive: str
    format: str
    entries: tuple[InventoryEntry, ...]
    extension_counts: dict[str, int]
    type_counts: dict[str, int]
    total_members: int
    total_file_bytes: int
    duplicate_names: tuple[DuplicateGroup, ...]
    duplicate_hashes: tuple[DuplicateGroup, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "archive": self.archive,
            "format": self.format,
            "total_members": self.total_members,
            "total_file_bytes": self.total_file_bytes,
            "extension_counts": dict(sorted(self.extension_counts.items())),
            "type_counts": dict(sorted(self.type_counts.items())),
            "duplicate_names": [
                asdict(group) for group in self.duplicate_names
            ],
            "duplicate_hashes": [
                asdict(group) for group in self.duplicate_hashes
            ],
            "entries": [asdict(entry) for entry in self.entries],
        }


def _extension(name: str, member_type: str) -> str:
    if member_type != "file":
        return ""

    suffix = PurePosixPath(name.replace("\\", "/")).suffix.lower()
    return suffix if suffix else "[no extension]"


def _validate_manifest(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(manifest, dict):
        raise ArchiveInventoryError("Manifest must be an object")

    members = manifest.get("members")
    if not isinstance(members, list):
        raise ArchiveInventoryError("Manifest must contain a members list")

    for index, member in enumerate(members):
        if not isinstance(member, dict):
            raise ArchiveInventoryError(
                f"Member at index {index} must be an object"
            )

        if not isinstance(member.get("name"), str):
            raise ArchiveInventoryError(
                f"Member at index {index} has no valid name"
            )

        size = member.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ArchiveInventoryError(
                f"Member {member['name']!r} has an invalid size"
            )

    return members


def build_archive_inventory(
    manifest: dict[str, Any],
) -> ArchiveInventory:
    """Build an inventory from an archive manifest dictionary."""
    members = _validate_manifest(manifest)

    entries: list[InventoryEntry] = []
    extension_counts: Counter[str] = Counter()
    type_counts: Counter[str] = Counter()
    name_groups: dict[str, list[str]] = defaultdict(list)
    hash_groups: dict[str, list[str]] = defaultdict(list)

    total_file_bytes = 0

    for member in members:
        name = member["name"]
        member_type = str(member.get("type", "unknown"))
        size = member["size"]
        digest = member.get("sha256")
        safe_path = member.get("safe_path", False)
        occurrence = member.get("occurrence", 1)

        if not isinstance(safe_path, bool):
            safe_path = False

        if not isinstance(occurrence, int) or occurrence < 1:
            raise ArchiveInventoryError(
                f"Invalid occurrence number for {name!r}"
            )

        if digest is not None and not isinstance(digest, str):
            raise ArchiveInventoryError(
                f"Invalid hash for {name!r}"
            )

        extension = _extension(name, member_type)

        entries.append(
            InventoryEntry(
                name=name,
                extension=extension,
                member_type=member_type,
                size=size,
                sha256=digest,
                safe_path=safe_path,
                occurrence=occurrence,
            )
        )

        type_counts[member_type] += 1

        if member_type == "file":
            extension_counts[extension] += 1
            total_file_bytes += size

        name_groups[name].append(name)

        if digest and member_type == "file":
            hash_groups[digest].append(name)

    duplicate_names = tuple(
        DuplicateGroup(
            kind="name",
            value=name,
            members=tuple(sorted(names)),
        )
        for name, names in sorted(name_groups.items())
        if len(names) > 1
    )

    duplicate_hashes = tuple(
        DuplicateGroup(
            kind="sha256",
            value=digest,
            members=tuple(sorted(names)),
        )
        for digest, names in sorted(hash_groups.items())
        if len(names) > 1
    )

    entries.sort(key=lambda item: (item.name, item.occurrence))

    return ArchiveInventory(
        archive=str(manifest.get("archive", "unknown")),
        format=str(manifest.get("format", "unknown")),
        entries=tuple(entries),
        extension_counts=dict(extension_counts),
        type_counts=dict(type_counts),
        total_members=len(entries),
        total_file_bytes=total_file_bytes,
        duplicate_names=duplicate_names,
        duplicate_hashes=duplicate_hashes,
    )


def search_inventory(
    inventory: ArchiveInventory,
    *,
    query: str | None = None,
    extension: str | None = None,
    member_type: str | None = None,
    min_size: int | None = None,
    max_size: int | None = None,
    safe_only: bool = False,
) -> tuple[InventoryEntry, ...]:
    """Filter inventory entries using case-insensitive name matching."""
    if min_size is not None and min_size < 0:
        raise ValueError("min_size cannot be negative")

    if max_size is not None and max_size < 0:
        raise ValueError("max_size cannot be negative")

    if (
        min_size is not None
        and max_size is not None
        and min_size > max_size
    ):
        raise ValueError("min_size cannot exceed max_size")

    normalized_extension = (
        extension.lower() if extension is not None else None
    )
    if normalized_extension and not normalized_extension.startswith("."):
        normalized_extension = "." + normalized_extension

    normalized_type = member_type.lower() if member_type else None
    normalized_query = query.casefold() if query else None

    results = []

    for entry in inventory.entries:
        if normalized_query and normalized_query not in entry.name.casefold():
            continue

        if (
            normalized_extension is not None
            and entry.extension != normalized_extension
        ):
            continue

        if normalized_type and entry.member_type.lower() != normalized_type:
            continue

        if min_size is not None and entry.size < min_size:
            continue

        if max_size is not None and entry.size > max_size:
            continue

        if safe_only and not entry.safe_path:
            continue

        results.append(entry)

    return tuple(results)


def find_largest_members(
    inventory: ArchiveInventory,
    *,
    limit: int = 20,
    member_type: str = "file",
) -> tuple[InventoryEntry, ...]:
    """Return the largest members in descending size order."""
    if limit < 0:
        raise ValueError("limit cannot be negative")

    entries = (
        entry
        for entry in inventory.entries
        if entry.member_type == member_type
    )

    return tuple(
        sorted(entries, key=lambda item: (-item.size, item.name))[:limit]
    )


def inventory_extension_summary(
    inventory: ArchiveInventory,
) -> tuple[dict[str, Any], ...]:
    """Return extension counts and cumulative sizes."""
    totals: dict[str, int] = defaultdict(int)

    for entry in inventory.entries:
        if entry.member_type == "file":
            totals[entry.extension] += entry.size

    return tuple(
        {
            "extension": extension,
            "count": inventory.extension_counts[extension],
            "total_bytes": totals[extension],
        }
        for extension in sorted(inventory.extension_counts)
    )


def unsafe_inventory_members(
    inventory: ArchiveInventory,
) -> tuple[InventoryEntry, ...]:
    """Return entries whose manifest marks their paths as unsafe."""
    return tuple(
        entry for entry in inventory.entries if not entry.safe_path
    )


def inventory_to_json(
    inventory: ArchiveInventory,
    *,
    indent: int = 2,
) -> str:
    """Serialize an inventory to deterministic JSON."""
    if indent < 0:
        raise ValueError("indent cannot be negative")

    import json

    return json.dumps(
        inventory.to_dict(),
        indent=indent,
        sort_keys=True,
        ensure_ascii=False,
    ) + "\n"
