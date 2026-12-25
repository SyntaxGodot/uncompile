"""Compare archive manifests and report member-level changes."""

from __future__ import annotations

import json

from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable


class ArchiveDiffError(RuntimeError):
    """Raised when archive manifests cannot be compared."""


@dataclass(frozen=True)
class MemberChange:
    """A change detected between two archive manifests."""

    status: str
    name: str
    old_name: str | None = None
    old_sha256: str | None = None
    new_sha256: str | None = None
    old_size: int | None = None
    new_size: int | None = None
    details: tuple[str, ...] = ()


@dataclass(frozen=True)
class ArchiveDiff:
    """Complete comparison result."""

    old_archive: str
    new_archive: str
    added: tuple[MemberChange, ...]
    removed: tuple[MemberChange, ...]
    modified: tuple[MemberChange, ...]
    renamed: tuple[MemberChange, ...]
    unchanged: tuple[MemberChange, ...]

    @property
    def summary(self) -> dict[str, int]:
        return {
            "added": len(self.added),
            "removed": len(self.removed),
            "modified": len(self.modified),
            "renamed": len(self.renamed),
            "unchanged": len(self.unchanged),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "old_archive": self.old_archive,
            "new_archive": self.new_archive,
            "summary": self.summary,
            "changes": {
                "added": [asdict(item) for item in self.added],
                "removed": [asdict(item) for item in self.removed],
                "modified": [asdict(item) for item in self.modified],
                "renamed": [asdict(item) for item in self.renamed],
                "unchanged": [asdict(item) for item in self.unchanged],
            },
        }


def _validate_manifest(manifest: dict[str, Any], label: str) -> list[dict[str, Any]]:
    if not isinstance(manifest, dict):
        raise ArchiveDiffError(f"{label} manifest must be an object")

    members = manifest.get("members")
    if not isinstance(members, list):
        raise ArchiveDiffError(f"{label} manifest has no valid members list")

    for index, member in enumerate(members):
        if not isinstance(member, dict):
            raise ArchiveDiffError(
                f"{label} manifest member {index} is not an object"
            )

        name = member.get("name")
        if not isinstance(name, str) or not name:
            raise ArchiveDiffError(
                f"{label} manifest member {index} has an invalid name"
            )

        size = member.get("size")
        if not isinstance(size, int) or size < 0:
            raise ArchiveDiffError(
                f"{label} manifest member {name!r} has an invalid size"
            )

        digest = member.get("sha256")
        if digest is not None and (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest.lower())
        ):
            raise ArchiveDiffError(
                f"{label} manifest member {name!r} has an invalid SHA-256"
            )

    return members


def _identity(member: dict[str, Any]) -> tuple[str, int]:
    occurrence = member.get("occurrence", 1)

    if not isinstance(occurrence, int) or occurrence < 1:
        raise ArchiveDiffError(
            f"Invalid occurrence number for {member.get('name')!r}"
        )

    return member["name"], occurrence


def _details(
    old: dict[str, Any],
    new: dict[str, Any],
) -> tuple[str, ...]:
    fields = (
        "type",
        "size",
        "sha256",
        "compressed_size",
        "compression",
        "link_target",
        "safe_path",
    )

    return tuple(
        field
        for field in fields
        if old.get(field) != new.get(field)
    )


def _change(
    status: str,
    name: str,
    old: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
    *,
    old_name: str | None = None,
    details: Iterable[str] = (),
) -> MemberChange:
    return MemberChange(
        status=status,
        name=name,
        old_name=old_name,
        old_sha256=old.get("sha256") if old else None,
        new_sha256=new.get("sha256") if new else None,
        old_size=old.get("size") if old else None,
        new_size=new.get("size") if new else None,
        details=tuple(details),
    )


def compare_archive_manifests(
    old_manifest: dict[str, Any],
    new_manifest: dict[str, Any],
    *,
    detect_renames: bool = True,
) -> ArchiveDiff:
    """
    Compare two archive manifests.

    Members are paired by name and occurrence. Rename detection uses
    unique, non-null SHA-256 hashes among unmatched regular files.
    """
    old_members = _validate_manifest(old_manifest, "Old")
    new_members = _validate_manifest(new_manifest, "New")

    old_by_id: dict[tuple[str, int], dict[str, Any]] = {}
    new_by_id: dict[tuple[str, int], dict[str, Any]] = {}

    for member in old_members:
        key = _identity(member)
        if key in old_by_id:
            raise ArchiveDiffError(f"Duplicate member identity in old manifest: {key}")
        old_by_id[key] = member

    for member in new_members:
        key = _identity(member)
        if key in new_by_id:
            raise ArchiveDiffError(f"Duplicate member identity in new manifest: {key}")
        new_by_id[key] = member

    added: list[MemberChange] = []
    removed: list[MemberChange] = []
    modified: list[MemberChange] = []
    renamed: list[MemberChange] = []
    unchanged: list[MemberChange] = []

    common = old_by_id.keys() & new_by_id.keys()

    for key in sorted(common):
        old = old_by_id[key]
        new = new_by_id[key]
        differences = _details(old, new)

        if differences:
            modified.append(
                _change(
                    "modified",
                    new["name"],
                    old,
                    new,
                    details=differences,
                )
            )
        else:
            unchanged.append(
                _change("unchanged", new["name"], old, new)
            )

    old_unmatched = {
        key: value
        for key, value in old_by_id.items()
        if key not in common
    }
    new_unmatched = {
        key: value
        for key, value in new_by_id.items()
        if key not in common
    }

    if detect_renames:
        old_hashes: dict[str, list[tuple[str, int]]] = defaultdict(list)
        new_hashes: dict[str, list[tuple[str, int]]] = defaultdict(list)

        for key, member in old_unmatched.items():
            digest = member.get("sha256")
            if digest and member.get("type") == "file":
                old_hashes[digest].append(key)

        for key, member in new_unmatched.items():
            digest = member.get("sha256")
            if digest and member.get("type") == "file":
                new_hashes[digest].append(key)

        for digest in sorted(old_hashes.keys() & new_hashes.keys()):
            old_keys = old_hashes[digest]
            new_keys = new_hashes[digest]

            # Only infer a rename when the hash maps unambiguously
            # to exactly one unmatched member on each side.
            if len(old_keys) != 1 or len(new_keys) != 1:
                continue

            old_key = old_keys[0]
            new_key = new_keys[0]

            old = old_unmatched.pop(old_key)
            new = new_unmatched.pop(new_key)

            renamed.append(
                _change(
                    "renamed",
                    new["name"],
                    old,
                    new,
                    old_name=old["name"],
                )
            )

    for key, member in old_unmatched.items():
        removed.append(
            _change("removed", member["name"], old=member)
        )

    for key, member in new_unmatched.items():
        added.append(
            _change("added", member["name"], new=member)
        )

    sort_key = lambda item: (item.name, item.old_name or "")

    return ArchiveDiff(
        old_archive=str(old_manifest.get("archive", "old")),
        new_archive=str(new_manifest.get("archive", "new")),
        added=tuple(sorted(added, key=sort_key)),
        removed=tuple(sorted(removed, key=sort_key)),
        modified=tuple(sorted(modified, key=sort_key)),
        renamed=tuple(sorted(renamed, key=sort_key)),
        unchanged=tuple(sorted(unchanged, key=sort_key)),
    )


def load_archive_manifest(path: str | Path) -> dict[str, Any]:
    """Load a JSON archive manifest."""
    source = Path(path)

    try:
        with source.open("r", encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        raise ArchiveDiffError(
            f"Unable to load manifest {source}: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise ArchiveDiffError("Manifest root must be a JSON object")

    return data


def save_archive_diff(
    diff: ArchiveDiff,
    output_path: str | Path,
) -> Path:
    """Atomically save an archive comparison as JSON."""
    destination = Path(output_path)
    temporary = destination.with_name(destination.name + ".tmp")

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)

        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(
                diff.to_dict(),
                stream,
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
            stream.write("\n")
            stream.flush()

        temporary.replace(destination)

    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass

        raise ArchiveDiffError(
            f"Unable to save archive diff: {exc}"
        ) from exc

    return destination


def diff_archive_manifests(
    old_path: str | Path,
    new_path: str | Path,
    output_path: str | Path | None = None,
    *,
    detect_renames: bool = True,
) -> ArchiveDiff:
    """Load, compare, and optionally save two manifest files."""
    old_manifest = load_archive_manifest(old_path)
    new_manifest = load_archive_manifest(new_path)

    result = compare_archive_manifests(
        old_manifest,
        new_manifest,
        detect_renames=detect_renames,
    )

    if output_path is not None:
        save_archive_diff(result, output_path)

    return result
