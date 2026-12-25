"""Deterministic, streaming manifests for ZIP and TAR archives."""

from __future__ import annotations

import hashlib
import json
import os
import tarfile
import zipfile

from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO


class ArchiveManifestError(RuntimeError):
    """Raised when an archive manifest cannot be generated."""


class ArchiveManifestLimitError(ArchiveManifestError):
    """Raised when a configured processing limit is exceeded."""


DEFAULT_CHUNK_SIZE = 1024 * 1024


def _safe_member_name(name: str) -> bool:
    """Return False for absolute or parent-traversal archive paths."""
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)

    if normalized.startswith("/") or path.is_absolute():
        return False

    if any(part == ".." for part in normalized.split("/")):
        return False

    if len(normalized) >= 2 and normalized[1] == ":":
        return False

    return True


def _hash_stream(
    stream: BinaryIO,
    *,
    declared_size: int,
    max_member_bytes: int,
    remaining_total_bytes: int,
    chunk_size: int,
) -> tuple[str, int]:
    """Hash a stream while enforcing declared and configured size limits."""
    digest = hashlib.sha256()
    actual_size = 0

    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break

        actual_size += len(chunk)

        if actual_size > max_member_bytes:
            raise ArchiveManifestLimitError(
                f"Member exceeds maximum size of {max_member_bytes} bytes"
            )

        if actual_size > remaining_total_bytes:
            raise ArchiveManifestLimitError(
                "Archive exceeds the configured total byte limit"
            )

        digest.update(chunk)

    if actual_size != declared_size:
        raise ArchiveManifestError(
            f"Member size mismatch: declared {declared_size}, "
            f"read {actual_size}"
        )

    return digest.hexdigest(), actual_size


def _zip_manifest(
    archive_path: Path,
    *,
    max_members: int,
    max_member_bytes: int,
    max_total_bytes: int,
    chunk_size: int,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    total_bytes = 0

    try:
        with zipfile.ZipFile(archive_path, "r") as archive:
            infos = archive.infolist()

            if len(infos) > max_members:
                raise ArchiveManifestLimitError(
                    f"Archive contains {len(infos)} members; "
                    f"limit is {max_members}"
                )

            occurrences: Counter[str] = Counter()

            for info in infos:
                occurrences[info.filename] += 1
                is_directory = info.is_dir()
                unix_mode = (info.external_attr >> 16) & 0xFFFF
                is_symlink = (unix_mode & 0o170000) == 0o120000
                is_regular = not is_directory and not is_symlink

                entry: dict[str, Any] = {
                    "name": info.filename,
                    "occurrence": occurrences[info.filename],
                    "type": (
                        "directory" if is_directory
                        else "symlink" if is_symlink
                        else "file"
                    ),
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "compression": info.compress_type,
                    "encrypted": bool(info.flag_bits & 0x1),
                    "safe_path": _safe_member_name(info.filename),
                    "sha256": None,
                }

                if is_regular:
                    if info.file_size > max_member_bytes:
                        raise ArchiveManifestLimitError(
                            f"Member {info.filename!r} exceeds size limit"
                        )

                    if info.file_size > max_total_bytes - total_bytes:
                        raise ArchiveManifestLimitError(
                            "Archive exceeds the configured total byte limit"
                        )

                    if entry["encrypted"]:
                        entry["hash_status"] = "skipped_encrypted"
                    else:
                        with archive.open(info, "r") as stream:
                            digest, actual_size = _hash_stream(
                                stream,
                                declared_size=info.file_size,
                                max_member_bytes=max_member_bytes,
                                remaining_total_bytes=(
                                    max_total_bytes - total_bytes
                                ),
                                chunk_size=chunk_size,
                            )

                        total_bytes += actual_size
                        entry["sha256"] = digest
                        entry["hash_status"] = "complete"
                else:
                    entry["hash_status"] = "not_regular_file"

                entries.append(entry)

    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise ArchiveManifestError(
            f"Unable to inspect ZIP archive: {exc}"
        ) from exc

    return {
        "format": "zip",
        "archive": archive_path.name,
        "member_count": len(entries),
        "hashed_bytes": total_bytes,
        "members": sorted(
            entries,
            key=lambda item: (item["name"], item["occurrence"]),
        ),
    }


def _tar_manifest(
    archive_path: Path,
    *,
    max_members: int,
    max_member_bytes: int,
    max_total_bytes: int,
    chunk_size: int,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    total_bytes = 0

    try:
        with tarfile.open(archive_path, mode="r:*") as archive:
            members = archive.getmembers()

            if len(members) > max_members:
                raise ArchiveManifestLimitError(
                    f"Archive contains {len(members)} members; "
                    f"limit is {max_members}"
                )

            occurrences: Counter[str] = Counter()

            for member in members:
                occurrences[member.name] += 1

                if member.isdir():
                    member_type = "directory"
                elif member.isfile():
                    member_type = "file"
                elif member.issym():
                    member_type = "symlink"
                elif member.islnk():
                    member_type = "hardlink"
                else:
                    member_type = "special"

                entry: dict[str, Any] = {
                    "name": member.name,
                    "occurrence": occurrences[member.name],
                    "type": member_type,
                    "size": member.size,
                    "link_target": (
                        member.linkname
                        if member.issym() or member.islnk()
                        else None
                    ),
                    "safe_path": _safe_member_name(member.name),
                    "sha256": None,
                }

                if member.isfile():
                    if member.size > max_member_bytes:
                        raise ArchiveManifestLimitError(
                            f"Member {member.name!r} exceeds size limit"
                        )

                    if member.size > max_total_bytes - total_bytes:
                        raise ArchiveManifestLimitError(
                            "Archive exceeds the configured total byte limit"
                        )

                    stream = archive.extractfile(member)
                    if stream is None:
                        raise ArchiveManifestError(
                            f"Cannot read archive member {member.name!r}"
                        )

                    with stream:
                        digest, actual_size = _hash_stream(
                            stream,
                            declared_size=member.size,
                            max_member_bytes=max_member_bytes,
                            remaining_total_bytes=(
                                max_total_bytes - total_bytes
                            ),
                            chunk_size=chunk_size,
                        )

                    total_bytes += actual_size
                    entry["sha256"] = digest
                    entry["hash_status"] = "complete"
                else:
                    entry["hash_status"] = "not_regular_file"

                entries.append(entry)

    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveManifestError(
            f"Unable to inspect TAR archive: {exc}"
        ) from exc

    return {
        "format": "tar",
        "archive": archive_path.name,
        "member_count": len(entries),
        "hashed_bytes": total_bytes,
        "members": sorted(
            entries,
            key=lambda item: (item["name"], item["occurrence"]),
        ),
    }


def build_archive_manifest(
    archive_path: str | Path,
    *,
    max_members: int = 100_000,
    max_member_bytes: int = 512 * 1024 * 1024,
    max_total_bytes: int = 2 * 1024 * 1024 * 1024,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """
    Build a deterministic manifest for a ZIP or TAR archive.

    Hashes are calculated by streaming regular-file contents. No files
    are extracted to the filesystem.

    The total byte limit applies to bytes actually hashed.
    """
    path = Path(archive_path)

    if not path.is_file():
        raise ArchiveManifestError(f"Archive does not exist: {path}")

    limits = (max_members, max_member_bytes, max_total_bytes, chunk_size)
    if any(not isinstance(value, int) or value <= 0 for value in limits):
        raise ValueError("All limits and chunk_size must be positive integers")

    try:
        if zipfile.is_zipfile(path):
            result = _zip_manifest(
                path,
                max_members=max_members,
                max_member_bytes=max_member_bytes,
                max_total_bytes=max_total_bytes,
                chunk_size=chunk_size,
            )
        elif tarfile.is_tarfile(path):
            result = _tar_manifest(
                path,
                max_members=max_members,
                max_member_bytes=max_member_bytes,
                max_total_bytes=max_total_bytes,
                chunk_size=chunk_size,
            )
        else:
            raise ArchiveManifestError(
                f"Unsupported or invalid archive format: {path}"
            )
    except ArchiveManifestError:
        raise
    except (OSError, ValueError, EOFError) as exc:
        raise ArchiveManifestError(
            f"Manifest generation failed: {exc}"
        ) from exc

    result["schema_version"] = 1
    result["manifest_algorithm"] = "sha256"
    return result


def save_archive_manifest(
    archive_path: str | Path,
    output_path: str | Path,
    **limits: Any,
) -> Path:
    """Generate and atomically save an archive manifest as JSON."""
    manifest = build_archive_manifest(archive_path, **limits)
    destination = Path(output_path)

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")

    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(
                manifest,
                stream,
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary, destination)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass

        raise ArchiveManifestError(
            f"Unable to save manifest to {destination}: {exc}"
        ) from exc

    return destination
