"""Read-only inspection of ZIP and TAR archive metadata."""

from __future__ import annotations

import stat
import tarfile
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Literal


ArchiveFormat = Literal["zip", "tar"]


@dataclass(frozen=True)
class ArchiveMemberInfo:
    """Metadata describing one archive member."""

    name: str
    size: int
    compressed_size: int | None
    is_directory: bool
    is_regular_file: bool
    is_symbolic_link: bool
    is_hard_link: bool
    is_encrypted: bool
    suspicious_path: bool
    compression: str | None


@dataclass(frozen=True)
class ArchiveInspection:
    """Summary of an inspected archive."""

    path: Path
    format: ArchiveFormat
    member_count: int
    total_uncompressed_size: int
    total_compressed_size: int | None
    members: tuple[ArchiveMemberInfo, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-compatible representation."""
        return {
            "path": str(self.path),
            "format": self.format,
            "member_count": self.member_count,
            "total_uncompressed_size": self.total_uncompressed_size,
            "total_compressed_size": self.total_compressed_size,
            "members": [asdict(member) for member in self.members],
        }


def _has_suspicious_path(name: str) -> bool:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)

    if not normalized or path.is_absolute():
        return True

    if any(part == ".." for part in path.parts):
        return True

    if path.parts and ":" in path.parts[0]:
        return True

    return False


def _inspect_zip(path: Path) -> ArchiveInspection:
    members: list[ArchiveMemberInfo] = []

    with zipfile.ZipFile(path, "r") as archive:
        for entry in archive.infolist():
            mode = entry.external_attr >> 16
            file_type = stat.S_IFMT(mode)

            is_directory = entry.is_dir()
            is_symlink = file_type == stat.S_IFLNK
            is_regular = (
                not is_directory
                and not is_symlink
                and file_type in (0, stat.S_IFREG)
            )

            compression_names = {
                zipfile.ZIP_STORED: "stored",
                zipfile.ZIP_DEFLATED: "deflated",
                zipfile.ZIP_BZIP2: "bzip2",
                zipfile.ZIP_LZMA: "lzma",
            }

            members.append(
                ArchiveMemberInfo(
                    name=entry.filename,
                    size=entry.file_size,
                    compressed_size=entry.compress_size,
                    is_directory=is_directory,
                    is_regular_file=is_regular,
                    is_symbolic_link=is_symlink,
                    is_hard_link=False,
                    is_encrypted=bool(entry.flag_bits & 0x1),
                    suspicious_path=_has_suspicious_path(entry.filename),
                    compression=compression_names.get(
                        entry.compress_type,
                        f"unknown:{entry.compress_type}",
                    ),
                )
            )

        return ArchiveInspection(
            path=path,
            format="zip",
            member_count=len(members),
            total_uncompressed_size=sum(item.size for item in members),
            total_compressed_size=sum(
                item.compressed_size or 0 for item in members
            ),
            members=tuple(members),
        )


def _inspect_tar(path: Path) -> ArchiveInspection:
    members: list[ArchiveMemberInfo] = []

    with tarfile.open(path, "r:*") as archive:
        for entry in archive:
            members.append(
                ArchiveMemberInfo(
                    name=entry.name,
                    size=max(entry.size, 0),
                    compressed_size=None,
                    is_directory=entry.isdir(),
                    is_regular_file=entry.isfile(),
                    is_symbolic_link=entry.issym(),
                    is_hard_link=entry.islnk(),
                    is_encrypted=False,
                    suspicious_path=_has_suspicious_path(entry.name),
                    compression=archive.compression if hasattr(
                        archive, "compression"
                    ) else None,
                )
            )

    return ArchiveInspection(
        path=path,
        format="tar",
        member_count=len(members),
        total_uncompressed_size=sum(item.size for item in members),
        total_compressed_size=None,
        members=tuple(members),
    )


def inspect_archive(
    archive_path: str | Path,
) -> ArchiveInspection:
    """Inspect supported archive metadata without extracting files.

    Args:
        archive_path: ZIP or TAR archive path.

    Returns:
        An ArchiveInspection containing member metadata.

    Raises:
        FileNotFoundError: If the archive does not exist.
        ValueError: If the archive format is unsupported or invalid.
    """
    path = Path(archive_path).expanduser()

    if not path.is_file():
        raise FileNotFoundError(path)

    try:
        if zipfile.is_zipfile(path):
            return _inspect_zip(path)

        if tarfile.is_tarfile(path):
            return _inspect_tar(path)

    except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
        raise ValueError(f"Unable to inspect archive: {exc}") from exc

    raise ValueError(f"Unsupported archive format: {path}")


def find_suspicious_members(
    inspection: ArchiveInspection,
) -> tuple[ArchiveMemberInfo, ...]:
    """Return archive members with suspicious paths or link types."""
    return tuple(
        member
        for member in inspection.members
        if member.suspicious_path
        or member.is_symbolic_link
        or member.is_hard_link
    )
