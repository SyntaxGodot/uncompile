"""Safe filesystem path utilities for uncompile."""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath


class UnsafePathError(ValueError):
    """Raised when a path attempts to escape its permitted directory."""


def sanitize_filename(
    filename: str,
    *,
    replacement: str = "_",
    max_length: int = 180,
) -> str:
    """Convert an untrusted filename into a conservative safe filename."""
    if not filename or not filename.strip():
        raise UnsafePathError("Filename cannot be empty")

    if max_length < 1:
        raise ValueError("max_length must be positive")

    if not replacement or any(
        character in replacement for character in '<>:"/\\|?*'
    ):
        raise ValueError("replacement must be a safe filename fragment")

    name = filename.strip()
    name = name.replace("\x00", "")
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', replacement, name)
    name = name.rstrip(" .")

    if not name:
        raise UnsafePathError("Filename contains no usable characters")

    reserved = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }

    stem = name.split(".", maxsplit=1)[0].upper()

    if stem in reserved:
        name = f"_{name}"

    return name[:max_length].rstrip(" .")


def _validate_relative_path(relative_path: str | Path) -> Path:
    """Validate an untrusted relative path before joining it to a root."""
    raw = os.fspath(relative_path)

    if not raw or "\x00" in raw:
        raise UnsafePathError("Path cannot be empty or contain null bytes")

    if PurePosixPath(raw).is_absolute() or PureWindowsPath(raw).is_absolute():
        raise UnsafePathError("Absolute paths are not permitted")

    if PureWindowsPath(raw).drive:
        raise UnsafePathError("Drive-qualified paths are not permitted")

    normalized = raw.replace("\\", "/")
    parts = normalized.split("/")

    if any(part in ("", ".", "..") for part in parts):
        raise UnsafePathError("Path contains an unsafe component")

    if any(":" in part for part in parts):
        raise UnsafePathError("Alternate data streams are not permitted")

    return Path(*parts)


def safe_join(
    root: str | Path,
    relative_path: str | Path,
    *,
    create_parent: bool = False,
) -> Path:
    """Resolve a relative path and ensure it remains inside the root."""
    root_path = Path(root).expanduser().resolve()
    relative = _validate_relative_path(relative_path)
    destination = root_path.joinpath(relative)

    # Reject existing symbolic links in the destination path.
    current = root_path

    for component in relative.parts:
        current = current / component

        if current.is_symlink():
            raise UnsafePathError(
                f"Symbolic links are not permitted in output paths: {current}"
            )

    resolved = destination.resolve(strict=False)

    try:
        resolved.relative_to(root_path)
    except ValueError as exc:
        raise UnsafePathError(
            "Resolved path escapes the permitted root directory"
        ) from exc

    if create_parent:
        resolved.parent.mkdir(parents=True, exist_ok=True)

    return resolved


def create_workspace(
    root: str | Path,
    workspace_name: str,
) -> Path:
    """Create a named workspace under a configured root directory."""
    safe_name = sanitize_filename(workspace_name)
    workspace = safe_join(root, safe_name)

    workspace.mkdir(parents=True, exist_ok=True)

    if workspace.is_symlink():
        raise UnsafePathError("Workspace cannot be a symbolic link")

    return workspace.resolve()


def is_within_directory(
    candidate: str | Path,
    directory: str | Path,
) -> bool:
    """Check whether a candidate resolves beneath a directory."""
    candidate_path = Path(candidate).expanduser().resolve()
    directory_path = Path(directory).expanduser().resolve()

    try:
        candidate_path.relative_to(directory_path)
        return True
    except ValueError:
        return False


__all__ = [
    "UnsafePathError",
    "sanitize_filename",
    "safe_join",
    "create_workspace",
    "is_within_directory",
]
