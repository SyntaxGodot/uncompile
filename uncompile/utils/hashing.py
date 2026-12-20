"""Streaming hashing utilities for binary integrity and verification."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import BinaryIO


DEFAULT_CHUNK_SIZE = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    """Calculate the SHA-256 digest of an in-memory byte sequence."""
    return hashlib.sha256(data).hexdigest()


def sha256_stream(
    stream: BinaryIO,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Calculate SHA-256 incrementally from a binary stream."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    digest = hashlib.sha256()

    while chunk := stream.read(chunk_size):
        digest.update(chunk)

    return digest.hexdigest()


def sha256_file(
    path: str | Path,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Calculate the SHA-256 digest of a file without loading it entirely."""
    file_path = Path(path)

    if not file_path.exists():
        raise FileNotFoundError(f"File does not exist: {file_path}")

    if not file_path.is_file():
        raise ValueError(f"Path is not a regular file: {file_path}")

    with file_path.open("rb") as stream:
        return sha256_stream(stream, chunk_size=chunk_size)


def verify_sha256(
    path: str | Path,
    expected_digest: str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> bool:
    """Compare a file's SHA-256 digest against an expected hexadecimal value."""
    normalized = expected_digest.strip().lower()

    if len(normalized) != 64:
        return False

    try:
        bytes.fromhex(normalized)
    except ValueError:
        return False

    actual = sha256_file(path, chunk_size=chunk_size)

    return hmac.compare_digest(actual, normalized)


def sha256_directory(
    directory: str | Path,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, str]:
    """Hash regular files beneath a directory using relative POSIX paths."""
    root = Path(directory)

    if not root.exists():
        raise FileNotFoundError(f"Directory does not exist: {root}")

    if not root.is_dir():
        raise ValueError(f"Path is not a directory: {root}")

    results: dict[str, str] = {}

    for file_path in sorted(root.rglob("*")):
        if file_path.is_symlink():
            continue

        if not file_path.is_file():
            continue

        relative_path = file_path.relative_to(root).as_posix()
        results[relative_path] = sha256_file(
            file_path,
            chunk_size=chunk_size,
        )

    return results


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "sha256_bytes",
    "sha256_stream",
    "sha256_file",
    "verify_sha256",
    "sha256_directory",
]
