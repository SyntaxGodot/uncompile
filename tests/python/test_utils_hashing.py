"""Tests for hashing utilities."""

import hashlib

import pytest

from uncompile.utils.hashing import (
    sha256_bytes,
    sha256_file,
    sha256_stream,
)


def test_hashes_bytes_correctly() -> None:
    data = b"uncompile binary analysis"

    assert sha256_bytes(data) == hashlib.sha256(data).hexdigest()


def test_hashes_empty_bytes() -> None:
    assert sha256_bytes(b"") == hashlib.sha256(b"").hexdigest()


def test_hashes_file_correctly(tmp_path) -> None:
    data = b"sample executable content"
    source = tmp_path / "sample.bin"
    source.write_bytes(data)

    assert sha256_file(source) == hashlib.sha256(data).hexdigest()


def test_hashes_large_file(tmp_path) -> None:
    data = b"0123456789abcdef" * 100_000
    source = tmp_path / "large.bin"
    source.write_bytes(data)

    assert sha256_file(source) == hashlib.sha256(data).hexdigest()


def test_stream_hash_matches_bytes_hash() -> None:
    import io

    data = b"streaming hash test" * 100
    stream = io.BytesIO(data)

    assert sha256_stream(stream) == hashlib.sha256(data).hexdigest()


def test_stream_hash_supports_small_chunks() -> None:
    import io

    data = b"chunked hashing" * 100
    stream = io.BytesIO(data)

    assert sha256_stream(stream, chunk_size=7) == hashlib.sha256(data).hexdigest()


def test_stream_hash_rejects_invalid_chunk_size() -> None:
    import io

    with pytest.raises((ValueError, TypeError)):
        sha256_stream(io.BytesIO(b"data"), chunk_size=0)


def test_file_hash_rejects_missing_file(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        sha256_file(tmp_path / "missing.bin")


def test_hash_is_deterministic() -> None:
    data = b"same input"

    assert sha256_bytes(data) == sha256_bytes(data)


def test_different_inputs_produce_different_hashes() -> None:
    assert sha256_bytes(b"first") != sha256_bytes(b"second")
