"""Tests for filesystem path safety utilities."""

import pytest

from uncompile.utils.paths import (
    safe_join,
    ensure_directory,
    validate_filename,
)


def test_safe_join_resolves_child_path(tmp_path) -> None:
    result = safe_join(tmp_path, "output", "file.bin")

    assert result == (tmp_path / "output" / "file.bin").resolve()


@pytest.mark.parametrize(
    "unsafe",
    [
        "../outside.txt",
        "../../secret.bin",
        "/etc/passwd",
        "nested/../../outside.bin",
    ],
)
def test_safe_join_rejects_traversal(tmp_path, unsafe: str) -> None:
    with pytest.raises((ValueError, OSError)):
        safe_join(tmp_path, unsafe)


def test_safe_join_rejects_absolute_path(tmp_path) -> None:
    with pytest.raises((ValueError, OSError)):
        safe_join(tmp_path, "/tmp/outside.bin")


def test_safe_join_allows_nested_relative_path(tmp_path) -> None:
    result = safe_join(tmp_path, "assets", "textures", "image.png")

    assert result.is_relative_to(tmp_path.resolve())


def test_ensure_directory_creates_missing_directory(tmp_path) -> None:
    destination = tmp_path / "new" / "nested"

    result = ensure_directory(destination)

    assert result.is_dir()


def test_ensure_directory_accepts_existing_directory(tmp_path) -> None:
    result = ensure_directory(tmp_path)

    assert result == tmp_path


def test_ensure_directory_rejects_file_path(tmp_path) -> None:
    source = tmp_path / "file.txt"
    source.write_text("content", encoding="utf-8")

    with pytest.raises((ValueError, OSError)):
        ensure_directory(source)


@pytest.mark.parametrize(
    "filename",
    [
        "main.cpp",
        "config.json",
        "assets",
        "image_01.png",
    ],
)
def test_validate_filename_accepts_safe_names(filename: str) -> None:
    result = validate_filename(filename)

    assert result


@pytest.mark.parametrize(
    "filename",
    [
        "",
        ".",
        "..",
        "../escape.txt",
        "nested/file.txt",
        "/absolute.txt",
        "bad\x00name",
    ],
)
def test_validate_filename_rejects_unsafe_names(filename: str) -> None:
    with pytest.raises((ValueError, OSError)):
        validate_filename(filename)
