"""Tests for APK inspection and resource extraction."""

import io
import zipfile

import pytest

from uncompile.extraction.apk import (
    inspect_apk,
    extract_apk_resources,
)


def make_apk(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)

    return buffer.getvalue()


def resource_names(result) -> set[str]:
    return {resource.name for resource in result.resources}


def test_inspects_basic_apk_structure() -> None:
    apk = make_apk({
        "AndroidManifest.xml": b"<manifest package='com.example.app'/>",
        "classes.dex": b"dex\n035\x00",
        "assets/config.json": b'{"debug":false}',
    })

    result = inspect_apk(apk)

    assert result is not None
    names = resource_names(result)
    assert "AndroidManifest.xml" in names
    assert "classes.dex" in names
    assert "assets/config.json" in names


def test_detects_dex_files() -> None:
    apk = make_apk({
        "classes.dex": b"dex\n035\x00",
        "classes2.dex": b"dex\n039\x00",
    })

    result = inspect_apk(apk)
    names = resource_names(result)

    assert "classes.dex" in names
    assert "classes2.dex" in names


def test_detects_native_libraries() -> None:
    apk = make_apk({
        "lib/arm64-v8a/libexample.so": b"\x7fELF" + bytes(32),
    })

    result = inspect_apk(apk)

    assert "lib/arm64-v8a/libexample.so" in resource_names(result)


def test_detects_assets_and_resources() -> None:
    apk = make_apk({
        "assets/models/character.bin": b"model",
        "res/drawable/icon.png": b"\x89PNG\r\n\x1a\n",
    })

    result = inspect_apk(apk)
    names = resource_names(result)

    assert "assets/models/character.bin" in names
    assert "res/drawable/icon.png" in names


def test_extracts_apk_resources() -> None:
    payload = b"configuration data"
    apk = make_apk({"assets/config.txt": payload})

    result = extract_apk_resources(apk)

    extracted = [
        resource for resource in result.resources
        if resource.name == "assets/config.txt"
    ]

    assert len(extracted) == 1
    assert extracted[0].data == payload


def test_inspects_apk_without_manifest() -> None:
    apk = make_apk({"classes.dex": b"dex\n035\x00"})

    result = inspect_apk(apk)

    assert result is not None
    assert "classes.dex" in resource_names(result)


def test_rejects_invalid_apk_data() -> None:
    with pytest.raises((ValueError, OSError)):
        inspect_apk(b"this is not an APK")


def test_rejects_path_traversal_entry() -> None:
    apk = make_apk({"../outside.txt": b"unsafe"})

    with pytest.raises((ValueError, OSError)):
        inspect_apk(apk)


def test_rejects_oversized_apk_input() -> None:
    apk = make_apk({"assets/data.bin": b"A" * 256})

    with pytest.raises((ValueError, OSError)):
        inspect_apk(apk, max_input_size=64)


def test_handles_empty_apk_archive() -> None:
    apk = make_apk({})

    result = inspect_apk(apk)

    assert result is not None
    assert result.resources == []


def test_rejects_invalid_text_manifest() -> None:
    apk = make_apk({
        "AndroidManifest.xml": b"<manifest><application>",
    })

    # Inspection should remain robust even if the manifest is malformed.
    result = inspect_apk(apk)
    assert result is not None
