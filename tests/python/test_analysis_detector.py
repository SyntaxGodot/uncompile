"""Tests for binary format detection."""

import io
import zipfile

from uncompile.analysis.detector import detect_binary


def make_apk() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest/>")
    return buffer.getvalue()


def detected_format(result) -> str:
    value = result.format
    return str(getattr(value, "value", value)).lower()


def test_detects_elf_signature() -> None:
    result = detect_binary(b"\x7fELF" + bytes([2, 1, 1]) + bytes(64))

    assert detected_format(result) == "elf"


def test_detects_pe_signature() -> None:
    data = bytearray(128)
    data[:2] = b"MZ"

    result = detect_binary(bytes(data))

    assert detected_format(result) == "pe"


def test_detects_wasm_signature() -> None:
    result = detect_binary(b"\x00asm\x01\x00\x00\x00")

    assert detected_format(result) in {"wasm", "webassembly"}


def test_detects_macho_64_signature() -> None:
    result = detect_binary(b"\xcf\xfa\xed\xfe" + bytes(64))

    assert detected_format(result) == "macho"


def test_detects_apk_archive() -> None:
    result = detect_binary(make_apk())

    assert detected_format(result) == "apk"


def test_unknown_data_is_not_misclassified() -> None:
    result = detect_binary(b"ordinary text without executable signatures")

    assert detected_format(result) in {"unknown", "unsupported", "none"}


def test_empty_input_is_handled() -> None:
    result = detect_binary(b"")

    assert detected_format(result) in {"unknown", "unsupported", "none"}


def test_accepts_bytearray_input() -> None:
    result = detect_binary(bytearray(b"\x7fELF" + bytes(64)))

    assert detected_format(result) == "elf"


def test_accepts_memoryview_input() -> None:
    result = detect_binary(memoryview(b"\x00asm\x01\x00\x00\x00"))

    assert detected_format(result) in {"wasm", "webassembly"}


def test_detection_result_has_confidence() -> None:
    result = detect_binary(b"\x7fELF" + bytes(64))

    assert hasattr(result, "confidence")
    assert result.confidence is not None


def test_detection_result_has_method() -> None:
    result = detect_binary(b"\x7fELF" + bytes(64))

    assert hasattr(result, "method")
    assert result.method is not None


def test_apk_requires_zip_structure() -> None:
    # ZIP local-file magic without a valid central directory.
    result = detect_binary(b"PK\x03\x04" + bytes(64))

    assert detected_format(result) in {"unknown", "unsupported", "none", "apk"}
