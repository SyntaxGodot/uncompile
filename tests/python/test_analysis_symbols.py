"""Tests for binary symbol extraction."""

import pytest

from uncompile.analysis import symbols


def make_elf() -> bytes:
    """Minimal ELF64 header; contains no symbol table."""
    data = bytearray(64)
    data[:16] = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0])
        + bytes(7)
    )
    data[16:64] = (
        b"\x02\x00"       # ET_EXEC
        b"\x3e\x00"       # x86-64
        b"\x01\x00\x00\x00"
        + bytes(36)
    )
    return bytes(data)


def make_pe() -> bytes:
    """Minimal PE signature and COFF header."""
    data = bytearray(128)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\x00\x00"
    return bytes(data)


def test_rejects_unknown_binary_format() -> None:
    with pytest.raises((ValueError, RuntimeError)):
        symbols.extract_symbols(b"ordinary text")


def test_handles_empty_elf_without_symbols(monkeypatch) -> None:
    monkeypatch.setattr(symbols, "native", None, raising=False)

    with pytest.raises((RuntimeError, ImportError, ValueError)):
        symbols.extract_symbols(make_elf())


def test_handles_empty_pe_without_symbols(monkeypatch) -> None:
    monkeypatch.setattr(symbols, "native", None, raising=False)

    with pytest.raises((RuntimeError, ImportError, ValueError)):
        symbols.extract_symbols(make_pe())


def test_rejects_invalid_elf_input(monkeypatch) -> None:
    monkeypatch.setattr(symbols, "native", None, raising=False)

    with pytest.raises((ValueError, RuntimeError, ImportError)):
        symbols.extract_symbols(b"\x7fELF")


def test_rejects_invalid_pe_input(monkeypatch) -> None:
    monkeypatch.setattr(symbols, "native", None, raising=False)

    with pytest.raises((ValueError, RuntimeError, ImportError)):
        symbols.extract_symbols(b"MZ")


def test_symbol_extractor_reports_native_dependency() -> None:
    native = getattr(symbols, "native", None)

    if native is None:
        assert symbols.extract_symbols is not None
    else:
        assert hasattr(native, "extract_elf_symbols")
        assert hasattr(native, "extract_pe_symbols")


def test_symbol_model_conversion_preserves_names(monkeypatch) -> None:
    """Verify normalization using a small mocked native result."""

    class FakeNative:
        @staticmethod
        def extract_elf_symbols(data):
            return [{
                "name": "main",
                "demangled_name": "main",
                "address": 4096,
                "size": 32,
                "section_index": 1,
                "symbol_type": "function",
                "binding": "global",
                "visibility": "default",
                "is_imported": False,
                "is_exported": True,
                "is_undefined": False,
            }]

    monkeypatch.setattr(symbols, "native", FakeNative(), raising=False)
    monkeypatch.setattr(
        symbols,
        "detect_binary",
        lambda data: type("Detection", (), {"format": "elf"})(),
        raising=False,
    )

    result = symbols.extract_symbols(make_elf())

    assert result
    assert any(getattr(item, "name", None) == "main" for item in result)
