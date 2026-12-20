"""Tests for Unreal Engine PAK footer inspection."""

from uncompile.extraction.unreal_pak import (
    PAK_MAGIC,
    inspect_pak,
)


FOOTER_SIZE = 4 + 4 + 8 + 8 + 1 + 160


def make_pak(
    *,
    version: int = 8,
    index_offset: int = 0,
    index_size: int = 0,
    encrypted: bool = False,
    methods: tuple[str, ...] = ("Zlib",),
    prefix: bytes = b"PAK-DATA",
) -> bytes:
    """Build a fixture using the common fixed-size footer layout."""

    method_data = bytearray(160)

    for index, method in enumerate(methods):
        encoded = method.encode("ascii")
        if len(encoded) > 31:
            raise ValueError("Fixture compression method is too long")
        start = index * 32
        method_data[start:start + len(encoded)] = encoded

    footer = (
        PAK_MAGIC.to_bytes(4, "little")
        + version.to_bytes(4, "little")
        + index_offset.to_bytes(8, "little")
        + index_size.to_bytes(8, "little")
        + bytes([int(encrypted)])
        + bytes(method_data)
    )

    return prefix + footer


def test_inspects_valid_pak_footer() -> None:
    data = make_pak()

    result = inspect_pak(data)

    assert result.is_pak
    assert result.error is None
    assert result.footer is not None
    assert result.footer.version == 8
    assert result.footer.compression_methods == ("Zlib",)


def test_rejects_non_pak_data() -> None:
    result = inspect_pak(b"ordinary file data" * 20)

    assert not result.is_pak
    assert result.footer is None


def test_rejects_truncated_file() -> None:
    result = inspect_pak(b"short")

    assert not result.is_pak
    assert result.error is not None


def test_rejects_unsupported_version() -> None:
    result = inspect_pak(make_pak(version=99))

    assert result.is_pak
    assert result.footer is None
    assert "Unsupported" in result.error


def test_rejects_index_outside_file() -> None:
    data = make_pak(
        index_offset=10_000,
        index_size=100,
    )

    result = inspect_pak(data)

    assert result.is_pak
    assert result.footer is None
    assert "exceeds file boundaries" in result.error


def test_rejects_index_range_overflow() -> None:
    data = make_pak(
        index_offset=100,
        index_size=100,
    )

    result = inspect_pak(data)

    assert result.is_pak
    assert result.footer is None
    assert "extends beyond" in result.error


def test_reports_encrypted_index() -> None:
    result = inspect_pak(make_pak(encrypted=True))

    assert result.footer is not None
    assert result.footer.encrypted_index
    assert any("encrypted" in warning for warning in result.warnings)


def test_reads_multiple_compression_methods() -> None:
    result = inspect_pak(
        make_pak(methods=("Zlib", "Oodle", "LZ4"))
    )

    assert result.footer is not None
    assert result.footer.compression_methods == ("Zlib", "Oodle", "LZ4")


def test_enforces_input_size_limit() -> None:
    data = make_pak()

    result = inspect_pak(data, max_input_size=16)

    assert not result.is_pak
    assert result.error is not None
    assert "size limit" in result.error


def test_rejects_non_positive_input_limit() -> None:
    try:
        inspect_pak(b"", max_input_size=0)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected invalid input limit")
