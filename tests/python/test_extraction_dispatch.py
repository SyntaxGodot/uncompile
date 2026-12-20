"""Tests for unified extraction dispatch."""

from uncompile.extraction.dispatch import (
    DispatchResult,
    extract_resources,
)


def make_unityfs() -> bytes:
    prefix = (
        b"UnityFS\x00"
        + (6).to_bytes(4, "big")
        + b"2022.3.0f1\x00"
        + b"2022.3.0f1\x00"
    )
    size = len(prefix) + 20
    return (
        prefix
        + size.to_bytes(8, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
    )


def test_auto_detects_unityfs() -> None:
    result = extract_resources(make_unityfs())

    assert isinstance(result, DispatchResult)
    assert result.format == "unity"
    assert result.operation == "unity"
    assert result.result is not None


def test_auto_detects_elf() -> None:
    # Minimal ELF identification bytes; parser may reject the incomplete file.
    data = b"\x7fELF" + bytes([2, 1, 1]) + bytes(100)

    result = extract_resources(data)

    assert result.format == "elf"
    assert result.operation == "elf"


def test_auto_detects_pe_signature() -> None:
    result = extract_resources(b"MZ" + bytes(128))

    assert result.format == "pe"
    assert result.operation == "pe"


def test_unknown_operation_is_rejected() -> None:
    result = extract_resources(
        b"some data",
        operation="unsupported-format",
    )

    assert not result.success
    assert "Unsupported" in result.error


def test_invalid_input_is_reported() -> None:
    result = extract_resources(123)  # type: ignore[arg-type]

    assert not result.success
    assert result.error is not None


def test_input_size_limit_is_enforced() -> None:
    result = extract_resources(
        b"A" * 128,
        max_input_size=32,
    )

    assert not result.success
    assert "size limit" in result.error


def test_auto_routes_unknown_data_to_carving() -> None:
    result = extract_resources(b"ordinary unknown binary data")

    assert result.format == "carve"
    assert result.operation == "carve"
    assert result.success


def test_explicit_unity_operation() -> None:
    result = extract_resources(
        make_unityfs(),
        operation="unity",
    )

    assert result.format == "unity"
    assert result.result is not None
    assert result.result.is_unity_bundle


def test_operation_name_is_case_insensitive() -> None:
    result = extract_resources(
        make_unityfs(),
        operation="UNITY",
    )

    assert result.format == "unity"
    assert result.result is not None


def test_empty_input_can_be_carved() -> None:
    result = extract_resources(
        b"",
        operation="carve",
    )

    assert result.success
    assert result.result.resources == []
