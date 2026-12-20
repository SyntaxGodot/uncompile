"""Tests for binary string extraction."""

from uncompile.analysis.strings import extract_strings


def values(result) -> list[str]:
    return [
        item.value if hasattr(item, "value") else item["value"]
        for item in result
    ]


def test_extracts_ascii_strings() -> None:
    data = b"\x00HELLO_WORLD\x00\x01\x02"
    result = extract_strings(data, min_length=5)

    assert "HELLO_WORLD" in values(result)


def test_ignores_strings_shorter_than_minimum() -> None:
    data = b"\x00abc\x00\x00longer_string\x00"
    result = extract_strings(data, min_length=5)

    extracted = values(result)
    assert "abc" not in extracted
    assert "longer_string" in extracted


def test_extracts_multiple_strings() -> None:
    data = b"\x00FIRST_STRING\x00SECOND_STRING\x00THIRD_STRING\x00"
    result = extract_strings(data, min_length=5)

    extracted = values(result)

    assert "FIRST_STRING" in extracted
    assert "SECOND_STRING" in extracted
    assert "THIRD_STRING" in extracted


def test_respects_maximum_result_count() -> None:
    data = b"\x00".join(
        f"STRING_NUMBER_{index}".encode()
        for index in range(20)
    )

    result = extract_strings(data, min_length=5, max_results=4)

    assert len(result) <= 4


def test_extracts_utf8_text_when_supported() -> None:
    data = "\x00café_application\x00".encode("utf-8")
    result = extract_strings(data, min_length=5)

    assert any("café_application" in value for value in values(result))


def test_returns_empty_list_for_empty_input() -> None:
    assert extract_strings(b"") == []


def test_handles_data_without_printable_strings() -> None:
    result = extract_strings(bytes(range(0, 32)), min_length=4)

    assert isinstance(result, list)
    assert result == []


def test_accepts_bytearray_input() -> None:
    result = extract_strings(bytearray(b"\x00BYTEARRAY_TEST\x00"), min_length=5)

    assert "BYTEARRAY_TEST" in values(result)


def test_accepts_memoryview_input() -> None:
    data = memoryview(b"\x00MEMORYVIEW_TEST\x00")
    result = extract_strings(data, min_length=5)

    assert "MEMORYVIEW_TEST" in values(result)


def test_extracts_from_file_path(tmp_path) -> None:
    source = tmp_path / "strings.bin"
    source.write_bytes(b"\x00FILE_BASED_STRING\x00")

    result = extract_strings(source, min_length=5)

    assert "FILE_BASED_STRING" in values(result)


def test_rejects_nonexistent_file_path(tmp_path) -> None:
    missing = tmp_path / "missing.bin"

    try:
        extract_strings(missing)
    except (FileNotFoundError, ValueError, OSError):
        pass
    else:
        raise AssertionError("Expected missing input to be rejected")
