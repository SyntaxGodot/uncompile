"""Tests for UnityFS AssetBundle header inspection."""

from uncompile.extraction.unity_assets import inspect_unityfs


def make_unityfs(
    *,
    version: int = 6,
    declared_size_override: int | None = None,
) -> bytes:
    """Build a minimal UnityFS header fixture."""

    prefix = (
        b"UnityFS\x00"
        + version.to_bytes(4, "big")
        + b"2022.3.0f1\x00"
        + b"2022.3.0f1\x00"
    )

    fixed_header_size = 8 + 4 + 4 + 4
    declared_size = (
        len(prefix) + fixed_header_size
        if declared_size_override is None
        else declared_size_override
    )

    return (
        prefix
        + declared_size.to_bytes(8, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
    )


def test_inspects_valid_unityfs_header() -> None:
    data = make_unityfs()

    result = inspect_unityfs(data)

    assert result.is_unity_bundle
    assert result.error is None
    assert result.info is not None
    assert result.info.signature == "UnityFS"
    assert result.info.format_version == 6
    assert result.info.unity_version == "2022.3.0f1"


def test_rejects_non_unity_data() -> None:
    result = inspect_unityfs(b"not a Unity bundle")

    assert not result.is_unity_bundle
    assert result.info is None
    assert result.error is None


def test_rejects_truncated_version_field() -> None:
    result = inspect_unityfs(b"UnityFS\x00\x00\x00")

    assert result.is_unity_bundle
    assert result.info is None
    assert result.error is not None


def test_rejects_unsupported_version() -> None:
    result = inspect_unityfs(make_unityfs(version=2))

    assert result.is_unity_bundle
    assert result.info is None
    assert "Unsupported" in result.error


def test_rejects_unterminated_version_string() -> None:
    data = b"UnityFS\x00" + (6).to_bytes(4, "big") + b"A" * 5000

    result = inspect_unityfs(data, max_header_string=64)

    assert result.is_unity_bundle
    assert result.info is None
    assert result.error is not None


def test_reports_declared_size_mismatch() -> None:
    data = make_unityfs(declared_size_override=9999)

    result = inspect_unityfs(data)

    assert result.info is not None
    assert result.warnings
    assert "differs from actual size" in result.warnings[0]


def test_rejects_declared_size_smaller_than_header() -> None:
    data = make_unityfs(declared_size_override=1)

    result = inspect_unityfs(data)

    assert result.info is None
    assert result.error is not None


def test_enforces_input_size_limit() -> None:
    data = make_unityfs()

    result = inspect_unityfs(
        data,
        max_input_size=8,
    )

    assert not result.is_unity_bundle
    assert "size limit" in result.error


def test_rejects_non_positive_limits() -> None:
    try:
        inspect_unityfs(b"", max_input_size=0)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected invalid limit error")


def test_detects_blocks_info_at_end_flag() -> None:
    data = make_unityfs()
    data = data[:-4] + (0x80).to_bytes(4, "big")

    result = inspect_unityfs(data)

    assert result.info is not None
    assert result.info.blocks_info_at_end
