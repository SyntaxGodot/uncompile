"""Python interface for the uncompile reverse engineering toolkit."""

from __future__ import annotations

from importlib import import_module
from typing import Any

__version__ = "0.1.0"

_NATIVE_MODULE_NAME = "uncompile_native"

try:
    _native = import_module(_NATIVE_MODULE_NAME)
except ImportError:
    _native = None


def native_available() -> bool:
    """Return whether the compiled native extension is available."""
    return _native is not None


def native_version() -> str | None:
    """Return the native engine version, if the extension is installed."""
    if _native is None:
        return None

    return str(getattr(_native, "__version__", "unknown"))


def native_capabilities() -> list[str]:
    """Return capabilities reported by the native extension."""
    if _native is None:
        return []

    capabilities = getattr(_native, "NATIVE_CAPABILITIES", [])
    return list(capabilities)


def get_native_module() -> Any:
    """Return the native module or raise an informative error."""
    if _native is None:
        raise RuntimeError(
            "The uncompile native extension is unavailable. "
            "Build the C++ extension with CMake and install the Python package."
        )

    return _native


__all__ = [
    "__version__",
    "native_available",
    "native_version",
    "native_capabilities",
    "get_native_module",
]
