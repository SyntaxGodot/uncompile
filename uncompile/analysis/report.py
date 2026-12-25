"""Export analysis reports to JSON and human-readable text."""

from __future__ import annotations

import dataclasses
import json
import os
import tempfile
from datetime import date, datetime, time
from enum import Enum
from pathlib import Path
from typing import Any


def _to_serializable(value: Any) -> Any:
    """Convert common Python objects into JSON-compatible values."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, Path):
        return str(value)

    if isinstance(value, (datetime, date, time)):
        return value.isoformat()

    if isinstance(value, Enum):
        return _to_serializable(value.value)

    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _to_serializable(dataclasses.asdict(value))

    if isinstance(value, dict):
        return {
            str(key): _to_serializable(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [_to_serializable(item) for item in value]

    if isinstance(value, (set, frozenset)):
        return sorted(
            (_to_serializable(item) for item in value),
            key=lambda item: str(item),
        )

    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        return _to_serializable(model_dump())

    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return _to_serializable(to_dict())

    if hasattr(value, "__dict__"):
        return _to_serializable(vars(value))

    return str(value)


def _prepare_destination(destination: str | Path) -> Path:
    """Validate a destination and create its parent directory."""
    path = Path(destination).expanduser()

    if path.exists() and path.is_dir():
        raise IsADirectoryError(
            f"Report destination is a directory: {path}"
        )

    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)

    if path.exists() and not path.is_file():
        raise OSError(f"Report destination is not a regular file: {path}")

    return path


def _write_text_atomically(destination: Path, content: str) -> Path:
    """Write report content through a temporary file."""
    temporary_path: str | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = temporary_file.name
            temporary_file.write(content)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        os.replace(temporary_path, destination)
        temporary_path = None
        return destination

    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass


def save_json_report(
    report: Any,
    destination: str | Path,
) -> Path:
    """Serialize an analysis report as UTF-8 JSON.

    Args:
        report: A dictionary, dataclass, or supported model object.
        destination: Output JSON file path.

    Returns:
        The destination path.

    Raises:
        IsADirectoryError: If destination points to a directory.
        OSError: If the report cannot be written.
        TypeError: If the resulting value cannot be serialized.
        ValueError: If JSON serialization encounters invalid data.
    """
    path = _prepare_destination(destination)
    payload = _to_serializable(report)

    content = json.dumps(
        payload,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
        allow_nan=False,
    )
    _write_text_atomically(path, content + "\n")
    return path


def _format_text(value: Any, *, indent: int = 0) -> list[str]:
    """Format nested report data as readable text."""
    prefix = " " * indent
    value = _to_serializable(value)

    if isinstance(value, dict):
        if not value:
            return [f"{prefix}(none)"]

        lines: list[str] = []
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                lines.append(f"{prefix}{key}:")
                lines.extend(_format_text(item, indent=indent + 2))
            else:
                lines.append(f"{prefix}{key}: {item}")
        return lines

    if isinstance(value, list):
        if not value:
            return [f"{prefix}(none)"]

        lines = []
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(f"{prefix}-")
                lines.extend(_format_text(item, indent=indent + 2))
            else:
                lines.append(f"{prefix}- {item}")
        return lines

    return [f"{prefix}{value}"]


def save_text_report(
    report: Any,
    destination: str | Path,
) -> Path:
    """Write an analysis report as readable UTF-8 text.

    Args:
        report: A dictionary, dataclass, or supported model object.
        destination: Output text file path.

    Returns:
        The destination path.
    """
    path = _prepare_destination(destination)
    payload = _to_serializable(report)

    if isinstance(payload, dict):
        title = str(
            payload.get("title")
            or payload.get("name")
            or "Analysis Report"
        )
    else:
        title = "Analysis Report"

    lines = [
        title,
        "=" * len(title),
        "",
        *_format_text(payload),
    ]

    _write_text_atomically(path, "\n".join(lines) + "\n")
    return path
