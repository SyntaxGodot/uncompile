"""Resource and asset extraction package.

Extraction modules operate on binary data without executing the input.
Format-specific extractors are registered as the project grows.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class ResourceType(str, Enum):
    """Broad classification of extracted resources."""

    UNKNOWN = "unknown"
    IMAGE = "image"
    AUDIO = "audio"
    VIDEO = "video"
    TEXT = "text"
    DOCUMENT = "document"
    CONFIGURATION = "configuration"
    ARCHIVE = "archive"
    EXECUTABLE = "executable"
    MODEL = "model"
    FONT = "font"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class ExtractedResource:
    """Metadata describing one extracted resource."""

    name: str
    resource_type: ResourceType
    data: bytes
    source_offset: int | None = None
    media_type: str | None = None
    original_path: str | None = None

    @property
    def size(self) -> int:
        """Return the resource size in bytes."""
        return len(self.data)


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    """Result of a resource extraction operation."""

    source_format: str
    resources: tuple[ExtractedResource, ...]
    warnings: tuple[str, ...] = ()

    @property
    def resource_count(self) -> int:
        """Return the number of extracted resources."""
        return len(self.resources)

    @property
    def total_size(self) -> int:
        """Return the combined size of extracted resources."""
        return sum(resource.size for resource in self.resources)


class ExtractionError(ValueError):
    """Raised when resource extraction fails."""


def validate_output_directory(
    destination: str | Path,
) -> Path:
    """Create and return a destination directory."""
    path = Path(destination).expanduser()
    path.mkdir(parents=True, exist_ok=True)

    if not path.is_dir():
        raise ExtractionError(
            f"Extraction destination is not a directory: {path}"
        )

    return path


__all__ = [
    "ExtractionError",
    "ExtractedResource",
    "ExtractionResult",
    "ResourceType",
    "validate_output_directory",
]
