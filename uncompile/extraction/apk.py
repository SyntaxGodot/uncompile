"""Android APK inspection and bounded resource extraction."""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from uncompile.extraction.archive import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_ENTRY_SIZE,
    DEFAULT_MAX_RATIO,
    DEFAULT_MAX_TOTAL_SIZE,
    inspect_zip,
)
from uncompile.extraction import ExtractionError, ExtractionResult


@dataclass(frozen=True, slots=True)
class APKFile:
    """An inventoried file inside an APK."""

    path: str
    size: int
    compressed_size: int
    category: str


@dataclass(slots=True)
class APKMetadata:
    """Basic metadata discovered in an APK archive."""

    package_name: str | None = None
    version_code: str | None = None
    version_name: str | None = None
    manifest_present: bool = False
    dex_files: list[str] = field(default_factory=list)
    native_libraries: list[str] = field(default_factory=list)
    resource_files: list[str] = field(default_factory=list)
    asset_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class APKInspection:
    """Combined APK metadata and file inventory."""

    metadata: APKMetadata
    files: list[APKFile]

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def total_uncompressed_size(self) -> int:
        return sum(item.size for item in self.files)


def _classify(path: str) -> str:
    if path == "AndroidManifest.xml":
        return "manifest"
    if re.fullmatch(r"classes(?:[0-9]+)?\.dex", path):
        return "dex"
    if path.startswith("lib/") and path.endswith(".so"):
        return "native_library"
    if path.startswith("assets/"):
        return "asset"
    if path.startswith("res/"):
        return "resource"
    if path.startswith("META-INF/"):
        return "signature_or_metadata"
    if path.startswith("kotlin/"):
        return "kotlin_metadata"
    return "other"


def _read_archive(
    source: bytes | bytearray | memoryview,
    *,
    max_total_size: int,
) -> zipfile.ZipFile:
    data = bytes(source)

    if len(data) > max_total_size:
        raise ExtractionError("APK input exceeds configured size limit")

    try:
        return zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ExtractionError(f"Invalid APK/ZIP archive: {exc}") from exc


def inspect_apk(
    source: bytes | bytearray | memoryview,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_entry_size: int = DEFAULT_MAX_ENTRY_SIZE,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
    max_compression_ratio: float = DEFAULT_MAX_RATIO,
) -> APKInspection:
    """Inspect an APK without executing its contents."""
    metadata = APKMetadata()
    files: list[APKFile] = []
    total_size = 0

    with _read_archive(source, max_total_size=max_total_size) as archive:
        entries = archive.infolist()

        if len(entries) > max_entries:
            raise ExtractionError("APK contains too many entries")

        for entry in entries:
            if entry.is_dir():
                continue

            path = entry.filename.replace("\\", "/")
            parts = PurePosixPath(path).parts

            if (
                not path
                or path.startswith("/")
                or "\x00" in path
                or ".." in parts
            ):
                metadata.warnings.append(
                    f"Skipped unsafe APK path: {entry.filename}"
                )
                continue

            if entry.file_size > max_entry_size:
                metadata.warnings.append(
                    f"Skipped oversized APK entry: {path}"
                )
                continue

            if entry.file_size > 0 and entry.compress_size == 0:
                metadata.warnings.append(
                    f"Skipped suspicious APK entry: {path}"
                )
                continue

            ratio = entry.file_size / max(entry.compress_size, 1)

            if ratio > max_compression_ratio:
                metadata.warnings.append(
                    f"Skipped high-ratio APK entry: {path}"
                )
                continue

            if total_size + entry.file_size > max_total_size:
                metadata.warnings.append(
                    "APK total uncompressed-size limit reached"
                )
                break

            total_size += entry.file_size
            category = _classify(path)

            files.append(
                APKFile(
                    path=path,
                    size=entry.file_size,
                    compressed_size=entry.compress_size,
                    category=category,
                )
            )

            if category == "dex":
                metadata.dex_files.append(path)
            elif category == "native_library":
                metadata.native_libraries.append(path)
            elif category == "resource":
                metadata.resource_files.append(path)
            elif category == "asset":
                metadata.asset_files.append(path)
            elif category == "manifest":
                metadata.manifest_present = True

        # AndroidManifest.xml is often binary AXML. Parse only textual XML
        # here; binary AXML requires a dedicated decoder.
        if metadata.manifest_present:
            try:
                manifest_info = archive.getinfo("AndroidManifest.xml")

                if manifest_info.file_size <= min(max_entry_size, 4 * 1024 * 1024):
                    manifest_data = archive.read("AndroidManifest.xml")

                    if manifest_data.lstrip().startswith(b"<"):
                        import xml.etree.ElementTree as ET

                        root = ET.fromstring(manifest_data)
                        android_ns = "{http://schemas.android.com/apk/res/android}"

                        metadata.package_name = root.attrib.get("package")
                        metadata.version_code = root.attrib.get(
                            android_ns + "versionCode"
                        )
                        metadata.version_name = root.attrib.get(
                            android_ns + "versionName"
                        )
                    else:
                        metadata.warnings.append(
                            "Binary AndroidManifest.xml detected; "
                            "AXML decoding is not implemented yet."
                        )
            except (KeyError, OSError, ET.ParseError if False else ValueError) as exc:
                metadata.warnings.append(
                    f"Could not parse Android manifest: {exc}"
                )
        else:
            metadata.warnings.append("AndroidManifest.xml is missing")

    return APKInspection(metadata=metadata, files=files)


def extract_apk_resources(
    source: bytes | bytearray | memoryview,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_entry_size: int = DEFAULT_MAX_ENTRY_SIZE,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
    max_compression_ratio: float = DEFAULT_MAX_RATIO,
) -> ExtractionResult:
    """Extract bounded APK entries into memory."""
    result = inspect_zip(
        source,
        max_entries=max_entries,
        max_entry_size=max_entry_size,
        max_total_size=max_total_size,
        max_compression_ratio=max_compression_ratio,
    )

    return ExtractionResult(
        source_format="apk",
        resources=result.resources,
        warnings=result.warnings,
    )


__all__ = [
    "APKFile",
    "APKInspection",
    "APKMetadata",
    "inspect_apk",
    "extract_apk_resources",
]
