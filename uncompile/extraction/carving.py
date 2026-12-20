"""Bounded embedded-file carving based on recognizable file signatures.

Carving is heuristic: a signature match does not prove that a complete,
valid, or safe file has been found.
"""

from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass
from io import BytesIO

from . import ExtractionError, ExtractionResult, ExtractedResource, ResourceType


@dataclass(frozen=True, slots=True)
class CarvingOptions:
    """Resource limits and scanning configuration."""

    max_input_size: int = 512 * 1024 * 1024
    max_scan_bytes: int = 256 * 1024 * 1024
    max_file_size: int = 64 * 1024 * 1024
    max_files: int = 256
    validate_zip: bool = True

    def __post_init__(self) -> None:
        if min(
            self.max_input_size,
            self.max_scan_bytes,
            self.max_file_size,
            self.max_files,
        ) <= 0:
            raise ValueError("Carving limits must be positive")


@dataclass(frozen=True, slots=True)
class FileSignature:
    """A recognizable file signature."""

    name: str
    magic: bytes
    resource_type: ResourceType
    extension: str


@dataclass(frozen=True, slots=True)
class CarvedFile:
    """A candidate extracted from a binary input."""

    offset: int
    size: int
    signature: str
    extension: str
    sha256: str
    data: bytes


_SIGNATURES = (
    FileSignature("PNG", b"\x89PNG\r\n\x1a\n", ResourceType.IMAGE, ".png"),
    FileSignature("JPEG", b"\xff\xd8\xff", ResourceType.IMAGE, ".jpg"),
    FileSignature("GIF87a", b"GIF87a", ResourceType.IMAGE, ".gif"),
    FileSignature("GIF89a", b"GIF89a", ResourceType.IMAGE, ".gif"),
    FileSignature("PDF", b"%PDF-", ResourceType.DOCUMENT, ".pdf"),
    FileSignature("ZIP", b"PK\x03\x04", ResourceType.ARCHIVE, ".zip"),
    FileSignature("ELF", b"\x7fELF", ResourceType.EXECUTABLE, ".elf"),
    FileSignature("WASM", b"\x00asm", ResourceType.EXECUTABLE, ".wasm"),
    FileSignature("OGG", b"OggS", ResourceType.AUDIO, ".ogg"),
    FileSignature("RIFF", b"RIFF", ResourceType.UNKNOWN, ".riff"),
)


def _valid_candidate(signature: FileSignature, candidate: bytes) -> bool:
    """Apply inexpensive format-specific structural checks."""

    if not candidate.startswith(signature.magic):
        return False

    if signature.name == "PNG":
        return (
            len(candidate) >= 33
            and candidate[12:16] == b"IHDR"
            and candidate[-8:] == b"IEND\xaeB`\x82"
        )

    if signature.name == "JPEG":
        return len(candidate) >= 4 and candidate.endswith(b"\xff\xd9")

    if signature.name.startswith("GIF"):
        return len(candidate) >= 14 and candidate[-1:] == b";"

    if signature.name == "PDF":
        return b"%%EOF" in candidate[-2048:]

    if signature.name == "WASM":
        return len(candidate) >= 8 and candidate[4:8] == b"\x01\x00\x00\x00"

    if signature.name == "ELF":
        return len(candidate) >= 16 and candidate[4] in (1, 2) and candidate[5] in (1, 2)

    if signature.name == "OGG":
        return len(candidate) >= 27 and candidate[4] == 0

    if signature.name == "RIFF":
        return len(candidate) >= 12 and candidate[8:12] in (
            b"WAVE", b"AVI ", b"WEBP"
        )

    if signature.name == "ZIP":
        try:
            with zipfile.ZipFile(BytesIO(candidate)) as archive:
                return archive.testzip() is None
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            return False

    return True


def carve_embedded_files(
    source: bytes | bytearray | memoryview,
    options: CarvingOptions | None = None,
) -> ExtractionResult:
    """Find and extract bounded embedded-file candidates.

    The scanner uses the next recognized signature as a tentative end
    boundary. This is deliberately conservative and may reject files whose
    payload contains another recognized signature.
    """

    opts = options or CarvingOptions()

    try:
        view = memoryview(source)
    except TypeError as exc:
        raise ExtractionError(f"Invalid carving input: {exc}") from exc

    if view.nbytes > opts.max_input_size:
        raise ExtractionError("Input exceeds the configured carving size limit")

    scan_length = min(view.nbytes, opts.max_scan_bytes)
    data = bytes(view[:scan_length])

    matches: list[tuple[int, FileSignature]] = []

    for signature in _SIGNATURES:
        start = 0
        while True:
            offset = data.find(signature.magic, start)
            if offset < 0:
                break
            matches.append((offset, signature))
            start = offset + 1

    matches.sort(key=lambda item: item[0])

    carved: list[CarvedFile] = []
    resources: list[ExtractedResource] = []
    warnings: list[str] = []
    seen: set[tuple[int, str]] = set()

    for index, (offset, signature) in enumerate(matches):
        if len(carved) >= opts.max_files:
            warnings.append("Maximum carved-file count reached")
            break

        identity = (offset, signature.name)
        if identity in seen:
            continue
        seen.add(identity)

        end = scan_length
        for next_offset, _ in matches:
            if next_offset > offset:
                end = next_offset
                break

        if signature.name == "ZIP" and opts.validate_zip:
            # ZIP central-directory metadata determines the real archive
            # boundary. Limit the candidate before attempting validation.
            candidate_end = min(end, offset + opts.max_file_size)
            candidate = data[offset:candidate_end]
            if not _valid_candidate(signature, candidate):
                warnings.append(f"Rejected invalid ZIP candidate at offset {offset}")
                continue
        else:
            candidate_end = min(end, offset + opts.max_file_size)
            candidate = data[offset:candidate_end]

            if not _valid_candidate(signature, candidate):
                warnings.append(
                    f"Rejected incomplete or invalid {signature.name} "
                    f"candidate at offset {offset}"
                )
                continue

        if not candidate:
            continue

        digest = hashlib.sha256(candidate).hexdigest()
        carved_file = CarvedFile(
            offset=offset,
            size=len(candidate),
            signature=signature.name,
            extension=signature.extension,
            sha256=digest,
            data=candidate,
        )
        carved.append(carved_file)

        resources.append(
            ExtractedResource(
                name=f"carved_{len(carved):04d}{signature.extension}",
                resource_type=signature.resource_type,
                data=candidate,
                offset=offset,
                metadata={
                    "signature": signature.name,
                    "sha256": digest,
                    "size": len(candidate),
                },
            )
        )

    if view.nbytes > scan_length:
        warnings.append(
            f"Scanning stopped at {scan_length} bytes due to max_scan_bytes"
        )

    return ExtractionResult(
        resources=resources,
        warnings=warnings,
    )


__all__ = [
    "CarvedFile",
    "CarvingOptions",
    "FileSignature",
    "carve_embedded_files",
]
