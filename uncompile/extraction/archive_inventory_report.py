"""Markdown and JSON reports for archive inventories."""

from __future__ import annotations

import json
import os

from pathlib import Path
from typing import Any

from uncompile.extraction.archive_inventory import (
    ArchiveInventory,
    inventory_extension_summary,
    unsafe_inventory_members,
    find_largest_members,
)


class ArchiveInventoryReportError(RuntimeError):
    """Raised when an archive inventory report cannot be generated."""


def _escape(value: Any) -> str:
    return (
        str(value)
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _format_bytes(value: int) -> str:
    amount = float(value)

    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if amount < 1024 or unit == "TiB":
            return (
                f"{int(amount)} {unit}"
                if unit == "B"
                else f"{amount:.2f} {unit}"
            )
        amount /= 1024

    return f"{value} B"


def render_inventory_markdown(
    inventory: ArchiveInventory,
    *,
    largest_limit: int = 20,
) -> str:
    """Render an archive inventory as Markdown."""
    if not isinstance(inventory, ArchiveInventory):
        raise TypeError("inventory must be an ArchiveInventory instance")

    if largest_limit < 0:
        raise ValueError("largest_limit cannot be negative")

    lines = [
        "# Archive Inventory Report",
        "",
        f"- **Archive:** `{_escape(inventory.archive)}`",
        f"- **Format:** {_escape(inventory.format)}",
        f"- **Members:** {inventory.total_members}",
        f"- **Regular-file bytes:** {_format_bytes(inventory.total_file_bytes)}",
        "",
        "## Member types",
        "",
        "| Type | Count |",
        "|---|---:|",
    ]

    for member_type, count in sorted(inventory.type_counts.items()):
        lines.append(f"| {_escape(member_type)} | {count} |")

    lines.extend([
        "",
        "## File extensions",
        "",
        "| Extension | Files | Total size |",
        "|---|---:|---:|",
    ])

    for item in inventory_extension_summary(inventory):
        lines.append(
            f"| {_escape(item['extension'])} | {item['count']} "
            f"| {_format_bytes(item['total_bytes'])} |"
        )

    lines.extend([
        "",
        f"## Largest files (top {largest_limit})",
        "",
        "| Member | Size | SHA-256 |",
        "|---|---:|---|",
    ])

    largest = find_largest_members(inventory, limit=largest_limit)

    if largest:
        for entry in largest:
            digest = entry.sha256 or "not available"
            lines.append(
                f"| {_escape(entry.name)} | {_format_bytes(entry.size)} "
                f"| `{_escape(digest)}` |"
            )
    else:
        lines.append("| No regular files | — | — |")

    lines.extend([
        "",
        "## Duplicate member names",
        "",
    ])

    if inventory.duplicate_names:
        for group in inventory.duplicate_names:
            lines.append(
                f"- `{_escape(group.value)}` "
                f"({len(group.members)} occurrences)"
            )
    else:
        lines.append("No duplicate member names detected.")

    lines.extend([
        "",
        "## Duplicate content hashes",
        "",
    ])

    if inventory.duplicate_hashes:
        for group in inventory.duplicate_hashes:
            lines.append(
                f"- SHA-256 `{group.value}`: "
                + ", ".join(f"`{_escape(name)}`" for name in group.members)
            )
    else:
        lines.append("No duplicate content hashes detected.")

    unsafe = unsafe_inventory_members(inventory)

    lines.extend([
        "",
        "## Unsafe paths",
        "",
    ])

    if unsafe:
        for entry in unsafe:
            lines.append(f"- `{_escape(entry.name)}`")
    else:
        lines.append("No unsafe paths were marked in the manifest.")

    lines.extend([
        "",
        "## Notes",
        "",
        "- Hash duplicates indicate identical SHA-256 values among "
        "members whose hashes were available.",
        "- Missing hashes are not evidence that files are different.",
        "- Unsafe-path results depend on the archive manifest's "
        "path-validation metadata.",
        "",
    ])

    return "\n".join(lines)


def render_inventory_json(
    inventory: ArchiveInventory,
    *,
    indent: int = 2,
) -> str:
    """Render an archive inventory as deterministic JSON."""
    if not isinstance(inventory, ArchiveInventory):
        raise TypeError("inventory must be an ArchiveInventory instance")

    if indent < 0:
        raise ValueError("indent cannot be negative")

    return json.dumps(
        inventory.to_dict(),
        indent=indent,
        sort_keys=True,
        ensure_ascii=False,
    ) + "\n"


def save_inventory_report(
    inventory: ArchiveInventory,
    output_path: str | Path,
    *,
    format: str | None = None,
    largest_limit: int = 20,
) -> Path:
    """Save an inventory report atomically as Markdown or JSON."""
    destination = Path(output_path)
    selected_format = (format or destination.suffix.lstrip(".")).lower()

    if selected_format in {"md", "markdown"}:
        content = render_inventory_markdown(
            inventory,
            largest_limit=largest_limit,
        )
    elif selected_format == "json":
        content = render_inventory_json(inventory)
    else:
        raise ArchiveInventoryReportError(
            f"Unsupported report format: {selected_format!r}"
        )

    temporary = destination.with_name(destination.name + ".tmp")

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)

        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary, destination)

    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass

        raise ArchiveInventoryReportError(
            f"Unable to save inventory report: {exc}"
        ) from exc

    return destination


def create_inventory_report(
    inventory: ArchiveInventory,
    output_path: str | Path,
    *,
    format: str | None = None,
    largest_limit: int = 20,
) -> tuple[dict[str, Any], Path]:
    """Save an inventory report and return summary statistics."""
    report_path = save_inventory_report(
        inventory,
        output_path,
        format=format,
        largest_limit=largest_limit,
    )

    summary = {
        "archive": inventory.archive,
        "format": inventory.format,
        "total_members": inventory.total_members,
        "total_file_bytes": inventory.total_file_bytes,
        "duplicate_name_groups": len(inventory.duplicate_names),
        "duplicate_hash_groups": len(inventory.duplicate_hashes),
        "unsafe_member_count": len(unsafe_inventory_members(inventory)),
    }

    return summary, report_path
