"""Command-line interface for uncompile."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from uncompile import __version__, native_available
from uncompile.analysis import (
    analyze_binary,
    detect_binary,
    extract_metadata,
    extract_strings,
)

app = typer.Typer(
    name="uncompile",
    help="AI-assisted binary reverse engineering and software reconstruction.",
    no_args_is_help=True,
    add_completion=True,
)

console = Console()


def _render_json(value: Any) -> None:
    """Render structured data as formatted JSON."""
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    elif hasattr(value, "__dict__"):
        value = vars(value)

    console.print_json(
        json.dumps(value, default=str, ensure_ascii=False)
    )


def _validate_input(path: Path) -> Path:
    """Validate an input binary path without executing it."""
    resolved = path.expanduser().resolve()

    if not resolved.exists():
        raise typer.BadParameter(f"File does not exist: {resolved}")

    if not resolved.is_file():
        raise typer.BadParameter(f"Not a regular file: {resolved}")

    return resolved


@app.callback()
def main() -> None:
    """Inspect and reconstruct authorized binary files."""


@app.command()
def version() -> None:
    """Display version and native engine information."""
    table = Table(title="uncompile")
    table.add_column("Property")
    table.add_column("Value")

    table.add_row("Version", __version__)
    table.add_row("Native C++ extension", "Available" if native_available() else "Unavailable")
    table.add_row("Python", "Available")

    console.print(table)


@app.command()
def detect(
    binary: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        dir_okay=False,
        help="Binary file to identify.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output machine-readable JSON.",
    ),
) -> None:
    """Detect the format and architecture of a binary."""
    binary = _validate_input(binary)

    try:
        result = detect_binary(binary)

        if json_output:
            _render_json(result)
            return

        table = Table(title=f"Binary detection: {binary.name}")
        table.add_column("Property")
        table.add_column("Value")

        table.add_row("Format", str(result.format))
        table.add_row("Confidence", str(result.confidence))
        table.add_row("Method", str(result.method))

        console.print(table)

    except Exception as exc:
        console.print(f"[red]Detection failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def metadata(
    binary: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        dir_okay=False,
    ),
    json_output: bool = typer.Option(
        True,
        "--json/--table",
        help="Select JSON or table output.",
    ),
) -> None:
    """Extract basic binary metadata."""
    binary = _validate_input(binary)

    try:
        result = extract_metadata(binary)

        if json_output:
            _render_json(result)
            return

        table = Table(title=f"Metadata: {binary.name}")
        table.add_column("Property")
        table.add_column("Value")

        data = (
            result.model_dump(mode="json")
            if hasattr(result, "model_dump")
            else vars(result)
        )

        for key, value in data.items():
            table.add_row(str(key), str(value))

        console.print(table)

    except Exception as exc:
        console.print(f"[red]Metadata extraction failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def strings(
    binary: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        dir_okay=False,
    ),
    min_length: int = typer.Option(
        4,
        "--min-length",
        min=1,
        help="Minimum extracted string length.",
    ),
    limit: int = typer.Option(
        1000,
        "--limit",
        min=1,
        max=100000,
        help="Maximum number of displayed strings.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional JSON output file.",
    ),
) -> None:
    """Extract printable strings from a binary."""
    binary = _validate_input(binary)

    try:
        results = extract_strings(
            binary,
            min_length=min_length,
            max_results=limit,
        )

        serialized = [
            item.model_dump(mode="json")
            if hasattr(item, "model_dump")
            else vars(item)
            for item in results
        ]

        if output is not None:
            output = output.expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(
                json.dumps(serialized, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            console.print(f"[green]Saved {len(serialized)} strings to {output}[/green]")
            return

        table = Table(title=f"Extracted strings: {binary.name}")
        table.add_column("Offset")
        table.add_column("Encoding")
        table.add_column("Value")

        for item in serialized:
            table.add_row(
                str(item.get("file_offset", item.get("offset", ""))),
                str(item.get("encoding", "")),
                str(item.get("value", "")),
            )

        console.print(table)
        console.print(f"[dim]{len(serialized)} strings extracted.[/dim]")

    except Exception as exc:
        console.print(f"[red]String extraction failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def analyze(
    binary: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        dir_okay=False,
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional JSON report destination.",
    ),
) -> None:
    """Run the available binary-analysis pipeline."""
    binary = _validate_input(binary)

    try:
        result = analyze_binary(binary)

        if hasattr(result, "model_dump"):
            payload = result.model_dump(mode="json")
        elif hasattr(result, "__dict__"):
            payload = vars(result)
        else:
            payload = result

        if output is not None:
            destination = output.expanduser().resolve()
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(
                json.dumps(payload, indent=2, default=str, ensure_ascii=False),
                encoding="utf-8",
            )
            console.print(f"[green]Analysis report saved: {destination}[/green]")
        else:
            _render_json(payload)

    except Exception as exc:
        console.print(f"[red]Analysis failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def doctor() -> None:
    """Check the basic Python environment and native extension."""
    checks = [
        ("Python package", True),
        ("Native C++ extension", native_available()),
    ]

    table = Table(title="Environment diagnostics")
    table.add_column("Component")
    table.add_column("Status")

    for name, available in checks:
        status = "[green]Available[/green]" if available else "[yellow]Unavailable[/yellow]"
        table.add_row(name, status)

    console.print(table)

    if not native_available():
        console.print(
            Panel(
                "The native extension is not currently available. "
                "Some analysis capabilities may be limited.",
                title="Notice",
                border_style="yellow",
            )
        )


if __name__ == "__main__":
    app()
