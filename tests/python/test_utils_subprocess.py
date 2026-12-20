"""Tests for controlled subprocess execution."""

import sys

import pytest

from uncompile.utils.subprocess import (
    run_command,
    CommandExecutionError,
)


def test_runs_python_command_successfully() -> None:
    result = run_command(
        [
            sys.executable,
            "-c",
            "print('uncompile')",
        ]
    )

    assert result.returncode == 0
    assert "uncompile" in result.stdout


def test_captures_stderr() -> None:
    result = run_command(
        [
            sys.executable,
            "-c",
            "import sys; print('warning', file=sys.stderr)",
        ]
    )

    assert "warning" in result.stderr


def test_nonzero_exit_code_is_reported() -> None:
    result = run_command(
        [
            sys.executable,
            "-c",
            "raise SystemExit(7)",
        ],
        check=False,
    )

    assert result.returncode == 7


def test_check_mode_raises_on_failure() -> None:
    with pytest.raises(CommandExecutionError):
        run_command(
            [
                sys.executable,
                "-c",
                "raise SystemExit(3)",
            ],
            check=True,
        )


def test_timeout_is_enforced() -> None:
    with pytest.raises((TimeoutError, CommandExecutionError)):
        run_command(
            [
                sys.executable,
                "-c",
                "import time; time.sleep(5)",
            ],
            timeout=0.1,
        )


def test_command_output_is_text() -> None:
    result = run_command(
        [
            sys.executable,
            "-c",
            "print('output')",
        ]
    )

    assert isinstance(result.stdout, str)
    assert isinstance(result.stderr, str)


def test_empty_command_is_rejected() -> None:
    with pytest.raises((ValueError, CommandExecutionError)):
        run_command([])


def test_missing_executable_is_reported() -> None:
    with pytest.raises((FileNotFoundError, CommandExecutionError)):
        run_command(["uncompile_nonexistent_executable_12345"])
