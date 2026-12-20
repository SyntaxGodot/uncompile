"""Controlled subprocess execution utilities."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence


@dataclass(frozen=True, slots=True)
class ProcessResult:
    """Captured result of a completed subprocess."""

    command: tuple[str, ...]
    return_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    output_truncated: bool = False

    @property
    def succeeded(self) -> bool:
        """Return whether the process completed successfully."""
        return self.return_code == 0 and not self.timed_out


class ProcessExecutionError(RuntimeError):
    """Raised when a subprocess cannot be started or safely executed."""


def _decode_output(data: bytes, limit: int) -> tuple[str, bool]:
    """Decode captured output while enforcing a display-size limit."""
    truncated = len(data) > limit
    selected = data[:limit]

    text = selected.decode("utf-8", errors="replace")

    if truncated:
        text += "\n[output truncated]"

    return text, truncated


def run_process(
    command: Sequence[str | os.PathLike[str]],
    *,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout_seconds: float = 60.0,
    output_limit_bytes: int = 2 * 1024 * 1024,
    stdin_data: bytes | None = None,
) -> ProcessResult:
    """Run an executable without a shell and capture bounded output.

    This function is intended for trusted, explicitly selected analysis tools.
    It does not provide an operating-system sandbox for hostile executables.
    """
    import time

    if not command:
        raise ValueError("Command cannot be empty")

    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")

    if output_limit_bytes < 1:
        raise ValueError("output_limit_bytes must be positive")

    arguments = tuple(os.fspath(item) for item in command)

    if any(not item for item in arguments):
        raise ValueError("Command arguments cannot be empty")

    working_directory = Path(cwd).resolve() if cwd is not None else None

    if working_directory is not None and not working_directory.is_dir():
        raise NotADirectoryError(working_directory)

    process_env = None

    if env is not None:
        process_env = os.environ.copy()
        process_env.update(env)

    start = time.monotonic()

    try:
        completed = subprocess.run(
            arguments,
            cwd=working_directory,
            env=process_env,
            input=stdin_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_seconds,
            check=False,
            shell=False,
        )

        stdout, stdout_truncated = _decode_output(
            completed.stdout,
            output_limit_bytes,
        )
        stderr, stderr_truncated = _decode_output(
            completed.stderr,
            output_limit_bytes,
        )

        return ProcessResult(
            command=arguments,
            return_code=completed.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=time.monotonic() - start,
            output_truncated=stdout_truncated or stderr_truncated,
        )

    except subprocess.TimeoutExpired as exc:
        stdout_data = exc.stdout or b""
        stderr_data = exc.stderr or b""

        if isinstance(stdout_data, str):
            stdout_data = stdout_data.encode("utf-8", errors="replace")

        if isinstance(stderr_data, str):
            stderr_data = stderr_data.encode("utf-8", errors="replace")

        stdout, stdout_truncated = _decode_output(
            stdout_data,
            output_limit_bytes,
        )
        stderr, stderr_truncated = _decode_output(
            stderr_data,
            output_limit_bytes,
        )

        return ProcessResult(
            command=arguments,
            return_code=-1,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=time.monotonic() - start,
            timed_out=True,
            output_truncated=stdout_truncated or stderr_truncated,
        )

    except OSError as exc:
        raise ProcessExecutionError(
            f"Could not start process {arguments[0]!r}: {exc}"
        ) from exc


def require_success(result: ProcessResult) -> ProcessResult:
    """Raise an informative exception if a process did not succeed."""
    if result.succeeded:
        return result

    if result.timed_out:
        reason = "process exceeded its timeout"
    else:
        reason = f"process exited with code {result.return_code}"

    details = result.stderr.strip() or result.stdout.strip()

    if details:
        reason = f"{reason}: {details}"

    raise ProcessExecutionError(reason)


__all__ = [
    "ProcessResult",
    "ProcessExecutionError",
    "run_process",
    "require_success",
]
