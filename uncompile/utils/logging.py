"""Centralized logging utilities for uncompile."""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path
from threading import RLock

_DEFAULT_FORMAT = (
    "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
)
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_LOCK = RLock()
_CONFIGURED = False


class ConsoleFormatter(logging.Formatter):
    """Apply ANSI colors to console log levels."""

    COLORS = {
        logging.DEBUG: "\033[90m",
        logging.INFO: "\033[36m",
        logging.WARNING: "\033[33m",
        logging.ERROR: "\033[31m",
        logging.CRITICAL: "\033[1;31m",
    }
    RESET = "\033[0m"

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        color = self.COLORS.get(record.levelno)

        if not color or not sys.stderr.isatty():
            return formatted

        return f"{color}{formatted}{self.RESET}"


def configure_logging(
    *,
    level: str = "INFO",
    log_file: str | Path | None = None,
    console: bool = True,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
    force: bool = False,
) -> None:
    """Configure application logging once, or replace existing handlers."""
    global _CONFIGURED

    normalized_level = level.upper()

    if normalized_level not in logging.getLevelNamesMapping():
        raise ValueError(f"Invalid logging level: {level}")

    if max_bytes < 1 or backup_count < 0:
        raise ValueError("Invalid log rotation configuration")

    with _LOCK:
        root_logger = logging.getLogger("uncompile")

        if _CONFIGURED and not force:
            return

        if force:
            for handler in root_logger.handlers[:]:
                root_logger.removeHandler(handler)
                handler.close()

        root_logger.setLevel(normalized_level)
        root_logger.propagate = False

        formatter = logging.Formatter(
            _DEFAULT_FORMAT,
            datefmt=_DATE_FORMAT,
        )

        if console:
            console_handler = logging.StreamHandler(sys.stderr)
            console_handler.setFormatter(
                ConsoleFormatter(_DEFAULT_FORMAT, datefmt=_DATE_FORMAT)
            )
            root_logger.addHandler(console_handler)

        if log_file is not None:
            path = Path(log_file).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)

            file_handler = logging.handlers.RotatingFileHandler(
                path,
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8",
            )
            file_handler.setFormatter(formatter)
            root_logger.addHandler(file_handler)

        _CONFIGURED = True


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a logger within the uncompile logging namespace."""
    if not name:
        return logging.getLogger("uncompile")

    if name == "uncompile" or name.startswith("uncompile."):
        return logging.getLogger(name)

    return logging.getLogger(f"uncompile.{name}")


def shutdown_logging() -> None:
    """Flush and close configured application logging handlers."""
    global _CONFIGURED

    with _LOCK:
        root_logger = logging.getLogger("uncompile")

        for handler in root_logger.handlers[:]:
            handler.flush()
            root_logger.removeHandler(handler)
            handler.close()

        _CONFIGURED = False


__all__ = [
    "configure_logging",
    "get_logger",
    "shutdown_logging",
    "ConsoleFormatter",
]
