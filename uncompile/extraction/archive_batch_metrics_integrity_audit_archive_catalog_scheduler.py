"""Bounded background scheduler for audit archive catalog refreshes."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
    build_audit_archive_catalog,
)
from .archive_batch_metrics_integrity_audit_archive_retention import (
    AuditArchiveRetentionPolicy,
)


class AuditArchiveCatalogSchedulerError(Exception):
    """Raised when catalog scheduling is configured incorrectly."""


@dataclass(frozen=True)
class CatalogRefreshStatus:
    """Snapshot of scheduler execution state."""

    running: bool
    refresh_count: int
    failure_count: int
    last_started_at: str | None
    last_finished_at: str | None
    last_error: str | None
    has_catalog: bool


class AuditArchiveCatalogScheduler:
    """Refresh an archive catalog periodically on a single worker thread."""

    def __init__(
        self,
        active_log_path: str | Path,
        *,
        interval_seconds: float = 60.0,
        verify: bool = True,
        retention_policy: AuditArchiveRetentionPolicy | None = None,
        refresh_callback: Callable[[AuditArchiveCatalog], None] | None = None,
        error_callback: Callable[[Exception], None] | None = None,
    ) -> None:
        if (
            isinstance(interval_seconds, bool)
            or not isinstance(interval_seconds, (int, float))
            or interval_seconds <= 0
        ):
            raise ValueError("interval_seconds must be positive.")

        if not isinstance(verify, bool):
            raise TypeError("verify must be a boolean.")

        if retention_policy is not None and not isinstance(
            retention_policy,
            AuditArchiveRetentionPolicy,
        ):
            raise TypeError("retention_policy has an invalid type.")

        if refresh_callback is not None and not callable(refresh_callback):
            raise TypeError("refresh_callback must be callable.")

        if error_callback is not None and not callable(error_callback):
            raise TypeError("error_callback must be callable.")

        self._active_log_path = Path(active_log_path)
        self._interval_seconds = float(interval_seconds)
        self._verify = verify
        self._retention_policy = retention_policy
        self._refresh_callback = refresh_callback
        self._error_callback = error_callback

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._refresh_lock = threading.Lock()
        self._thread: threading.Thread | None = None

        self._catalog: AuditArchiveCatalog | None = None
        self._refresh_count = 0
        self._failure_count = 0
        self._last_started_at: str | None = None
        self._last_finished_at: str | None = None
        self._last_error: str | None = None

    @property
    def latest_catalog(self) -> AuditArchiveCatalog | None:
        """Return the latest successful catalog snapshot."""
        with self._lock:
            return self._catalog

    def status(self) -> CatalogRefreshStatus:
        """Return an immutable scheduler status snapshot."""
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            return CatalogRefreshStatus(
                running=running,
                refresh_count=self._refresh_count,
                failure_count=self._failure_count,
                last_started_at=self._last_started_at,
                last_finished_at=self._last_finished_at,
                last_error=self._last_error,
                has_catalog=self._catalog is not None,
            )

    def refresh_once(self) -> AuditArchiveCatalog:
        """Perform one refresh; concurrent refresh calls are rejected."""
        if not self._refresh_lock.acquire(blocking=False):
            raise AuditArchiveCatalogSchedulerError(
                "A catalog refresh is already in progress."
            )

        started = datetime.now(timezone.utc).isoformat()

        with self._lock:
            self._last_started_at = started
            self._last_error = None

        try:
            catalog = build_audit_archive_catalog(
                self._active_log_path,
                verify=self._verify,
                retention_policy=self._retention_policy,
            )

            if self._refresh_callback is not None:
                self._refresh_callback(catalog)

            with self._lock:
                self._catalog = catalog
                self._refresh_count += 1
                self._last_finished_at = datetime.now(
                    timezone.utc
                ).isoformat()
                self._last_error = None

            return catalog

        except Exception as exc:
            with self._lock:
                self._failure_count += 1
                self._last_finished_at = datetime.now(
                    timezone.utc
                ).isoformat()
                self._last_error = f"{type(exc).__name__}: {exc}"

            if self._error_callback is not None:
                try:
                    self._error_callback(exc)
                except Exception:
                    pass

            raise

        finally:
            self._refresh_lock.release()

    def start(self, *, immediate: bool = True) -> None:
        """Start the periodic worker if it is not already running."""
        if not isinstance(immediate, bool):
            raise TypeError("immediate must be a boolean.")

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return

            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                args=(immediate,),
                name="audit-archive-catalog-scheduler",
                daemon=True,
            )
            self._thread.start()

    def _run(self, immediate: bool) -> None:
        if not immediate and self._stop_event.wait(self._interval_seconds):
            return

        while not self._stop_event.is_set():
            try:
                self.refresh_once()
            except Exception:
                pass

            if self._stop_event.wait(self._interval_seconds):
                break

    def stop(self, *, timeout: float | None = None) -> bool:
        """Request cancellation and wait up to timeout for the worker.

        Returns True when the worker has stopped or was never running.
        A running refresh is allowed to finish; it is not forcefully killed.
        """
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout < 0
        ):
            raise ValueError("timeout must be non-negative or None.")

        self._stop_event.set()

        with self._lock:
            thread = self._thread

        if thread is None:
            return True

        if thread is threading.current_thread():
            return False

        thread.join(timeout=timeout)
        stopped = not thread.is_alive()

        if stopped:
            with self._lock:
                if self._thread is thread:
                    self._thread = None

        return stopped

    def __enter__(self) -> "AuditArchiveCatalogScheduler":
        self.start()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.stop(timeout=5.0)
