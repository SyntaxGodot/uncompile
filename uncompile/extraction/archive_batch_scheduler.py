"""Scheduling and progress tracking for archive batch processing."""

from __future__ import annotations

import threading
from concurrent.futures import (
    Future,
    ThreadPoolExecutor,
    as_completed,
)
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from uncompile.extraction.archive_batch import (
    ArchiveBatchItem,
    ArchiveBatchResult,
    _process_one,
)
from uncompile.extraction.archive_pipeline import ArchivePipelineConfig


ProgressCallback = Callable[[int, int, ArchiveBatchItem], None]


class ArchiveBatchSchedulerError(RuntimeError):
    """Raised when batch scheduling fails."""


@dataclass(frozen=True)
class ArchiveBatchProgress:
    """Snapshot of batch execution progress."""

    total: int
    completed: int
    succeeded: int
    failed: int
    cancelled: bool

    @property
    def percentage(self) -> float:
        if self.total == 0:
            return 100.0
        return (self.completed / self.total) * 100.0

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "completed": self.completed,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "cancelled": self.cancelled,
            "percentage": round(self.percentage, 2),
        }


class ArchiveBatchScheduler:
    """Execute archive jobs with bounded concurrency and progress events."""

    def __init__(
        self,
        *,
        max_workers: int = 2,
        config: ArchivePipelineConfig | None = None,
        build_inventory: bool = True,
        callback: ProgressCallback | None = None,
    ) -> None:
        if (
            not isinstance(max_workers, int)
            or isinstance(max_workers, bool)
            or max_workers < 1
        ):
            raise ArchiveBatchSchedulerError(
                "max_workers must be a positive integer"
            )

        if config is not None and not isinstance(
            config, ArchivePipelineConfig
        ):
            raise ArchiveBatchSchedulerError(
                "config must be an ArchivePipelineConfig"
            )

        if callback is not None and not callable(callback):
            raise ArchiveBatchSchedulerError(
                "callback must be callable"
            )

        self.max_workers = max_workers
        self.config = config
        self.build_inventory = build_inventory
        self.callback = callback
        self._cancel_event = threading.Event()
        self._lock = threading.Lock()

        self._progress = ArchiveBatchProgress(
            total=0,
            completed=0,
            succeeded=0,
            failed=0,
            cancelled=False,
        )

    @property
    def progress(self) -> ArchiveBatchProgress:
        with self._lock:
            return self._progress

    def cancel(self) -> None:
        """Request cancellation of jobs that have not started."""
        self._cancel_event.set()

    def reset(self) -> None:
        """Reset scheduler state before a new run."""
        with self._lock:
            if self._progress.total and (
                self._progress.completed < self._progress.total
                and not self._progress.cancelled
            ):
                raise ArchiveBatchSchedulerError(
                    "Cannot reset while a batch is still running"
                )

            self._cancel_event.clear()
            self._progress = ArchiveBatchProgress(
                total=0,
                completed=0,
                succeeded=0,
                failed=0,
                cancelled=False,
            )

    def _update(
        self,
        total: int,
        item: ArchiveBatchItem,
    ) -> ArchiveBatchProgress:
        with self._lock:
            previous = self._progress
            succeeded = previous.succeeded + int(item.succeeded)
            failed = previous.failed + int(not item.succeeded)

            self._progress = ArchiveBatchProgress(
                total=total,
                completed=previous.completed + 1,
                succeeded=succeeded,
                failed=failed,
                cancelled=self._cancel_event.is_set(),
            )

            return self._progress

    def run(
        self,
        archive_paths: Iterable[str | Path],
    ) -> ArchiveBatchResult:
        """Run a batch and report each completed archive."""
        if self._progress.total and (
            self._progress.completed < self._progress.total
            and not self._progress.cancelled
        ):
            raise ArchiveBatchSchedulerError(
                "This scheduler already has an active batch"
            )

        try:
            paths = [Path(path) for path in archive_paths]
        except (TypeError, ValueError) as exc:
            raise ArchiveBatchSchedulerError(
                f"Invalid archive path collection: {exc}"
            ) from exc

        self._cancel_event.clear()

        with self._lock:
            self._progress = ArchiveBatchProgress(
                total=len(paths),
                completed=0,
                succeeded=0,
                failed=0,
                cancelled=False,
            )

        if not paths:
            return ArchiveBatchResult(
                items=(),
                total=0,
                succeeded=0,
                failed=0,
            )

        results: list[ArchiveBatchItem | None] = [None] * len(paths)
        next_index = 0
        futures: dict[Future[ArchiveBatchItem], int] = {}

        with ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="uncompile-scheduler",
        ) as executor:

            def submit_available() -> None:
                nonlocal next_index

                while (
                    next_index < len(paths)
                    and len(futures) < self.max_workers
                    and not self._cancel_event.is_set()
                ):
                    index = next_index
                    next_index += 1

                    future = executor.submit(
                        _process_one,
                        paths[index],
                        self.config,
                        self.build_inventory,
                    )
                    futures[future] = index

            submit_available()

            while futures:
                completed_future = next(as_completed(tuple(futures)))
                index = futures.pop(completed_future)

                try:
                    item = completed_future.result()
                except Exception as exc:
                    item = ArchiveBatchItem(
                        archive_path=str(paths[index]),
                        result=None,
                        error=f"{type(exc).__name__}: {exc}",
                    )

                results[index] = item
                progress = self._update(len(paths), item)

                if self.callback is not None:
                    try:
                        self.callback(
                            progress.completed,
                            progress.total,
                            item,
                        )
                    except Exception:
                        # Progress observers must not break archive processing.
                        pass

                submit_available()

        cancelled = self._cancel_event.is_set()

        if cancelled:
            for index in range(next_index, len(paths)):
                results[index] = ArchiveBatchItem(
                    archive_path=str(paths[index]),
                    result=None,
                    error="Cancelled before processing started.",
                )

        items = tuple(
            item
            for item in results
            if item is not None
        )

        succeeded = sum(item.succeeded for item in items)
        failed = len(items) - succeeded

        with self._lock:
            self._progress = ArchiveBatchProgress(
                total=len(paths),
                completed=len(items),
                succeeded=succeeded,
                failed=failed,
                cancelled=cancelled,
            )

        return ArchiveBatchResult(
            items=items,
            total=len(items),
            succeeded=succeeded,
            failed=failed,
        )
