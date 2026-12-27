"""Bounded batch processing for archive analysis."""

from __future__ import annotations

from concurrent.futures import (
    Future,
    ThreadPoolExecutor,
    as_completed,
)
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from uncompile.extraction.archive_pipeline import (
    ArchivePipelineConfig,
    ArchivePipelineError,
    ArchivePipelineResult,
    run_archive_pipeline,
)


@dataclass(frozen=True)
class ArchiveBatchItem:
    """Result for one archive in a batch."""

    archive_path: str
    result: ArchivePipelineResult | None
    error: str | None

    @property
    def succeeded(self) -> bool:
        return self.result is not None and self.result.accepted and self.error is None


@dataclass(frozen=True)
class ArchiveBatchResult:
    """Aggregated result for a batch."""

    items: tuple[ArchiveBatchItem, ...]
    total: int
    succeeded: int
    failed: int

    @property
    def accepted(self) -> bool:
        return self.failed == 0

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "accepted": self.accepted,
            "items": [
                {
                    "archive_path": item.archive_path,
                    "succeeded": item.succeeded,
                    "error": item.error,
                    "result": (
                        item.result.summary()
                        if item.result is not None
                        else None
                    ),
                }
                for item in self.items
            ],
        }


class ArchiveBatchError(RuntimeError):
    """Raised for invalid batch configuration or input."""


def _process_one(
    archive_path: Path,
    config: ArchivePipelineConfig | None,
    build_inventory: bool,
) -> ArchiveBatchItem:
    """Process one archive and convert exceptions into item failures."""
    try:
        result = run_archive_pipeline(
            archive_path,
            config,
            build_inventory=build_inventory,
        )
        return ArchiveBatchItem(
            archive_path=str(archive_path),
            result=result,
            error=None if result.accepted else "; ".join(result.errors),
        )
    except Exception as exc:
        return ArchiveBatchItem(
            archive_path=str(archive_path),
            result=None,
            error=f"{type(exc).__name__}: {exc}",
        )


def process_archive_batch(
    archive_paths: Iterable[str | Path],
    *,
    config: ArchivePipelineConfig | None = None,
    max_workers: int = 2,
    build_inventory: bool = True,
) -> ArchiveBatchResult:
    """
    Process archives concurrently with a bounded worker count.

    Results retain the original input order, regardless of completion order.
    Individual archive failures are recorded instead of aborting the batch.
    """
    if (
        not isinstance(max_workers, int)
        or isinstance(max_workers, bool)
        or max_workers < 1
    ):
        raise ArchiveBatchError("max_workers must be a positive integer")

    try:
        paths = [Path(path) for path in archive_paths]
    except (TypeError, ValueError) as exc:
        raise ArchiveBatchError(
            f"Invalid archive path collection: {exc}"
        ) from exc

    if not paths:
        return ArchiveBatchResult(
            items=(),
            total=0,
            succeeded=0,
            failed=0,
        )

    if config is not None and not isinstance(config, ArchivePipelineConfig):
        raise ArchiveBatchError("config must be an ArchivePipelineConfig")

    indexed_results: list[ArchiveBatchItem | None] = [None] * len(paths)

    with ThreadPoolExecutor(
        max_workers=max_workers,
        thread_name_prefix="uncompile-archive",
    ) as executor:
        futures: dict[Future[ArchiveBatchItem], int] = {
            executor.submit(
                _process_one,
                path,
                config,
                build_inventory,
            ): index
            for index, path in enumerate(paths)
        }

        for future in as_completed(futures):
            index = futures[future]

            try:
                indexed_results[index] = future.result()
            except Exception as exc:
                indexed_results[index] = ArchiveBatchItem(
                    archive_path=str(paths[index]),
                    result=None,
                    error=f"{type(exc).__name__}: {exc}",
                )

    items = tuple(
        item
        for item in indexed_results
        if item is not None
    )

    succeeded = sum(item.succeeded for item in items)
    failed = len(items) - succeeded

    return ArchiveBatchResult(
        items=items,
        total=len(paths),
        succeeded=succeeded,
        failed=failed,
    )
