"""Metrics and performance statistics for archive batch processing."""

from __future__ import annotations

import math
import statistics
import time
from dataclasses import asdict, dataclass, field
from threading import Lock
from typing import Any


class ArchiveMetricsError(RuntimeError):
    """Raised for invalid archive metrics operations."""


@dataclass(frozen=True)
class ArchiveExecutionMetric:
    """Performance measurement for one archive."""

    archive_path: str
    started_at: float
    finished_at: float
    duration_seconds: float
    succeeded: bool
    bytes_processed: int = 0
    members_processed: int = 0
    error: str | None = None

    @property
    def throughput_bytes_per_second(self) -> float:
        if self.duration_seconds <= 0:
            return 0.0
        return self.bytes_processed / self.duration_seconds

    @property
    def throughput_members_per_second(self) -> float:
        if self.duration_seconds <= 0:
            return 0.0
        return self.members_processed / self.duration_seconds

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["throughput_bytes_per_second"] = (
            self.throughput_bytes_per_second
        )
        result["throughput_members_per_second"] = (
            self.throughput_members_per_second
        )
        return result


@dataclass(frozen=True)
class ArchiveBatchMetricsSnapshot:
    """Immutable aggregate performance snapshot."""

    total: int
    succeeded: int
    failed: int
    total_duration_seconds: float
    total_bytes_processed: int
    total_members_processed: int
    average_duration_seconds: float
    median_duration_seconds: float
    minimum_duration_seconds: float
    maximum_duration_seconds: float
    throughput_bytes_per_second: float
    throughput_members_per_second: float
    success_rate: float
    archive_metrics: tuple[ArchiveExecutionMetric, ...] = field(
        default_factory=tuple
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "total_duration_seconds": self.total_duration_seconds,
            "total_bytes_processed": self.total_bytes_processed,
            "total_members_processed": self.total_members_processed,
            "average_duration_seconds": self.average_duration_seconds,
            "median_duration_seconds": self.median_duration_seconds,
            "minimum_duration_seconds": self.minimum_duration_seconds,
            "maximum_duration_seconds": self.maximum_duration_seconds,
            "throughput_bytes_per_second": (
                self.throughput_bytes_per_second
            ),
            "throughput_members_per_second": (
                self.throughput_members_per_second
            ),
            "success_rate": self.success_rate,
            "archives": [
                item.to_dict() for item in self.archive_metrics
            ],
        }


class ArchiveBatchMetricsCollector:
    """Thread-safe collector for archive execution metrics."""

    def __init__(self) -> None:
        self._metrics: list[ArchiveExecutionMetric] = []
        self._lock = Lock()

    @staticmethod
    def _validate_non_negative(
        value: int,
        field_name: str,
    ) -> None:
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            raise ArchiveMetricsError(
                f"{field_name} must be a non-negative integer"
            )

    def record(
        self,
        *,
        archive_path: str,
        started_at: float,
        finished_at: float,
        succeeded: bool,
        bytes_processed: int = 0,
        members_processed: int = 0,
        error: str | None = None,
    ) -> ArchiveExecutionMetric:
        """Record one archive execution."""
        if not isinstance(archive_path, str) or not archive_path.strip():
            raise ArchiveMetricsError("archive_path cannot be empty")

        if (
            not isinstance(started_at, (int, float))
            or isinstance(started_at, bool)
            or not math.isfinite(started_at)
        ):
            raise ArchiveMetricsError("started_at must be finite")

        if (
            not isinstance(finished_at, (int, float))
            or isinstance(finished_at, bool)
            or not math.isfinite(finished_at)
        ):
            raise ArchiveMetricsError("finished_at must be finite")

        if finished_at < started_at:
            raise ArchiveMetricsError(
                "finished_at cannot precede started_at"
            )

        if not isinstance(succeeded, bool):
            raise ArchiveMetricsError("succeeded must be a boolean")

        self._validate_non_negative(
            bytes_processed,
            "bytes_processed",
        )
        self._validate_non_negative(
            members_processed,
            "members_processed",
        )

        if error is not None and not isinstance(error, str):
            raise ArchiveMetricsError("error must be a string or None")

        metric = ArchiveExecutionMetric(
            archive_path=archive_path,
            started_at=float(started_at),
            finished_at=float(finished_at),
            duration_seconds=float(finished_at - started_at),
            succeeded=succeeded,
            bytes_processed=bytes_processed,
            members_processed=members_processed,
            error=error,
        )

        with self._lock:
            self._metrics.append(metric)

        return metric

    def record_duration(
        self,
        archive_path: str,
        duration_seconds: float,
        *,
        succeeded: bool,
        bytes_processed: int = 0,
        members_processed: int = 0,
        error: str | None = None,
    ) -> ArchiveExecutionMetric:
        """Record an execution using a duration rather than timestamps."""
        if (
            not isinstance(duration_seconds, (int, float))
            or isinstance(duration_seconds, bool)
            or not math.isfinite(duration_seconds)
            or duration_seconds < 0
        ):
            raise ArchiveMetricsError(
                "duration_seconds must be finite and non-negative"
            )

        started = time.monotonic()

        return self.record(
            archive_path=archive_path,
            started_at=started,
            finished_at=started + float(duration_seconds),
            succeeded=succeeded,
            bytes_processed=bytes_processed,
            members_processed=members_processed,
            error=error,
        )

    def snapshot(self) -> ArchiveBatchMetricsSnapshot:
        """Calculate aggregate statistics without mutating the collector."""
        with self._lock:
            metrics = tuple(self._metrics)

        durations = [item.duration_seconds for item in metrics]
        total = len(metrics)
        succeeded = sum(item.succeeded for item in metrics)
        failed = total - succeeded
        total_duration = (
            max(item.finished_at for item in metrics)
            - min(item.started_at for item in metrics)
            if metrics
            else 0.0
        )
        total_bytes = sum(item.bytes_processed for item in metrics)
        total_members = sum(item.members_processed for item in metrics)

        average = statistics.fmean(durations) if durations else 0.0
        median = statistics.median(durations) if durations else 0.0
        minimum = min(durations) if durations else 0.0
        maximum = max(durations) if durations else 0.0

        byte_throughput = (
            total_bytes / total_duration
            if total_duration > 0
            else 0.0
        )
        member_throughput = (
            total_members / total_duration
            if total_duration > 0
            else 0.0
        )

        return ArchiveBatchMetricsSnapshot(
            total=total,
            succeeded=succeeded,
            failed=failed,
            total_duration_seconds=total_duration,
            total_bytes_processed=total_bytes,
            total_members_processed=total_members,
            average_duration_seconds=average,
            median_duration_seconds=median,
            minimum_duration_seconds=minimum,
            maximum_duration_seconds=maximum,
            throughput_bytes_per_second=byte_throughput,
            throughput_members_per_second=member_throughput,
            success_rate=succeeded / total if total else 0.0,
            archive_metrics=metrics,
        )

    def clear(self) -> None:
        """Remove all recorded measurements."""
        with self._lock:
            self._metrics.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._metrics)
