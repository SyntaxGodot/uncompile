"""Tests for archive batch scheduling."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from uncompile.extraction import archive_batch_scheduler as scheduler


class FakeResult:
    def __init__(self, accepted=True, errors=()):
        self.accepted = accepted
        self.errors = tuple(errors)


def test_scheduler_processes_all_archives(monkeypatch, tmp_path):
    paths = [tmp_path / f"{i}.zip" for i in range(4)]

    monkeypatch.setattr(
        scheduler,
        "_process_one",
        lambda path, config, inventory: scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        ),
    )

    runner = scheduler.ArchiveBatchScheduler(max_workers=2)
    result = runner.run(paths)

    assert result.total == 4
    assert result.succeeded == 4
    assert result.failed == 0
    assert runner.progress.completed == 4
    assert runner.progress.percentage == 100


def test_scheduler_preserves_input_order(monkeypatch, tmp_path):
    paths = [tmp_path / f"{i}.zip" for i in range(3)]

    def fake_process(path, config, inventory):
        time.sleep({0: 0.06, 1: 0.01, 2: 0.03}[int(path.stem)])
        return scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        )

    monkeypatch.setattr(scheduler, "_process_one", fake_process)

    result = scheduler.ArchiveBatchScheduler(max_workers=3).run(paths)

    assert [Path(item.archive_path).name for item in result.items] == [
        "0.zip", "1.zip", "2.zip"
    ]


def test_scheduler_reports_failed_items(monkeypatch, tmp_path):
    paths = [tmp_path / "good.zip", tmp_path / "bad.zip"]

    def fake_process(path, config, inventory):
        if path.name == "bad.zip":
            return scheduler.ArchiveBatchItem(
                str(path), None, "simulated failure"
            )
        return scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        )

    monkeypatch.setattr(scheduler, "_process_one", fake_process)

    result = scheduler.ArchiveBatchScheduler().run(paths)

    assert result.succeeded == 1
    assert result.failed == 1
    assert "simulated failure" in result.items[1].error


def test_progress_callback_receives_each_completed_item(
    monkeypatch, tmp_path
):
    paths = [tmp_path / f"{i}.zip" for i in range(3)]
    events = []

    monkeypatch.setattr(
        scheduler,
        "_process_one",
        lambda path, config, inventory: scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        ),
    )

    runner = scheduler.ArchiveBatchScheduler(
        callback=lambda completed, total, item: events.append(
            (completed, total, item.archive_path)
        )
    )

    runner.run(paths)

    assert len(events) == 3
    assert [event[0] for event in events] == [1, 2, 3]
    assert all(event[1] == 3 for event in events)


def test_callback_exception_does_not_stop_processing(
    monkeypatch, tmp_path
):
    paths = [tmp_path / "a.zip", tmp_path / "b.zip"]

    monkeypatch.setattr(
        scheduler,
        "_process_one",
        lambda path, config, inventory: scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        ),
    )

    def broken_callback(*args):
        raise RuntimeError("observer failed")

    result = scheduler.ArchiveBatchScheduler(
        callback=broken_callback
    ).run(paths)

    assert result.succeeded == 2


def test_empty_batch_has_complete_progress():
    runner = scheduler.ArchiveBatchScheduler()
    result = runner.run([])

    assert result.total == 0
    assert runner.progress.total == 0
    assert runner.progress.percentage == 100


def test_cancel_prevents_future_submissions(monkeypatch, tmp_path):
    paths = [tmp_path / f"{i}.zip" for i in range(10)]
    started = []
    lock = threading.Lock()
    runner = scheduler.ArchiveBatchScheduler(max_workers=1)

    def fake_process(path, config, inventory):
        with lock:
            started.append(path.name)

        if len(started) == 1:
            runner.cancel()

        time.sleep(0.02)
        return scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        )

    monkeypatch.setattr(scheduler, "_process_one", fake_process)

    result = runner.run(paths)

    assert result.total == 10
    assert result.failed >= 1
    assert runner.progress.cancelled is True
    assert len(started) < 10


def test_scheduler_rejects_invalid_worker_count():
    with pytest.raises(scheduler.ArchiveBatchSchedulerError):
        scheduler.ArchiveBatchScheduler(max_workers=0)


def test_scheduler_rejects_non_callable_callback():
    with pytest.raises(scheduler.ArchiveBatchSchedulerError):
        scheduler.ArchiveBatchScheduler(callback="invalid")


def test_scheduler_reset_clears_progress(monkeypatch, tmp_path):
    monkeypatch.setattr(
        scheduler,
        "_process_one",
        lambda path, config, inventory: scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        ),
    )

    runner = scheduler.ArchiveBatchScheduler()
    runner.run([tmp_path / "sample.zip"])
    runner.reset()

    assert runner.progress.total == 0
    assert runner.progress.completed == 0
    assert runner.progress.cancelled is False


def test_scheduler_limits_concurrency(monkeypatch, tmp_path):
    lock = threading.Lock()
    active = 0
    maximum = 0

    def fake_process(path, config, inventory):
        nonlocal active, maximum

        with lock:
            active += 1
            maximum = max(maximum, active)

        time.sleep(0.03)

        with lock:
            active -= 1

        return scheduler.ArchiveBatchItem(
            str(path), FakeResult(), None
        )

    monkeypatch.setattr(scheduler, "_process_one", fake_process)

    paths = [tmp_path / f"{i}.zip" for i in range(8)]
    result = scheduler.ArchiveBatchScheduler(max_workers=2).run(paths)

    assert result.succeeded == 8
    assert maximum <= 2
