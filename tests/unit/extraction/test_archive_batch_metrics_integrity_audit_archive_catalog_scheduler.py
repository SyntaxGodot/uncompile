"""Tests for the audit archive catalog scheduler."""

from __future__ import annotations

import threading
import time

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_scheduler import (
    AuditArchiveCatalogScheduler,
    AuditArchiveCatalogSchedulerError,
)


def make_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    return path


def test_refresh_once_builds_and_stores_catalog(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        interval_seconds=60,
    )

    catalog = scheduler.refresh_once()

    assert catalog is scheduler.latest_catalog
    status = scheduler.status()
    assert status.refresh_count == 1
    assert status.failure_count == 0
    assert status.has_catalog
    assert status.last_started_at is not None
    assert status.last_finished_at is not None
    assert status.last_error is None


def test_refresh_callback_receives_catalog(tmp_path):
    received = []

    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        refresh_callback=received.append,
    )

    catalog = scheduler.refresh_once()

    assert received == [catalog]


def test_refresh_callback_failure_does_not_replace_latest_catalog(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(make_log(tmp_path))
    original = scheduler.refresh_once()

    def fail(_catalog):
        raise RuntimeError("callback failed")

    scheduler._refresh_callback = fail

    with pytest.raises(RuntimeError, match="callback failed"):
        scheduler.refresh_once()

    assert scheduler.latest_catalog is original
    assert scheduler.status().refresh_count == 1
    assert scheduler.status().failure_count == 1
    assert "callback failed" in scheduler.status().last_error


def test_error_callback_receives_refresh_error(tmp_path, monkeypatch):
    received = []

    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        error_callback=received.append,
    )

    def fail(*args, **kwargs):
        raise RuntimeError("catalog failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_scheduler.build_audit_archive_catalog",
        fail,
    )

    with pytest.raises(RuntimeError, match="catalog failure"):
        scheduler.refresh_once()

    assert len(received) == 1
    assert isinstance(received[0], RuntimeError)


def test_error_callback_failure_is_suppressed(tmp_path, monkeypatch):
    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        error_callback=lambda _error: (_ for _ in ()).throw(
            RuntimeError("error callback failure")
        ),
    )

    def fail(*args, **kwargs):
        raise ValueError("refresh failure")

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_scheduler.build_audit_archive_catalog",
        fail,
    )

    with pytest.raises(ValueError, match="refresh failure"):
        scheduler.refresh_once()

    assert scheduler.status().failure_count == 1


def test_rejects_overlapping_refresh_calls(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()

    scheduler = AuditArchiveCatalogScheduler(make_log(tmp_path))

    def blocked_refresh(*args, **kwargs):
        entered.set()
        assert release.wait(timeout=3)
        return object()

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_scheduler.build_audit_archive_catalog",
        blocked_refresh,
    )

    errors = []

    worker = threading.Thread(
        target=lambda: _run_refresh(scheduler, errors)
    )
    worker.start()

    assert entered.wait(timeout=2)

    with pytest.raises(AuditArchiveCatalogSchedulerError):
        scheduler.refresh_once()

    release.set()
    worker.join(timeout=3)

    assert not worker.is_alive()
    assert errors == []


def _run_refresh(scheduler, errors):
    try:
        scheduler.refresh_once()
    except Exception as exc:
        errors.append(exc)


def test_start_is_idempotent(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        interval_seconds=0.05,
    )

    scheduler.start()
    first_thread = scheduler._thread

    scheduler.start()

    assert scheduler._thread is first_thread
    assert scheduler.stop(timeout=2)


def test_start_with_immediate_false_waits_before_first_refresh(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        interval_seconds=0.2,
    )

    scheduler.start(immediate=False)
    time.sleep(0.03)

    assert scheduler.status().refresh_count == 0
    assert scheduler.stop(timeout=2)


def test_periodic_worker_refreshes_more_than_once(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        interval_seconds=0.03,
    )

    scheduler.start()
    deadline = time.monotonic() + 2

    while scheduler.status().refresh_count < 2 and time.monotonic() < deadline:
        time.sleep(0.01)

    assert scheduler.status().refresh_count >= 2
    assert scheduler.stop(timeout=2)


def test_stop_before_start_is_successful(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(make_log(tmp_path))

    assert scheduler.stop()
    assert not scheduler.status().running


def test_stop_rejects_invalid_timeout(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(make_log(tmp_path))

    with pytest.raises(ValueError):
        scheduler.stop(timeout=-1)

    with pytest.raises(ValueError):
        scheduler.stop(timeout=True)


def test_constructor_rejects_invalid_interval(tmp_path):
    for value in (0, -1, True, "1"):
        with pytest.raises(ValueError):
            AuditArchiveCatalogScheduler(
                make_log(tmp_path),
                interval_seconds=value,
            )


def test_constructor_rejects_invalid_callbacks(tmp_path):
    with pytest.raises(TypeError):
        AuditArchiveCatalogScheduler(
            make_log(tmp_path),
            refresh_callback=42,
        )

    with pytest.raises(TypeError):
        AuditArchiveCatalogScheduler(
            make_log(tmp_path),
            error_callback=42,
        )


def test_stop_waits_for_active_refresh(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()

    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        interval_seconds=60,
    )

    def blocked_refresh(*args, **kwargs):
        entered.set()
        release.wait(timeout=3)
        return object()

    monkeypatch.setattr(
        "uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_scheduler.build_audit_archive_catalog",
        blocked_refresh,
    )

    scheduler.start()
    assert entered.wait(timeout=2)

    assert not scheduler.stop(timeout=0.01)

    release.set()
    assert scheduler.stop(timeout=2)
    assert not scheduler.status().running


def test_context_manager_starts_and_stops_scheduler(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(
        make_log(tmp_path),
        interval_seconds=60,
    )

    with scheduler as active:
        assert active is scheduler
        assert scheduler.status().running

    assert not scheduler.status().running


def test_status_is_immutable(tmp_path):
    scheduler = AuditArchiveCatalogScheduler(make_log(tmp_path))

    status = scheduler.status()

    with pytest.raises((AttributeError, TypeError)):
        status.running = True
