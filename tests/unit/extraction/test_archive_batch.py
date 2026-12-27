"""Tests for bounded archive batch processing."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from uncompile.extraction import archive_batch as batch


class FakePipelineResult:
    def __init__(self, accepted: bool, errors=()):
        self.accepted = accepted
        self.errors = tuple(errors)

    def summary(self):
        return {"accepted": self.accepted}


def test_empty_batch_returns_empty_result():
    result = batch.process_archive_batch([])

    assert result.total == 0
    assert result.succeeded == 0
    assert result.failed == 0
    assert result.accepted is True
    assert result.items == ()


def test_batch_preserves_input_order(monkeypatch, tmp_path: Path):
    paths = [
        tmp_path / "first.zip",
        tmp_path / "second.zip",
        tmp_path / "third.zip",
    ]

    def fake_pipeline(path, config=None, build_inventory=True):
        delays = {
            "first.zip": 0.08,
            "second.zip": 0.01,
            "third.zip": 0.04,
        }
        time.sleep(delays[path.name])
        return FakePipelineResult(True)

    monkeypatch.setattr(batch, "run_archive_pipeline", fake_pipeline)

    result = batch.process_archive_batch(
        paths,
        max_workers=3,
    )

    assert [Path(item.archive_path).name for item in result.items] == [
        "first.zip",
        "second.zip",
        "third.zip",
    ]
    assert result.succeeded == 3
    assert result.failed == 0


def test_batch_isolates_processing_failures(monkeypatch, tmp_path: Path):
    paths = [
        tmp_path / "valid.zip",
        tmp_path / "broken.zip",
    ]

    def fake_pipeline(path, config=None, build_inventory=True):
        if path.name == "broken.zip":
            raise RuntimeError("simulated failure")
        return FakePipelineResult(True)

    monkeypatch.setattr(batch, "run_archive_pipeline", fake_pipeline)

    result = batch.process_archive_batch(paths, max_workers=2)

    assert result.total == 2
    assert result.succeeded == 1
    assert result.failed == 1
    assert result.items[0].succeeded
    assert not result.items[1].succeeded
    assert "simulated failure" in result.items[1].error


def test_rejected_pipeline_result_counts_as_failure(monkeypatch, tmp_path):
    archive = tmp_path / "rejected.zip"

    monkeypatch.setattr(
        batch,
        "run_archive_pipeline",
        lambda *args, **kwargs: FakePipelineResult(
            False,
            ("Policy rejected archive.",),
        ),
    )

    result = batch.process_archive_batch([archive])

    assert result.accepted is False
    assert result.succeeded == 0
    assert result.failed == 1
    assert "Policy rejected" in result.items[0].error


@pytest.mark.parametrize("workers", [0, -1, True, 1.5, "2"])
def test_invalid_worker_count_is_rejected(workers):
    with pytest.raises(batch.ArchiveBatchError):
        batch.process_archive_batch([], max_workers=workers)


def test_invalid_path_collection_is_rejected():
    with pytest.raises(batch.ArchiveBatchError):
        batch.process_archive_batch(None)


def test_batch_rejects_invalid_config(tmp_path):
    with pytest.raises(batch.ArchiveBatchError):
        batch.process_archive_batch(
            [tmp_path / "sample.zip"],
            config=object(),
        )


def test_batch_result_to_dict():
    item = batch.ArchiveBatchItem(
        archive_path="sample.zip",
        result=FakePipelineResult(True),
        error=None,
    )

    result = batch.ArchiveBatchResult(
        items=(item,),
        total=1,
        succeeded=1,
        failed=0,
    )

    payload = result.to_dict()

    assert payload["accepted"] is True
    assert payload["total"] == 1
    assert payload["items"][0]["succeeded"] is True


def test_batch_limits_worker_count(monkeypatch, tmp_path):
    """Ensure observed simultaneous tasks never exceed max_workers."""
    import threading

    lock = threading.Lock()
    active = 0
    maximum_active = 0

    def fake_pipeline(path, config=None, build_inventory=True):
        nonlocal active, maximum_active

        with lock:
            active += 1
            maximum_active = max(maximum_active, active)

        time.sleep(0.04)

        with lock:
            active -= 1

        return FakePipelineResult(True)

    monkeypatch.setattr(batch, "run_archive_pipeline", fake_pipeline)

    paths = [tmp_path / f"{index}.zip" for index in range(8)]

    result = batch.process_archive_batch(paths, max_workers=2)

    assert result.succeeded == 8
    assert maximum_active <= 2
