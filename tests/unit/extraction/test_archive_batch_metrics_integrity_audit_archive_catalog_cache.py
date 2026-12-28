"""Tests for the audit archive catalog cache."""

from __future__ import annotations

import threading

import pytest

from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
)
from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_cache import (
    AuditArchiveCatalogCache,
    AuditArchiveCatalogCacheError,
    build_catalog_cache_key,
    get_or_build_audit_archive_catalog,
)


def make_catalog(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")

    from uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog import (
        build_audit_archive_catalog,
    )

    return build_audit_archive_catalog(log, verify=False)


def test_cache_miss_then_hit(tmp_path):
    catalog = make_catalog(tmp_path)
    cache = AuditArchiveCatalogCache()
    calls = []

    def builder():
        calls.append(1)
        return catalog

    assert cache.get_or_build("catalog", builder) is catalog
    assert cache.get_or_build("catalog", builder) is catalog
    assert len(calls) == 1

    stats = cache.stats()
    assert stats.misses == 1
    assert stats.hits == 1
    assert stats.entries == 1


def test_put_replaces_existing_key(tmp_path):
    catalog = make_catalog(tmp_path)
    cache = AuditArchiveCatalogCache()

    cache.put("key", catalog)
    cache.put("key", catalog)

    assert len(cache) == 1
    assert cache.get("key") is catalog


def test_lru_eviction_removes_least_recently_used(tmp_path):
    catalog = make_catalog(tmp_path)
    cache = AuditArchiveCatalogCache(max_entries=2, ttl_seconds=None)

    cache.put("a", catalog)
    cache.put("b", catalog)

    assert cache.get("a") is catalog

    cache.put("c", catalog)

    assert cache.get("a") is catalog
    assert cache.get("b") is None
    assert cache.get("c") is catalog
    assert cache.stats().evictions == 1


def test_ttl_expiration_uses_injected_clock(tmp_path):
    catalog = make_catalog(tmp_path)
    now = [10.0]

    cache = AuditArchiveCatalogCache(
        ttl_seconds=5,
        clock=lambda: now[0],
    )

    cache.put("key", catalog)
    assert cache.get("key") is catalog

    now[0] = 15.0

    assert cache.get("key") is None
    assert cache.stats().expirations == 1


def test_ttl_none_disables_expiration(tmp_path):
    catalog = make_catalog(tmp_path)
    now = [1.0]

    cache = AuditArchiveCatalogCache(
        ttl_seconds=None,
        clock=lambda: now[0],
    )

    cache.put("key", catalog)
    now[0] = 100000.0

    assert cache.get("key") is catalog


def test_invalidate_one_key(tmp_path):
    catalog = make_catalog(tmp_path)
    cache = AuditArchiveCatalogCache(ttl_seconds=None)

    cache.put("a", catalog)
    cache.put("b", catalog)

    assert cache.invalidate("a") == 1
    assert cache.get("a") is None
    assert cache.get("b") is catalog


def test_invalidate_all_keys(tmp_path):
    catalog = make_catalog(tmp_path)
    cache = AuditArchiveCatalogCache(ttl_seconds=None)

    cache.put("a", catalog)
    cache.put("b", catalog)

    assert cache.invalidate() == 2
    assert len(cache) == 0


def test_clear_statistics_preserves_entries(tmp_path):
    catalog = make_catalog(tmp_path)
    cache = AuditArchiveCatalogCache()

    cache.put("key", catalog)
    cache.get("key")
    cache.clear_statistics()

    assert cache.get("key") is catalog
    stats = cache.stats()
    assert stats.hits == 1
    assert stats.misses == 0
    assert stats.evictions == 0


def test_cache_key_changes_when_active_log_changes(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text("first\n", encoding="utf-8")

    first = build_catalog_cache_key(log)
    log.write_text("second record\n", encoding="utf-8")
    second = build_catalog_cache_key(log)

    assert first != second


def test_cache_key_changes_when_archive_changes(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")

    first = build_catalog_cache_key(log)

    archive = tmp_path / "audit.jsonl.000001.archive"
    archive.write_text('{"audit_id":"one"}\n', encoding="utf-8")

    second = build_catalog_cache_key(log)

    assert first != second


def test_cache_key_changes_when_verification_option_changes(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")

    assert build_catalog_cache_key(log, verify=True) != (
        build_catalog_cache_key(log, verify=False)
    )


def test_cache_key_without_metadata_ignores_file_changes(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text("first\n", encoding="utf-8")

    first = build_catalog_cache_key(
        log,
        include_file_metadata=False,
    )

    log.write_text("changed\n", encoding="utf-8")

    second = build_catalog_cache_key(
        log,
        include_file_metadata=False,
    )

    assert first == second


def test_cache_key_rejects_invalid_flags(tmp_path):
    log = tmp_path / "audit.jsonl"

    with pytest.raises(TypeError):
        build_catalog_cache_key(log, verify=1)

    with pytest.raises(TypeError):
        build_catalog_cache_key(log, include_file_metadata=1)


def test_cache_rejects_invalid_configuration():
    with pytest.raises(ValueError):
        AuditArchiveCatalogCache(max_entries=0)

    with pytest.raises(ValueError):
        AuditArchiveCatalogCache(ttl_seconds=0)

    with pytest.raises(ValueError):
        AuditArchiveCatalogCache(ttl_seconds=True)


def test_put_rejects_invalid_key_and_catalog():
    cache = AuditArchiveCatalogCache()

    with pytest.raises(ValueError):
        cache.put("", object())

    with pytest.raises(TypeError):
        cache.put("valid", object())


def test_get_rejects_empty_key():
    cache = AuditArchiveCatalogCache()

    with pytest.raises(ValueError):
        cache.get(" ")


def test_get_or_build_rejects_non_callable_builder():
    cache = AuditArchiveCatalogCache()

    with pytest.raises(TypeError):
        cache.get_or_build("key", 42)


def test_get_or_build_rejects_wrong_builder_result():
    cache = AuditArchiveCatalogCache()

    with pytest.raises(TypeError):
        cache.get_or_build("key", lambda: object())


def test_get_or_build_does_not_cache_failed_build():
    cache = AuditArchiveCatalogCache()

    def fail():
        raise RuntimeError("builder failed")

    with pytest.raises(RuntimeError, match="builder failed"):
        cache.get_or_build("key", fail)

    assert len(cache) == 0


def test_concurrent_reads_and_writes_are_safe(tmp_path):
    catalog = make_catalog(tmp_path)
    cache = AuditArchiveCatalogCache(max_entries=8)
    errors = []

    def worker(index):
        try:
            for iteration in range(100):
                key = f"key-{(index + iteration) % 8}"
                cache.put(key, catalog)
                cache.get(key)
                cache.stats()
        except Exception as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(index,))
        for index in range(8)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=5)

    assert all(not thread.is_alive() for thread in threads)
    assert errors == []
    assert len(cache) <= 8


def test_get_or_build_audit_archive_catalog_uses_cache(tmp_path, monkeypatch):
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")

    import uncompile.extraction.archive_batch_metrics_integrity_audit_archive_catalog_cache as module

    calls = []
    expected = make_catalog(tmp_path)

    def builder(*args, **kwargs):
        calls.append((args, kwargs))
        return expected

    monkeypatch.setattr(module, "build_audit_archive_catalog", builder)

    cache = AuditArchiveCatalogCache()

    first = get_or_build_audit_archive_catalog(cache, log)
    second = get_or_build_audit_archive_catalog(cache, log)

    assert first is expected
    assert second is expected
    assert len(calls) == 1


def test_cache_stats_are_immutable(tmp_path):
    cache = AuditArchiveCatalogCache()
    status = cache.stats()

    with pytest.raises((AttributeError, TypeError)):
        status.hits = 99
