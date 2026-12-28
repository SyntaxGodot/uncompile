"""Thread-safe bounded cache for audit archive catalog snapshots."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .archive_batch_metrics_integrity_audit_archive_catalog import (
    AuditArchiveCatalog,
    build_audit_archive_catalog,
)


class AuditArchiveCatalogCacheError(Exception):
    """Raised for invalid catalog cache operations."""


@dataclass(frozen=True)
class CatalogCacheStats:
    hits: int
    misses: int
    expirations: int
    evictions: int
    entries: int
    max_entries: int


@dataclass(frozen=True)
class _CacheEntry:
    key: str
    catalog: AuditArchiveCatalog
    created_at: float
    expires_at: float | None


def build_catalog_cache_key(
    active_log_path: str | Path,
    *,
    verify: bool = True,
    include_file_metadata: bool = True,
) -> str:
    """Build a deterministic key from catalog inputs and source metadata."""
    if not isinstance(verify, bool):
        raise TypeError("verify must be a boolean.")

    if not isinstance(include_file_metadata, bool):
        raise TypeError("include_file_metadata must be a boolean.")

    path = Path(active_log_path).expanduser()
    normalized_path = str(path.resolve(strict=False))

    payload: dict[str, object] = {
        "active_log_path": normalized_path,
        "verify": verify,
    }

    if include_file_metadata:
        try:
            stat = path.stat()
            payload["active_log_exists"] = True
            payload["active_log_size"] = stat.st_size
            payload["active_log_mtime_ns"] = stat.st_mtime_ns
        except FileNotFoundError:
            payload["active_log_exists"] = False
        except OSError as exc:
            raise AuditArchiveCatalogCacheError(
                f"Cannot inspect active audit log: {exc}"
            ) from exc

        archive_pattern = f"{path.name}.*.archive"
        archives = []
        try:
            for archive in sorted(path.parent.glob(archive_pattern)):
                try:
                    stat = archive.stat()
                except OSError:
                    continue
                if not archive.is_file():
                    continue
                archives.append(
                    {
                        "name": archive.name,
                        "size": stat.st_size,
                        "mtime_ns": stat.st_mtime_ns,
                    }
                )
        except OSError as exc:
            raise AuditArchiveCatalogCacheError(
                f"Cannot inspect audit archives: {exc}"
            ) from exc

        payload["archives"] = archives

    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


class AuditArchiveCatalogCache:
    """A bounded LRU cache with optional time-based expiration."""

    def __init__(
        self,
        *,
        max_entries: int = 32,
        ttl_seconds: float | None = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or max_entries < 1
        ):
            raise ValueError("max_entries must be a positive integer.")

        if ttl_seconds is not None and (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or ttl_seconds <= 0
        ):
            raise ValueError("ttl_seconds must be positive or None.")

        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._max_entries = max_entries
        self._ttl_seconds = (
            None if ttl_seconds is None else float(ttl_seconds)
        )
        self._clock = clock
        self._entries: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._lock = threading.RLock()

        self._hits = 0
        self._misses = 0
        self._expirations = 0
        self._evictions = 0

    def _expired(self, entry: _CacheEntry, now: float) -> bool:
        return (
            entry.expires_at is not None
            and now >= entry.expires_at
        )

    def _purge_expired(self, now: float) -> None:
        expired_keys = [
            key
            for key, entry in self._entries.items()
            if self._expired(entry, now)
        ]

        for key in expired_keys:
            del self._entries[key]
            self._expirations += 1

    def get(self, key: str) -> AuditArchiveCatalog | None:
        """Return a cached catalog or None when absent or expired."""
        if not isinstance(key, str) or not key.strip():
            raise ValueError("key must be a non-empty string.")

        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            entry = self._entries.get(key)

            if entry is None:
                self._misses += 1
                return None

            self._entries.move_to_end(key)
            self._hits += 1
            return entry.catalog

    def put(
        self,
        key: str,
        catalog: AuditArchiveCatalog,
    ) -> None:
        """Insert or replace a catalog snapshot."""
        if not isinstance(key, str) or not key.strip():
            raise ValueError("key must be a non-empty string.")

        if not isinstance(catalog, AuditArchiveCatalog):
            raise TypeError("catalog must be an AuditArchiveCatalog.")

        with self._lock:
            now = self._clock()
            self._purge_expired(now)

            expires_at = (
                None
                if self._ttl_seconds is None
                else now + self._ttl_seconds
            )

            self._entries[key] = _CacheEntry(
                key=key,
                catalog=catalog,
                created_at=now,
                expires_at=expires_at,
            )
            self._entries.move_to_end(key)

            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
                self._evictions += 1

    def get_or_build(
        self,
        key: str,
        builder: Callable[[], AuditArchiveCatalog],
    ) -> AuditArchiveCatalog:
        """Return a cached catalog or build and cache a new snapshot."""
        cached = self.get(key)
        if cached is not None:
            return cached

        if not callable(builder):
            raise TypeError("builder must be callable.")

        catalog = builder()
        if not isinstance(catalog, AuditArchiveCatalog):
            raise TypeError("builder must return an AuditArchiveCatalog.")

        self.put(key, catalog)
        return catalog

    def invalidate(self, key: str | None = None) -> int:
        """Invalidate one key or the entire cache; return removed count."""
        if key is not None and (
            not isinstance(key, str) or not key.strip()
        ):
            raise ValueError("key must be a non-empty string or None.")

        with self._lock:
            if key is None:
                removed = len(self._entries)
                self._entries.clear()
                return removed

            return int(self._entries.pop(key, None) is not None)

    def clear_statistics(self) -> None:
        """Reset counters without removing cached entries."""
        with self._lock:
            self._hits = 0
            self._misses = 0
            self._expirations = 0
            self._evictions = 0

    def stats(self) -> CatalogCacheStats:
        """Return cache counters and current capacity."""
        with self._lock:
            self._purge_expired(self._clock())
            return CatalogCacheStats(
                hits=self._hits,
                misses=self._misses,
                expirations=self._expirations,
                evictions=self._evictions,
                entries=len(self._entries),
                max_entries=self._max_entries,
            )

    def __len__(self) -> int:
        with self._lock:
            self._purge_expired(self._clock())
            return len(self._entries)


def get_or_build_audit_archive_catalog(
    cache: AuditArchiveCatalogCache,
    active_log_path: str | Path,
    *,
    verify: bool = True,
) -> AuditArchiveCatalog:
    """Build a catalog through a cache keyed by source metadata."""
    if not isinstance(cache, AuditArchiveCatalogCache):
        raise TypeError("cache must be an AuditArchiveCatalogCache.")

    key = build_catalog_cache_key(
        active_log_path,
        verify=verify,
        include_file_metadata=True,
    )

    return cache.get_or_build(
        key,
        lambda: build_audit_archive_catalog(
            active_log_path,
            verify=verify,
        ),
    )
