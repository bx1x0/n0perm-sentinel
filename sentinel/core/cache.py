"""TTL result cache (thread-safe, stdlib only).

Values are deep-copied on the way in and out so a caller mutating a
cached ``ToolResult``/finding list cannot poison later readers.
Expired entries are never returned; expiry is checked on every access
(lazy eviction) and can also be forced with :meth:`ResultCache.purge`.
"""
from __future__ import annotations

import copy
import hashlib
import json
import threading
import time

__all__ = ["ResultCache", "make_cache_key"]


def make_cache_key(tool, params=None, target=None) -> str:
    """Stable cache key for a tool invocation (order-insensitive params)."""
    payload = {"tool": str(tool), "target": target,
               "params": params or {}}
    raw = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


class ResultCache:
    """In-memory cache with a per-entry TTL.

    ``ttl_seconds=0`` means entries expire immediately (effectively no
    caching). ``clock`` is injectable for tests.
    """

    def __init__(self, ttl_seconds=300, max_entries=1024, clock=None):
        if isinstance(ttl_seconds, bool) or \
                not isinstance(ttl_seconds, (int, float)) or ttl_seconds < 0:
            raise ValueError("ttl_seconds must be a non-negative number")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) \
                or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = max_entries
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        # key -> (expires_at, insertion_seq, value); dict order = insertion
        self._entries: dict = {}
        self._seq = 0
        self._hits = 0
        self._misses = 0

    @staticmethod
    def _key(key):
        # Accept strings and hashable tuples; reject unhashable keys loudly
        # rather than silently never hitting.
        hash(key)
        return key

    def get(self, key, default=None):
        """Return the cached value, or ``default`` if absent/expired."""
        key = self._key(key)
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return default
            expires_at, _seq, value = entry
            if now >= expires_at:
                del self._entries[key]
                self._misses += 1
                return default
            self._hits += 1
            return copy.deepcopy(value)

    def put(self, key, value, ttl_seconds=None) -> None:
        """Store ``value`` under ``key`` (deep-copied)."""
        key = self._key(key)
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl < 0:
            raise ValueError("ttl_seconds must be a non-negative number")
        now = self._clock()
        with self._lock:
            self._purge_locked(now)
            if key in self._entries:
                del self._entries[key]  # refresh insertion order
            while len(self._entries) >= self.max_entries:
                oldest = next(iter(self._entries))
                del self._entries[oldest]
            self._seq += 1
            self._entries[key] = (now + float(ttl), self._seq,
                                  copy.deepcopy(value))

    # Mapping-style aliases.
    set = put

    def __contains__(self, key) -> bool:
        sentinel = object()
        return self.get(key, sentinel) is not sentinel

    def invalidate(self, key) -> bool:
        """Remove one entry; True if it was present."""
        key = self._key(key)
        with self._lock:
            return self._entries.pop(key, None) is not None

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def purge(self) -> int:
        """Drop all expired entries; returns how many were removed."""
        with self._lock:
            return self._purge_locked(self._clock())

    def _purge_locked(self, now) -> int:
        expired = [k for k, (exp, _s, _v) in self._entries.items()
                   if now >= exp]
        for k in expired:
            del self._entries[k]
        return len(expired)

    def __len__(self) -> int:
        with self._lock:
            self._purge_locked(self._clock())
            return len(self._entries)

    def stats(self) -> dict:
        with self._lock:
            self._purge_locked(self._clock())
            return {"entries": len(self._entries), "hits": self._hits,
                    "misses": self._misses, "ttl_seconds": self.ttl_seconds,
                    "max_entries": self.max_entries}
