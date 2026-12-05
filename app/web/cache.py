"""A small result cache, so the same report twice does not pay for a second AI call.

* Bounded: at most `max_entries` results; the least recently used one goes first.
* Expiring: a result is forgotten `ttl_seconds` after it was stored.
* Private: the key is a SHA-256 hash of the full report, so the cache never
  holds report text as a key. Nothing here logs anything.
* Thread-safe: a lock guards every read and write.

Only results that actually used the AI are cached (see `cached_triage`). A
rules-only fallback after an AI failure is not, so the next try can use the
AI again once it recovers.
"""

import hashlib
import json
import threading
import time
from collections import OrderedDict
from typing import Callable, Optional, Tuple

from app.models import IncidentReport, TriageResult, TriageSource
from app.triage import triage_incident
from app.triage.engine import SuggestionClient

DEFAULT_MAX_ENTRIES = 256
DEFAULT_TTL_SECONDS = 600.0

Clock = Callable[[], float]


def cache_key(report: IncidentReport) -> str:
    """A stable hash of every report field. Same report, same key; any change, new key."""
    canonical = json.dumps(report.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ResultCache:
    """Bounded LRU cache of triage results with a time-to-live."""

    def __init__(
        self,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Clock = time.monotonic,
    ) -> None:
        if max_entries < 1 or ttl_seconds <= 0:
            raise ValueError("max_entries and ttl_seconds must be positive.")
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._entries: "OrderedDict[str, Tuple[float, TriageResult]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[TriageResult]:
        """The cached result for `key`, or None if it is missing or expired."""
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            expires_at, result = entry
            if now >= expires_at:
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return result.model_copy(deep=True)

    def put(self, key: str, result: TriageResult) -> None:
        """Store a copy of `result`, evicting the least recently used entry if full."""
        expires_at = self._clock() + self.ttl_seconds
        with self._lock:
            self._entries[key] = (expires_at, result.model_copy(deep=True))
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        """Forget every result."""
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        """How many results are stored (expired ones may still count until read)."""
        with self._lock:
            return len(self._entries)


def cached_triage(
    report: IncidentReport,
    cache: ResultCache,
    ai_client: Optional[SuggestionClient] = None,
) -> TriageResult:
    """Triage a report, reusing a recent AI-backed result for the exact same report."""
    key = cache_key(report)
    hit = cache.get(key)
    if hit is not None:
        return hit
    result = triage_incident(report, ai_client)
    if result.source is TriageSource.AI_RULES:
        cache.put(key, result)
    return result
