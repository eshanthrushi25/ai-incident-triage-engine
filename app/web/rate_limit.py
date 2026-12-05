"""In-memory rate limiter: each client may make N requests in any 60-second window.

How it works, in plain words: for every client IP we remember the times of its
last N requests. A new request is allowed if fewer than N of them happened in
the last 60 seconds. If not, the client is told how many seconds to wait
(`Retry-After`) until the oldest one drops out of the window.

Memory stays bounded: at most N timestamps per client, and at most
`max_clients` clients (the least recently seen one is forgotten first).
A lock makes it safe to call from FastAPI's thread pool. The clock can be
swapped in tests, so no test has to sleep.
"""

import math
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Callable, Deque

WINDOW_SECONDS = 60.0
DEFAULT_MAX_CLIENTS = 10_000

Clock = Callable[[], float]


@dataclass(frozen=True)
class RateDecision:
    """The answer for one request: allowed, or how many whole seconds to wait."""

    allowed: bool
    retry_after: int = 0


class RateLimiter:
    """Sliding-window limiter keyed by client (normally the client IP)."""

    def __init__(
        self,
        limit: int,
        window_seconds: float = WINDOW_SECONDS,
        max_clients: int = DEFAULT_MAX_CLIENTS,
        clock: Clock = time.monotonic,
    ) -> None:
        """Allow `limit` requests per client per window, tracking at most `max_clients` clients."""
        if limit < 1 or window_seconds <= 0 or max_clients < 1:
            raise ValueError("limit, window_seconds and max_clients must be positive.")
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._clock = clock
        self._hits: "OrderedDict[str, Deque[float]]" = OrderedDict()
        self._lock = threading.Lock()

    def check(self, client: str) -> RateDecision:
        """Record one request from `client` if it is allowed, and say whether it is."""
        now = self._clock()
        with self._lock:
            hits = self._hits.get(client)
            if hits is None:
                hits = deque(maxlen=self.limit)
                self._hits[client] = hits
                self._forget_oldest_clients()
            else:
                self._hits.move_to_end(client)
            while hits and hits[0] <= now - self.window_seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                wait = hits[0] + self.window_seconds - now
                return RateDecision(False, max(1, math.ceil(wait)))
            hits.append(now)
            return RateDecision(True)

    def _forget_oldest_clients(self) -> None:
        """Drop the least recently seen clients once there are too many. Lock must be held."""
        while len(self._hits) > self.max_clients:
            self._hits.popitem(last=False)

    def reset(self) -> None:
        """Forget every client (used by tests)."""
        with self._lock:
            self._hits.clear()

    def __len__(self) -> int:
        """How many clients are being tracked."""
        with self._lock:
            return len(self._hits)
