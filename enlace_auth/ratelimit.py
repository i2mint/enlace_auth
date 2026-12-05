"""Rate limits over any ``MutableMapping``, in enlace_auth's per-call shape.

The counting lives in enlace: :class:`enlace.ratelimit.MappingSlidingWindowLimiter`
(moved there from this module, i2mint/enlace#111), a sliding window kept in a
store so worker processes sharing a file store share one count. What stays here
is the call shape enlace_auth's routes use, ``allow(key, *, limit, window) ->
bool``: :class:`SlidingWindowLimiter` keeps one enlace limiter per rate over one
store. Each rate's keys carry their own prefix, so one rate's sweep never deletes
another's live entries (a short handle-check window used to sweep the hour-long
sign-up budgets away).

A refused hit is still recorded, so a client that keeps hammering stays refused.
With a file store the read-modify-write is not atomic, so concurrent hits can each
see the same count: the limit is approximate by a few hits, which is what a rate
limit needs, and why a hard cap (an attempt counter) must not be built from this.

>>> now = [0.0]
>>> allow = SlidingWindowLimiter({}, clock=lambda: now[0])
>>> [allow("ip:1", limit=2, window=60) for _ in range(3)]
[True, True, False]
>>> now[0] = 120.0
>>> allow("ip:1", limit=2, window=60)
True
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable, MutableMapping
from typing import Optional, Protocol

from enlace.ratelimit import MappingSlidingWindowLimiter, Rate

#: Keys written by this module before the move: a bare sha256 hexdigest. The
#: enlace limiter's keys carry a rate prefix, so these can never be read again.
_LEGACY_KEY = re.compile(r"[0-9a-f]{64}")


class RateLimiter(Protocol):
    """Records one hit on *key*; True while it is within the limit."""

    def __call__(self, key: str, *, limit: int, window: float) -> bool:
        """Record a hit and say whether it is allowed."""
        ...


class SlidingWindowLimiter:
    """Allow at most *limit* hits per *window* seconds for each key, over *store*.

    One :class:`~enlace.ratelimit.MappingSlidingWindowLimiter` per
    ``(limit, window)``, all over the same store; *clock*, *sweep_every* and
    *sweep_limit* are passed to each. On its first call it deletes the entries
    left by the pre-enlace version of this class, which nothing reads any more.
    """

    def __init__(
        self,
        store: Optional[MutableMapping] = None,
        *,
        clock: Callable[[], float] = time.time,
        sweep_every: int = 200,
        sweep_limit: int = 500,
    ):
        self.store = {} if store is None else store
        self._options = dict(
            clock=clock, sweep_every=sweep_every, sweep_limit=sweep_limit
        )
        self._limiters: dict[Rate, MappingSlidingWindowLimiter] = {}
        self._lock = threading.Lock()
        self._legacy_dropped = False

    def limiter(self, limit: int, window: float) -> MappingSlidingWindowLimiter:
        """The enlace limiter counting *limit* hits per *window* over the store."""
        rate = Rate(limit, window)
        with self._lock:
            if not self._legacy_dropped:
                self._legacy_dropped = True
                self._drop_legacy_entries()
            found = self._limiters.get(rate)
            if found is None:
                found = self._limiters[rate] = MappingSlidingWindowLimiter(
                    rate, self.store, **self._options
                )
            return found

    def __call__(self, key: str, *, limit: int, window: float) -> bool:
        """Record a hit on *key*; True while it is within *limit* per *window*."""
        return self.limiter(limit, window).allow(key)

    def _drop_legacy_entries(self) -> None:
        try:
            legacy = [k for k in list(self.store) if _LEGACY_KEY.fullmatch(str(k))]
        except Exception:  # noqa: BLE001 - an unlistable store: nothing to drop
            return
        for key in legacy:
            try:
                del self.store[key]
            except Exception:  # noqa: BLE001 - raced or damaged: skip it
                pass
