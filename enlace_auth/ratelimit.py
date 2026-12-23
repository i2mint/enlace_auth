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

:class:`FailureLimit` counts only what failed, for passwords.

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
from numbers import Real
from typing import Any, Optional, Protocol

from enlace.ratelimit import MappingSlidingWindowLimiter, Rate

#: Keys written by this module before the move: a bare sha256 hexdigest. The
#: enlace limiter's keys carry a rate prefix, so these can never be read again.
_LEGACY_KEY = re.compile(r"[0-9a-f]{64}")


class RateLimiter(Protocol):
    """Records one hit on *key*; True while it is within the limit."""

    def __call__(self, key: str, *, limit: int, window: float) -> bool:
        """Record a hit and say whether it is allowed."""
        ...


def _is_legacy_entry(key: Any, value: Any) -> bool:
    """An entry the pre-enlace limiter wrote: a 64-hex key holding hit times."""
    return (
        isinstance(key, str)
        and bool(_LEGACY_KEY.fullmatch(key))
        and isinstance(value, list)
        and all(isinstance(t, Real) and not isinstance(t, bool) for t in value)
    )


class SlidingWindowLimiter:
    """Allow at most *limit* hits per *window* seconds for each key, over *store*.

    One limiter per ``(limit, window)``, all over the same store, made by
    *make_limiter* (``Rate -> limiter`` with an ``allow(key)`` method). The
    default makes a :class:`~enlace.ratelimit.MappingSlidingWindowLimiter` over
    *store*, passing it *clock*, *sweep_every* and *sweep_limit*; pass a factory
    of ``enlace.ratelimit.RedisLimiter`` to count across hosts.

    With ``drop_legacy=True``, the first call deletes the entries the pre-enlace
    version of this class left in *store* (64-hex keys holding a list of hit
    times), which nothing reads any more. Only for a store that held nothing but
    that limiter's entries.
    """

    def __init__(
        self,
        store: Optional[MutableMapping] = None,
        *,
        clock: Callable[[], float] = time.time,
        sweep_every: int = 200,
        sweep_limit: int = 500,
        make_limiter: Optional[Callable[[Rate], Any]] = None,
        drop_legacy: bool = False,
    ):
        self.store = {} if store is None else store
        if make_limiter is None:

            def make_limiter(rate: Rate) -> MappingSlidingWindowLimiter:
                return MappingSlidingWindowLimiter(
                    rate,
                    self.store,
                    clock=clock,
                    sweep_every=sweep_every,
                    sweep_limit=sweep_limit,
                )

        self._make_limiter = make_limiter
        self._limiters: dict[Rate, Any] = {}
        self._lock = threading.Lock()
        self._legacy_pending = drop_legacy

    def limiter(self, limit: int, window: float):
        """The limiter counting *limit* hits per *window* (made once, then reused)."""
        rate = Rate(limit, window)
        with self._lock:
            if self._legacy_pending:
                self._legacy_pending = not self._drop_legacy_entries()
            found = self._limiters.get(rate)
            if found is None:
                found = self._limiters[rate] = self._make_limiter(rate)
            return found

    def __call__(self, key: str, *, limit: int, window: float) -> bool:
        """Record a hit on *key*; True while it is within *limit* per *window*."""
        return self.limiter(limit, window).allow(key)

    def _drop_legacy_entries(self) -> bool:
        """Delete old-format entries; False when the store cannot be listed."""
        try:
            keys = [k for k in list(self.store) if _LEGACY_KEY.fullmatch(str(k))]
        except Exception:  # noqa: BLE001 - try again on the next call
            return False
        for key in keys:
            try:
                if _is_legacy_entry(key, self.store[key]):
                    del self.store[key]
            except Exception:  # noqa: BLE001 - raced or damaged: skip it
                pass
        return True


class FailureLimit:
    """At most *limit* failures per *window* seconds for each key, over *store*.

    Unlike :class:`SlidingWindowLimiter` it counts only what is reported as failed, so
    that people who get it right are not slowed, however many of them share an address.
    Ask :meth:`wait` before trying; call :meth:`failed` after a failure. A key that is
    over gets free again as its failures age, whatever is asked in between. What this
    process counted holds also while *store* cannot be read or written.

    >>> now = [0.0]
    >>> tries = FailureLimit(limit=2, window=60, clock=lambda: now[0])
    >>> tries.failed("ann"); tries.wait("ann")
    0.0
    >>> now[0] = 10.0
    >>> tries.failed("ann"); tries.wait("ann"), tries.wait("bea")
    (50.0, 0.0)
    >>> now[0] = 60.0
    >>> tries.wait("ann")
    0.0
    """

    def __init__(
        self,
        store: Optional[MutableMapping] = None,
        *,
        limit: int = 10,
        window: float = 300,
        clock: Callable[[], float] = time.time,
    ):
        self._clock = clock
        # Its namespace keeps the entries apart from the other limits in one store.
        self._counts = [
            MappingSlidingWindowLimiter(
                Rate(limit, window), each, namespace="failures", clock=clock
            )
            for each in ([None] if store is None else [None, store])
        ]

    def wait(self, key: str) -> float:
        """Seconds until *key* may try again; ``0.0`` when it may now."""
        return max(self._wait(count, key) for count in self._counts)

    def _wait(self, count: MappingSlidingWindowLimiter, key: str) -> float:
        rate, now = count.rate, self._clock()
        try:
            times = count.store[count.store_key(key)]
            recent = sorted(t for t in times if 0 <= now - t < rate.window)
        except Exception:  # noqa: BLE001 - none yet, or damaged: as if there were none
            return 0.0
        return (
            recent[-rate.limit] + rate.window - now
            if len(recent) >= rate.limit
            else 0.0
        )

    def failed(self, key: str) -> None:
        """Count a failure of *key*."""
        for count in self._counts:
            count.acquire(key)
