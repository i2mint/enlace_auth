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

:class:`FailureLimit` counts only what failed, for passwords. :class:`RateLimits` is
what a platform uses: every limit it has, in one store, under names that hashing
addresses does not find.

>>> now = [0.0]
>>> allow = SlidingWindowLimiter({}, clock=lambda: now[0])
>>> [allow("ip:1", limit=2, window=60) for _ in range(3)]
[True, True, False]
>>> now[0] = 120.0
>>> allow("ip:1", limit=2, window=60)
True
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import random
import re
import threading
import time
from collections.abc import Callable, Iterable, MutableMapping
from numbers import Real
from typing import Any, Optional, Protocol

from enlace.ratelimit import MappingSlidingWindowLimiter, Rate

#: Keys written by this module before the move: a bare sha256 hexdigest. The
#: enlace limiter's keys carry a rate prefix, so these can never be read again.
_LEGACY_KEY = re.compile(r"[0-9a-f]{64}")

#: A name in the store: what the enlace limiter puts first (a namespace and the rate),
#: then whose it is and which, as :func:`_secret_name` writes them. Without the "whose"
#: it was written before names were made with a secret, and nothing reads it any more.
_ENTRY = re.compile(
    r"[A-Za-z0-9_-]*_\d+_per_(?P<window>[0-9.e+-]+)s_"
    r"(?:(?P<whose>[0-9a-f]{32})-)?[0-9a-f]{64}"
)
#: Entries that one start reads, and that it removes by their name alone, so that a
#: large store does not hold it up.
SWEEP_AT_MOST = 10_000

_logger = logging.getLogger("enlace_auth")


class AccountKey(str):
    """A key that is of one *account*, so that :meth:`RateLimits.forget` finds it.

    >>> key = AccountKey("sign-in:ann@x.io:192.0.2.1", account="ann@x.io")
    >>> key == "sign-in:ann@x.io:192.0.2.1", key.account
    (True, 'ann@x.io')
    """

    account: str

    def __new__(cls, key: str, *, account: str):
        made = super().__new__(cls, key)
        made.account = account
        return made

    def __getnewargs_ex__(self):
        # Copied and pickled whole, for a limiter that hands it to another process.
        return (str(self),), {"account": self.account}


def _whose(account: str, secret: str) -> str:
    """The part of a name that all the entries of *account* share."""
    said = f"rate-limit account:{account}".encode()
    return hmac.new(secret.encode(), said, hashlib.sha256).hexdigest()[:32]


def _secret_name(key: str, secret: str) -> str:
    """*key* as a name that tells nobody without *secret* what it was.

    A plain hash would: whoever reads the store can hash every address there is.
    """
    said = f"rate-limit key:{key}".encode()
    name = hmac.new(secret.encode(), said, hashlib.sha256).hexdigest()
    return f"{_whose(getattr(key, 'account', ''), secret)}-{name}"


def _named_without_a_secret(name: Any) -> bool:
    """Whether the enlace limiter wrote *name* before names were made with a secret."""
    entry = _ENTRY.fullmatch(str(name))
    return entry is not None and entry["whose"] is None


class _SecretlyNamed(MappingSlidingWindowLimiter):
    """enlace's limiter, its entries named by :func:`_secret_name`."""

    def __init__(self, *args, secret: str, **kwargs):
        super().__init__(*args, **kwargs)
        self._secret = secret

    def store_key(self, key: str) -> str:
        return self.prefix + _secret_name(key, self._secret)


def _counter(rate: Rate, store, *, secret: Optional[str], **kwargs):
    """enlace's limiter over *store*; with a *secret*, one that names entries by it."""
    if secret is None:
        return MappingSlidingWindowLimiter(rate, store, **kwargs)
    return _SecretlyNamed(rate, store, secret=secret, **kwargs)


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

    With a *secret* the default limiter names the entries by it, so that *store* does
    not say whom they count. A *make_limiter* names its own.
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
        secret: Optional[str] = None,
    ):
        self.store = {} if store is None else store
        if make_limiter is None:

            def make_limiter(rate: Rate) -> MappingSlidingWindowLimiter:
                return _counter(
                    rate,
                    self.store,
                    secret=secret,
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
    process counted holds also while *store* cannot be read or written. With a *secret*
    the entries are named by it.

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
        secret: Optional[str] = None,
    ):
        self._clock = clock
        # Its namespace keeps the entries apart from the other limits in one store.
        self._counts = [
            _counter(
                Rate(limit, window),
                each,
                secret=secret,
                namespace="failures",
                clock=clock,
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


class RateLimits:
    """Every limit of a platform, over one *store* that does not say whom it counts.

    Calling it records a hit, as :class:`SlidingWindowLimiter` does (it is a
    :class:`RateLimiter`); :meth:`failures` makes a :class:`FailureLimit`. Its entries
    are named by *secret*, and those of an :class:`AccountKey` go with
    :meth:`forget`. *list_keys* lists the store, and raises when it cannot.

    >>> store = {}
    >>> allow = RateLimits(store, secret="s3cret", clock=lambda: 0.0)
    >>> mail = AccountKey("mail:ann@x.io", account="ann@x.io")
    >>> allow(mail, limit=1, window=60), allow(mail, limit=1, window=60)
    (True, False)
    >>> allow("mail:everybody", limit=9, window=60), len(store)
    (True, 2)
    >>> allow.forget("ann@x.io"), len(store), allow(mail, limit=1, window=60)
    (1, 1, True)
    """

    def __init__(
        self,
        store: MutableMapping,
        *,
        secret: str,
        clock: Callable[[], float] = time.time,
        list_keys: Callable[[MutableMapping], Iterable[str]] = list,
    ):
        self._store, self._secret = store, secret
        self._clock, self._list_keys = clock, list_keys
        self._allow = SlidingWindowLimiter(store, clock=clock, secret=secret)

    def __call__(self, key: str, *, limit: int, window: float) -> bool:
        """Record a hit on *key*; True while it is within *limit* per *window*."""
        return self._allow(key, limit=limit, window=window)

    def failures(self, *, limit: int, window: float) -> FailureLimit:
        """A limit on what failed, in the same store."""
        return FailureLimit(
            self._store,
            limit=limit,
            window=window,
            clock=self._clock,
            secret=self._secret,
        )

    def forget(self, *accounts: str) -> int:
        """Remove the entries of *accounts*, spelled as in their :class:`AccountKey`;
        return how many. Raises when the store cannot be listed, or, once the others are
        gone, when one cannot be removed.

        What each process counted in memory stays there until it is too old to count.
        Entries made with another secret are not found: they go when they are too old.
        """
        theirs = {_whose(account, self._secret) for account in accounts}
        gone, failed = 0, []
        for name in self._list_keys(self._store):
            entry = _ENTRY.fullmatch(str(name))
            if entry and entry["whose"] in theirs:
                try:
                    del self._store[name]
                    gone += 1
                except KeyError:  # another process was first
                    pass
                except Exception as error:  # noqa: BLE001 - do the rest, then say so
                    failed.append(error)
        if failed:
            raise failed[0]
        return gone

    def sweep(self, *, at_most: int = SWEEP_AT_MOST) -> int:
        """Remove what counts no more; return how many. For the start of a platform.

        The limiters clear up after themselves, but only what is of a rate still in use,
        and only once they are used enough. This goes by the names, so it also
        removes what a rate since changed left, and what was named without a secret.
        It looks at *at_most* of each of these two, and of those that must be read to
        tell: any of them, so that the next start gets to the others. Never raises: a
        store that cannot be swept is no reason not to start.
        """
        gone, now = 0, self._clock()
        try:
            names = list(self._list_keys(self._store))
        except Exception:  # noqa: BLE001 - said, and tried again at the next start
            _logger.warning("enlace_auth: the rate limits cannot be listed to sweep")
            return 0
        without_a_secret, to_read = [], []
        for name in names:
            (without_a_secret if _named_without_a_secret(name) else to_read).append(
                name
            )
        chosen = [
            name
            for some in (without_a_secret, to_read)
            for name in random.sample(some, min(at_most, len(some)))
        ]
        for name in chosen:
            try:
                if _named_without_a_secret(name) or self._counts_no_more(name, now):
                    del self._store[name]
                    gone += 1
            except Exception:  # noqa: BLE001 - raced, or not ours to read: skip it
                pass
        return gone

    def _counts_no_more(self, name: str, now: float) -> bool:
        if _LEGACY_KEY.fullmatch(str(name)):
            return _is_legacy_entry(name, self._store[name])
        entry = _ENTRY.fullmatch(str(name))
        if entry is None:
            return False
        try:
            times = self._store[name]
            return now - max(times) >= float(entry["window"])
        except (KeyError, TypeError, ValueError):  # damaged: it counts as no hit
            return True
