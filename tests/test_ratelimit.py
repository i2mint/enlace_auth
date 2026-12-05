"""enlace_auth's per-call limiter over enlace's MappingSlidingWindowLimiter."""

from enlace.ratelimit import MappingSlidingWindowLimiter

from enlace_auth.ratelimit import SlidingWindowLimiter


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_one_enlace_limiter_per_rate_over_one_store():
    store: dict = {}
    allow = SlidingWindowLimiter(store, clock=_Clock())
    assert allow("k", limit=1, window=60) and not allow("k", limit=1, window=60)
    assert allow("k", limit=1, window=3600)  # another rate: its own count
    assert isinstance(allow.limiter(1, 60), MappingSlidingWindowLimiter)
    assert allow.limiter(1, 60) is allow.limiter(1, 60.0)
    assert len(store) == 2


def test_a_short_window_never_sweeps_a_long_one_away():
    """The handle check (60 s) and the sign-up budget (1 h) share one store."""
    store: dict = {}
    clock = _Clock()
    allow = SlidingWindowLimiter(store, clock=clock, sweep_every=1)
    assert allow("mail:a@x", limit=1, window=3600)
    clock.now = 120.0
    allow("ip:1", limit=10, window=60)  # sweeps the 60 s limiter's keys
    assert not allow("mail:a@x", limit=1, window=3600)  # the budget held


def test_entries_of_the_old_format_are_dropped_when_asked():
    legacy, digest_named = "ab" * 32, "cd" * 32
    store = {legacy: [0.0, 1.5], digest_named: {"not": "hits"}, "other": [1.0]}
    allow = SlidingWindowLimiter(store, clock=_Clock(), drop_legacy=True)
    allow("k", limit=1, window=60)
    assert legacy not in store
    assert digest_named in store and "other" in store  # not hit lists: kept


def test_nothing_is_dropped_by_default():
    legacy = "ab" * 32
    store = {legacy: [0.0]}
    SlidingWindowLimiter(store, clock=_Clock())("k", limit=1, window=60)
    assert legacy in store


def test_make_limiter_is_the_seam_for_another_backend():
    made = []

    class _Always:
        def __init__(self, rate):
            made.append(rate)

        def allow(self, key):
            return True

    allow = SlidingWindowLimiter(make_limiter=_Always)
    assert all(allow("k", limit=1, window=60) for _ in range(3))
    assert len(made) == 1 and made[0].limit == 1
