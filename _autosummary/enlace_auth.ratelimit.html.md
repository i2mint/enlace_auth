# enlace_auth.ratelimit

Rate limits over any `MutableMapping`, in enlace_auth’s per-call shape.

The counting lives in enlace: `enlace.ratelimit.MappingSlidingWindowLimiter`
(moved there from this module, i2mint/enlace#111), a sliding window kept in a
store so worker processes sharing a file store share one count. What stays here
is the call shape enlace_auth’s routes use, `allow(key, *, limit, window) ->
bool`: [`SlidingWindowLimiter`](#enlace_auth.ratelimit.SlidingWindowLimiter) keeps one enlace limiter per rate over one
store. Each rate’s keys carry their own prefix, so one rate’s sweep never deletes
another’s live entries (a short handle-check window used to sweep the hour-long
sign-up budgets away).

A refused hit is still recorded, so a client that keeps hammering stays refused.
With a file store the read-modify-write is not atomic, so concurrent hits can each
see the same count: the limit is approximate by a few hits, which is what a rate
limit needs, and why a hard cap (an attempt counter) must not be built from this.

```pycon
>>> now = [0.0]
>>> allow = SlidingWindowLimiter({}, clock=lambda: now[0])
>>> [allow("ip:1", limit=2, window=60) for _ in range(3)]
[True, True, False]
>>> now[0] = 120.0
>>> allow("ip:1", limit=2, window=60)
True
```

### Classes

| [`RateLimiter`](#enlace_auth.ratelimit.RateLimiter)(\*args, \*\*kwargs)           | Records one hit on *key*; True while it is within the limit.                |
|--------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`SlidingWindowLimiter`](#enlace_auth.ratelimit.SlidingWindowLimiter)([store, clock, ...]) | Allow at most *limit* hits per *window* seconds for each key, over *store*. |

### *class* enlace_auth.ratelimit.RateLimiter(\*args, \*\*kwargs)

Bases: [`Protocol`](https://docs.python.org/3/library/typing.html#typing.Protocol)

Records one hit on *key*; True while it is within the limit.

### *class* enlace_auth.ratelimit.SlidingWindowLimiter(store=None, \*, clock=<built-in function time>, sweep_every=200, sweep_limit=500, make_limiter=None, drop_legacy=False)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Allow at most *limit* hits per *window* seconds for each key, over *store*.

One limiter per `(limit, window)`, all over the same store, made by
*make_limiter* (`Rate -> limiter` with an `allow(key)` method). The
default makes a `MappingSlidingWindowLimiter` over
*store*, passing it *clock*, *sweep_every* and *sweep_limit*; pass a factory
of `enlace.ratelimit.RedisLimiter` to count across hosts.

With `drop_legacy=True`, the first call deletes the entries the pre-enlace
version of this class left in *store* (64-hex keys holding a list of hit
times), which nothing reads any more. Only for a store that held nothing but
that limiter’s entries.

#### limiter(limit, window)

The limiter counting *limit* hits per *window* (made once, then reused).
