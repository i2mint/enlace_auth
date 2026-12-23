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

[`FailureLimit`](#enlace_auth.ratelimit.FailureLimit) counts only what failed, for passwords. [`RateLimits`](#enlace_auth.ratelimit.RateLimits) is
what a platform uses: every limit it has, in one store, under names that hashing
addresses does not find.

```pycon
>>> now = [0.0]
>>> allow = SlidingWindowLimiter({}, clock=lambda: now[0])
>>> [allow("ip:1", limit=2, window=60) for _ in range(3)]
[True, True, False]
>>> now[0] = 120.0
>>> allow("ip:1", limit=2, window=60)
True
```

### Module Attributes

| [`SWEEP_AT_MOST`](#enlace_auth.ratelimit.SWEEP_AT_MOST)   | Entries that one start reads, and that it removes by their name alone, so that a large store does not hold it up.   |
|------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|

### Classes

| [`AccountKey`](#enlace_auth.ratelimit.AccountKey)(key, \*, account)                      | A key that is of one *account*, so that [`RateLimits.forget()`](#enlace_auth.ratelimit.RateLimits.forget) finds it.   |
|----------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| [`FailureLimit`](#enlace_auth.ratelimit.FailureLimit)([store, limit, window, clock, ...])  | At most *limit* failures per *window* seconds for each key, over *store*.                                                |
| [`RateLimiter`](#enlace_auth.ratelimit.RateLimiter)(\*args, \*\*kwargs)                   | Records one hit on *key*; True while it is within the limit.                                                             |
| [`RateLimits`](#enlace_auth.ratelimit.RateLimits)(store, \*, secret[, clock, list_keys]) | Every limit of a platform, over one *store* that does not say whom it counts.                                            |
| [`SlidingWindowLimiter`](#enlace_auth.ratelimit.SlidingWindowLimiter)([store, clock, ...])         | Allow at most *limit* hits per *window* seconds for each key, over *store*.                                              |

### *class* enlace_auth.ratelimit.AccountKey(key, `*`, account)

Bases: [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

A key that is of one *account*, so that [`RateLimits.forget()`](#enlace_auth.ratelimit.RateLimits.forget) finds it.

```pycon
>>> key = AccountKey("sign-in:ann@x.io:192.0.2.1", account="ann@x.io")
>>> key == "sign-in:ann@x.io:192.0.2.1", key.account
(True, 'ann@x.io')
```

### *class* enlace_auth.ratelimit.FailureLimit(store=None, \*, limit=10, window=300, clock=<built-in function time>, secret=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

At most *limit* failures per *window* seconds for each key, over *store*.

Unlike [`SlidingWindowLimiter`](#enlace_auth.ratelimit.SlidingWindowLimiter) it counts only what is reported as failed, so
that people who get it right are not slowed, however many of them share an address.
Ask [`wait()`](#enlace_auth.ratelimit.FailureLimit.wait) before trying; call [`failed()`](#enlace_auth.ratelimit.FailureLimit.failed) after a failure. A key that is
over gets free again as its failures age, whatever is asked in between. What this
process counted holds also while *store* cannot be read or written. With a *secret*
the entries are named by it.

```pycon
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
```

#### failed(key)

Count a failure of *key*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### wait(key)

Seconds until *key* may try again; `0.0` when it may now.

* **Return type:**
  [`float`](https://docs.python.org/3/builtins/functions.html#float)

### *class* enlace_auth.ratelimit.RateLimiter(\*args, \*\*kwargs)

Bases: [`Protocol`](https://docs.python.org/3/library/typing.html#typing.Protocol)

Records one hit on *key*; True while it is within the limit.

### *class* enlace_auth.ratelimit.RateLimits(store, \*, secret, clock=<built-in function time>, list_keys=<class 'list'>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Every limit of a platform, over one *store* that does not say whom it counts.

Calling it records a hit, as [`SlidingWindowLimiter`](#enlace_auth.ratelimit.SlidingWindowLimiter) does (it is a
[`RateLimiter`](#enlace_auth.ratelimit.RateLimiter)); [`failures()`](#enlace_auth.ratelimit.RateLimits.failures) makes a [`FailureLimit`](#enlace_auth.ratelimit.FailureLimit). Its entries
are named by *secret*, and those of an [`AccountKey`](#enlace_auth.ratelimit.AccountKey) go with
[`forget()`](#enlace_auth.ratelimit.RateLimits.forget). *list_keys* lists the store, and raises when it cannot.

```pycon
>>> store = {}
>>> allow = RateLimits(store, secret="s3cret", clock=lambda: 0.0)
>>> mail = AccountKey("mail:ann@x.io", account="ann@x.io")
>>> allow(mail, limit=1, window=60), allow(mail, limit=1, window=60)
(True, False)
>>> allow("mail:everybody", limit=9, window=60), len(store)
(True, 2)
>>> allow.forget("ann@x.io"), len(store), allow(mail, limit=1, window=60)
(1, 1, True)
```

#### failures(`*`, limit, window)

A limit on what failed, in the same store.

* **Return type:**
  [`FailureLimit`](#enlace_auth.ratelimit.FailureLimit)

#### forget(\*accounts)

Remove the entries of *accounts*, spelled as in their [`AccountKey`](#enlace_auth.ratelimit.AccountKey);
return how many. Raises when the store cannot be listed, or, once the others are
gone, when one cannot be removed.

What each process counted in memory stays there until it is too old to count.
Entries made with another secret are not found: they go when they are too old.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### sweep(`*`, at_most=10000)

Remove what counts no more; return how many. For the start of a platform.

The limiters clear up after themselves, but only what is of a rate still in use,
and only once they are used enough. This goes by the names, so it also
removes what a rate since changed left, and what was named without a secret.
It looks at *at_most* of each of these two, and of those that must be read to
tell: any of them, so that the next start gets to the others. Never raises: a
store that cannot be swept is no reason not to start.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

### enlace_auth.ratelimit.SWEEP_AT_MOST *= 10000*

Entries that one start reads, and that it removes by their name alone, so that a
large store does not hold it up.

### *class* enlace_auth.ratelimit.SlidingWindowLimiter(store=None, \*, clock=<built-in function time>, sweep_every=200, sweep_limit=500, make_limiter=None, drop_legacy=False, secret=None)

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

With a *secret* the default limiter names the entries by it, so that *store* does
not say whom they count. A *make_limiter* names its own.

#### limiter(limit, window)

The limiter counting *limit* hits per *window* (made once, then reused).
