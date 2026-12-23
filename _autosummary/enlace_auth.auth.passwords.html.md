# enlace_auth.auth.passwords

Password hashing via argon2id.

argon2-cffi ships `PasswordHasher` which handles salting, tuning, and
constant-time verification. We surface only two helpers to keep callers away
from parameter tuning.

### Module Attributes

| [`MIN_PASSWORD_LEN`](#enlace_auth.auth.passwords.MIN_PASSWORD_LEN)   | self-service sign-up, the admin API, reset, change, and the `add-user` / `set-password` CLI.   |
|---------------------------------------------------------------------|------------------------------------------------------------------------------------------------|
| [`HIBP_RANGE_URL`](#enlace_auth.auth.passwords.HIBP_RANGE_URL)     | only the first five hex characters of the SHA-1 leave the server).                             |
| [`BreachCheck`](#enlace_auth.auth.passwords.BreachCheck)        | `breached(password) -> True` when the password is known to be breached.                        |

### Functions

| [`configure_breach_check`](#enlace_auth.auth.passwords.configure_breach_check)(check)                      | Install (or, with `None`, remove) the process-wide breach check.                                                                                                                   |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`hash_password`](#enlace_auth.auth.passwords.hash_password)(password)                            | Return an argon2id hash string for `password`.                                                                                                                                     |
| [`hibp_breach_check`](#enlace_auth.auth.passwords.hibp_breach_check)(\*[, fetch, timeout])            | A [`BreachCheck`](#enlace_auth.auth.passwords.BreachCheck) over the HIBP k-anonymity range API.                                                                                |
| [`in_password_thread`](#enlace_auth.auth.passwords.in_password_thread)(check, \*args)                  | Run a slow password *check* off the event loop, which every app answers from.                                                                                                      |
| [`password_length_problem`](#enlace_auth.auth.passwords.password_length_problem)(password, \*[, ...])       | Only the length rule: cheap, no network.                                                                                                                                           |
| [`password_problem`](#enlace_auth.auth.passwords.password_problem)(password, \*[, min_length, ...])  | Why *password* may not be set, or `None` if it may.                                                                                                                                |
| [`password_problem_async`](#enlace_auth.auth.passwords.password_problem_async)(password, \*[, min_length]) | [`password_problem()`](#enlace_auth.auth.passwords.password_problem) for async routes: the breach query (a blocking network call) runs in a worker thread, never on the event loop. |
| [`verify_password`](#enlace_auth.auth.passwords.verify_password)(hashed, password)                  | Return True iff `password` matches the stored `hashed` value.                                                                                                                      |

### enlace_auth.auth.passwords.BreachCheck

`breached(password) -> True` when the password is known to be breached.

alias of `Callable`[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### enlace_auth.auth.passwords.HIBP_RANGE_URL *= 'https://api.pwnedpasswords.com/range/'*

only the first five hex
characters of the SHA-1 leave the server).

* **Type:**
  The have-i-been-pwned range endpoint (k-anonymity

### enlace_auth.auth.passwords.MIN_PASSWORD_LEN *= 15*

self-service
sign-up, the admin API, reset, change, and the `add-user` /
`set-password` CLI. NIST SP 800-63B-4: a password that is the only factor
needs at least 15 characters. Existing, shorter passwords keep working; the
floor applies when a password is *set*.

* **Type:**
  Minimum password length, for every way a password is set

### enlace_auth.auth.passwords.configure_breach_check(check)

Install (or, with `None`, remove) the process-wide breach check.

Called by the plugin at compose time from `[auth] password_breach_check`.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.passwords.hash_password(password)

Return an argon2id hash string for `password`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.passwords.hibp_breach_check(`*`, fetch=None, timeout=3.0)

A [`BreachCheck`](#enlace_auth.auth.passwords.BreachCheck) over the HIBP k-anonymity range API.

Fails open: a network error means “not known breached”, so an outage of the
service never stops anyone from setting a password. *fetch* (prefix ->
response text) is the seam for tests and for a mirror.

```pycon
>>> import hashlib
>>> suffix = hashlib.sha1(b"hunter2").hexdigest().upper()[5:]
>>> check = hibp_breach_check(fetch=lambda prefix: f"ABC:1\r\n{suffix}:99")
>>> check("hunter2")
True
>>> hibp_breach_check(fetch=lambda prefix: "ABC:1")("hunter2")
False
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### *async* enlace_auth.auth.passwords.in_password_thread(check, \*args)

Run a slow password *check* off the event loop, which every app answers from.

* **Return type:**
  [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)

### enlace_auth.auth.passwords.password_length_problem(password, `*`, min_length=15)

Only the length rule: cheap, no network. Run it before anything costly.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.passwords.password_problem(password, `*`, min_length=15, breached=None)

Why *password* may not be set, or `None` if it may.

The one rule every way of setting a password applies (see
[`MIN_PASSWORD_LEN`](#enlace_auth.auth.passwords.MIN_PASSWORD_LEN)), so they cannot drift apart. *breached* defaults
to the check installed by [`configure_breach_check()`](#enlace_auth.auth.passwords.configure_breach_check) (none unless
`[auth] password_breach_check` is on).

```pycon
>>> password_problem("long-enough-password")
>>> password_problem("short")
'Password must be at least 15 characters.'
>>> password_problem("long-enough", min_length=8)
>>> password_problem("long-enough-password", breached=lambda pw: True)
'This password appears in a known data breach. Choose another.'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### *async* enlace_auth.auth.passwords.password_problem_async(password, `*`, min_length=15)

[`password_problem()`](#enlace_auth.auth.passwords.password_problem) for async routes: the breach query (a blocking
network call) runs in a worker thread, never on the event loop.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.passwords.verify_password(hashed, password)

Return True iff `password` matches the stored `hashed` value.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)
