"""Password hashing via argon2id.

argon2-cffi ships `PasswordHasher` which handles salting, tuning, and
constant-time verification. We surface only two helpers to keep callers away
from parameter tuning.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

_logger = logging.getLogger("enlace_auth")

#: Minimum password length, for every way a password is set: self-service
#: sign-up, the admin API, reset, change, and the ``add-user`` /
#: ``set-password`` CLI. NIST SP 800-63B-4: a password that is the only factor
#: needs at least 15 characters. Existing, shorter passwords keep working; the
#: floor applies when a password is *set*.
MIN_PASSWORD_LEN = 15

#: The have-i-been-pwned range endpoint (k-anonymity: only the first five hex
#: characters of the SHA-1 leave the server).
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"

#: ``breached(password) -> True`` when the password is known to be breached.
BreachCheck = Callable[[str], bool]

_breach_check: Optional[BreachCheck] = None


def hibp_breach_check(
    *, fetch: Optional[Callable[[str], str]] = None, timeout: float = 3.0
) -> BreachCheck:
    """A :data:`BreachCheck` over the HIBP k-anonymity range API.

    Fails open: a network error means "not known breached", so an outage of the
    service never stops anyone from setting a password. *fetch* (prefix ->
    response text) is the seam for tests and for a mirror.

    >>> import hashlib
    >>> suffix = hashlib.sha1(b"hunter2").hexdigest().upper()[5:]
    >>> check = hibp_breach_check(fetch=lambda prefix: f"ABC:1\\r\\n{suffix}:99")
    >>> check("hunter2")
    True
    >>> hibp_breach_check(fetch=lambda prefix: "ABC:1")("hunter2")
    False
    """

    def _fetch(prefix: str) -> str:
        from urllib.request import Request, urlopen

        req = Request(
            HIBP_RANGE_URL + prefix,
            headers={"Add-Padding": "true", "User-Agent": "enlace-auth"},
        )
        with urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URL
            return resp.read().decode("utf-8", "replace")

    get = fetch or _fetch

    def breached(password: str) -> bool:
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324
        prefix, suffix = digest[:5], digest[5:]
        try:
            body = get(prefix)
        except Exception as e:  # fail open: never block on the service
            _logger.warning("breached-password check unavailable: %s", e)
            return False
        for line in body.splitlines():
            tail, _, count = line.strip().partition(":")
            if tail.upper() == suffix and count.strip() not in ("", "0"):
                return True
        return False

    return breached


def configure_breach_check(check: Optional[BreachCheck]) -> None:
    """Install (or, with ``None``, remove) the process-wide breach check.

    Called by the plugin at compose time from ``[auth] password_breach_check``.
    """
    global _breach_check
    _breach_check = check


def password_problem(
    password: str,
    *,
    min_length: int = MIN_PASSWORD_LEN,
    breached: Optional[BreachCheck] = None,
) -> str | None:
    """Why *password* may not be set, or ``None`` if it may.

    The one rule every way of setting a password applies (see
    :data:`MIN_PASSWORD_LEN`), so they cannot drift apart. *breached* defaults
    to the check installed by :func:`configure_breach_check` (none unless
    ``[auth] password_breach_check`` is on).

    >>> password_problem("long-enough-password")
    >>> password_problem("short")
    'Password must be at least 15 characters.'
    >>> password_problem("long-enough", min_length=8)
    >>> password_problem("long-enough-password", breached=lambda pw: True)
    'This password appears in a known data breach. Choose another.'
    """
    if len(password) < min_length:
        return f"Password must be at least {min_length} characters."
    check = breached if breached is not None else _breach_check
    if check is not None and check(password):
        return "This password appears in a known data breach. Choose another."
    return None


def password_length_problem(
    password: str, *, min_length: int = MIN_PASSWORD_LEN
) -> str | None:
    """Only the length rule: cheap, no network. Run it before anything costly."""
    return password_problem(password, min_length=min_length, breached=_never)


def _never(password: str) -> bool:
    return False


async def password_problem_async(
    password: str, *, min_length: int = MIN_PASSWORD_LEN
) -> str | None:
    """:func:`password_problem` for async routes: the breach query (a blocking
    network call) runs in a worker thread, never on the event loop."""
    if problem := password_length_problem(password, min_length=min_length):
        return problem
    if _breach_check is None:
        return None
    from starlette.concurrency import run_in_threadpool

    return await run_in_threadpool(password_problem, password, min_length=min_length)


def _hasher():
    try:
        from argon2 import PasswordHasher  # type: ignore
    except ImportError as e:
        raise ImportError(
            "argon2-cffi is required for password hashing. "
            "Install it via `pip install enlace[auth]`."
        ) from e
    return PasswordHasher()


#: Where passwords are checked: a check is slow and takes 64 MB on purpose, so a few at
#: a time, and in threads of their own that no other request waits for. (Threads do not
#: outlive a fork: a server forks its workers before the first check, as gunicorn does.)
_checkers = ThreadPoolExecutor(max_workers=4, thread_name_prefix="password-check")


async def in_password_thread(check: Callable[..., Any], *args: Any) -> Any:
    """Run a slow password *check* off the event loop, which every app answers from."""
    return await asyncio.get_running_loop().run_in_executor(_checkers, check, *args)


def hash_password(password: str) -> str:
    """Return an argon2id hash string for ``password``."""
    return _hasher().hash(password)


def verify_password(hashed: str, password: str) -> bool:
    """Return True iff ``password`` matches the stored ``hashed`` value."""
    try:
        from argon2.exceptions import VerifyMismatchError  # type: ignore
    except ImportError:
        VerifyMismatchError = Exception  # type: ignore[assignment,misc]
    ph = _hasher()
    try:
        ph.verify(hashed, password)
        return True
    except VerifyMismatchError:
        return False
    except Exception:
        return False
