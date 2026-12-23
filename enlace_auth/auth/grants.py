"""Runtime per-app access grants, with optional UTC expiry.

A *grant* gives a specific user (by email) access to a specific ``protected:user``
app at runtime, **without a redeploy**. Grants are ADDITIVE on top of the static
``allowed_users`` declared in an app's ``app.toml``: the effective allow-set for
an app is ``config allowed_users ∪ {active grants}``. A grant is *active* when its
``expires_at`` is ``None`` (never expires) or lies in the future (UTC).

Storage mirrors :class:`enlace_auth.auth.sessions.SessionStore`: a thin adapter
over a ``MutableMapping`` whose keys are ``"{app_id}/{email}"`` and whose values
are JSON grant records::

    {
        "app_id": str,
        "email": str,              # normalized to lowercase
        "expires_at": float | None,  # epoch seconds, UTC; None = never
        "granted_at": float,       # epoch seconds, UTC
        "granted_by": str | None,  # admin email who created it
        "note": str | None,
    }

The composite key groups grants per app on disk (``grants/{app_id}/{email}``), so
the hot path — :meth:`GrantStore.active_emails_for_app`, consulted by the auth
middleware on every ``protected:user`` request — lists a single app's
subdirectory rather than scanning every grant for every app.
"""

from __future__ import annotations

import math
import re
import time
from collections.abc import Iterator, MutableMapping
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Optional

from enlace_auth.emails import account_spellings
from enlace_auth.stores.backends import every_key, maybe_temp_name

# Conservative email shape check. We only need to reject path-hostile input
# (slashes, traversal, whitespace, control chars) before it becomes a store key;
# the admin API uses pydantic ``EmailStr`` for real RFC validation upstream.
_EMAIL_RE = re.compile(r"^[^\s/\\@]+@[^\s/\\@]+\.[^\s/\\@]+$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


#: Spellings of granted emails, cached apart from the shared cache in
#: :mod:`enlace_auth.emails`: only grant records (written by an admin) reach it,
#: so request-borne strings churning the shared cache cannot turn the per-request
#: hot path below (:meth:`GrantStore.active_emails_for_app`) into a recompute.
_grant_spellings = lru_cache(maxsize=4096)(account_spellings)


class GrantError(ValueError):
    """Raised when a grant argument is invalid (bad email/app_id, past expiry)."""


def _normalize_email(email: str) -> str:
    e = (email or "").strip().lower()
    if ".." in e or not _EMAIL_RE.match(e):
        raise GrantError(f"Invalid email for grant: {email!r}")
    return e


def _validate_app_id(app_id: str) -> str:
    a = (app_id or "").strip()
    if not a or "/" in a or "\\" in a or ".." in a:
        raise GrantError(f"Invalid app_id for grant: {app_id!r}")
    return a


#: The end of the year 9999. Milliseconds taken for seconds are past it since 1978.
_LAST_SECOND = 253402300799


def parse_expires_at(value, *, now: Optional[float] = None) -> Optional[float]:
    """Coerce a user-supplied expiry into epoch seconds (UTC), or ``None``.

    Accepts:

    - ``None`` → ``None`` (never expires). A blank string is refused: it is what an
      empty form field or an unset shell variable sends, and not a "never".
    - a number → treated as epoch seconds, returned as a float (milliseconds, or
      anything else past the year 9999, are refused).
    - ``"YYYY-MM-DD"`` → **end of that day UTC** (``23:59:59``), so the grant is
      valid through the whole named day (least-surprising "expires on this date").
    - a full ISO-8601 timestamp (``...THH:MM[:SS][±TZ|Z]``) → that instant. A
      trailing ``Z`` is honored (Python 3.10's ``fromisoformat`` can't) and a
      naive timestamp is assumed to be UTC.

    Raises :class:`GrantError` for blank or unparseable input, or an already-past
    expiry.
    """
    if value is None:
        return None
    if isinstance(value, bool):  # guard: bool is an int subclass
        raise GrantError(f"Invalid expiry value: {value!r}")
    if isinstance(value, (int, float)):
        ts = float(value)
        if not math.isfinite(ts):  # NaN compares as neither past nor to come
            raise GrantError(f"Invalid expiry value: {value!r}")
        if ts > _LAST_SECOND:
            raise GrantError("Expiry is past the year 9999: seconds, not milliseconds?")
    else:
        s = str(value).strip()
        if not s:
            raise GrantError(
                "The end date is blank: give a date, or leave it out for no end date."
            )
        ts = _parse_datetime_string(s)
    now = time.time() if now is None else now
    if ts <= now:
        raise GrantError("Expiry is in the past; choose a future date.")
    return ts


def _parse_datetime_string(s: str) -> float:
    if _DATE_RE.match(s):
        # Bare date → end-of-day UTC.
        try:
            d = datetime.strptime(s, "%Y-%m-%d")
        except ValueError as e:
            raise GrantError(f"Unparseable expiry date: {s!r}") from e
        d = d.replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
        return d.timestamp()
    # Full ISO 8601. Normalize a trailing Z for 3.10 compatibility.
    iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError as e:
        raise GrantError(f"Unparseable expiry timestamp: {s!r}") from e
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _is_active(record: dict, now: float) -> bool:
    exp = record.get("expires_at")
    return exp is None or (isinstance(exp, (int, float)) and exp > now)


class GrantStore:
    """Thin adapter over a ``MutableMapping`` that speaks grant semantics.

    Args:
        backend: the per-name store (e.g. ``factory("grants")``).
        root: the resolved filesystem directory backing ``backend``
            (``.../grants``). Used ONLY for efficient per-app listing
            (``root/{app_id}/*``). All reads/writes go through ``backend`` so the
            storage codec stays in one place. When ``None`` (e.g. a dict backend
            in tests), listing falls back to filtering the backend's keys.
    """

    def __init__(self, backend: MutableMapping, *, root: Optional[Path] = None):
        self._store = backend
        self._root = Path(root) if root is not None else None

    @staticmethod
    def _key(app_id: str, email: str) -> str:
        return f"{app_id}/{email}"

    def grant(
        self,
        app_id: str,
        email: str,
        *,
        expires_at: Optional[float] = None,
        granted_by: Optional[str] = None,
        note: Optional[str] = None,
        now: Optional[float] = None,
    ) -> dict:
        """Create or replace a grant. ``expires_at`` is epoch seconds UTC or None.

        Use :func:`parse_expires_at` to turn a date/ISO string into ``expires_at``
        before calling this.
        """
        app_id = _validate_app_id(app_id)
        email = _normalize_email(email)
        record = {
            "app_id": app_id,
            "email": email,
            "expires_at": expires_at,
            "granted_at": time.time() if now is None else now,
            "granted_by": granted_by or None,
            "note": note or None,
        }
        self._store[self._key(app_id, email)] = record
        return record

    def _keys(self, app_id: str, email: str) -> list[str]:
        """The keys a grant to *email* may be stored under, as written first.

        A grant is stored as the operator spelled it, so a punycode domain and its
        Unicode form (one mailbox) are tried both ways
        (:func:`~enlace_auth.emails.account_spellings`).
        """
        app_id, email = _validate_app_id(app_id), _normalize_email(email)
        return [self._key(app_id, e) for e in account_spellings(email)]

    def get(self, app_id: str, email: str) -> Optional[dict]:
        try:
            keys = self._keys(app_id, email)
        except GrantError:
            return None
        for key in keys:
            try:
                value = self._store[key]
            except KeyError:
                continue
            return value if isinstance(value, dict) else None
        return None

    def revoke(self, app_id: str, email: str) -> list[str]:
        """Remove the grant to *email* in both spellings; return the emails removed.

        Empty (falsy) when there was none. Two entries may be two distinct
        accounts (an OAuth account keyed in punycode, a registered one keyed in
        Unicode), which is why the caller is told which.
        """
        try:
            app_id, keys = _validate_app_id(app_id), self._keys(app_id, email)
        except GrantError:
            return []
        removed = []
        for key in keys:
            try:
                del self._store[key]
            except KeyError:
                continue
            removed.append(key[len(app_id) + 1 :])
        return removed

    def remove_exact(self, app_id: str, email: str) -> bool:
        """Remove the grant stored under exactly *email*; True if there was one.

        Unlike :meth:`revoke`, the other spelling of the address is left alone:
        it may be a distinct account (account deletion uses this).
        """
        try:
            del self._store[self._key(_validate_app_id(app_id), email)]
        except (KeyError, GrantError):
            return False
        return True

    def list_for_app(self, app_id: str) -> list[dict]:
        app_id = _validate_app_id(app_id)
        out: list[dict] = []
        for email in self._emails_on_disk(app_id):
            try:
                rec = self._store[self._key(app_id, email)]
            except KeyError:
                continue
            if isinstance(rec, dict):
                out.append(rec)
        return out

    def list_all(self) -> list[dict]:
        """All grant records across all apps. Admin-only / infrequent."""
        out: list[dict] = []
        for key in every_key(self._store):
            try:
                rec = self._store[key]
            except KeyError:
                continue
            if isinstance(rec, dict) and "email" in rec:
                out.append(rec)
        return out

    def active_emails_for_app(
        self, app_id: str, *, now: Optional[float] = None
    ) -> set[str]:
        """The currently-active granted emails for ``app_id`` (hot path).

        Each in both canonical spellings, so a grant written with a punycode
        domain admits the account keyed in Unicode, and vice versa.
        """
        now = time.time() if now is None else now
        return {
            spelling
            for rec in self.list_for_app(app_id)
            if _is_active(rec, now) and isinstance(rec.get("email"), str)
            for spelling in _grant_spellings(rec["email"])
        }

    def _emails_on_disk(self, app_id: str) -> Iterator[str]:
        """Yield the email leaf-names of grants for ``app_id``.

        Prefers a targeted directory scan (``root/{app_id}/*``); falls back to
        filtering the backend's full key listing when no ``root`` is set.
        """
        if self._root is not None:
            app_dir = self._root / app_id
            if not app_dir.is_dir():
                return
            for child in app_dir.iterdir():
                if child.is_file() and not maybe_temp_name(child.name):
                    yield child.name
            return
        prefix = f"{app_id}/"
        for key in list(self._store):
            if key.startswith(prefix):
                yield key[len(prefix) :]
