"""Invitation links: a single-use, expiring token that admits whoever holds it.

An address-list invitation (:func:`enlace_auth.signup.policy.invite`) names the
person. A **link** does not: whoever opens it may create one account, from the
apps it names, once, before it expires. That is how an admin, or later a club or
class holder, invites without typing addresses.

The mechanism is that of the share links (:mod:`enlace_auth.auth.share_links`):
a random bearer token, only its SHA-256 stored (a leaked store reveals no usable
link), returned once by :meth:`InviteTokenStore.create`; the page keeps it in the
URL *fragment*, which browsers send to no server. A token that was never issued
is indistinguishable from a tampered one: it hashes to nothing.

Records, keyed by the token's SHA-256 hex::

    {"id": str, "apps": [str], "invited_by": str | None,
     "created_at": float, "expires_at": float}

>>> store = InviteTokenStore({})
>>> token, rec = store.create(["game"], ttl=3600, now=100.0)
>>> store.resolve("game", token, now=200.0) is not None
True
>>> store.resolve("other", token, now=200.0) is None
True
>>> store.redeem("game", token, now=200.0), store.redeem("game", token, now=200.0)
(True, False)
"""

from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Iterable, MutableMapping
from typing import Optional

#: An invitation link is valid for at most this long (seconds): 30 days.
MAX_TTL = 30 * 24 * 3600
#: Bytes of randomness in a token.
TOKEN_BYTES = 32
#: ``apps`` entry meaning every app (as for an address invitation).
ALL_APPS = "*"


def hash_token(token: str) -> str:
    """The key a token is stored under: its SHA-256 hex."""
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


class InviteTokenStore:
    """Invitation-link semantics over a ``MutableMapping`` (``backend``)."""

    def __init__(self, backend: MutableMapping):
        self._store = backend

    def create(
        self,
        apps: Iterable[str] = (ALL_APPS,),
        *,
        ttl: float,
        invited_by: Optional[str] = None,
        now: Optional[float] = None,
    ) -> tuple[str, dict]:
        """Mint a link token: ``(token, record)``. Shown once, never stored."""
        now = time.time() if now is None else now
        if not 0 < ttl <= MAX_TTL:
            raise ValueError(
                f"an invitation link lasts between 1 second and {MAX_TTL // 86400} days"
            )
        names = sorted({a.strip() for a in apps if a and a.strip()}) or [ALL_APPS]
        token = secrets.token_urlsafe(TOKEN_BYTES)
        key = hash_token(token)
        record = {
            "id": key[:16],
            "apps": names,
            "invited_by": invited_by,
            "created_at": now,
            "expires_at": now + ttl,
        }
        self._purge(now)
        self._store[key] = record
        return token, record

    def resolve(
        self, app: Optional[str], token: object, *, now: Optional[float] = None
    ) -> Optional[dict]:
        """The record a live token opens for *app*, else ``None`` (fail closed)."""
        if not isinstance(token, str) or not token or len(token) > 256:
            return None
        try:
            record = self._store[hash_token(token)]
        except KeyError:
            return None
        except Exception:  # noqa: BLE001 - an unreadable record admits nobody
            return None
        return (
            record
            if self._admits(record, app, time.time() if now is None else now)
            else None
        )

    def redeem(
        self, app: Optional[str], token: object, *, now: Optional[float] = None
    ) -> bool:
        """Use the token up: True for exactly one caller, False for every other."""
        if self.resolve(app, token, now=now) is None:
            return False
        try:
            del self._store[hash_token(token)]  # type: ignore[arg-type]
        except KeyError:
            return False  # another request spent it first
        return True

    def revoke(self, link_id: str) -> bool:
        """Delete the link whose ``id`` is *link_id*; whether there was one."""
        for key in list(self._store):
            if isinstance(key, str) and key.startswith(link_id) and len(link_id) >= 8:
                try:
                    del self._store[key]
                except KeyError:
                    return False
                return True
        return False

    @staticmethod
    def _admits(record: object, app: Optional[str], now: float) -> bool:
        if not isinstance(record, dict):
            return False
        exp = record.get("expires_at")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= now:
            return False
        apps = record.get("apps")
        if not isinstance(apps, list):
            return False
        return ALL_APPS in apps or (app is not None and app in apps)

    def _purge(self, now: float) -> None:
        """Drop expired records: they admit nobody and only fill the disk."""
        for key in list(self._store):
            try:
                rec = self._store[key]
            except KeyError:
                continue
            exp = rec.get("expires_at") if isinstance(rec, dict) else None
            if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= now:
                try:
                    del self._store[key]
                except KeyError:
                    pass
