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

import secrets
import time
from collections.abc import Callable, Iterable, MutableMapping
from typing import Optional

from enlace_auth.auth.share_links import hash_token
from enlace_auth.stores.backends import every_key

#: An invitation link is valid for at most this long (seconds): 30 days.
MAX_TTL = 30 * 24 * 3600
#: Bytes of randomness in a token.
TOKEN_BYTES = 32
#: ``apps`` entry meaning every app (as for an address invitation).
ALL_APPS = "*"


class InviteTokenStore:
    """Invitation-link semantics over a ``MutableMapping`` (``backend``).

    ``claim_once(sha256 hex) -> bool`` is true for the first caller only, also between
    processes: a link is used by whoever has it. Without one it is used by whoever
    deletes its record, which is not one caller on macOS: there, several that unlink a
    file at once are all told that they did.
    """

    def __init__(
        self,
        backend: MutableMapping,
        *,
        claim_once: Optional[Callable[[str], bool]] = None,
    ):
        self._store = backend
        self._claim = claim_once or (lambda _key: True)

    def create(
        self,
        apps: Iterable[str] = (ALL_APPS,),
        *,
        ttl: float,
        invited_by: Optional[str] = None,
        now: Optional[float] = None,
    ) -> tuple[str, dict]:
        """Mint a link token: ``(token, record)``. Shown once, never stored.

        ``ValueError`` for *apps* that name none: every app is ``"*"``.
        """
        now = time.time() if now is None else now
        if not 0 < ttl <= MAX_TTL:
            raise ValueError(
                f"an invitation link lasts between 1 second and {MAX_TTL // 86400} days"
            )
        names = sorted({a.strip() for a in apps if a and a.strip()})
        if not names:
            raise ValueError(f"an invitation link names its apps, or {ALL_APPS!r}")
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
        return self.resolve_key(app, hash_token(token), now=now)

    def resolve_key(
        self, app: Optional[str], key: object, *, now: Optional[float] = None
    ) -> Optional[dict]:
        """:meth:`resolve` for a token's hash (what a pending sign-up keeps)."""
        if not isinstance(key, str) or not key:
            return None
        try:
            record = self._store[key]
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
        if not isinstance(token, str) or not token or len(token) > 256:
            return False
        return self.redeem_key(app, hash_token(token), now=now)

    def redeem_key(
        self, app: Optional[str], key: str, *, now: Optional[float] = None
    ) -> bool:
        """:meth:`redeem` for a token's hash."""
        if self.resolve_key(app, key, now=now) is None:
            return False
        claim = hash_token(f"invite:{key}")
        if not self._claim(claim):
            return False
        try:
            del self._store[key]
        except KeyError:
            return False  # another request spent it first
        except Exception:
            # Still there, so not used: the next request may try again.
            if release := getattr(self._claim, "release", None):
                release(claim)
            raise
        return True

    def live(self, *, now: Optional[float] = None) -> list[dict]:
        """The unexpired link records (never a token)."""
        now = time.time() if now is None else now
        out = []
        for key in list(self._store):
            try:
                rec = self._store[key]
            except KeyError:
                continue
            if isinstance(rec, dict) and self._live(rec, now):
                out.append(rec)
        return out

    def revoke(self, link_id: str) -> bool:
        """Delete the link whose ``id`` is *link_id*; False if none or ambiguous."""
        if not isinstance(link_id, str) or len(link_id) < 8:
            return False
        hits = [
            k
            for k in every_key(self._store)
            if isinstance(k, str) and k.startswith(link_id)
        ]
        if len(hits) != 1:
            return False
        try:
            del self._store[hits[0]]
        except KeyError:
            return False
        return True

    @staticmethod
    def _live(record: dict, now: float) -> bool:
        exp = record.get("expires_at")
        return not isinstance(exp, bool) and isinstance(exp, (int, float)) and exp > now

    @staticmethod
    def _admits(record: object, app: Optional[str], now: float) -> bool:
        if not isinstance(record, dict):
            return False
        if not InviteTokenStore._live(record, now):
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
