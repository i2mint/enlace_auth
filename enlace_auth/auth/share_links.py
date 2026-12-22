"""Time-limited share links: read-only access to some of an owner's per-user data.

A **link** is a bearer token an owner hands to someone who needs a look, with no
account: it names an app, an owner and (optionally) key prefixes, is **read-only**
(a link never writes), and **always expires** (at most :data:`MAX_TTL`). Only the
token's SHA-256 is stored, so a leaked store reveals no usable link; the token itself
is returned once, by :meth:`ShareLinkStore.create`. The store router takes it in the
``X-Share-Token`` header (keep it in the link's URL *fragment*, which browsers do not
send to servers or write to logs, and let the page copy it into the header).

Records, keyed by the token's SHA-256 hex::

    {"id": str,               # the first 16 hex of the key: how an owner revokes it
     "app_id": str, "owner": str, "access": "ro",
     "prefixes": [str] | None,  # None = the owner's whole store in that app
     "label": str | None, "created_at": float, "expires_at": float}

Links die with the owner's account (:meth:`ShareLinkStore.remove_account`, called by
``ShareStore.remove_account``). See ADR 0001 (``misc/docs/decisions``), "Amendment:
prefix scopes and share links".
"""

from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Callable, MutableMapping, Sequence
from contextlib import suppress
from typing import Optional

from enlace_auth.auth.shares import MAX_LABEL, ShareError, _app, _email
from enlace_auth.stores.backends import every_key
from enlace_auth.stores.scope import clean_prefixes

#: A link is valid for at most this long (seconds): 30 days.
MAX_TTL = 30 * 24 * 3600
#: The most live links one owner may hold in one app.
MAX_LINKS = 20
#: Bytes of randomness in a token.
TOKEN_BYTES = 32


def hash_token(token: str) -> str:
    """The key a token is stored under: its SHA-256 hex."""
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def _active(rec: dict, now: float) -> bool:
    exp = rec.get("expires_at")
    return isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp > now


class ShareLinkStore:
    """Share-link semantics over a ``MutableMapping`` (``backend``).

    With ``account_exists`` (``email -> bool``), no link is made for an owner without an
    account, nor left behind for one deleted meanwhile.
    """

    def __init__(
        self,
        backend: MutableMapping,
        *,
        account_exists: Optional[Callable[[str], bool]] = None,
    ):
        self._store = backend
        self._account_exists = account_exists or (lambda email: True)

    def create(
        self,
        app_id: str,
        owner: str,
        *,
        expires_at: Optional[float],
        prefixes: Optional[Sequence[str]] = None,
        label: Optional[str] = None,
        now: Optional[float] = None,
    ) -> tuple[str, dict]:
        """Mint a link: ``(token, record)``. The token is shown once and not stored."""
        app_id, owner = _app(app_id), _email(owner)
        now = time.time() if now is None else now
        if expires_at is None:
            raise ShareError("A share link must expire.")
        if expires_at <= now:
            raise ShareError("A share link cannot expire in the past.")
        if expires_at > now + MAX_TTL:
            raise ShareError(f"A share link lasts at most {MAX_TTL // 86400} days.")
        try:
            scope = clean_prefixes(prefixes)
        except ValueError as e:
            raise ShareError(str(e)) from None
        label = (label or "").strip() or None
        if label is not None and len(label) > MAX_LABEL:
            raise ShareError(f"label is longer than {MAX_LABEL} characters")
        self._purge(now)
        if len(self.granted(app_id, owner, now=now)) >= MAX_LINKS:
            raise ShareError(f"At most {MAX_LINKS} live links per app; revoke one.")
        token = secrets.token_urlsafe(TOKEN_BYTES)
        key = hash_token(token)
        record = {
            "id": key[:16],
            "app_id": app_id,
            "owner": owner,
            "access": "ro",
            "prefixes": scope,
            "label": label,
            "created_at": now,
            "expires_at": float(expires_at),
        }
        self._store[key] = record
        if not self._account_exists(owner):  # it may be past removing its links
            with suppress(KeyError):
                del self._store[key]
            raise ShareError(f"No account for {owner}.", code="no_account")
        return token, record

    def resolve(
        self, app_id: str, token: str, *, now: Optional[float] = None
    ) -> Optional[dict]:
        """The record a live token opens in ``app_id``, else ``None`` (fail closed)."""
        if not isinstance(token, str) or not token or len(token) > 256:
            return None
        key = hash_token(token)
        try:
            rec = self._store[key]
        except KeyError:
            return None
        now = time.time() if now is None else now
        if not self._genuine(key, rec) or rec["app_id"] != app_id:
            return None
        return rec if _active(rec, now) else None

    def granted(
        self, app_id: str, owner: str, *, now: Optional[float] = None
    ) -> list[dict]:
        """The links ``owner`` made in ``app_id``, each with ``"active"`` (no token)."""
        app_id, owner = _app(app_id), _email(owner)
        now = time.time() if now is None else now
        return [
            {**rec, "active": _active(rec, now)}
            for key, rec in self._records()
            if rec["app_id"] == app_id and rec["owner"] == owner
        ]

    def revoke(self, app_id: str, owner: str, link_id: str) -> bool:
        """Delete ``owner``'s link ``link_id`` in ``app_id``; whether there was one."""
        for key, rec in self._records():
            if (rec["app_id"], rec["owner"], rec["id"]) == (app_id, owner, link_id):
                try:
                    del self._store[key]
                except KeyError:
                    return False
                return True
        return False

    def _purge(self, now: float) -> None:
        """Drop expired records: they grant nothing and only fill the disk."""
        for key, rec in list(self._records()):
            if not _active(rec, now):
                try:
                    del self._store[key]
                except KeyError:
                    pass

    def remove_account(self, email: str) -> int:
        """Delete every link ``email`` made. Returns how many."""
        gone = 0
        for key, rec in list(self._records()):
            if rec["owner"] == email:
                try:
                    del self._store[key]
                except KeyError:
                    continue
                gone += 1
        return gone

    @staticmethod
    def _genuine(key: object, rec: object) -> bool:
        return (
            isinstance(rec, dict)
            and isinstance(key, str)
            and all(
                isinstance(rec.get(k), str) and rec[k]
                for k in ("id", "app_id", "owner")
            )
            and key.startswith(rec["id"])
            and rec.get("access") == "ro"
        )

    def _records(self):
        for key in every_key(self._store):
            try:
                rec = self._store[key]
            except KeyError:
                continue
            if self._genuine(key, rec):
                yield key, rec
