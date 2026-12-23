"""Session storage backed by a MutableMapping.

A session is ``{"user_id": str, "email": str | None, "created_at": float}``,
plus ``"method"`` (how the account signed in) when the caller names it.
Session IDs are 32-byte urlsafe tokens. Revocation is a simple delete.

Records are otherwise only deleted by logout, so given a *max_age* the store
sweeps records older than it, a bounded batch at a time, when a session is
created (at most once per *sweep_interval* per process) -- keeping the
store (and :meth:`SessionStore.revoke_user`'s scan) from growing without bound.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, MutableMapping
from itertools import islice
from typing import Any, Optional

from enlace_auth.stores.backends import every_key


class SessionStore:
    """Thin adapter around a MutableMapping that speaks session semantics."""

    def __init__(
        self,
        store: MutableMapping,
        *,
        max_age: Optional[float] = None,
        sweep_batch: int = 100,
        sweep_interval: float = 3600.0,
        sign_ins: Optional[MutableMapping] = None,
        admit: Optional[Callable[[str, str], Optional[str]]] = None,
        usable: Optional[Callable[[str], bool]] = None,
    ):
        # *usable* ``(email) -> bool``: a session of an account that is not is no
        # session (:meth:`get`), though it is still listed and revoked.
        self._usable = usable
        # *admit* ``(email, method) -> None | reason`` may refuse a sign-in
        # before its session exists (see ``accounts.open_session``); the
        # platform passes the passkey-required policy.
        self.admit = admit
        # *sign_ins* (email -> epoch seconds) records when each account last
        # opened a session. Kept apart from the user records on purpose: a
        # read-modify-write of the user record at every login could overwrite
        # a concurrent disable or password change.
        self._sign_ins = sign_ins
        self._store = store
        self._max_age = max_age
        self._sweep_batch = sweep_batch
        self._sweep_interval = sweep_interval
        self._sweep_pos = 0
        self._last_sweep = float("-inf")

    def sweep_expired(self, *, now: Optional[float] = None) -> int:
        """Delete up to *sweep_batch* records older than *max_age*; return count.

        No-op without a *max_age*. A cursor carries the position across calls
        (wrapping at the end) so successive sweeps walk the whole store. A
        record without a numeric ``created_at`` is left alone.
        """
        if not self._max_age:
            return 0
        now = time.time() if now is None else now
        start = self._sweep_pos
        keys = list(islice(iter(self._store), start, start + self._sweep_batch))
        self._sweep_pos = 0 if len(keys) < self._sweep_batch else start + len(keys)
        removed = 0
        for sid in keys:
            try:
                record = self._store[sid]
            except KeyError:
                continue
            created = record.get("created_at") if isinstance(record, dict) else None
            if isinstance(created, (int, float)) and now - created > self._max_age:
                if self.delete(sid):
                    removed += 1
        return removed

    def create(
        self,
        user_id: str,
        email: Optional[str] = None,
        *,
        method: Optional[str] = None,
        admitted: bool = True,
    ) -> str:
        """Make a session, and return its id.

        ``admitted=False`` when the sign-in may still be refused: it is then for the
        caller to :meth:`note_sign_in` once it is not.
        """
        # Throttled: on a file store, iterating to the cursor walks the
        # directory, which must not be paid on every login.
        now = time.time()
        if now - self._last_sweep >= self._sweep_interval:
            self._last_sweep = now
            try:
                self.sweep_expired(now=now)
            except Exception:  # noqa: BLE001 - housekeeping must never block a login
                pass
        session_id = secrets.token_urlsafe(32)
        record = {"user_id": user_id, "email": email, "created_at": time.time()}
        if method:  # how the account proved itself (``password``, ``passkey``...)
            record["method"] = method
        self._store[session_id] = record
        if admitted:
            self.note_sign_in(email or user_id)
        return session_id

    def note_sign_in(self, user: str) -> None:
        """Remember that *user* signed in now (:meth:`last_sign_in`)."""
        if self._sign_ins is None or not user:
            return
        try:
            self._sign_ins[str(user).lower()] = time.time()
        except Exception:  # noqa: BLE001 - bookkeeping must never block a login
            pass

    def forget_sign_in(self, user: str) -> None:
        """Take back what :meth:`note_sign_in` wrote, for an account that is gone."""
        if self._sign_ins is None or not user:
            return
        try:
            del self._sign_ins[str(user).lower()]
        except Exception:  # noqa: BLE001 - as when it is noted
            pass

    def last_sign_in(self, user: str) -> Optional[float]:
        """When *user* last opened a session (epoch seconds), if recorded."""
        if self._sign_ins is None or not user:
            return None
        try:
            value = self._sign_ins.get(user.lower())
        except Exception:  # noqa: BLE001 - a listing must not fail on bookkeeping
            return None
        return value if isinstance(value, (int, float)) else None

    def get(self, session_id: str) -> Optional[dict[str, Any]]:
        try:
            value = self._store[session_id]
        except KeyError:
            return None
        if not isinstance(value, dict):
            return None
        if self._usable is not None:
            for named in {value.get("email"), value.get("user_id")}:
                if isinstance(named, str) and not self._usable(named):
                    return None
        return value

    def delete(self, session_id: str) -> bool:
        try:
            del self._store[session_id]
            return True
        except KeyError:
            return False

    def revoke_user(
        self, user: Optional[str], *, keep: Optional[str] = None, exact: bool = False
    ) -> int:
        """Delete every session belonging to *user*; return how many went.

        A session is matched on its ``user_id`` or its ``email``,
        case-insensitively (emails are the platform's user ids, and a record
        written before lower-casing was consistent must still be caught).
        *keep* names one session id to spare -- the browser that just changed
        its own password stays signed in while every other copy of the
        account is logged out.
        *exact* matches letter for letter: for an account whose key reads, but for
        capitals or spaces, as another account's.

        Call this whenever an account's credentials change hands: deletion,
        an admin password reset, a self-service change, a reset-link redemption.
        Without it a session outlives the change for the full cookie lifetime.
        """
        if not user:
            raise ValueError("revoke_user needs a non-empty user id")
        read = str if exact else str.lower
        target = read(user)
        revoked = 0
        for sid, record in self.list_all():
            if sid == keep:
                continue
            ids = (record.get("user_id"), record.get("email"))
            if any(isinstance(i, str) and read(i) == target for i in ids):
                if self.delete(sid):
                    revoked += 1
        return revoked

    def list_all(self) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for sid in every_key(self._store):
            try:
                value = self._store[sid]
            except KeyError:
                continue
            if isinstance(value, dict):
                out.append((sid, value))
        return out
