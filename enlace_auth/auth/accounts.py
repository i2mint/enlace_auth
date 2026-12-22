"""Disabled accounts, and the one way a sign-in opens a session.

A user record is a plain dict in the user store. ``disabled_at`` (epoch
seconds) marks an account that exists, keeps its grants, shares and history,
but cannot sign in by any path; its connector grants are refused too (see
``enlace_auth.plugin._make_is_active``). Disabling also ends its sessions;
re-enabling only removes the mark.

The platform keeps that mark in its own mapping, not in the stored record
(:class:`AccountRecords`, #71): several paths rewrite a whole record from a copy
read moments earlier (password change, reset, OAuth subject binding), and the
file store has no compare-and-set, so a mark inside the record could be undone
by any of them. Reads still show ``disabled_at`` on the record, so every
``is_disabled(record)`` check is unchanged; only :func:`set_disabled` writes it.

Every sign-in path opens its session through :func:`open_session`, which
re-checks the record after creating the session, so a sign-in racing an admin's
disable cannot keep a session the revocation already missed.

The last sign-in time is NOT kept on the user record (a read-modify-write there
at every login could overwrite a concurrent disable); ``SessionStore`` records
it in its own mapping (``sign_ins``).
"""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Callable, Iterator, MutableMapping
from typing import Any

DISABLED_KEY = "disabled_at"
#: What a disabled account is told when it tries to sign in.
DISABLED_DETAIL = "This account is disabled. Contact the platform admin."

_logger = logging.getLogger("enlace_auth")


def is_disabled(record: Any) -> bool:
    """True when *record* is a user record marked disabled.

    >>> is_disabled({"disabled_at": 1.0}), is_disabled({}), is_disabled(None)
    (True, False, False)
    """
    return isinstance(record, dict) and record.get(DISABLED_KEY) is not None


def _without_mark(record: dict) -> dict:
    return {k: v for k, v in record.items() if k != DISABLED_KEY}


class AccountRecords(MutableMapping):
    """User records whose disabled mark lives in its own mapping.

    Reading a record adds ``disabled_at`` from *disabled*; writing one drops
    that key, so a path that rewrites a record from a copy read before an
    admin's disable cannot undo it. Only :meth:`set_disabled` writes
    *disabled*, one key at a time, with no read-modify-write.

    >>> users = AccountRecords({"a@x.io": {"password_hash": "old"}}, {})
    >>> copy = users["a@x.io"]                   # a password change reads...
    >>> _ = users.set_disabled("a@x.io", True, now=5)  # ...an admin disables...
    >>> users["a@x.io"] = {**copy, "password_hash": "new"}  # ...it writes back
    >>> is_disabled(users["a@x.io"]), users["a@x.io"]["password_hash"]
    (True, 'new')

    A mark that exists but cannot be read counts as disabled (fail closed). A
    record written before this split (#70) may still carry the key itself:
    :func:`make_account_records` moves such marks out at startup, and until then
    the record stays disabled (rewrites keep it) until an enable clears it.
    """

    def __init__(self, users: MutableMapping, disabled: MutableMapping):
        self.users = users
        self.disabled = disabled

    def __getitem__(self, email: str) -> Any:
        record = self.users[email]
        if not isinstance(record, dict) or not self._marked(email):
            return record
        try:
            at = self.disabled[email]
        except KeyError:  # present but unreadable (or just cleared): fail closed
            at = None
        return {**record, DISABLED_KEY: 0.0 if at is None else at}

    def __setitem__(self, email: str, record: Any) -> None:
        if email not in self.users:  # a new account starts with no stale mark
            self._clear_mark(email)
        if isinstance(record, dict):
            record = _without_mark(record)
            stored = self.users.get(email)
            if is_disabled(stored):  # a pre-split mark: only an enable clears it
                record[DISABLED_KEY] = stored[DISABLED_KEY]
        self.users[email] = record

    def __delitem__(self, email: str) -> None:
        del self.users[email]
        self._clear_mark(email)

    def __iter__(self) -> Iterator[str]:
        return iter(self.users)

    def __len__(self) -> int:
        return len(self.users)

    def __contains__(self, email: object) -> bool:
        return email in self.users

    def set_disabled(
        self, email: str, disabled: bool, *, now: float | None = None
    ) -> dict:
        """Mark *email* disabled (or not); return its record as now read.

        Raises ``KeyError`` when there is no such account.
        """
        record = self.users[email]
        if disabled:
            self.disabled[email] = time.time() if now is None else now
            if email not in self.users:  # deleted meanwhile: leave no orphan mark
                self._clear_mark(email)
                raise KeyError(email)
        else:
            self._clear_mark(email)
            if is_disabled(record):  # clear a pre-split mark too
                self.users[email] = _without_mark(record)
        return self[email]

    def _marked(self, email: str) -> bool:
        # A file store says whether the mark exists even when it cannot be read.
        stored = getattr(self.disabled, "stored", None)
        return stored(email) if callable(stored) else email in self.disabled

    def _clear_mark(self, email: str) -> None:
        # Not ``pop``: its read-then-delete raises if a racing call got there first.
        with contextlib.suppress(KeyError):
            del self.disabled[email]

    def migrate_legacy_marks(self) -> int:
        """Move marks written into records (before #71) to *disabled*; return how many.

        >>> records = AccountRecords({"a@x.io": {"disabled_at": 3.0}}, {})
        >>> records.migrate_legacy_marks(), records.users, records.disabled
        (1, {'a@x.io': {}}, {'a@x.io': 3.0})
        """
        moved = 0
        for email in list(self.users):
            try:
                record = self.users[email]
                if not is_disabled(record):
                    continue
                if email not in self.disabled:
                    self.disabled[email] = record[DISABLED_KEY]
                self.users[email] = _without_mark(record)
                moved += 1
            except Exception:  # noqa: BLE001 - one bad record must not stop startup
                _logger.warning("enlace_auth: could not migrate the mark of %r", email)
        return moved


def make_account_records(
    store_factory: Callable[[str], MutableMapping],
) -> AccountRecords:
    """The platform's user records: ``users`` plus the ``disabled_accounts`` marks.

    Marks still inside records (written before #71) are moved out first.

    >>> stores = {}
    >>> records = make_account_records(lambda name: stores.setdefault(name, {}))
    >>> sorted(stores)
    ['disabled_accounts', 'users']
    """
    records = AccountRecords(store_factory("users"), store_factory("disabled_accounts"))
    records.migrate_legacy_marks()
    return records


def set_disabled(
    user_store: MutableMapping, email: str, disabled: bool, *, now: float | None = None
) -> dict:
    """Mark *email*'s record disabled (or not); return the new record.

    Raises ``KeyError`` when there is no such account. On
    :class:`AccountRecords` (the platform's store) the mark is written apart
    from the record; on a plain mapping it is written into the record.

    >>> s = {"a@x.io": {"created_at": 0}}
    >>> is_disabled(set_disabled(s, "a@x.io", True, now=5))
    True
    >>> is_disabled(set_disabled(s, "a@x.io", False))
    False
    """
    if isinstance(user_store, AccountRecords):
        return user_store.set_disabled(email, disabled, now=now)
    record = user_store[email]
    record = dict(record) if isinstance(record, dict) else {}
    if disabled:
        record[DISABLED_KEY] = time.time() if now is None else now
    else:
        record.pop(DISABLED_KEY, None)
    user_store[email] = record
    return record


def open_session(
    session_store, user_store: MutableMapping, email: str, *, method: str = "unknown"
) -> str:
    """Create a session for *email* and return its id, unless it is disabled.

    *method* names how the account proved itself (``password``, ``email-code``,
    ``oauth``, ``passkey``, ...). Before anything is created, the session store's
    ``admit(email, method)`` hook, when it has one, may refuse it (the
    passkey-required policy, :mod:`enlace_auth.passkeys`): every sign-in path
    comes through here, so a path that forgets to name its method is refused
    like any method that is not a passkey.

    The disabled check runs AFTER the session exists: if an admin disabled the
    account (and revoked its sessions) while this sign-in was in flight, the
    new session is deleted here and the sign-in refused. Raises
    ``fastapi.HTTPException(403)`` in either case.
    """
    from fastapi import HTTPException

    admit = getattr(session_store, "admit", None)
    refusal = admit(email, method) if callable(admit) else None
    if refusal:
        raise HTTPException(status_code=403, detail=refusal)
    session_id = session_store.create(user_id=email, email=email, method=method)
    try:
        disabled = is_disabled(user_store.get(email))
    except Exception:  # noqa: BLE001 - an unreadable store must not refuse a login
        _logger.warning("enlace_auth: user store unreadable re-checking %r", email)
        disabled = False
    if disabled:
        session_store.delete(session_id)
        raise HTTPException(status_code=403, detail=DISABLED_DETAIL)
    return session_id


def make_account_deleter(
    *,
    user_store: MutableMapping,
    credentials_changed: Callable[..., Any],
    share_store: Any = None,
    grant_store: Any = None,
    user_data: Any = None,
    sign_ins: Any = None,
    passkeys: Any = None,
    handles: Any = None,
    display_names: Any = None,
) -> Callable[[str], dict]:
    """Return ``delete(email)``: remove an account and what hangs off it.

    The record goes first, then its sessions and connector refresh families
    (``credentials_changed``), so a failure later cannot leave a deleted account
    signed in. Then, each optional and each failing alone: the shares naming it,
    its runtime grants (stored under exactly its key: the other spelling of the
    address may be another account), its per-user data (every key under
    ``{email}/`` in the base store), its last-sign-in time, its passkeys, and its
    handle (released into quarantine with the email erased) and display name. Raises
    ``KeyError`` when there is no such account; a damaged grant or data key is
    logged and skipped.

    It returns what it removed: ``{what: count}`` for each store it was given,
    and ``None`` for a step that failed (logged; the account is gone anyway), so
    an operator can tell a partial erasure from a complete one.

    >>> users, ended = {"a@x.io": {}, "b@x.io": {}}, []
    >>> data = {"a@x.io/game/progress": 1, "b@x.io/game/progress": 2}
    >>> delete = make_account_deleter(
    ...     user_store=users, credentials_changed=ended.append, user_data=data
    ... )
    >>> delete("a@x.io")
    {'user data': 1}
    >>> sorted(users), ended, sorted(data)
    (['b@x.io'], ['a@x.io'], ['b@x.io/game/progress'])
    """

    def _remove_grants(email: str) -> int:
        from enlace_auth.emails import account_spellings

        # A grant admits the account in either spelling of an internationalized
        # domain, so one written in the other spelling goes too, unless that
        # spelling is another account's key.
        names = {email} | {
            other for other in account_spellings(email) if other not in user_store
        }
        gone = 0
        for rec in grant_store.list_all():
            if rec.get("email") in names and rec.get("app_id"):
                gone += bool(grant_store.remove_exact(rec["app_id"], rec["email"]))
        return gone

    def _remove_user_data(email: str) -> int:
        from enlace_auth.stores.validation import sanitize_key

        prefix = f"{sanitize_key(email)}/"
        clear = getattr(user_data, "clear_under", None)
        if callable(clear):
            return clear(prefix)
        under = getattr(user_data, "keys_under", None)
        keys = list(under(prefix)) if callable(under) else list(user_data)
        gone = 0
        for key in keys:
            if isinstance(key, str) and key.startswith(prefix):
                with contextlib.suppress(KeyError):
                    del user_data[key]
                    gone += 1
        return gone

    def _forget_sign_in(email: str) -> int:
        try:
            del sign_ins[email.lower()]
        except KeyError:
            return 0
        return 1

    def delete(email: str) -> dict:
        del user_store[email]
        credentials_changed(email)
        steps = [
            ("shares", share_store is not None and share_store.remove_account),
            ("grants", grant_store is not None and _remove_grants),
            ("user data", user_data is not None and _remove_user_data),
            ("last sign-in", sign_ins is not None and _forget_sign_in),
            ("passkeys", passkeys is not None and passkeys.remove_account),
            ("handle", handles is not None and handles.release_account),
            (
                "display name",
                display_names is not None and display_names.release_account,
            ),
        ]
        removed: dict = {}
        for what, step in steps:
            if not step:
                continue
            try:
                removed[what] = int(step(email) or 0)
            except Exception:  # noqa: BLE001 - the account is gone; report the rest
                removed[what] = None
                _logger.exception(
                    "enlace_auth: deleting %r: could not remove its %s", email, what
                )
        return removed

    return delete
