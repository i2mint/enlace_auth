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
disable, a deletion or a password change cannot keep a session the revocation
already missed.

An account is only ever written under the store's lock: :func:`add_account` makes one,
:func:`revise_account` changes one from the record as it is by then, never from a copy
read earlier. So of a reset and a password change at once neither undoes the other
unseen, and nothing brings a deleted account back.

The last sign-in time is NOT kept on the user record (a read-modify-write there
at every login could overwrite a concurrent disable); ``SessionStore`` records
it in its own mapping (``sign_ins``).
"""

from __future__ import annotations

import contextlib
import logging
import os
import time
from collections.abc import Callable, Iterator, MutableMapping
from pathlib import Path
from typing import Any, ContextManager, Optional

from enlace_auth.locks import file_lock, thread_lock

DISABLED_KEY = "disabled_at"
#: What a disabled account is told when it tries to sign in.
DISABLED_DETAIL = "This account is disabled. Contact the platform admin."
#: :func:`with_new_password` over whatever password there is: an admin's, a reset.
ANY_PASSWORD = object()

_logger = logging.getLogger("enlace_auth")


class PasswordChanged(Exception):
    """Somebody else changed the password since this request proved to know it."""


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

    *lock* makes the context manager every write holds; the default holds within this
    process only. Give :func:`enlace_auth.locks.file_lock` when several share the store.
    """

    def __init__(
        self,
        users: MutableMapping,
        disabled: MutableMapping,
        *,
        lock: Optional[Callable[[], ContextManager]] = None,
    ):
        self.users = users
        self.disabled = disabled
        self._lock = lock or thread_lock()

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
        with self._lock():
            self._write(email, record)

    def add(self, email: str, record: dict) -> bool:
        """Make an account; ``False``, writing nothing, when there is one already.

        >>> users = AccountRecords({"a@x.io": {}}, {})
        >>> users.add("a@x.io", {"password_hash": "h"}), users.add("b@x.io", {})
        (False, True)
        """
        with self._lock():
            if email in self.users:
                return False
            self._write(email, record)
            return True

    def revise(self, email: str, change: Callable[[dict], dict]) -> dict:
        """Write ``change(record)`` over *email*'s record as it is now; return it.

        Raises ``KeyError`` when there is no such account (any more). *change* may
        raise to leave the record as it is.

        >>> users = AccountRecords({"a@x.io": {"n": 1}}, {})
        >>> users.revise("a@x.io", lambda record: {**record, "n": record["n"] + 1})
        {'n': 2}
        >>> users.revise("b@x.io", dict)
        Traceback (most recent call last):
        ...
        KeyError: 'b@x.io'
        """
        with self._lock():
            record = self[email]
            changed = change(dict(record) if isinstance(record, dict) else {})
            self._write(email, changed)
            return changed

    def _write(self, email: str, record: Any) -> None:
        if email not in self.users:  # a new account starts with no stale mark
            self._clear_mark(email)
        if isinstance(record, dict):
            record = _without_mark(record)
            stored = self.users.get(email)
            if is_disabled(stored):  # a pre-split mark: only an enable clears it
                record[DISABLED_KEY] = stored[DISABLED_KEY]
        self.users[email] = record

    def __delitem__(self, email: str) -> None:
        with self._lock():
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
        with self._lock():
            record = self.users[email]
            if disabled:
                self.disabled[email] = time.time() if now is None else now
                if email not in self.users:  # removed without the lock: no orphan mark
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
                if not is_disabled(self.users[email]):
                    continue
                with self._lock():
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
    *,
    lock: Optional[Callable[[], ContextManager]] = None,
) -> AccountRecords:
    """The platform's user records: ``users`` plus the ``disabled_accounts`` marks.

    Marks still inside records (written before #71) are moved out first. *lock* is
    :class:`AccountRecords`'.

    >>> stores = {}
    >>> records = make_account_records(lambda name: stores.setdefault(name, {}))
    >>> sorted(stores)
    ['disabled_accounts', 'users']
    """
    records = AccountRecords(
        store_factory("users"), store_factory("disabled_accounts"), lock=lock
    )
    records.migrate_legacy_marks()
    return records


def accounts_lock(store_root) -> Callable[[], ContextManager]:
    """The lock every process that writes accounts under *store_root* holds."""
    return file_lock(Path(os.path.expanduser(str(store_root))) / "users", folder=True)


def add_account(user_store: MutableMapping, email: str, record: dict) -> bool:
    """Make an account; ``False``, writing nothing, when there is one already.

    Two sign-ups of one address at once make one account, and the second does not
    replace the first one's password. On :class:`AccountRecords` (the platform's store)
    this holds its lock; a plain mapping is written as it is.

    >>> s = {}
    >>> add_account(s, "a@x.io", {"n": 1}), add_account(s, "a@x.io", {"n": 2}), s
    (True, False, {'a@x.io': {'n': 1}})
    """
    if isinstance(user_store, AccountRecords):
        return user_store.add(email, record)
    if email in user_store:
        return False
    user_store[email] = record
    return True


def revise_account(
    user_store: MutableMapping, email: str, change: Callable[[dict], dict]
) -> dict:
    """Write ``change(record)`` over the account's record as it is now; return it.

    Do what is slow (hashing, asking a server) before, and check in *change* that what
    was decided then still holds: it may raise, and nothing is written. Raises
    ``KeyError`` when there is no such account (any more).

    >>> s = {"a@x.io": {"n": 1}}
    >>> revise_account(s, "a@x.io", lambda record: {**record, "n": 2}), s
    ({'n': 2}, {'a@x.io': {'n': 2}})
    """
    if isinstance(user_store, AccountRecords):
        return user_store.revise(email, change)
    record = user_store[email]
    user_store[email] = changed = change(
        dict(record) if isinstance(record, dict) else {}
    )
    return changed


def with_new_password(password_hash: str, *, over: Any = ANY_PASSWORD, recovery: bool):
    """The change that sets a password, for :func:`revise_account`.

    *over* is the hash the request proved to know: when the record has another one by
    now, somebody changed it meanwhile, and :class:`PasswordChanged` is raised rather
    than their change undone. *recovery* (a reset, an admin's or the operator's) unlinks
    external sign-ins too, or whoever linked one walks straight back in.

    >>> change = with_new_password("new", over="old", recovery=True)
    >>> change({"password_hash": "old", "oauth_links": {"x": "1"}, "created_at": 0})
    {'password_hash': 'new', 'created_at': 0}
    >>> change({"password_hash": "other"})
    Traceback (most recent call last):
    ...
    enlace_auth.auth.accounts.PasswordChanged
    """

    def change(record: dict) -> dict:
        if over is not ANY_PASSWORD and record.get("password_hash") != over:
            raise PasswordChanged
        record["password_hash"] = password_hash
        if recovery:
            record.pop("oauth_links", None)
        return record

    return change


def make_on_recovered(
    credentials_changed: Callable[..., Any],
    *,
    forget_passkeys: Callable[[str], int] | None = None,
    keeps_passkeys: Callable[[str], bool] = lambda _email: False,
) -> Callable[[str], int]:
    """Return ``recovered(email)``: what follows a password set to recover an account.

    Its sessions end (*credentials_changed*), and its passkeys go as its external
    sign-ins do (:func:`with_new_password`): whoever knew the old password may have
    added one. Not when *keeps_passkeys* says that the account signs in only by passkey:
    the password opens nothing there, and without its passkeys it would. Returns how
    many were removed.

    >>> ended, passkeys = [], {"a@x.io": 2, "b@x.io": 1}
    >>> recovered = make_on_recovered(
    ...     ended.append,
    ...     forget_passkeys=lambda email: passkeys.pop(email, 0),
    ...     keeps_passkeys=lambda email: email == "b@x.io",
    ... )
    >>> recovered("a@x.io"), recovered("b@x.io"), passkeys
    (2, 0, {'b@x.io': 1})
    """

    def recovered(email: str) -> int:
        # Asked first: it must not depend on what is about to be removed.
        keep = forget_passkeys is None or keeps_passkeys(email)
        # Sessions first: a passkey being added needs one, and is dropped without.
        credentials_changed(email)
        if keep:
            return 0
        removed = forget_passkeys(email)
        if removed:
            credentials_changed(email)  # and one opened by a passkey just before
        return removed

    return recovered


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
    session_store,
    user_store: MutableMapping,
    email: str,
    *,
    method: str = "unknown",
    still: Optional[Callable[[dict], bool]] = None,
) -> str:
    """Create a session for *email* and return its id, unless it is disabled.

    *method* names how the account proved itself (``password``, ``email-code``,
    ``oauth``, ``passkey``, ...). Before anything is created, the session store's
    ``admit(email, method)`` hook, when it has one, may refuse it (the
    passkey-required policy, :mod:`enlace_auth.passkeys`): every sign-in path
    comes through here, so a path that forgets to name its method is refused
    like any method that is not a passkey.

    The account is read again AFTER the session exists. If it was disabled or deleted
    (and its sessions ended) while this sign-in was in flight, if ``admit`` no longer
    lets this method in (it became passkey-only), or if ``still(record)``
    says that what the sign-in proved holds no more (the password was changed), the new
    session is deleted here and the sign-in refused: whoever changed the account wrote
    it before ending its sessions, so one of the two sees the other. Raises
    ``fastapi.HTTPException``: 403, or 401 when what was proved holds no more.
    """
    from fastapi import HTTPException

    admit = getattr(session_store, "admit", None)
    refusal = admit(email, method) if callable(admit) else None
    if refusal:
        raise HTTPException(status_code=403, detail=refusal)
    session_id = session_store.create(
        user_id=email, email=email, method=method, admitted=False
    )
    try:
        record = user_store.get(email)
        gone = record is None or (still is not None and not still(record))
        refusal = admit(email, method) if callable(admit) else None
    except Exception:
        session_store.delete(session_id)
        raise
    if gone:
        # Also what a record that cannot be read comes to: say whose, for the operator.
        _logger.warning("enlace_auth: sign-in of %r by %s: overtaken", email, method)
        session_store.delete(session_id)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if refusal or is_disabled(record):
        session_store.delete(session_id)
        raise HTTPException(status_code=403, detail=refusal or DISABLED_DETAIL)
    session_store.note_sign_in(email)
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
