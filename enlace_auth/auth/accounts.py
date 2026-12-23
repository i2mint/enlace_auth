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

Deleting an account takes several steps, and any can fail. Its address is held until all
are done (:exc:`AddressHeld`): nobody can sign up with it while something of the old
account is still there, and the deletion can be asked again until nothing is
(:func:`make_account_deleter`).

The last sign-in time is NOT kept on the user record (a read-modify-write there
at every login could overwrite a concurrent disable); ``SessionStore`` records
it in its own mapping (``sign_ins``).
"""

from __future__ import annotations

import contextlib
import logging
import os
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, MutableMapping
from pathlib import Path
from typing import Any, ContextManager, Optional

from enlace_auth.emails import account_spellings, resolve_account
from enlace_auth.locks import file_lock, thread_lock
from enlace_auth.stores.backends import every_key

DISABLED_KEY = "disabled_at"
#: What a disabled account is told when it tries to sign in.
DISABLED_DETAIL = "This account is disabled. Contact the platform admin."
#: What whoever asks for the address of an account being deleted is told.
ADDRESS_HELD_DETAIL = (
    "This address cannot be used yet: the account it belonged to is not completely "
    "deleted. Contact the platform admin."
)
#: :func:`with_new_password` over whatever password there is: an admin's, a reset.
ANY_PASSWORD = object()

_logger = logging.getLogger("enlace_auth")


class PasswordChanged(Exception):
    """Somebody else changed the password since this request proved to know it."""


class AddressHeld(Exception):
    """The last account of this address is not completely deleted: a new one would get
    what is left of it.

    ``held`` is the key under deletion: an old one may be written another way.
    """

    def __init__(self, email: str, held: Optional[str] = None):
        super().__init__(email)
        self.held = held or email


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

    *lock* makes the context manager every write holds, and *deletion_lock* the one a
    whole deletion does; the defaults hold within this process only. Give
    :func:`enlace_auth.locks.file_lock` when several share the store.

    *deletions* holds the address of each account whose deletion began and did not
    finish (the default forgets them with the process: give one that lasts as long as
    the accounts). No account can be made for one:

    >>> users = AccountRecords({"a@x.io": {}}, {})
    >>> _ = users.start_deletion("a@x.io")
    >>> users.add("a@x.io", {})
    Traceback (most recent call last):
    ...
    enlace_auth.auth.accounts.AddressHeld: a@x.io
    >>> users.finish_deletion("a@x.io")
    >>> users.add("a@x.io", {})
    True
    """

    def __init__(
        self,
        users: MutableMapping,
        disabled: MutableMapping,
        *,
        deletions: Optional[MutableMapping] = None,
        lock: Optional[Callable[[], ContextManager]] = None,
        deletion_lock: Optional[Callable[[], ContextManager]] = None,
    ):
        self.users = users
        self.disabled = disabled
        self.deletions = {} if deletions is None else deletions
        self._lock = lock or thread_lock()
        self._deletion_lock = deletion_lock or thread_lock()

    def __getitem__(self, email: str) -> Any:
        record = self.users[email]
        if not isinstance(record, dict) or not _is_stored(self.disabled, email):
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
        Raises :exc:`AddressHeld` while the last one's deletion is unfinished.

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
        if email not in self.users:
            # In either spelling: a grant left in one admits the other.
            check_address_is_free(self, email)
            self._clear_mark(email)  # a new account starts with no stale mark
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

    def every_key(self) -> list:
        """The accounts, or an error when some cannot be listed."""
        return every_key(self.users)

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

    def deleting(self) -> ContextManager:
        """Held for a whole deletion. A second one that ran beside the first could still
        be removing things when the address is given to somebody else."""
        return self._deletion_lock()

    def start_deletion(self, email: str, *, keep_data: bool = False) -> bool:
        """Remove the record, and hold the address until :meth:`finish_deletion`.

        Returns whether the account's data is kept: as asked now, or when the deletion
        that removed the record was asked, so that finishing it never erases what was to
        stay. One that stopped before that is asked afresh.

        >>> users = AccountRecords({"a@x.io": {}}, {})
        >>> users.start_deletion("a@x.io", keep_data=True)
        True
        >>> users.start_deletion("a@x.io")
        True
        """
        with self._lock():
            gone = not _is_stored(self.users, email)
            before = self.deletions.get(email) if gone else None
            if gone and before is None and not keep_data:
                if _is_stored(self.deletions, email):
                    raise OSError(
                        "whether its data was to be kept cannot be read: run "
                        "delete-user with --keep-data to keep it, or write {} into the "
                        "address's file in unfinished_deletions to erase it"
                    )
            keep = keep_data or (
                isinstance(before, dict) and before.get("keep_data") is True
            )
            # First: a stop in between leaves an account that can still be deleted.
            self.deletions[email] = {"at": time.time(), "keep_data": keep}
            with contextlib.suppress(KeyError):
                del self.users[email]
            self._clear_mark(email)
            return keep

    def left_behind(self, email: str, what: Iterable[str]) -> None:
        """Note *what* a deletion could not remove: the address stays held."""
        with self._lock():
            mark = self.deletions.get(email)
            mark = mark if isinstance(mark, dict) else {"at": time.time()}
            self.deletions[email] = {**mark, "left": sorted(what)}

    def finish_deletion(self, email: str) -> None:
        """Free the address: nothing of the account is left."""
        with contextlib.suppress(KeyError):
            del self.deletions[email]

    def is_being_deleted(self, email: str) -> bool:
        """Whether a deletion of *email* began and has not finished."""
        return _is_stored(self.deletions, email)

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


def _is_stored(marks: MutableMapping, email: str) -> bool:
    """Whether it is there: a file store says so even when it cannot be read."""
    stored = getattr(marks, "stored", None)
    return stored(email) if callable(stored) else email in marks


def make_account_records(
    store_factory: Callable[[str], MutableMapping],
    *,
    lock: Optional[Callable[[], ContextManager]] = None,
    deletion_lock: Optional[Callable[[], ContextManager]] = None,
) -> AccountRecords:
    """The platform's user records: ``users``, the ``disabled_accounts`` marks, and the
    ``unfinished_deletions``.

    Marks still inside records (written before #71) are moved out first. The locks are
    :class:`AccountRecords`'.

    >>> stores = {}
    >>> records = make_account_records(lambda name: stores.setdefault(name, {}))
    >>> sorted(stores)
    ['disabled_accounts', 'unfinished_deletions', 'users']
    """
    records = AccountRecords(
        store_factory("users"),
        store_factory("disabled_accounts"),
        deletions=store_factory("unfinished_deletions"),
        lock=lock,
        deletion_lock=deletion_lock,
    )
    records.migrate_legacy_marks()
    return records


def accounts_lock(store_root) -> Callable[[], ContextManager]:
    """The lock every process that writes accounts under *store_root* holds."""
    return file_lock(Path(os.path.expanduser(str(store_root))) / "users", folder=True)


def deletions_lock(store_root) -> Callable[[], ContextManager]:
    """The lock every process that deletes an account under *store_root* holds."""
    root = Path(os.path.expanduser(str(store_root)))
    return file_lock(root / "unfinished_deletions", folder=True)


def add_account(user_store: MutableMapping, email: str, record: dict) -> bool:
    """Make an account; ``False``, writing nothing, when there is one already.

    Two sign-ups of one address at once make one account, and the second does not
    replace the first one's password. On :class:`AccountRecords` (the platform's store)
    this holds its lock, and raises :exc:`AddressHeld` while the last account of that
    address is not completely deleted; a plain mapping is written as it is.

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


def record_or_none(store: MutableMapping, key: str) -> Any:
    """What is stored under *key*, or None when nothing is. Raises ``OSError`` when
    something is there and cannot be read, or is damaged.

    >>> record_or_none({"a@x.io": {"n": 1}}, "a@x.io"), record_or_none({}, "a@x.io")
    ({'n': 1}, None)
    """
    try:
        return store[key]
    except KeyError:
        users = store.users if isinstance(store, AccountRecords) else store
        if _is_stored(users, key):
            raise OSError(f"a damaged record: {key!r}") from None
        return None


def disabled_accounts(user_store: MutableMapping) -> Iterator[tuple[str, Any]]:
    """Each disabled account and its record; an ``OSError`` when they cannot be listed.
    A mark counts, readable or not. An account whose record cannot be read is left out,
    and said in the log: it must not stand in the way of everybody else.

    >>> users = AccountRecords({"a@x.io": {}, "b@x.io": {}}, {})
    >>> _ = users.set_disabled("a@x.io", True, now=5)
    >>> list(disabled_accounts(users))
    [('a@x.io', {})]
    """
    marked = isinstance(user_store, AccountRecords)
    records = user_store.users if marked else user_store
    for email in every_key(user_store.disabled if marked else user_store):
        try:
            record = record_or_none(records, email)
        except OSError as e:
            _logger.error("The record of a disabled account cannot be read: %s", e)
            continue
        if record is not None and (marked or is_disabled(record)):
            yield email, record


def is_being_deleted(user_store: MutableMapping, email: str) -> bool:
    """Whether a deletion of *email* began and has not finished."""
    return isinstance(user_store, AccountRecords) and user_store.is_being_deleted(email)


def check_address_is_free(user_store: MutableMapping, email: str) -> None:
    """Raise :exc:`AddressHeld` when no account can be made for *email* yet.

    In either spelling of it: what is left of one can admit the other. Nor while an old
    key that reads as this address (capitals, a space) is being deleted: most of what it
    leaves is stored under the address.

    >>> users = AccountRecords({"Ann@x.io": {}}, {})
    >>> _ = users.start_deletion("Ann@x.io")
    >>> check_address_is_free(users, "ann@x.io")
    Traceback (most recent call last):
    ...
    enlace_auth.auth.accounts.AddressHeld: ann@x.io
    """
    spellings = account_spellings(email)
    for key in spellings:
        if is_being_deleted(user_store, key):
            raise AddressHeld(email, key)
    for key in every_key(getattr(user_store, "deletions", ())):
        if _as_read(key) in spellings:
            raise AddressHeld(email, key)


def _as_read(key: str) -> str:
    """The address that an old *key* reads as."""
    return key.strip().lower()


def reads_as_another(user_store: MutableMapping, key: str) -> bool:
    """Whether *key* is an old one (capitals, a space) beside the account it reads as.

    What is stored under the address in lower case is then that other account's, and
    much is stored so (shares, usernames, the values an app keeps for its user): whoever
    was signed in with the old key would act as the other. So it opens no session, and
    can only be deleted.

    >>> users = {"Ann@x.io": {}, "ann@x.io": {}, "Bob@x.io": {}}
    >>> [reads_as_another(users, key) for key in users]
    [True, False, False]
    """
    read = _as_read(key)
    return read != key and is_listed(user_store, read)


def is_listed(user_store: MutableMapping, key: str) -> bool:
    """Whether *key* is, letter for letter, an account's or an unfinished deletion's.

    Not ``in``: where file names ignore case, a file store has ``Ann@x.io`` when it has
    ``ann@x.io``, and everything else of that account is under the second.

    >>> is_listed(AccountRecords({"ann@x.io": {}}, {}), "Ann@x.io")
    False
    """
    held = getattr(user_store, "deletions", ())
    return any(key in every_key(store) for store in (user_store, held))


def account_to_delete(user_store: MutableMapping, email: str) -> str:
    """The key that a request to delete a written *email* is about: an account, or one
    whose deletion is unfinished.

    The very key that is listed wins, even one that no address is written like today
    (capitals, a space). Then an exact match, whichever of the two it is: the other
    spelling of an
    internationalized domain can be another account. When there is none, *email* in
    lower case, which names nobody.

    >>> users = AccountRecords({"ann@bücher.example": {}}, {})
    >>> account_to_delete(users, "ann@xn--bcher-kva.example")
    'ann@bücher.example'
    >>> users.users["ann@xn--bcher-kva.example"] = {}
    >>> _ = users.start_deletion("ann@bücher.example")
    >>> account_to_delete(users, "ann@bücher.example")
    'ann@bücher.example'
    """

    def known(key: str) -> bool:
        return key in user_store or is_being_deleted(user_store, key)

    if is_listed(user_store, email):
        return email
    return resolve_account(email, known) or email.strip().lower()


def unfinished_deletions(user_store: MutableMapping) -> dict[str, list[str]]:
    """The accounts that are gone, but not all that hung off them, in order; with what
    could not be removed of each (nothing for one that stopped before it could say).

    Not one whose deletion stopped before the account itself went: it is still an
    account like any other.
    """
    held = getattr(user_store, "deletions", {})
    found = {}
    for email in sorted(email for email in held if email not in user_store):
        try:
            mark = held.get(email)
        except OSError:  # written by another system user, say: held all the same
            mark = None
        left = mark.get("left") if isinstance(mark, dict) else None
        found[email] = [str(what) for what in left] if isinstance(left, list) else []
    return found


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

    An old key beside the account it reads as is refused (:func:`reads_as_another`).
    """
    from fastapi import HTTPException

    if reads_as_another(user_store, email):
        _logger.warning(
            "enlace_auth: sign-in of %r by %s: refused, there is an account %r",
            email,
            method,
            _as_read(email),
        )
        raise HTTPException(status_code=403, detail=DISABLED_DETAIL)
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
    if email not in user_store:  # deleted meanwhile: leave no trace
        session_store.delete(session_id)
        session_store.forget_sign_in(email)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return session_id


#: What a deletion does, as its answer names it.
_STEPS = (
    "sessions",
    "connector sessions",
    "shares",
    "grants",
    "user data",
    "last sign-in",
    "passkeys",
    "linked identities",
    "handle",
    "display name",
    "conditions",
    "rate limits",
)
#: What lets the old holder in: the next account of the address would be open to them.
#: A share link, or a share with another account of theirs, reads its data.
_NEVER_GIVEN_UP = frozenset({"sessions", "connector sessions", "passkeys", "shares"})


def _check_given_up(names: frozenset[str]) -> None:
    """Refuse to give up what lets the old holder in, or what is no step at all."""
    if unknown := names - set(_STEPS):
        can = ", ".join(step for step in _STEPS if step not in _NEVER_GIVEN_UP)
        raise ValueError(f"{', '.join(sorted(unknown))}: not one of {can}")
    if ways_in := names & _NEVER_GIVEN_UP:
        raise ValueError(
            f"{', '.join(sorted(ways_in))} cannot be given up: whoever had the account "
            "could get into the next one with that address"
        )


def make_account_deleter(
    *,
    user_store: MutableMapping,
    credentials_changed: Callable[..., Any],
    share_store: Any = None,
    grant_store: Any = None,
    user_data: Any = None,
    sign_ins: Any = None,
    passkeys: Any = None,
    identities: Any = None,
    handles: Any = None,
    display_names: Any = None,
    forget_conditions: Optional[Callable[[str], int]] = None,
    forget_limits: Optional[Callable[..., int]] = None,
) -> Callable[..., dict]:
    """Return ``delete(email, *, keep_data=False, give_up=())``: remove an account and
    what hangs off it (all but its per-user data, with ``keep_data``).

    1. Its sessions and connector refresh families end (``credentials_changed``). When
       the sessions cannot be ended this raises, and nothing else is removed.
    2. The record goes, and the address is held. From here every guard that asks whether
       the account is there turns away what is under way.
    3. The sessions of whoever signed in meanwhile end. Then, each optional and each
       failing alone: the shares naming it, its runtime grants (stored under exactly its
       key: the other spelling of the address may be another account), its per-user data
       (every key under ``{email}/`` in the base store), its last-sign-in time, its
       passkeys, which outside identities open it, its handle (released into quarantine
       with the email erased) and display name, what it accepted
       (``forget_conditions``), and what the rate limits counted
       of it (``forget_limits``, :meth:`enlace_auth.ratelimit.RateLimits.forget`), but
       for its tries at an app's shared password, which guard the app.
    4. When nothing failed, the address is free again.

    So nobody gets what a failed step left behind, and asking for the same deletion
    again does what is left (and keeps the data that the first one was to keep). Raises
    ``KeyError`` when there is no such account, nor a deletion of it to finish. One
    deletion runs at a time.

    ``give_up`` names steps that may fail for good (a lost key, a store that is beyond
    repair): they are tried and reported like the others, and hold the address no more.
    What they leave is the next account's of that address, so only an operator who has
    looked says so. ``ValueError`` for a step that lets its old holder in (sessions,
    connector sessions, passkeys, shares), and for a name that is no step.

    It returns what it removed: ``{what: count}`` for each store it was given (without
    ``"user data"`` when that is kept), and ``None`` for a step that failed (logged), so
    an operator can tell a partial erasure from a complete one. ``credentials_changed``
    may return such counts too.

    An old store can have ``Ann@x.io`` beside ``ann@x.io``. What is kept under the
    address in lower case is the second one's: to delete the first, the steps that would
    read its key as the other's take it letter for letter (``exact=True``, given only
    then).

    Holding the address needs the platform's :class:`AccountRecords`: with a plain
    mapping only a retry through this same function works.

    >>> users, ended = {"a@x.io": {}, "b@x.io": {}}, []
    >>> data = {"a@x.io/game/progress": 1, "b@x.io/game/progress": 2}
    >>> delete = make_account_deleter(
    ...     user_store=users, credentials_changed=ended.append, user_data=data
    ... )
    >>> delete("a@x.io")
    {'sessions': 0, 'user data': 1}
    >>> sorted(users), ended, sorted(data)
    (['b@x.io'], ['a@x.io', 'a@x.io'], ['b@x.io/game/progress'])
    """
    records = (
        user_store
        if isinstance(user_store, AccountRecords)
        else AccountRecords(user_store, {})
    )

    def _exact(email: str) -> dict:
        """What to tell the steps when *email* is an old key beside another account that
        reads as the same address, old or not: the last one takes what they share.

        Decided once, before the first: an account made since is no reason to spare what
        this one leaves. A key that is not listed itself is that other account, on a
        disk that ignores case.
        """
        address = _as_read(email)
        if email == address:
            return {}
        listed = {*every_key(records), *every_key(records.deletions)}
        twin = any(_as_read(key) == address for key in listed - {email})
        return {"exact": True} if twin and email in listed else {}

    def _end_sessions(email: str, exact: dict) -> dict:
        ended = credentials_changed(email, **exact)
        return {"sessions": 0, **(ended if isinstance(ended, Mapping) else {})}

    def _remove_grants(email: str, exact: bool = False) -> int:
        # A grant admits the account in either spelling of an internationalized
        # domain, so one written in the other spelling goes too, unless that
        # spelling is another account's key.
        names = {email}
        if not exact:
            names |= {o for o in account_spellings(email) if o not in user_store}
        gone = 0
        for rec in grant_store.list_all():
            if rec.get("email") in names and rec.get("app_id"):
                gone += bool(grant_store.remove_exact(rec["app_id"], rec["email"]))
        return gone

    def _of_both(remove: Callable[[str], int]) -> Callable[..., int]:
        """*remove* what is under the key, and, but for ``exact``, under it in lower
        case: apps' values and usernames are kept there."""

        def of_both(email: str, exact: bool = False) -> int:
            gone, failed = 0, []
            for key in [email] if exact else dict.fromkeys((email, email.lower())):
                try:
                    gone += int(remove(key) or 0)
                except Exception as error:  # noqa: BLE001 - do the other, then say so
                    failed.append(error)
            if failed:
                raise failed[0]
            return gone

        return of_both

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

    def _forget_limits(email: str, exact: bool = False) -> int:
        # Counted under the address as it was typed: in lower case, and in either
        # spelling of an internationalized domain, unless that is another account's.
        names = {email}
        if not exact:
            names.add(email.lower())
            names |= {o for o in account_spellings(email) if o not in user_store}
        return forget_limits(*sorted(names))

    def _forget_sign_in(email: str, exact: bool = False) -> int:
        try:
            del sign_ins[email if exact else email.lower()]
        except KeyError:
            return 0
        return 1

    def delete(
        email: str, *, keep_data: bool = False, give_up: Iterable[str] = ()
    ) -> dict:
        given_up = frozenset(give_up)
        _check_given_up(given_up)
        with records.deleting():
            removed, exact = {}, _exact(email)
            if email in records:
                removed = _end_sessions(email, exact)
            elif not records.is_being_deleted(email):
                raise KeyError(email)
            kept = records.start_deletion(email, keep_data=keep_data)
            removed = _remove_all(email, removed, exact, data=not kept)
            if exact and share_store is not None:
                _logger.warning(
                    "enlace_auth: deleting %r: shares and share links are kept under "
                    "the address %r, for the other account that reads as it. Whoever "
                    "was signed in with the old key could make some: have them looked "
                    "at.",
                    email,
                    _as_read(email),
                )
            failed = {what for what, count in removed.items() if count is None}
            if failed <= given_up:
                records.finish_deletion(email)
            else:
                records.left_behind(email, failed)
        return removed

    def _remove_all(email: str, before: dict, exact: dict, *, data: bool) -> dict:
        """Run every step; what it removed, with the sessions ended *before*."""
        try:
            removed = _end_sessions(email, exact)
        except Exception:  # noqa: BLE001 - as for the steps below
            removed = {"sessions": None}
            _logger.exception("enlace_auth: deleting %r: its sessions remain", email)
        for what, count in removed.items():
            if count is not None:
                removed[what] = count + (before.get(what) or 0)

        def by_address(remove: Callable[..., int]) -> Callable[[str], int]:
            return lambda email: remove(email, **exact)

        steps = [
            (
                "shares",
                share_store is not None and by_address(share_store.remove_account),
            ),
            ("grants", grant_store is not None and by_address(_remove_grants)),
            (
                "user data",
                data
                and user_data is not None
                and by_address(_of_both(_remove_user_data)),
            ),
            ("last sign-in", sign_ins is not None and by_address(_forget_sign_in)),
            ("passkeys", passkeys is not None and passkeys.remove_account),
            ("linked identities", identities is not None and identities.forget_account),
            (
                "handle",
                handles is not None and by_address(_of_both(handles.release_account)),
            ),
            (
                "display name",
                display_names is not None and by_address(display_names.release_account),
            ),
            ("conditions", forget_conditions),
            ("rate limits", forget_limits is not None and by_address(_forget_limits)),
        ]
        for what, step in steps:
            if not step:
                continue
            try:
                removed[what] = int(step(email) or 0)
            except Exception:  # noqa: BLE001 - do the rest, and report this one
                removed[what] = None
                _logger.exception(
                    "enlace_auth: deleting %r: could not remove its %s; its address is "
                    "held until the deletion is asked again and finishes",
                    email,
                    what,
                )
        return removed

    return delete
