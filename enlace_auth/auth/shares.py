"""Owner-granted data shares: let named users at one user's per-user data in one app.

Grants (:mod:`enlace_auth.auth.grants`) answer *may this user open this app?* A
**share** answers a different question: *may this user act on that user's data in
this app?* A share is ``(app_id, owner, grantee)`` plus an access level, and the
per-user store (:mod:`enlace_auth.stores.middleware`) honours it when a request
names an owner with ``?owner=``. The design, and why it is shaped this way, is
``misc/docs/decisions/0001-owner-granted-data-shares.md``.

Storage mirrors :class:`~enlace_auth.auth.grants.GrantStore`: a thin adapter over a
``MutableMapping`` whose keys are ``"{app_id}/{owner}/{grantee}"`` and whose values
are JSON records::

    {
        "app_id": str,
        "owner": str,              # normalized email
        "grantee": str,            # normalized email
        "access": "rw" | "ro",     # "ro" = read-only (GET)
        "label": str | None,       # how the grantee sees this space
        "prefixes": [str] | None,  # key prefixes the share reaches; None = whole store
        "granted_at": float,       # epoch seconds, UTC
        "granted_by": str | None,  # who created it (the owner, or an admin)
        "expires_at": float | None,  # epoch seconds, UTC; None = never
    }

Two rules the store enforces, so no caller can forget them:

- **A share names existing accounts only** (when ``account_exists`` is given). A
  share to an address nobody holds would be claimed by whoever registers it next.
- **A share dies with either account**: :meth:`ShareStore.remove_account` deletes
  every share an email is part of, and account deletion calls it.
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator, MutableMapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, ContextManager, Optional

from enlace_auth.auth.grants import (
    GrantError,
    _is_active,
    _normalize_email,
    _validate_app_id,
)
from enlace_auth.emails import account_spellings, resolve_account
from enlace_auth.locks import file_lock, thread_lock
from enlace_auth.stores.backends import every_key, maybe_temp_name
from enlace_auth.stores.scope import clean_prefixes, in_scope

if TYPE_CHECKING:
    from enlace_auth.auth.share_links import ShareLinkStore

#: Default of ``share(prefixes=)``: keep the existing share's prefixes (None if new).
KEEP: Any = object()

#: The access levels a share may carry: read-write, or read-only (GET).
ACCESS_LEVELS = ("rw", "ro")


#: The longest ``label`` a share may carry (the grantee sees it as the space's name).
MAX_LABEL = 80


def shares_lock(store_root) -> Callable[[], ContextManager]:
    """The lock every process that changes shares under *store_root* holds."""
    return file_lock(Path(os.path.expanduser(str(store_root))) / "shares", folder=True)


class ShareError(ValueError):
    """An invalid share. ``code`` says which: ``"no_account"``, ``"no_share"``,
    ``"wider"`` (it reaches more, or allows more, than was asked), ``"expired"`` or
    ``"invalid"``."""

    def __init__(self, message: str, *, code: str = "invalid"):
        super().__init__(message)
        self.code = code


def _email(value: str) -> str:
    try:
        return _normalize_email(value)
    except GrantError as e:
        raise ShareError(str(e).replace("grant", "share")) from None


def _check_access(access: object) -> None:
    if access not in ACCESS_LEVELS:
        raise ShareError(f"access must be one of {ACCESS_LEVELS}, not {access!r}")


def _app(value: str) -> str:
    try:
        return _validate_app_id(value)
    except GrantError as e:
        raise ShareError(str(e).replace("grant", "share")) from None


def _prefixes(given: Optional[Sequence[str]]) -> Optional[list[str]]:
    try:
        return clean_prefixes(given)
    except ValueError as e:
        raise ShareError(str(e)) from None


def _scope_of(record: dict) -> Optional[list[str]]:
    """The prefixes of a share to change; a damaged list is not for us to guess."""
    scope = record.get("prefixes")
    if scope is None or (
        isinstance(scope, list) and all(isinstance(p, str) and p for p in scope)
    ):
        return scope
    raise ShareError("The prefixes of this share are damaged: write all of them again")


def _is_complete(rec: object) -> bool:
    """True when ``rec`` carries the three keys that identify a share."""
    return isinstance(rec, dict) and all(
        isinstance(rec.get(k), str) and rec.get(k) for k in _IDENTITY_KEYS
    )


_IDENTITY_KEYS = ("app_id", "owner", "grantee")


def _is_genuine(key: object, rec: object) -> bool:
    """True when ``rec`` is a complete share stored under the key it names.

    Only a genuine record grants anything: a damaged one, or one whose fields
    disagree with its ``{app_id}/{owner}/{grantee}`` key, is ignored everywhere
    (fail closed), whatever its ``access`` says.
    """
    return (
        isinstance(rec, dict)
        and _is_complete(rec)
        and key == f"{rec['app_id']}/{rec['owner']}/{rec['grantee']}"
    )


class ShareStore:
    """Share semantics over a ``MutableMapping``.

    Args:
        backend: the per-name store (e.g. ``factory("shares")``).
        root: the filesystem directory backing ``backend``, used only to list one
            app's shares without scanning every key (as ``GrantStore`` does).
            ``None`` (a dict backend in tests) falls back to filtering all keys.
        account_exists: ``email -> bool``. When given, :meth:`share` refuses an
            owner or grantee with no account. ``None`` skips the check (tests).
        lock: held from the read to the write of every change. The default holds in this
            process only; the platform's is :func:`shares_lock`.
    """

    def __init__(
        self,
        backend: MutableMapping,
        *,
        root: Optional[Path] = None,
        account_exists: Optional[Callable[[str], bool]] = None,
        links: Optional["ShareLinkStore"] = None,
        lock: Optional[Callable[[], ContextManager]] = None,
    ):
        self._lock = lock or thread_lock()
        self.links = links  # share links die with their owner's account too
        self._store = backend
        self._root = Path(root) if root is not None else None
        self._account_exists = account_exists

    @staticmethod
    def _key(app_id: str, owner: str, grantee: str) -> str:
        return f"{app_id}/{owner}/{grantee}"

    def share(
        self,
        app_id: str,
        owner: str,
        grantee: str,
        *,
        access: str = KEEP,
        label: Optional[str] = None,
        expires_at: Optional[float] = None,
        granted_by: Optional[str] = None,
        prefixes: Optional[Sequence[str]] = KEEP,
        now: Optional[float] = None,
    ) -> dict:
        """Create or replace the share ``owner`` → ``grantee`` in ``app_id``.

        ``access`` and ``prefixes`` left out are those of the share that is there: it
        is never widened by leaving something out. A new share is ``"rw"``, on the
        whole store.

        ``expires_at`` is epoch seconds UTC or ``None``; turn a date string into it
        with :func:`enlace_auth.auth.grants.parse_expires_at` first.
        """
        with self._lock():
            return self._share(
                app_id,
                owner,
                grantee,
                access=access,
                label=label,
                expires_at=expires_at,
                granted_by=granted_by,
                prefixes=prefixes,
                now=now,
            )

    def _share(
        self,
        app_id: str,
        owner: str,
        grantee: str,
        *,
        access: str = KEEP,
        label: Optional[str] = None,
        expires_at: Optional[float] = None,
        granted_by: Optional[str] = None,
        prefixes: Optional[Sequence[str]] = KEEP,
        now: Optional[float] = None,
    ) -> dict:
        """:meth:`share`, for who holds the lock."""
        app_id, owner, grantee = _app(app_id), _email(owner), _email(grantee)
        if self._account_exists is not None:
            # Store the share under the grantee's actual key: an address written
            # with a punycode domain names the account keyed in Unicode (or the
            # reverse). The owner is a session's own key (or an admin's exact
            # pick) and is never resolved; nor is the grantee when a share is
            # read, since there it is a session's own key, compared exactly.
            grantee = self._account(grantee)
        if owner == grantee:
            raise ShareError("An owner cannot share with themselves.")
        if access is not KEEP:
            _check_access(access)

        def check_accounts() -> None:
            exists = self._account_exists or (lambda account: True)
            if missing := [e for e in (owner, grantee) if not exists(e)]:
                raise ShareError(
                    f"No account for {', '.join(missing)}; "
                    "a share names existing accounts only.",
                    code="no_account",
                )

        check_accounts()
        label = (label or "").strip() or None
        if label is not None and len(label) > MAX_LABEL:
            raise ShareError(f"label is longer than {MAX_LABEL} characters")
        previous = self.get(app_id, owner, grantee)
        if access is KEEP:
            access = "rw" if previous is None else previous.get("access")
            if access not in ACCESS_LEVELS:  # a damaged record: not for us to guess
                raise ShareError(f"say the access: one of {ACCESS_LEVELS}")
        if prefixes is KEEP:
            scope = previous.get("prefixes") if previous else None
        elif prefixes == [] and previous and previous.get("prefixes") == []:
            scope = []  # written back as it was read
        else:
            scope = _prefixes(prefixes)
        record = {
            "app_id": app_id,
            "owner": owner,
            "grantee": grantee,
            "access": access,
            "label": label,
            "prefixes": scope,
            "granted_at": time.time() if now is None else now,
            "granted_by": granted_by or None,
            "expires_at": expires_at,
        }
        key = self._key(app_id, owner, grantee)
        self._store[key] = record
        try:
            check_accounts()  # one deleted meanwhile may be past removing its shares
        except ShareError:
            with suppress(KeyError):
                del self._store[key]
            raise
        return record

    def _account(self, typed: str) -> str:
        """The account a typed address names, as :meth:`share` stores it."""
        if self._account_exists is None:
            return typed
        return resolve_account(typed, self._account_exists) or typed

    def add_prefix(
        self,
        app_id: str,
        owner: str,
        grantee: str,
        prefix: str,
        *,
        access: Optional[str] = None,
        now: Optional[float] = None,
    ) -> dict:
        """Let the share reach one more prefix; its other fields stay as they are.

        Two at once are both kept. A share of the whole store stays one. Where there is
        no share, one of this prefix is made with *access*.

        A :exc:`ShareError` without *access* where there is no share (``"no_share"``),
        when the share has expired (``"expired"``: nobody would reach the prefix), and
        when *access* is ``"ro"`` and the share allows writing (``"wider"``): one share
        has one access, and the prefix would be given with more than was asked.
        """
        if access is not None:
            _check_access(access)
        app_id, owner, grantee = _app(app_id), _email(owner), _email(grantee)
        [prefix] = _prefixes([prefix])
        grantee = self._account(grantee)
        with self._lock():
            record = self.get(app_id, owner, grantee)
            if record is None:
                if access is None:
                    raise ShareError("Share not found", code="no_share")
                return self._share(
                    app_id,
                    owner,
                    grantee,
                    access=access,
                    prefixes=[prefix],
                    granted_by=owner,
                    now=now,
                )
            scope = _scope_of(record)
            if not _is_active(record, time.time() if now is None else now):
                raise ShareError(
                    "This share has expired: write it again, with a later date",
                    code="expired",
                )
            if scope == [] and access is not None:
                record = {**record, "access": access}  # nothing is given with it yet
            elif access == "ro" and record.get("access") != "ro":
                raise ShareError(
                    "This share allows writing: write it again to make all of it "
                    "read-only",
                    code="wider",
                )
            if scope is None or prefix in scope:
                return record
            record = {**record, "prefixes": _prefixes([*scope, prefix])}
            self._store[self._key(app_id, owner, grantee)] = record
            return record

    def remove_prefix(self, app_id: str, owner: str, grantee: str, prefix: str) -> dict:
        """Take one prefix out of the share.

        Without its last one it reaches nothing, and stays until it is revoked: a
        :meth:`share` that says no prefixes keeps those there are, and with no share to
        keep them from, it would open the whole store.

        A :exc:`ShareError` when the grantee would reach *prefix* all the same
        (``"wider"``), and when it is not one of the share's (``"no_share"``).
        """
        app_id, owner, grantee = _app(app_id), _email(owner), _email(grantee)
        [prefix] = _prefixes([prefix])
        with self._lock():
            found = (
                (g, self.get(app_id, owner, g)) for g in account_spellings(grantee)
            )
            grantee, record = next((f for f in found if f[1]), (grantee, None))
            if record is None:
                raise ShareError("Share not found", code="no_share")
            scope = _scope_of(record)
            if scope is None:
                raise ShareError("The whole store is shared", code="wider")
            for wider in scope:
                if wider != prefix and in_scope(prefix, [wider]):
                    raise ShareError(
                        f"{wider!r} is shared too, and {prefix!r} is in it",
                        code="wider",
                    )
            if prefix not in scope:
                raise ShareError(f"{prefix!r} is not shared by itself", code="no_share")
            record = {**record, "prefixes": [p for p in scope if p != prefix]}
            self._store[self._key(app_id, owner, grantee)] = record
            return record

    def get(self, app_id: str, owner: str, grantee: str) -> Optional[dict]:
        try:
            key = self._key(_app(app_id), _email(owner), _email(grantee))
            value = self._store[key]
        except (KeyError, ShareError):
            return None
        return value if _is_genuine(key, value) else None

    def revoke(
        self,
        app_id: str,
        owner: str,
        grantee: str,
        *,
        widen_owner: bool = False,
        widen_grantee: bool = False,
        first_only: bool = False,
    ) -> list[tuple[str, str]]:
        """Delete the share ``owner`` -> ``grantee``; return the ``(owner, grantee)``
        pairs removed (empty, so falsy, when there was none).

        A side that was *typed* (an admin's pick, a URL segment) may be widened
        to both canonical spellings of its address, as :meth:`share` resolved it
        when the share was made. Never widen a side that is the caller's own
        session key: its other spelling may be someone else's account.

        With *first_only*, stop at the first share found, trying the spellings
        as written first: a user naming one owner or grantee means one account,
        though the two spellings may be two accounts. An admin revokes both.
        """
        try:
            app_id, owner, grantee = _app(app_id), _email(owner), _email(grantee)
        except ShareError:
            return []
        owners = account_spellings(owner) if widen_owner else (owner,)
        grantees = account_spellings(grantee) if widen_grantee else (grantee,)
        removed = []
        with self._lock():
            for o in owners:
                for g in grantees:
                    try:
                        del self._store[self._key(app_id, o, g)]
                    except KeyError:
                        continue
                    removed.append((o, g))
                    if first_only:
                        return removed
        return removed

    def access(
        self, app_id: str, owner: str, grantee: str, *, now: Optional[float] = None
    ) -> Optional[str]:
        """``"rw"``, ``"ro"`` or ``None``: what ``grantee`` may do with the data."""
        record = self.get(app_id, owner, grantee)
        now = time.time() if now is None else now
        if record is None or not _is_active(record, now):
            return None
        return record.get("access") if record.get("access") in ACCESS_LEVELS else None

    def scope(
        self, app_id: str, owner: str, grantee: str, *, now: Optional[float] = None
    ) -> Optional[list[str]]:
        """The key prefixes ``grantee``'s share reaches: ``None`` is the whole store,
        a list is those prefixes only. A malformed ``prefixes`` field reaches nothing
        (``[]``), and so does no active share (fail closed)."""
        record = self.get(app_id, owner, grantee)
        now = time.time() if now is None else now
        if record is None or not _is_active(record, now):
            return []
        prefixes = record.get("prefixes")
        if prefixes is None:
            return None
        if isinstance(prefixes, list) and all(
            isinstance(p, str) and p for p in prefixes
        ):
            return list(prefixes)
        return []

    def granted(
        self, app_id: str, owner: str, *, now: Optional[float] = None
    ) -> list[dict]:
        """Every share ``owner`` made in ``app_id``, each with ``"active"``."""
        app_id, owner = _app(app_id), _email(owner)
        now = time.time() if now is None else now
        return [
            {**rec, "active": _is_active(rec, now)}
            for rec in self._records(app_id)
            if rec.get("owner") == owner
        ]

    def received(
        self, app_id: str, grantee: str, *, now: Optional[float] = None
    ) -> list[dict]:
        """The **active** shares made to ``grantee`` in ``app_id`` that reach
        something."""
        app_id, grantee = _app(app_id), _email(grantee)
        now = time.time() if now is None else now
        return [
            rec
            for rec in self._records(app_id)
            if rec.get("grantee") == grantee
            and _is_active(rec, now)
            and rec.get("prefixes") != []
        ]

    def list_all(self) -> list[dict]:
        """Every share in every app. Admin-only, infrequent.

        Only genuine records are listed (see :func:`_is_genuine`): a record that is
        damaged, or disagrees with its key, grants nothing, and callers can index
        ``app_id``, ``owner`` and ``grantee`` on what they get.
        """
        return [rec for key, rec in self._scan() if _is_genuine(key, rec)]

    def remove_account(self, email: str, *, exact: bool = False) -> int:
        """Delete every share ``email`` is part of, either side. Returns how many.

        Anything stored under a key ``{app_id}/{owner}/{grantee}`` that names
        ``email`` goes, whatever the record holds (a damaged or null record
        included), and so does a complete record whose fields name ``email``.
        Account deletion never raises on a damaged record.

        Shares are kept under the address in lower case. *exact* takes *email* as it is,
        for an account whose key reads as another account's: those are the other's.
        """
        try:
            email = email if exact else _email(email)
        except ShareError:
            return 0
        gone = self.links.remove_account(email) if self.links is not None else 0
        with self._lock():
            return gone + self._remove_account(email)

    def _remove_account(self, email: str) -> int:
        gone = 0
        for key in every_key(self._store):
            parts = key.split("/") if isinstance(key, str) else []
            named = len(parts) == 3 and email in parts[1:]
            if not named:
                try:
                    rec = self._store[key]
                except Exception:
                    continue
                named = _is_complete(rec) and email in (rec["owner"], rec["grantee"])
            if named:
                try:
                    del self._store[key]
                except KeyError:
                    continue
                gone += 1
        return gone

    def _scan(self) -> Iterator[tuple[str, dict]]:
        """``(key, record)`` for every share-shaped record, complete or not: a dict
        with a ``grantee``, or one under an ``{app_id}/{owner}/{grantee}`` key."""
        for key in list(self._store):
            try:
                rec = self._store[key]
            except KeyError:
                continue
            if not isinstance(rec, dict):
                continue
            if "grantee" in rec or (isinstance(key, str) and key.count("/") == 2):
                yield key, rec

    def _records(self, app_id: str) -> Iterator[dict]:
        for key in self._keys_for_app(app_id):
            try:
                rec = self._store[key]
            except KeyError:
                continue
            if _is_genuine(key, rec):
                yield rec

    def _keys_for_app(self, app_id: str) -> Iterator[str]:
        """The ``{app_id}/{owner}/{grantee}`` keys of one app (a directory scan)."""
        if self._root is not None:
            app_dir = self._root / app_id
            if not app_dir.is_dir():
                return
            for owner_dir in app_dir.iterdir():
                if not owner_dir.is_dir():
                    continue
                for child in owner_dir.iterdir():
                    if child.is_file() and not maybe_temp_name(child.name):
                        yield f"{app_id}/{owner_dir.name}/{child.name}"
            return
        prefix = f"{app_id}/"
        for key in list(self._store):
            if isinstance(key, str) and key.startswith(prefix):
                yield key
