"""The handle registry: which account holds which handle, kept unique under a lock.

Two mappings, each a plain ``MutableMapping`` (a ``dict`` in tests, the platform's
file store in production):

- ``handles``: uniqueness key -> ``{"handle", "account", "at", "released_at"}``,
  public names only. A live entry has ``released_at`` ``None``. A released one keeps
  the name out of reach for *quarantine_seconds*: after a rename it still names its
  old account (who may take it back, and whose old links resolve to the new name);
  after an account deletion its ``account`` is ``None`` (the email is erased).
- ``owners``: account -> ``{"handle", "chosen", "at", "changed_at", "previous"}``.
  ``chosen`` is ``False`` for a private default the account has not confirmed: a
  frontend shows its "choose your username" step, and nobody else can see it.

A name is public only while both halves agree: a live ``handles`` entry naming the
account, and the account's chosen record naming that key. Writes are ordered so
that an interrupted one leaves at most one half, which every read ignores: never
two owners, never a name freed before its quarantine.

Uniqueness: every write runs under *lock* (a context manager). The default is a
process-local ``threading.Lock``; the platform passes :func:`file_lock`, which holds
across worker processes on one host. A store with a conditional write (S3
``If-None-Match``, a database unique index) is the replacement for a multi-host
deployment.

>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True, clock=lambda: 0.0)
>>> reg.ensure("ann.lee@example.com")
{'handle': 'ann.lee', 'chosen': False}
>>> reg.ensure("annlee@example.org")["handle"]   # private defaults do not collide
'annlee'
>>> reg.claim("annlee@example.org", "Ann_Music")
{'handle': 'ann_music', 'chosen': True}
>>> reg.account_of("@annmusic")
'annlee@example.org'
>>> reg.handle_of("ann.lee@example.com") is None   # an unconfirmed default is private
True
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Callable, Iterable, Iterator, MutableMapping
from pathlib import Path
from typing import ContextManager, Optional

from enlace_auth.handles.core import (
    DEFAULT_POLICY,
    HandlePolicy,
    base_from_email,
    candidates,
    handle_problem,
    is_well_formed,
    normalize,
    suggestions,
    uniqueness_key,
)

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

__all__ = ["HandleError", "HandleRegistry", "file_lock", "make_handle_registry"]

DAY = 86400.0


class HandleError(ValueError):
    """A handle could not be set. *code* says why, *message* says it to a person.

    Codes: ``invalid``, ``reserved``, ``taken``, ``cooldown``, ``no-account``,
    ``exhausted``.
    """

    def __init__(self, code: str, message: str, *, suggestions: list = ()):
        super().__init__(message)
        self.code = code
        self.message = message
        self.suggestions = list(suggestions)


def file_lock(path) -> Callable[[], ContextManager]:
    """A lock factory over ``flock`` on *path*: exclusive across processes on a host.

    Each call returns a fresh context manager. Without ``fcntl`` (Windows) it falls
    back to a process-local lock.
    """
    path = Path(os.path.expanduser(str(path)))
    local = threading.Lock()

    @contextlib.contextmanager
    def hold():
        with local:  # flock is per open file; threads in one process share it
            if fcntl is None:  # pragma: no cover
                yield
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)  # releases the flock

    return hold


def _thread_lock() -> Callable[[], ContextManager]:
    lock = threading.Lock()
    return lambda: lock


class HandleRegistry:
    """Handles of accounts: assign defaults, claim, rename, release, look up.

    A default handle (made from the email) is *private* until its account confirms
    or changes it: it lives only in the account's own ``owners`` record, never in
    ``handles``. So lookups, the availability check, timings and other accounts'
    defaults are all unaffected by it, two accounts may hold the same private
    default, and confirming one is an ordinary claim that can find the name taken.
    A handle made from an email gives part of the address away, so it is published
    only by its owner's own action (GDPR Art. 25(2); see
    ``misc/docs/research/general/usernames.md``).

    :param handles: uniqueness key -> public name entry (see the module docstring)
    :param owners: account -> its handle record
    :param policy: the rules (:class:`~enlace_auth.handles.core.HandlePolicy`)
    :param lock: a zero-argument factory of a context manager held around writes
    :param account_exists: whether an account exists; checked under the lock, so
        nothing is written for an account deleted meanwhile
    :param quarantine_seconds: how long a released public name stays out of others'
        reach (a renamed one redirects meanwhile)
    :param rename_cooldown_seconds: the least time between two public names (the
        first choice is free)
    :param stale_grace_seconds: how long after first seeing it :meth:`sweep`
        leaves an entry an interrupted claim left behind (so a retry, or a
        repair of a damaged record, still finds it)
    :param screen: ``handle -> reason or None``; a claim the screen flags is held
        for an admin's review instead of published (see
        :mod:`~enlace_auth.handles.screen`). ``None`` screens nothing.
    :param clock: the time, in epoch seconds
    """

    def __init__(
        self,
        handles: MutableMapping,
        owners: MutableMapping,
        *,
        policy: HandlePolicy = DEFAULT_POLICY,
        lock: Optional[Callable[[], ContextManager]] = None,
        account_exists: Callable[[str], bool] = lambda account: False,
        quarantine_seconds: float = 90 * DAY,
        rename_cooldown_seconds: float = 30 * DAY,
        stale_grace_seconds: float = DAY,
        screen: Optional[Callable[[str], Optional[str]]] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.handles = handles
        self.owners = owners
        self.policy = policy
        self._lock = lock or _thread_lock()
        self._account_exists = account_exists
        self.quarantine_seconds = quarantine_seconds
        self.rename_cooldown_seconds = rename_cooldown_seconds
        self.stale_grace_seconds = stale_grace_seconds
        self.screen = screen
        self._clock = clock

    # ------------------------------------------------------------------ reads

    def _owner_record(self, account: Optional[str]) -> Optional[dict]:
        if not account:
            return None
        try:
            record = self.owners[account]
        except KeyError:
            return None
        return record if isinstance(record, dict) and record.get("handle") else None

    def _entry(self, key: str) -> Optional[dict]:
        try:
            entry = self.handles[key]
        except KeyError:
            return None
        return entry if isinstance(entry, dict) else None

    def _live_owner(self, key: str) -> Optional[str]:
        """The account that holds *key* publicly now, checked both ways, or ``None``.

        The entry must be live and name the account, AND the account's record must
        be chosen and name the same key. Either half alone is a write that was
        interrupted, and counts for nothing.
        """
        entry = self._entry(key)
        if not entry or entry.get("released_at") is not None:
            return None
        account = entry.get("account")
        record = self._owner_record(account)
        if not record or not record.get("chosen"):
            return None
        if uniqueness_key(record["handle"]) != key:
            return None
        return account

    def _holder(self, key: str, now: float) -> Optional[str]:
        """Who keeps *key* from others: its public owner, or its last owner while
        the name is in quarantine (``""`` for a deleted account); ``None`` if free."""
        live = self._live_owner(key)
        if live:
            return live
        entry = self._entry(key)
        if entry and _held_by_platform(entry):
            return ""  # an admin blocked it (a moderation rename): nobody's
        if entry and self._under_review(key, entry):
            return entry["account"]
        start = self._quarantine_start(key, entry) if entry else None
        if start is None or now - start >= self.quarantine_seconds:
            return None  # free, a stale half-write, or a quarantine that is over
        return entry.get("account") or ""

    def _under_review(self, key: str, entry: dict) -> bool:
        """Whether *key* is held for an admin's review: the entry says so AND its
        account's record names it as pending (either half alone is a write that
        was interrupted, and counts for nothing)."""
        if not entry.get("review") or entry.get("released_at") is not None:
            return False
        pending = self._pending(entry.get("account"))
        return pending is not None and uniqueness_key(pending["handle"]) == key

    def _pending(self, account: Optional[str]) -> Optional[dict]:
        record = self._owner_record(account)
        pending = record.get("pending") if record else None
        return pending if isinstance(pending, dict) and pending.get("handle") else None

    def _quarantine_start(self, key: str, entry: dict) -> Optional[float]:
        """When *key*'s quarantine began, or ``None`` if it is not in one.

        Its ``released_at``; or, for an entry a take-back of a quarantined name left
        behind when it died after step 1 of :meth:`_publish` (it reads as not
        public), the ``resumed_from`` time that step kept: the name stays held.
        """
        released = entry.get("released_at")
        if released is not None:
            return float(released)
        resumed = entry.get("resumed_from")
        if resumed is None or self._live_owner(key) is not None:
            return None
        # Only in the shape such a crash leaves: the account still remembers the
        # name as an earlier one and holds another. (A take-back that published
        # keeps the field; a damaged record then takes the stale-entry path.)
        record = self._owner_record(entry.get("account"))
        if (
            record
            and key in record.get("previous", [])
            and uniqueness_key(record["handle"]) != key
        ):
            return float(resumed)
        return None

    def _is_public(self, account: str, record: Optional[dict]) -> bool:
        return bool(
            record
            and record.get("chosen")
            and self._live_owner(uniqueness_key(record["handle"])) == account
        )

    def record_of(self, account: str) -> Optional[dict]:
        """``{"handle", "chosen"}`` of *account*, for the account itself.

        ``chosen`` is true only while the name is really published (so a write
        interrupted half-way shows as not chosen, and the account confirms again).
        """
        record = self._owner_record(account)
        if record is None:
            return None
        return {"handle": record["handle"], "chosen": self._is_public(account, record)}

    def handle_of(self, account: str) -> Optional[str]:
        """The public handle of *account*: ``None`` until it has confirmed one."""
        record = self._owner_record(account)
        return record["handle"] if self._is_public(account, record) else None

    def handles_of(self, accounts: Iterable[str]) -> dict:
        """``{account: handle}`` for each of *accounts* with a public handle."""
        out = {}
        for account in dict.fromkeys(accounts):
            handle = self.handle_of(account)
            if handle:
                out[account] = handle
        return out

    def account_of(self, handle: str) -> Optional[str]:
        """The account holding *handle* publicly (any spelling of it), or ``None``."""
        if not is_well_formed(handle):
            return None
        return self._live_owner(uniqueness_key(handle))

    def resolve(self, handle: str) -> Optional[dict]:
        """``{"handle": current}`` for *handle*, following a recent rename.

        A name its account renamed away from, still in quarantine, resolves to that
        account's current handle with ``"renamed_from"``; a deleted account's name,
        a private default, or an unknown one resolves to ``None``.

        >>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
        >>> _ = reg.claim("a@example.com", "first")
        >>> _ = reg.claim("a@example.com", "second", force=True)
        >>> reg.resolve("FIRST")
        {'handle': 'second', 'renamed_from': 'first'}
        """
        if not is_well_formed(handle):
            return None
        key = uniqueness_key(handle)
        live = self._live_owner(key)
        if live:
            return {"handle": self._owner_record(live)["handle"]}
        entry = self._entry(key)
        start = self._quarantine_start(key, entry) if entry else None
        if start is not None and self._clock() - start < self.quarantine_seconds:
            current = self.handle_of(entry.get("account") or "")
            if current:
                return {"handle": current, "renamed_from": entry["handle"]}
        return None

    def is_free(self, handle: str, *, account: Optional[str] = None) -> bool:
        """Whether *handle* could be claimed by *account* (by anyone, if ``None``)."""
        holder = self._holder(uniqueness_key(handle), self._clock())
        return holder is None or (account is not None and holder == account)

    def check(self, wanted: str, *, account: Optional[str] = None) -> dict:
        """What a "choose your username" field shows while the person types.

        ``{"handle", "available", "problem", "code", "suggestions"}``: *handle* is
        the normalised form (show it as the preview), *problem* a sentence or
        ``None``, *code* one of :class:`HandleError`'s codes or ``None``.

        >>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
        >>> _ = reg.claim("thorwhalen@example.com", "thorwhalen")
        >>> reg.check("Thor.Whalen")["suggestions"]
        ['thor.whalen1', 'thor.whalen2', 'thor.whalen3']
        """
        handle = normalize(wanted)
        problem = handle_problem(handle, policy=self.policy)
        code = None
        if problem:
            code = "reserved" if problem.endswith("reserved.") else "invalid"
        elif not self.is_free(handle, account=account):
            problem, code = "This name is taken.", "taken"
        elif self.screen is not None and self.screen(handle):
            # still available: the claim holds it for a moderator, not refuses
            return {
                "handle": handle,
                "available": True,
                "problem": None,
                "code": "review",
                "note": _CHECK_REVIEW_NOTE,
                "suggestions": self._suggest(handle, account),
            }
        return {
            "handle": handle,
            "available": problem is None,
            "problem": problem,
            "code": code,
            "suggestions": (
                self._suggest(handle, account) if code in ("taken", "reserved") else []
            ),
        }

    def _suggest(self, handle: str, account: Optional[str]) -> list:
        def usable(h: str) -> bool:
            return self.is_free(h, account=account) and not (
                self.screen is not None and self.screen(h)
            )

        return suggestions(handle, usable, policy=self.policy)

    def __iter__(self) -> Iterator[tuple]:
        """``(account, handle, chosen)`` for each account with a handle."""
        for account in list(self.owners):
            record = self.record_of(account)
            if record:
                yield account, record["handle"], record["chosen"]

    # ----------------------------------------------------------------- writes

    def _default_for(self, account: str, now: float) -> str:
        """The first default for *account* not held publicly. Private defaults of
        other accounts are ignored on purpose: avoiding them would tell this account
        that some other email's local part folds to that name."""
        base = base_from_email(account, policy=self.policy)
        tries = self.policy.max_sequential + 1 + self.policy.random_tries
        for handle in candidates(base, policy=self.policy, tries=tries):
            if self._holder(uniqueness_key(handle), now) is None:
                return handle
        raise HandleError("exhausted", "Could not find a free username; try another.")

    def ensure(self, account: str, *, missing_ok: bool = False) -> Optional[dict]:
        """The handle record of *account*, giving it a private default if needed.

        The default is the email's local part, then ``1``, ``2`` ... until a name no
        one holds publicly (:func:`~enlace_auth.handles.core.candidates`). A private
        default that someone has since published is replaced by the next one. An
        account that does not exist gets nothing: ``None`` with *missing_ok*, else
        :class:`HandleError` ``no-account``.
        """
        record = self.record_of(account)
        if record and (
            record["chosen"] or self.is_free(record["handle"], account=account)
        ):
            return record
        with self._lock():
            if not self._account_exists(account):  # under the lock: not mid-deletion
                if missing_ok:
                    return None
                raise HandleError("no-account", "There is no such account.")
            now = self._clock()
            record = self._owner_record(account)
            if record and (
                self._is_public(account, record)
                or self._holder(uniqueness_key(record["handle"]), now)
                in (None, account)
            ):
                return self.record_of(account)
            previous = list(record.get("previous", [])) if record else []
            handle = self._default_for(account, now)
            self.owners[account] = {
                **_carried(record, also=("pending",)),
                "handle": handle,
                "chosen": False,
                "at": record.get("at", now) if record else now,
                "changed_at": record.get("changed_at") if record else None,
                "previous": previous,
            }
            return {"handle": handle, "chosen": False}

    def claim(self, account: str, wanted: str, *, force: bool = False) -> dict:
        """Publish *wanted* as *account*'s handle (also: confirm its default).

        The first public name is free; changing it waits
        *rename_cooldown_seconds* after the last change, and the old name stays
        with the account for the quarantine (it redirects). Raises
        :class:`HandleError`; a ``taken`` one carries suggestions.

        *force* is :meth:`admin_rename` with every override (reserved names,
        quarantined names), kept for existing callers; an admin should name the
        overrides it means.
        """
        if force:
            return self.admin_rename(
                account, wanted, skip_reserved=True, take_quarantined=True
            )
        return self._claim(account, wanted)

    def admin_rename(
        self,
        account: str,
        wanted: str,
        *,
        skip_reserved: bool = False,
        take_quarantined: bool = False,
        block_old: bool = False,
        reason: str = "",
    ) -> dict:
        """An admin gives *account* the public handle *wanted*.

        Never subject to the cooldown, and it does not start one: the account can
        still change the name itself as if the admin had not. Never takes a name
        another account holds publicly. The account sees a notice (see
        :meth:`notice_of`) naming the old and new names and *reason*.

        :param skip_reserved: allow a reserved name (``admin``, a group's name)
        :param take_quarantined: allow a name another account renamed away from,
            or a deleted account's, while it is still in quarantine
        :param block_old: a moderation rename: the old public name is blocked for
            everyone (it neither redirects nor frees) until :meth:`unblock`
        :param reason: shown to the account in the notice

        >>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
        >>> _ = reg.claim("a@example.com", "rude")
        >>> reg.admin_rename("a@example.com", "polite", block_old=True)
        {'handle': 'polite', 'chosen': True}
        >>> reg.is_free("rude"), reg.resolve("rude")
        (False, None)
        >>> reg.notice_of("a@example.com")["kind"]
        'renamed'
        """
        return self._claim(
            account,
            wanted,
            admin=True,
            skip_reserved=skip_reserved,
            take_quarantined=take_quarantined,
            block_old=block_old,
            reason=reason,
        )

    def _claim(
        self,
        account: str,
        wanted: str,
        *,
        admin: bool = False,
        skip_reserved: bool = False,
        take_quarantined: bool = False,
        block_old: bool = False,
        reason: str = "",
    ) -> dict:
        handle = normalize(wanted)
        problem = handle_problem(handle, policy=self.policy)
        if problem and not (skip_reserved and problem.endswith("reserved.")):
            code = "reserved" if problem.endswith("reserved.") else "invalid"
            raise HandleError(code, problem)
        key = uniqueness_key(handle)
        with self._lock():
            if not self._account_exists(account):  # under the lock: not mid-deletion
                raise HandleError("no-account", "There is no such account.")
            now = self._clock()
            current = self._owner_record(account)
            public = self._is_public(account, current)
            live = self._live_owner(key)
            holder = self._holder(key, now)
            entry = self._entry(key) or {}
            taken = live not in (None, account) or (
                holder not in (None, account)
                and not (take_quarantined and not _held_by_platform(entry))
            )
            if not taken:
                changing = bool(
                    current
                    and current.get("chosen")
                    and uniqueness_key(current["handle"]) != key
                )
                # The retry of a claim that died after step 1 of _publish: it
                # passed the cooldown before writing that entry.
                pending = self._entry(key) or {}
                in_flight = (
                    pending.get("account") == account
                    and pending.get("released_at") is None
                )
                last = self._last_change(account, current) if changing else 0
                if changing and last and not in_flight and not admin:
                    # (no last change: only admins have named it so far)
                    wait = last + self.rename_cooldown_seconds - now
                    if wait > 0:
                        days = max(1, int(-(-wait // DAY)))
                        keep = (
                            ""
                            if public
                            else f" Until then you can keep @{current['handle']}."
                        )
                        raise HandleError(
                            "cooldown",
                            "You changed your username recently. "
                            f"You can change it again in {days} "
                            f"day{'s' * (days > 1)}.{keep}",
                        )
                # a name the account already holds (public, or its own in
                # quarantine) was public before: it is not screened again
                own = pending.get("account") == account and not self._is_held_entry(
                    key, pending, account
                )
                if not admin and not own and self.screen is not None:
                    flagged = self.screen(handle)
                    if flagged:
                        self._hold_for_review(account, handle, current, now, flagged)
                        raise HandleError("review", _REVIEW_MESSAGE)
                old = current["handle"] if public else None
                if admin and old is None and self._half_released(current, key):
                    old = current["handle"]  # a retry after step 2: name it
                notice = _notice("renamed", old, handle, now, reason) if admin else None
                return self._publish(
                    account,
                    handle,
                    current,
                    public,
                    now,
                    admin=admin,
                    block_old=admin and block_old,
                    block_reason=reason,
                    notice=notice,
                )
        if admin and live in (None, account):
            if _held_by_platform(entry):
                raise HandleError("taken", "This name is blocked; unblock it first.")
            raise HandleError(
                "taken", "This name is in quarantine for another account."
            )
        # computed outside the lock: up to a few hundred lookups
        raise HandleError(
            "taken", "This name is taken.", suggestions=self._suggest(handle, account)
        )

    def _last_change(self, account: str, current: dict) -> float:
        """When *account* last changed its public name, for the cooldown.

        Its record's ``changed_at``, or later: a rename interrupted after it put
        the recorded name into quarantine (step 2 of :meth:`_publish`) left that
        time on the entry, not on the record, and still counts as a change.
        """
        last = float(current.get("changed_at") or 0)
        entry = self._entry(uniqueness_key(current["handle"]))
        if entry and entry.get("account") == account and entry.get("released_at"):
            last = max(last, float(entry["released_at"]))
        return last

    def _is_stale(self, key: str, entry: dict) -> bool:
        """A live entry its account's record does not agree with: a claim that
        died after step 1 of :meth:`_publish`. Reads already ignore it."""
        return (
            entry.get("released_at") is None
            and not _held_by_platform(entry)
            and not self._under_review(key, entry)
            and self._live_owner(key) is None
        )

    def _publish(
        self,
        account: str,
        handle: str,
        current: Optional[dict],
        public: bool,
        now,
        *,
        admin: bool = False,
        block_old: bool = False,
        block_reason: str = "",
        notice: Optional[dict] = None,
        keep_review: bool = False,
    ) -> dict:
        """Write a public name. Under the lock; the order bounds a crash's harm.

        1. the new entry (alone, it is a stale half-write: reads ignore it);
        2. the old public name into quarantine, still the account's (alone, the
           account looks unconfirmed and confirms again; the name is never freed
           early); with *block_old*, blocked for everyone in that same write;
        3. the account's record, with *notice* (now both halves agree).
        """
        key = uniqueness_key(handle)
        existing = self._entry(key)
        resumed = None
        if existing and existing.get("account") == account:
            # taking back its own quarantined name: if this write is all that
            # lands, the name must stay held, not read as a free stale entry
            resumed = self._quarantine_start(key, existing)
        entry = {"handle": handle, "account": account, "at": now, "released_at": None}
        if keep_review:
            entry["review"] = True
        if resumed is not None:
            entry["resumed_from"] = resumed
        self.handles[key] = entry
        previous = list(current.get("previous", [])) if current else []
        old_key = uniqueness_key(current["handle"]) if current else None
        old = self._entry(old_key) if old_key and old_key != key else None
        if old and old.get("account") == account and block_old and public:
            # a moderation rename: the old name is nobody's, in one write
            self.handles[old_key] = _blocked_entry(old, old_key, now, block_reason)
            previous = [k for k in previous if k != old_key]
        elif old and old.get("account") == account:
            # the old public name (or one a crash left quarantined) stays the
            # account's for the quarantine, and is remembered to release it
            if old.get("released_at") is None:
                self.handles[old_key] = {**old, "at": now, "released_at": now}
            previous = [k for k in previous if k != old_key] + [old_key]
        for dropped in previous[:-_MAX_PREVIOUS]:  # forgotten: erase the account
            entry = self._entry(dropped)
            if entry and entry.get("account") == account:
                self.handles[dropped] = {**entry, "account": None}
        previous = previous[-_MAX_PREVIOUS:]
        same = public and old_key == key
        # an admin's rename leaves the account's own cooldown where it was
        if same or admin:
            changed_at = current.get("changed_at") if current else None
        else:
            changed_at = now
        self.owners[account] = {
            **_carried(current),
            "handle": handle,
            "chosen": True,
            "at": current.get("at", now) if current else now,
            "changed_at": changed_at,
            "previous": previous,
            **({"notice": notice} if notice else {}),
        }
        self._drop_held(account, current, keep=key)
        return {"handle": handle, "chosen": True}

    def _half_released(self, record: Optional[dict], new_key: Optional[str]) -> bool:
        """Whether *record* still claims a name an interrupted admin change has
        already taken from it (its entry names no account any more)."""
        if not record or not record.get("chosen"):
            return False
        key = uniqueness_key(record["handle"])
        entry = self._entry(key)
        return key != new_key and bool(entry) and entry.get("account") is None

    def _hold_for_review(
        self, account: str, handle: str, current: Optional[dict], now, reason: str
    ) -> None:
        """Hold *handle* for *account* until an admin approves or rejects it.

        1. the held entry (alone, a stale half-write: reads ignore it);
        2. the record's ``pending`` (now both halves agree: nobody else can take
           it); the account keeps its current name meanwhile;
        3. a name held earlier for review is let go.
        """
        key = uniqueness_key(handle)
        self.handles[key] = {
            "handle": handle,
            "account": account,
            "at": now,
            "released_at": None,
            "review": True,
        }
        base = current or {
            "handle": self._default_for(account, now),
            "chosen": False,
            "at": now,
            "changed_at": None,
            "previous": [],
        }
        self.owners[account] = {
            **base,
            "pending": {"handle": handle, "at": now, "reason": reason},
        }
        self._drop_held(account, current, keep=key)

    def _drop_held(self, account: str, before: Optional[dict], *, keep: str) -> None:
        """Delete the entry *before*'s pending review held, unless it is *keep*."""
        pending = (before or {}).get("pending")
        if not isinstance(pending, dict) or not pending.get("handle"):
            return
        key = uniqueness_key(pending["handle"])
        entry = self._entry(key)
        if key != keep and entry and self._is_held_entry(key, entry, account):
            with contextlib.suppress(KeyError):
                del self.handles[key]

    def _is_held_entry(self, key: str, entry: dict, account: str) -> bool:
        """A review hold of *account*'s, and nothing more: never a live or
        quarantined name (deleting those would free them early)."""
        return (
            bool(entry.get("review"))
            and entry.get("account") == account
            and entry.get("released_at") is None
            and self._live_owner(key) is None
        )

    def pending_of(self, account: str) -> Optional[dict]:
        """The name *account* chose that waits for an admin's review:
        ``{"handle", "at"}``, or ``None``. (The screen's reason is for admins.)"""
        pending = self._pending(account)
        if pending is None:
            return None
        if not self._under_review(
            uniqueness_key(pending["handle"]),
            self._entry(uniqueness_key(pending["handle"])) or {},
        ):
            return None
        return {"handle": pending["handle"], "at": pending.get("at")}

    def pending_reviews(self) -> list:
        """``[{"account", "handle", "at", "reason", "current"}]``: every name held
        for review, oldest first."""
        out = []
        for account in list(self.owners):
            pending = self._pending(account)
            if not pending:
                continue
            key = uniqueness_key(pending["handle"])
            if not self._under_review(key, self._entry(key) or {}):
                continue
            out.append(
                {
                    "account": account,
                    "handle": pending["handle"],
                    "at": pending.get("at"),
                    "reason": pending.get("reason"),
                    "current": self.handle_of(account),
                }
            )
        return sorted(out, key=lambda r: r["at"] or 0)

    def approve(self, account: str) -> dict:
        """Publish the name *account* chose and the screen held. The cooldown was
        checked when it was chosen, so it is not checked again; the approval
        counts as the account's own change. The account sees an ``approved``
        notice. Raises :class:`HandleError` ``no-review``."""
        with self._lock():
            current = self._owner_record(account)
            pending = self._pending(account)
            key = uniqueness_key(pending["handle"]) if pending else None
            if not pending or not self._under_review(key, self._entry(key) or {}):
                raise HandleError("no-review", "Nothing waits for review.")
            now = self._clock()
            public = self._is_public(account, current)
            record = self._publish(
                account,
                pending["handle"],
                current,
                public,
                now,
                keep_review=True,  # a crash after step 1 leaves it held
                notice=_notice(
                    "approved",
                    current["handle"] if public else None,
                    pending["handle"],
                    now,
                    "",
                ),
            )
            entry = self._entry(key)
            if entry and entry.get("review"):  # now public: the mark is done
                self.handles[key] = {k: v for k, v in entry.items() if k != "review"}
            return record

    def reject(self, account: str, *, reason: str = "", block: bool = False) -> bool:
        """Refuse the name *account* chose and the screen held; return whether
        there was one. It does not count against the account's cooldown. The
        account sees a ``rejected`` notice; with *block* the name is blocked for
        everyone, else it is free again."""
        with self._lock():
            record = self._owner_record(account)
            pending = self._pending(account)
            key = uniqueness_key(pending["handle"]) if pending else None
            if not pending or not self._under_review(key, self._entry(key) or {}):
                return False
            now = self._clock()
            if block:  # first: alone, it already keeps the name from everyone
                self.handles[key] = _blocked_entry(self._entry(key), key, now, reason)
            # the record next: alone, a held entry is a stale half-write
            self.owners[account] = {
                **{k: v for k, v in record.items() if k != "pending"},
                "notice": _notice("rejected", pending["handle"], None, now, reason),
            }
            entry = self._entry(key)
            if not block and entry and self._is_held_entry(key, entry, account):
                with contextlib.suppress(KeyError):
                    del self.handles[key]
            return True

    def block(self, handle: str, *, reason: str = "") -> bool:
        """Block *handle* for everyone (no one can claim it, and it never frees)
        until :meth:`unblock`; return whether it was newly blocked.

        For a name nobody holds publicly: a free one, one in quarantine (its
        account loses it), or one an interrupted moderation rename left
        unblocked. A name someone holds publicly is refused: rename that
        account first (:meth:`admin_rename` with *block_old*).
        """
        handle = normalize(handle)
        if not is_well_formed(handle):
            raise HandleError("invalid", "That is not a username.")
        key = uniqueness_key(handle)
        with self._lock():
            if self._live_owner(key) is not None:
                raise HandleError(
                    "taken", "Someone holds this name publicly; rename them first."
                )
            entry = self._entry(key) or {"handle": handle}
            if _held_by_platform(entry):
                return False
            self.handles[key] = _blocked_entry(entry, key, self._clock(), reason)
            return True

    def admin_release(
        self, account: str, *, block: bool = False, reason: str = ""
    ) -> Optional[dict]:
        """An admin takes *account*'s public handle away: the account goes back to
        a private default (which it can confirm, or replace, as on its first
        visit; the cooldown does not apply to that choice).

        The released name is held from everyone, the account included, for the
        quarantine (it does not redirect), or with *block* until :meth:`unblock`.
        The account sees a ``released`` notice. Returns the account's new record,
        or ``None`` if it has no public handle. Raises :class:`HandleError`.

        Order: the name stops being the account's first (alone, the account looks
        unconfirmed and gets a new default on its next visit), then the record.
        """
        with self._lock():
            if not self._account_exists(account):
                raise HandleError("no-account", "There is no such account.")
            now = self._clock()
            record = self._owner_record(account)
            if record is None:
                return None
            old = record["handle"]
            old_key = uniqueness_key(old)
            entry = self._entry(old_key)
            if not self._is_public(account, record):
                if not self._half_released(record, None):
                    return None
                # a retry after the first write landed: finish with the record
            elif block:
                self.handles[old_key] = _blocked_entry(entry, old_key, now, reason)
            else:
                self.handles[old_key] = {
                    **entry,
                    "account": None,
                    "at": now,
                    "released_at": now,
                }
            previous = [k for k in record.get("previous", []) if k != old_key]
            self.owners[account] = {
                **_carried(record, also=("pending",)),
                "handle": self._default_for(account, now),
                "chosen": False,
                "at": record.get("at", now),
                "changed_at": None,  # the next choice is a first choice
                "previous": previous,
                "notice": _notice("released", old, None, now, reason),
            }
        return self.record_of(account)

    def unblock(self, handle: str) -> bool:
        """Lift an admin's block on *handle* (it becomes free); return whether it
        was blocked."""
        key = uniqueness_key(normalize(handle))
        with self._lock():
            entry = self._entry(key)
            if not entry or not _held_by_platform(entry):
                return False
            with contextlib.suppress(KeyError):
                del self.handles[key]
            return True

    def blocked(self) -> list:
        """``[{"handle", "at", "reason"?}]``: the names an admin blocked."""
        out = []
        for key in list(self.handles):
            entry = self._entry(key)
            if entry and _held_by_platform(entry):
                out.append({k: v for k, v in entry.items() if k in _BLOCK_FIELDS})
        return out

    def notice_of(self, account: str) -> Optional[dict]:
        """The last admin change to *account*'s handle, until the account
        dismisses it: ``{"kind": "renamed" | "released", "from", "to", "at",
        "reason"?}``."""
        record = self._owner_record(account)
        notice = record.get("notice") if record else None
        return dict(notice) if isinstance(notice, dict) else None

    def dismiss_notice(self, account: str) -> bool:
        """Forget *account*'s notice (it has read it); return whether there was one."""
        with self._lock():
            record = self._owner_record(account)
            if not record or "notice" not in record:
                return False
            self.owners[account] = {k: v for k, v in record.items() if k != "notice"}
            return True

    def release_account(self, account: str) -> int:
        """Forget *account*'s handles (the account is being deleted); return 1 or 0.

        Its public name, and the names it renamed away from, stay out of others'
        reach for the quarantine with no account attached (the email is erased);
        then they are free. An entry an interrupted claim left behind (which never
        made a name public) is deleted, so no entry keeps the email. Only entries
        that name this account are touched, and the record goes last, so an
        interrupted release never frees a name early.
        """
        with self._lock():
            record = self._owner_record(account)
            now = self._clock()
            keys = set(record.get("previous", [])) if record else set()
            if record:
                keys.add(uniqueness_key(record["handle"]))
            for key in list(self.handles):
                entry = self._entry(key)
                if not entry or entry.get("account") != account:
                    continue
                start = self._quarantine_start(key, entry)
                if key not in keys and start is None:
                    # a half-written claim, never public: erased now rather than
                    # by the next sweep, since the account is being deleted
                    with contextlib.suppress(KeyError):
                        del self.handles[key]
                    continue
                self.handles[key] = {
                    **entry,
                    "account": None,
                    "released_at": now if start is None else start,
                }
            with contextlib.suppress(KeyError):
                del self.owners[account]
            return int(record is not None)

    def sweep(self) -> int:
        """Remove released entries whose quarantine is over, and entries an
        interrupted claim left behind (which name an account but were never
        public) *stale_grace_seconds* after a sweep first saw them; return how
        many were removed."""
        now, gone = self._clock(), 0
        with self._lock():
            for key in list(self.handles):
                entry = self._entry(key)
                if not entry:
                    continue
                start = self._quarantine_start(key, entry)
                if start is not None:
                    expired = now - start >= self.quarantine_seconds
                elif self._is_stale(key, entry):
                    # marked on the first sweep that sees it, removed on one a
                    # grace period later: a retry or a repair has that long
                    since = entry.get("stale_since")
                    if since is None:
                        self.handles[key] = {**entry, "stale_since": now}
                        continue
                    expired = now - float(since) >= self.stale_grace_seconds
                else:
                    if "stale_since" in entry:  # it agrees again (repaired)
                        self.handles[key] = {
                            k: v for k, v in entry.items() if k != "stale_since"
                        }
                    continue
                if expired:
                    with contextlib.suppress(KeyError):
                        del self.handles[key]
                        gone += 1
        return gone


#: how many earlier public names an account's record remembers (to release them)
_MAX_PREVIOUS = 20
#: the fields of a record that survive its rewrite by a claim or a new default
_CARRIED_FIELDS = ("notice",)
_CHECK_REVIEW_NOTE = "A moderator will look at this name before it is public."
_REVIEW_MESSAGE = (
    "A moderator will look at this name before it is public; you will see the "
    "answer here. Until then you keep your current name."
)
_BLOCK_FIELDS = ("handle", "at", "reason")


def _carried(record: Optional[dict], *, also: tuple = ()) -> dict:
    fields = (*_CARRIED_FIELDS, *also)
    return {k: record[k] for k in fields if record and k in record}


def _held_by_platform(entry: dict) -> bool:
    """Whether the platform, not an account, holds this name (an admin's block).
    The one place to extend when another platform hold appears."""
    return bool(entry.get("blocked"))


def _blocked_entry(entry: Optional[dict], key: str, now: float, reason: str) -> dict:
    return {
        "handle": (entry or {}).get("handle", key),
        "account": None,
        "at": now,
        "released_at": None,
        "blocked": True,
        **({"reason": reason} if reason else {}),
    }


def _notice(kind: str, old, new, now: float, reason: str) -> dict:
    return {
        "kind": kind,
        "from": old,
        "to": new,
        "at": now,
        **({"reason": reason} if reason else {}),
    }


def make_handle_registry(
    handles_cfg,
    *,
    store_factory: Callable[[str], MutableMapping],
    store_root,
    account_exists: Callable[[str], bool],
    groups: Iterable[str] = (),
    lock: Optional[Callable[[], ContextManager]] = None,
) -> HandleRegistry:
    """The platform's registry, from ``[auth.handles]`` (a ``HandlesConfig``).

    The two mappings are the platform store's ``handles`` and ``handle_owners``, and
    the lock is a ``flock`` on ``<store_root>/handles.lock``, so the gunicorn
    workers of one host agree (pass *lock* for stores shared across hosts). The
    names of *groups* (``[auth.groups]``) are reserved too, so no account can be
    called ``@family``.
    """
    from dataclasses import replace

    policy = replace(
        DEFAULT_POLICY,
        min_length=handles_cfg.min_length,
        max_length=handles_cfg.max_length,
    ).with_reserved([*handles_cfg.reserved, *groups])
    return HandleRegistry(
        store_factory("handles"),
        store_factory("handle_owners"),
        policy=policy,
        lock=lock
        or file_lock(Path(os.path.expanduser(str(store_root))) / "handles.lock"),
        account_exists=account_exists,
        quarantine_seconds=handles_cfg.quarantine_days * DAY,
        rename_cooldown_seconds=handles_cfg.rename_cooldown_days * DAY,
        screen=_screen_from(handles_cfg),
    )


def _screen_from(handles_cfg):
    """The screen ``[auth.handles]`` asks for, or ``None`` (``screen = false``)."""
    if not getattr(handles_cfg, "screen", False):
        return None
    from enlace_auth.handles.screen import default_screen

    return default_screen(
        extra_words=handles_cfg.screen_words,
        extra_substrings=handles_cfg.screen_substrings,
        extra_allow=handles_cfg.screen_allow,
    )
