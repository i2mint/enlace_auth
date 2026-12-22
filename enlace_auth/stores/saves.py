"""Which writes a stored value has seen: the last few ids, kept beside it.

An ETag is a hash of the content, so it cannot tell a value nobody touched from one that
was changed and changed back, nor one page's edit from the same edit made by another.
A page whose request got no answer needs both: was *that* write stored, and can it still
be? :class:`SaveLog` answers the first, and refusing a write that was made on an older
id (``X-Save-After``) settles the second.

One small record per key, only for keys that were ever written with an id::

    {"etag": <of the value as it was saved>, "saves": ["0", <id>, <id>, ...]}

The record is written before the value, so the two can disagree: after a crash between
the two, or after the app's backend wrote the value itself. The record is then about
another value and nothing it holds is said (``ids`` is empty, "not known"). It is never
taken for a no.

A key that has no record has seen nothing since the store's *start*: ``"0"``, or a new
mark once a key was deleted. So what was read before a deletion is "not known" after it,
and a write made on it is refused, for every key of that store (it is then read again).
Whoever may open only a part of the store is not told the start, nor that a key's list
begins with one: it changes with what they may not open.

What this cannot see are writes without an id on a key that has no record (its deletion
too, on a disk too full to keep a new start), and a backend that changes a value and
changes it back: a write made before those is let through when its other conditions
hold, as if nothing had happened in between.

Whoever writes or deletes holds a lock around the log and the value; reads need none.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager, suppress
from typing import Any, Callable, Iterable, Optional

#: Stands first for "before any write with an id", until a key of the store is deleted.
#: No write can have it as its id (:func:`is_save_id`).
START = "0"
#: The record of the store's start (every other one is named by a hash).
_START_NAME = "start"
#: How many ids are kept. A page asks about the writes of its last minute or so; one
#: that is no longer listed is "not known", never "not stored".
MOST_SAVES = 32

_SAVE_ID = re.compile(r"[A-Za-z0-9_-]{8,40}")
#: :data:`START`, or the start after a deletion: a dot, which no id has, tells it apart.
_A_START = re.compile(r"0(\.[A-Za-z0-9_-]{8,40})?")


def is_save_id(text: str) -> bool:
    """Whether *text* may be the id of a write: 8 to 40 letters, digits, ``_``, ``-``.

    >>> is_save_id("k3x1ab_9"), is_save_id(START), is_save_id("two words")
    (True, False, False)
    """
    return _SAVE_ID.fullmatch(text) is not None


def _new_id() -> str:
    return secrets.token_urlsafe(12)


class SaveLog:
    """The last ids of each key's writes, in *records* (a mapping of their own).

    A record outlives its value when the backend deletes the value itself. With *keys*
    (what the store holds now) and *most*, those are dropped once there are more than
    *most* records. *whole* is false for somebody who may open only a part of the store.

    >>> log = SaveLog({})
    >>> log.ids("prefs", None)  # nothing was ever written with an id
    ('0',)
    >>> with log.saving("prefs", "id-one-1", before=lambda: None, etag="A") as saves:
    ...     pass  # the value is stored here
    >>> saves == log.ids("prefs", "A") == ('0', 'id-one-1')
    True

    A page that read ``(..., x)`` and then sent a write knows, from a later list: its id
    is there, so it was stored; or ``x`` is there and its id is not, so it was not, and
    if ``x`` is no longer last it never will be; or neither is there: not known.

    A value the record is not about (somebody wrote it past this log):

    >>> log.ids("prefs", "B")
    ()
    """

    def __init__(
        self,
        records: MutableMapping[str, Any],
        *,
        keys: Callable[[], Iterable[str]] = tuple,
        most: Optional[int] = None,
        whole: bool = True,
    ):
        self._records, self._keys, self._most = records, keys, most
        self._whole = whole

    @staticmethod
    def _name(key: str) -> str:
        # Flat: "a" and "a/b" cannot both be files, and a record may outlive its value.
        return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()

    def _read(self, name: str) -> Optional[dict]:
        """A record, ``None`` when there is none; a damaged one holds no ids."""
        try:
            record = self._records[name]
        except KeyError:
            if name not in self._records:
                return None
            record = None  # there, and unreadable
        except ValueError:  # so say other stores
            record = None
        saves = record.get("saves") if isinstance(record, dict) else None
        ok = isinstance(saves, list) and all(
            isinstance(x, str) and (_A_START.fullmatch(x) or is_save_id(x))
            for x in saves
        )
        return record if ok else {"etag": None, "saves": []}

    def _record(self, key: str) -> Optional[dict]:
        return self._read(self._name(key))

    def _ids(self, record: Optional[dict], etag: Optional[str]) -> tuple[str, ...]:
        if record is None and not self._whole:
            return ()
        if record is None:
            start = self._read(_START_NAME)
            return (START,) if start is None else tuple(start["saves"])
        return tuple(record["saves"]) if record.get("etag") == etag else ()

    def ids(self, key: str, etag: Optional[str]) -> tuple[str, ...]:
        """The last writes of *key*, whose value has *etag* now (``None``: no value)."""
        return self._told(self._ids(self._record(key), etag))

    def _told(self, saves: tuple[str, ...]) -> tuple[str, ...]:
        """*saves* as this caller may see them: a start is of the whole store."""
        if self._whole:
            return saves
        return tuple(x for x in saves if not _A_START.fullmatch(x))

    @contextmanager
    def saving(
        self,
        key: str,
        save_id: Optional[str],
        *,
        before: Callable[[], Optional[str]],
        etag: str,
    ) -> Iterator[Optional[tuple[str, ...]]]:
        """Around the write of *key*'s new value (*etag*): gives the ids it will have.

        *before* reads the ETag of the value being replaced. A write without an id on a
        key that has a record gets one, so that it counts as a write in between; on a
        key that has none, nothing is kept, and ``None`` is given.
        """
        old = self._record(key)
        if save_id is None and old is None:
            yield None
            return
        was = before()
        known = self._ids(old, was)
        saves = (*known, save_id or _new_id())[-MOST_SAVES:]
        name = self._name(key)
        if old is None:
            self._drop_orphans()
        self._records[name] = {"etag": etag, "saves": list(saves)}
        try:
            yield self._told(saves)
        except BaseException:
            # A store may fail once it has the value (an answer that never came). Left
            # as it is, the record says so if that is the value, else "not known".
            with suppress(Exception):
                if was == etag:  # which of the two it is now, nobody can tell
                    self._records[name] = {"etag": None, "saves": []}
                elif before() == was and old is None:
                    del self._records[name]
                elif before() == was:
                    self._records[name] = old
            raise

    def _drop_orphans(self) -> None:
        names = getattr(self._records, "keys_under", self._records.keys)
        if self._most is None or sum(1 for _ in names()) <= self._most:
            return
        alive = {_START_NAME, *map(self._name, self._keys())}
        orphans = [name for name in names() if name not in alive]
        if orphans:
            self._restart()
        for name in orphans:
            with suppress(KeyError):
                del self._records[name]

    def _restart(self) -> None:
        """What was read of a key without a record says nothing of it from now on.
        Called before a record goes, so that no page takes its absence for a no."""
        self._records[_START_NAME] = {"saves": [f"{START}.{_new_id()}"]}

    @contextmanager
    def deleting(self, key: str) -> Iterator[None]:
        """Around the deletion of *key*'s value, which is there. Its record goes too, or
        stays, about no value, when there is no room for a new start: a full disk keeps
        nobody from deleting."""
        restarted = False
        with suppress(Exception):
            self._restart()
            restarted = True
        yield
        if restarted:
            with suppress(KeyError):
                del self._records[self._name(key)]

    def erase(self, key: str) -> None:
        """Keep nothing of *key*, nor of the store's start: the account is gone."""
        for name in (self._name(key), _START_NAME):
            with suppress(KeyError):
                del self._records[name]
