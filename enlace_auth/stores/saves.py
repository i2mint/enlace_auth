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
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager, suppress
from typing import Any, Callable, Optional

#: Stands first for "before any write with an id": the list is complete back to there.
#: No write can have it as its id (:func:`is_save_id`).
START = "0"
#: How many ids are kept. A page asks about the writes of its last minute or so; one
#: that is no longer listed is "not known", never "not stored".
MOST_SAVES = 32

_SAVE_ID = re.compile(r"[A-Za-z0-9_-]{8,40}")


def is_save_id(text: str) -> bool:
    """Whether *text* may be the id of a write: 8 to 40 letters, digits, ``_``, ``-``.

    >>> is_save_id("k3x1ab_9"), is_save_id(START), is_save_id("two words")
    (True, False, False)
    """
    return _SAVE_ID.fullmatch(text) is not None


class SaveLog:
    """The last ids of each key's writes, in *records* (a mapping of their own).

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

    def __init__(self, records: MutableMapping[str, Any]):
        self._records = records

    @staticmethod
    def _name(key: str) -> str:
        # Flat: "a" and "a/b" cannot both be files, and a record may outlive its value.
        return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()

    def _record(self, key: str) -> Optional[dict]:
        name = self._name(key)
        try:
            record = self._records[name]
        except KeyError:
            if name not in self._records:
                return None
            record = None  # there, and unreadable
        ok = isinstance(record, dict) and isinstance(record.get("saves"), list)
        return record if ok else {"etag": None, "saves": []}

    @staticmethod
    def _ids(record: Optional[dict], etag: Optional[str]) -> tuple[str, ...]:
        if record is None:
            return (START,)
        if etag is None or record.get("etag") != etag:
            return ()
        return tuple(record["saves"])

    def ids(self, key: str, etag: Optional[str]) -> tuple[str, ...]:
        """The last writes of *key*, whose value has *etag* now (``None``: no value)."""
        return self._ids(self._record(key), etag)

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
        known = self._ids(old, before() if old else None)
        saves = (*known, save_id or secrets.token_urlsafe(12))[-MOST_SAVES:]
        name = self._name(key)
        self._records[name] = {"etag": etag, "saves": list(saves)}
        try:
            yield saves
        except BaseException:
            with suppress(Exception):  # the record is then about no value: "not known"
                if old is None:
                    del self._records[name]
                else:
                    self._records[name] = old
            raise

    def forget(self, key: str) -> None:
        """*key*'s value is gone, and what was known of it."""
        with suppress(KeyError):
            del self._records[self._name(key)]
