"""MutableMapping-backed store factories for enlace.

The file backend is the MVP default: one directory per named store under a
platform root (``~/.enlace/platform_store/`` by default). Values are JSON.

When ``dol`` is installed (via ``enlace[auth]``), ``make_file_store_factory``
uses ``dol.Files`` + a JSON codec. When it isn't, we fall back to a tiny
stdlib implementation so the core package keeps working.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator, MutableMapping
from contextlib import suppress
from pathlib import Path
from typing import Callable

from enlace_auth.stores.validation import sanitize_key

StoreFactory = Callable[[str], MutableMapping]

#: How the name of a file still being written starts. ``sanitize_key`` refuses ``%00``
#: in every segment, so no key is ever hidden by it, nor written over.
_TEMP_PREFIX = "%00"

#: What a filesystem says when a key names a folder, or lies inside a value (``a`` and
#: ``a/b`` cannot both be stored), or when the whole path is too long.
_NOT_A_KEY_HERE = (errno.EISDIR, errno.ENOTDIR, errno.EEXIST, errno.ENAMETOOLONG)

#: What a listing meets when something is removed under it.
_GONE = (FileNotFoundError, NotADirectoryError)


def every_key(store) -> list:
    """The keys of *store*, or an error when some cannot be told.

    For whoever acts on what is **not** there (a removal, a revocation): iterating a
    file store skips a folder it may not list, so nothing found could mean nothing seen.

    >>> every_key({"a": 1})
    ['a']
    """
    listing = getattr(store, "every_key", None)
    return listing() if callable(listing) else list(store)


def is_temp_name(name: str) -> bool:
    """Whether a file of this name is one still being written, not a stored value.

    >>> is_temp_name("%00k3x1"), is_temp_name("notes.tmp")
    (True, False)
    """
    return name.startswith(_TEMP_PREFIX)


def maybe_temp_name(name: str) -> bool:
    """:func:`is_temp_name`, or as such files were named before: ``<key>.<8>.tmp``.

    In the platform's own stores no key looks like that, and one read as a record would
    bring back what was removed since: a grant, an account, a share link.
    """
    return is_temp_name(name) or re.search(r".\.[a-z0-9_]{8}\.tmp\Z", name) is not None


def _holds_value(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError as exc:
        if exc.errno in _NOT_A_KEY_HERE:  # too long in all: pathlib lets that one out
            return False
        raise


def _remove_empty(folder: Path) -> None:
    """Remove *folder* and those in it, as far as they hold nothing."""
    for here, _, _ in os.walk(folder, topdown=False):
        with suppress(OSError):
            os.rmdir(here)


class _FileDict(MutableMapping):
    """Minimal JSON-file-per-key MutableMapping. Used when dol isn't available.

    It assumes a case-sensitive POSIX filesystem (Linux ext4, xfs...), where one
    key is one file. On a case-insensitive one (macOS, Windows by default)
    ``Ann@x`` and ``ann@x`` would share a file, macOS stores names decomposed
    (NFD), and Windows drops a trailing dot or space: run the data root on a
    case-sensitive volume there.
    """

    def __init__(self, root: Path, *, any_key: bool = False):
        self._hidden = is_temp_name if any_key else maybe_temp_name
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        """Resolve *key* to a path INSIDE the root, or refuse.

        Keys reach this from user-controlled input (an OAuth ``code`` arrives
        straight off a form field), so an unsanitized key here is an arbitrary
        file read-and-delete primitive under whatever user the process runs as.
        Guarding at the single choke point means no call site can reintroduce
        it. ``KeyError`` rather than ``ValueError`` so a hostile key is an
        ordinary lookup miss to every caller instead of a 500.
        """
        try:
            safe = sanitize_key(key)
        except ValueError as exc:
            raise KeyError(f"unsafe store key: {exc}") from None
        return self._root / safe

    def __getitem__(self, key: str):
        p = self._path(key)
        try:
            with p.open("rb") as f:
                raw = f.read()
        except FileNotFoundError:
            # exists()-then-open is a TOCTOU: another process sweeping or
            # revoking can delete the file in between, and the raw
            # FileNotFoundError escaped every `except KeyError` guard in the
            # callers -- surfacing as a 500 under exactly the concurrency those
            # guards were written for.
            raise KeyError(key) from None
        except OSError as exc:
            if exc.errno in _NOT_A_KEY_HERE:
                raise KeyError(key) from None
            raise
        try:
            return json.loads(raw)
        except ValueError as exc:
            # A truncated or hand-edited file is a missing record, not a crash.
            # Left as a raw exception, ONE corrupt file in the token store made
            # every POST /auth/oauth/token return 500, for every grant.
            raise KeyError(f"corrupt record {key!r}: {exc}") from None

    def __setitem__(self, key: str, value) -> None:
        """Store *value*; ``ValueError`` when the filesystem cannot hold *key* here:
        it is a folder of other keys, or inside a value, or too long in all."""
        p = self._path(key)
        data = json.dumps(value).encode("utf-8")
        for tries_left in (2, 1, 0):
            try:
                return self._write(p, data)
            except FileNotFoundError:  # its folder was removed meanwhile (clear_under)
                if not tries_left:
                    raise
            except OSError as exc:
                if exc.errno in _NOT_A_KEY_HERE:
                    raise ValueError(
                        f"{key!r} cannot be stored beside the keys there are"
                    ) from None
                raise

    @staticmethod
    def _write(p: Path, data: bytes) -> None:
        # A per-writer temp name, not one derived from the key: with a shared
        # name two processes writing the same key race, and whichever loses the
        # os.replace raises FileNotFoundError -- surfacing as a 500 on the token
        # endpoint exactly during a concurrent refresh.
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=p.parent, prefix=_TEMP_PREFIX)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            try:
                os.replace(tmp_name, p)
            except IsADirectoryError:  # perhaps one whose keys are all gone
                _remove_empty(p)
                os.replace(tmp_name, p)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp_name)
            raise

    def stored(self, key: str) -> bool:
        """Whether a file exists for *key*, readable or not (``in`` says readable).

        For a caller that must fail closed on a damaged entry: ``key in store``
        is False for a corrupt record, ``store.stored(key)`` is True.
        """
        try:
            return _holds_value(self._path(key))
        except KeyError:  # an unsafe key names nothing
            return False

    def stored_size(self, key: str):
        """Bytes on disk for *key*, readable or not; ``None`` when nothing is
        stored there. What a per-user cap credits when a value is replaced."""
        try:
            found = self._path(key).stat()
        except (KeyError, OSError):
            return None
        return found.st_size if stat.S_ISREG(found.st_mode) else None

    def __delitem__(self, key: str) -> None:
        path = self._path(key)
        try:
            path.unlink()
        except FileNotFoundError:
            raise KeyError(key) from None
        except OSError as exc:
            if exc.errno in _NOT_A_KEY_HERE or path.is_dir():
                raise KeyError(key) from None
            raise

    def _files(self, start: Path, *, every: bool = False) -> Iterator[str]:
        """The path of each value under *start*. What is removed meanwhile is skipped:
        another account's deletion must not make a listing fail. What may not be looked
        at is skipped too, or raises its ``OSError`` with *every*."""

        def unreadable(exc: OSError) -> None:
            if every and not isinstance(exc, _GONE):
                raise exc

        for here, _, names in os.walk(start, onerror=unreadable):
            for name in names:
                path = os.path.join(here, name)
                if self._hidden(name):
                    continue
                try:
                    if stat.S_ISREG(os.stat(path).st_mode):
                        yield path
                except OSError as exc:
                    unreadable(exc)

    def every_key(self) -> list[str]:
        """All the keys, or the ``OSError`` of a folder that may not be listed."""
        return [
            os.path.relpath(path, self._root)
            for path in self._files(self._root, every=True)
        ]

    def __iter__(self) -> Iterator[str]:
        for path in self._files(self._root):
            yield os.path.relpath(path, self._root)

    def __len__(self) -> int:
        return sum(1 for _ in iter(self))

    def keys_under(self, prefix: str) -> Iterator[str]:
        """The keys starting with ``prefix``, walking only the directory it names.

        ``iter(self)`` walks the whole root; a per-user store holds every user's
        every key, so listing one user's collection that way costs the platform.
        """
        if not prefix:
            yield from iter(self)
            return
        try:
            here = self._path(prefix.rstrip("/"))
        except KeyError:
            return
        for path in self._files(here if prefix.endswith("/") else here.parent):
            key = os.path.relpath(path, self._root)
            if key.startswith(prefix):
                yield key

    def usage_under(self, prefix: str) -> tuple[int, int]:
        """``(keys, bytes)`` stored under ``prefix``, from file sizes (one ``stat``
        per key, no reads): what a per-user cap counts."""
        if prefix and not prefix.endswith("/"):
            raise ValueError("usage_under takes a directory prefix ending in '/'")
        try:
            start = self._path(prefix.rstrip("/")) if prefix else self._root
        except KeyError:
            return 0, 0
        count = total = 0
        stack = [start]
        while stack:  # one scandir pass: no per-key path checks, no reads
            try:
                with os.scandir(stack.pop()) as entries:
                    found = list(entries)
            except OSError:
                continue
            for entry in found:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=False) and not self._hidden(
                        entry.name
                    ):
                        total += entry.stat(follow_symlinks=False).st_size
                        count += 1
                except OSError:
                    continue  # removed meanwhile
        return count, total

    def clear_under(self, prefix: str) -> int:
        """Remove every key under ``prefix``, which ends in ``/``; return how many.

        What an interrupted write left there goes too, and so do the folders: their
        names say as much about a person as the keys did. Raises the first ``OSError``
        it met, once it has removed all it could: part of the store may still be there.
        """
        if not prefix.endswith("/"):
            raise ValueError("clear_under takes a directory prefix ending in '/'")

        failed: list[OSError] = []

        def unreadable(exc: OSError) -> None:
            if not isinstance(exc, _GONE):
                failed.append(exc)

        start = self._path(prefix.rstrip("/"))
        gone = 0
        for here, _, names in os.walk(start, onerror=unreadable):
            for name in names:
                try:
                    os.unlink(os.path.join(here, name))
                    gone += not self._hidden(name)
                except OSError as exc:
                    unreadable(exc)
        _remove_empty(start)
        if failed:
            raise failed[0]
        return gone

    def prune_under(self, prefix: str) -> None:
        """Remove the folders at ``prefix`` (it ends in ``/``) that hold nothing."""
        _remove_empty(self._path(prefix.rstrip("/")))

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        try:
            return _holds_value(self._path(key))
        except KeyError:
            # An unsafe key is simply not present. `in` must never raise --
            # callers use it as a predicate, and an exception here turns a
            # membership test into a 500.
            return False


def _make_dol_factory(root: Path) -> StoreFactory:
    """Build a factory using dol.Files with a JSON codec.

    dol.Files uses absolute filesystem paths as keys but doesn't auto-create
    parent directories on write; we wrap setitem to ``mkdir -p`` the parent
    so per-user subpaths like ``alice/chord/settings`` work out of the box.
    """
    from dol import Files, wrap_kvs  # type: ignore

    class _MkdirFiles(Files):
        def __setitem__(self, k, v):
            # ``k`` may be relative to the store: make the parent of the file it
            # names under the root, never one relative to the process's cwd.
            Path(self._id_of_key(k)).parent.mkdir(parents=True, exist_ok=True)
            super().__setitem__(k, v)

    def factory(name: str) -> MutableMapping:
        d = root / name
        d.mkdir(parents=True, exist_ok=True)
        base = _MkdirFiles(str(d))

        def _postget(k, v):
            if isinstance(v, (bytes, bytearray)):
                v = v.decode("utf-8")
            return json.loads(v)

        def _preset(k, v):
            return json.dumps(v).encode("utf-8")

        def _id_of_key(k):
            # Same choke-point guard as _FileDict._path: keys can arrive from
            # user input, and dol.Files would happily resolve ``../`` out of the
            # store root.
            try:
                return sanitize_key(k)
            except ValueError as exc:
                raise KeyError(f"unsafe store key: {exc}") from None

        return wrap_kvs(base, postget=_postget, preset=_preset, key_encoder=_id_of_key)

    return factory


def make_file_store_factory(
    root: str, *, use_dol: bool = False, any_key: bool = False
) -> StoreFactory:
    """Return a ``StoreFactory`` backed by JSON files under ``root``.

    ``factory(name)`` returns a ``MutableMapping`` rooted at ``root/name/``.

    Defaults to a small stdlib implementation that auto-creates parent
    directories on write. Pass ``any_key=True`` for a store whose keys people choose:
    listings then also show one that is named as an interrupted write used to be
    (``x.k3x1ab_9.tmp``). Pass ``use_dol=True`` to use ``dol.Files`` instead (pulls in
    the soft dep; it has no ``keys_under``, ``usage_under`` or ``clear_under``, and
    ``a`` beside ``a/b`` is the filesystem's own error). Both assume a case-sensitive
    POSIX filesystem (see ``_FileDict``).
    """
    root_path = Path(os.path.expanduser(root))
    if use_dol:
        try:
            return _make_dol_factory(root_path)
        except ImportError:
            pass

    def factory(name: str) -> MutableMapping:
        return _FileDict(root_path / name, any_key=any_key)

    return factory
