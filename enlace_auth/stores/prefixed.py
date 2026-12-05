"""PrefixedStore — MutableMapping wrapper that scopes keys under a prefix.

The per-user injection pattern: a single base store is shared across all users
and apps, but each request sees a ``PrefixedStore(base, f"{user_id}/{app_id}/")``
so keys can't collide across tenants.

Keys the caller passes are validated via ``sanitize_key``; the prefix itself is
sanitized at construction (each slash-separated segment).
"""

import json
from collections.abc import Iterator, MutableMapping
from typing import Any, Optional

from enlace_auth.stores.validation import sanitize_key


def _validate_prefix(prefix: str) -> str:
    """Sanitize each slash-separated segment of the prefix.

    An empty segment is refused, not dropped: ``a//b`` must not become the
    prefix of ``a/b``.
    """
    if not prefix:
        raise ValueError("prefix must be non-empty")
    parts = prefix.removesuffix("/").split("/")
    for p in parts:
        sanitize_key(p)
    return "/".join(parts) + "/"


def json_size(value: Any) -> int:
    """The size of ``value`` as the file backend stores it: ``json.dumps`` with
    its default ASCII escapes (a CJK character is 6 bytes). A cap counts this,
    so what it counts is what the disk holds."""
    return len(json.dumps(value).encode("utf-8"))


class PrefixedStore(MutableMapping):
    """Transparently prepend a prefix to every key operation on a base store."""

    def __init__(self, base: MutableMapping, prefix: str):
        self._base = base
        self._prefix = _validate_prefix(prefix)

    @property
    def prefix(self) -> str:
        return self._prefix

    def _k(self, key: str) -> str:
        return self._prefix + sanitize_key(key)

    def __getitem__(self, key: str) -> Any:
        return self._base[self._k(key)]

    def __setitem__(self, key: str, value: Any) -> None:
        self._base[self._k(key)] = value

    def __delitem__(self, key: str) -> None:
        del self._base[self._k(key)]

    def __iter__(self) -> Iterator[str]:
        p = self._prefix
        plen = len(p)
        for k in self._base:
            if isinstance(k, str) and k.startswith(p):
                yield k[plen:]

    def __len__(self) -> int:
        return sum(1 for _ in iter(self))

    def keys_under(self, sub: str = "") -> Iterator[str]:
        """Keys (without this store's prefix) that start with ``sub``.

        Uses the base store's own ``keys_under`` when it has one (the file backend
        walks only the matching directory), else filters a full iteration.
        """
        if sub:
            sanitize_key(sub, prefix=True)
        full = self._prefix + sub
        plen = len(self._prefix)
        fast = getattr(self._base, "keys_under", None)
        keys = (
            fast(full)
            if callable(fast)
            else (k for k in self._base if isinstance(k, str))
        )
        for k in keys:
            if k.startswith(full):
                yield k[plen:]

    def stored_size(self, key: str) -> Optional[int]:
        """The stored size of *key* (as :func:`json_size` counts), or ``None``
        when nothing is stored there.

        Uses the base store's ``stored_size`` when it has one, so a value that
        no longer decodes still counts as present, with its real size.
        """
        full = self._k(key)
        fast = getattr(self._base, "stored_size", None)
        if callable(fast):
            return fast(full)
        try:
            return json_size(self._base[full])
        except (KeyError, ValueError):
            return None

    def usage(self) -> tuple[int, int]:
        """``(keys, bytes)`` held under this store's prefix.

        Uses the base store's ``usage_under`` when it has one (the file backend
        sums file sizes); otherwise reads each value and measures its JSON.
        """
        fast = getattr(self._base, "usage_under", None)
        if callable(fast):
            return fast(self._prefix)
        count = total = 0
        for key in self.keys_under():
            try:
                value = self[key]
            except (KeyError, ValueError):
                continue
            count += 1
            total += json_size(value)
        return count, total

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        try:
            return self._k(key) in self._base
        except ValueError:
            return False

    def __repr__(self) -> str:
        return f"PrefixedStore(prefix={self._prefix!r})"
