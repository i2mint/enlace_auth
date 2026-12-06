"""Which keys of a per-user store a scoped share reaches.

A share may be limited to key *prefixes* (``playlists/<id>``, ``items/<id>``): the
grantee then reaches those keys of the owner's data and nothing else. A prefix names a
path, not a string start: ``playlists/a`` covers ``playlists/a`` and
``playlists/a/x``, never ``playlists/ab``. ``None`` is the whole store.

>>> scope = ["playlists/a"]
>>> in_scope("playlists/a/x", scope), in_scope("playlists/ab", scope)
(True, False)
>>> in_scope("anything", None)
True
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Optional

#: The most prefixes one share or link may carry.
MAX_PREFIXES = 20


def in_scope(key: str, scope: Optional[Sequence[str]]) -> bool:
    """Whether ``key`` lies inside ``scope`` (``None``: everything; empty: nothing)."""
    if scope is None:
        return True
    return any(key == p or key.startswith(p + "/") for p in scope)


def clean_prefixes(prefixes: Optional[Sequence[str]]) -> Optional[list[str]]:
    """Validate and normalise the prefixes of a share: ``None`` means the
    whole store (an empty list is refused). Each goes through :func:`sanitize_key`;
    a trailing ``/`` is dropped;
    order is kept and duplicates removed. Raises ``ValueError``."""
    from enlace_auth.stores.validation import sanitize_key

    if prefixes is None:
        return None
    if (
        isinstance(prefixes, Sequence)
        and not isinstance(prefixes, str)
        and not prefixes
    ):
        raise ValueError("prefixes is empty: send null for the whole store")
    if isinstance(prefixes, str) or not isinstance(prefixes, Sequence):
        raise ValueError("prefixes must be a list of key prefixes")
    if len(prefixes) > MAX_PREFIXES:
        raise ValueError(f"at most {MAX_PREFIXES} prefixes per share")
    cleaned: list[str] = []
    for p in prefixes:
        p = sanitize_key(p, prefix=True).rstrip("/")
        if p not in cleaned:
            cleaned.append(p)
    return cleaned
