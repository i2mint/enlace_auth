"""Which account an outside identity opens, whatever address it shows today.

A provider names a person by a stable subject, and shows an address that they can
change. The account a subject is linked to is written on the account itself
(``oauth_links``, see :mod:`enlace_auth.auth.oauth`); this is the way back, from the
subject to the account's key, so that a sign-in need not read every account.

It is an index and never a proof: :meth:`LinkedIdentities.account_of` answers with an
account only when that account's record, as it is now, says that it is linked to this
subject. So a reset, which unlinks, needs to do nothing here, and an entry that is
missing or stale costs no more than a look-up by address, which makes it anew.

An entry is for one provider *at one place*. A provider's name is the operator's word:
pointed at another server, ``github`` has other people under the same numbers.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
from collections.abc import Callable, Iterable, MutableMapping
from typing import Any, Optional

__all__ = ["LinkedIdentities", "is_linked"]


def is_linked(record: Any, provider: str, subject: Optional[str]) -> bool:
    """Whether the account of *record* is linked to this identity.

    >>> ann = {"oauth_links": {"google": "1"}}
    >>> is_linked(ann, "google", "1"), is_linked(ann, "google", "2")
    (True, False)
    >>> is_linked(ann, "github", None), is_linked(None, "google", "1")
    (False, False)
    """
    links = record.get("oauth_links") if isinstance(record, dict) else None
    return bool(subject) and isinstance(links, dict) and links.get(provider) == subject


def _name(provider: str, place: str, subject: str) -> str:
    """The entry of an identity: any subject makes a name that a file can have."""
    said = json.dumps([provider, place, subject])
    return hashlib.sha256(said.encode()).hexdigest()


class LinkedIdentities:
    """From an identity to the account it opens, over *entries*; checked against
    *accounts*. *list_keys* lists the entries, and raises when it cannot.

    >>> accounts = {"ann@x.io": {"oauth_links": {"google": "1"}}}
    >>> known = LinkedIdentities({}, accounts)
    >>> google = "google", "https://accounts.google.com", "1"
    >>> known.account_of(*google)
    >>> known.remember(*google, account="ann@x.io")
    >>> known.account_of(*google)
    'ann@x.io'
    >>> accounts["ann@x.io"] = {"password_hash": "reset"}
    >>> known.account_of(*google)
    """

    def __init__(
        self,
        entries: MutableMapping,
        accounts: MutableMapping,
        *,
        list_keys: Callable[[MutableMapping], Iterable[str]] = list,
    ):
        self._entries, self._accounts = entries, accounts
        self._list_keys = list_keys

    def account_of(
        self, provider: str, place: str, subject: Optional[str]
    ) -> Optional[str]:
        """The key of the account linked to this identity, or None when none is known.

        An entry that cannot be read raises: taken for none, the person would be given
        a second account.
        """
        if not subject:
            return None
        account = self._entries.get(_name(provider, place, subject))
        if not isinstance(account, str):
            return None
        linked = is_linked(self._accounts.get(account), provider, subject)
        return account if linked else None

    def remember(
        self, provider: str, place: str, subject: Optional[str], *, account: str
    ) -> None:
        """Note that *account* is linked to this identity, as a sign-in has shown."""
        if not subject:
            return
        name = _name(provider, place, subject)
        if self._entries.get(name) == account:
            return
        self._entries[name] = account
        if account not in self._accounts:  # deleted meanwhile, and its entries with it
            with contextlib.suppress(KeyError):
                del self._entries[name]

    def forget_account(self, account: str) -> int:
        """Remove the entries of *account*; return how many. Raises when they cannot be
        listed, read or removed: an entry holds the address.

        >>> known = LinkedIdentities({}, {"ann@x.io": {}, "bea@x.io": {}})
        >>> known.remember("google", "", "1", account="ann@x.io")
        >>> known.remember("google", "", "2", account="bea@x.io")
        >>> known.forget_account("ann@x.io"), known.forget_account("ann@x.io")
        (1, 0)
        """
        gone = 0
        for name in self._list_keys(self._entries):
            with contextlib.suppress(KeyError):
                if self._entries[name] == account:
                    del self._entries[name]
                    gone += 1
        return gone
