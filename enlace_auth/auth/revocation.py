"""Credential revocation: end everything an account holds when its credentials change.

An account's access outlives a password change in three places, each with its own
lifetime: browser **sessions** (``session_max_age``), OAuth connector
**refresh-token families** (``refresh_family_max_lifetime``), and the per-app
**shared-password cookies** (which are not per account at all -- see
:func:`shared_password_fingerprint`). This module is the one place that knows how
to end the first two, so every path that changes an account's credentials
(admin delete, admin password set, self-service change, reset-link redemption,
the ``set-password`` CLI) calls a single :func:`make_on_credentials_changed` hook
instead of each remembering its own list.

Kept free of FastAPI/Authlib imports so the CLI can use it without the
``[oauth]`` extra.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from collections.abc import MutableMapping
from typing import Any, Optional, Protocol

from enlace_auth.stores.backends import every_key

_logger = logging.getLogger("enlace_auth")

__all__ = [
    "CredentialsChanged",
    "RevocationUnknown",
    "authorized_before_revocation",
    "make_on_credentials_changed",
    "refresh_tombstone_ttl",
    "read_mark",
    "revoke_refresh_family",
    "revoke_refresh_subject",
    "revoked_family_key",
    "subject_marker_key",
    "subject_revoked_before",
    "shared_cookie_valid",
    "shared_password_fingerprint",
]


class CredentialsChanged(Protocol):
    """``on_credentials_changed(email, *, keep=None, exact=False) -> {what: count}``.

    *keep* names one browser session id to spare (the browser that just changed
    its own password stays signed in). *exact* ends only what is stored under *email*
    letter for letter; it is given (as true) only by the deletion of an account whose
    key reads, but for capitals or spaces, as another account's. It returns how many of
    each it ended, ``None`` for what could not be.
    """

    def __call__(
        self, email: str, *, keep: Optional[str] = None, exact: bool = False
    ) -> dict[str, Optional[int]]: ...


def revoked_family_key(family: str) -> str:
    """Store key of the tombstone that marks a whole refresh family revoked."""
    return f"family:{family}"


def subject_marker_key(email: str) -> str:
    """Store key of the marker that says "nothing *email* authorized before T"."""
    return _marker_key(email.lower())


def _marker_key(subject: str) -> str:
    return f"subject:{hashlib.sha256(subject.encode()).hexdigest()}"


class RevocationUnknown(Exception):
    """There is a mark that may end this session, but it cannot be read now.

    ``key`` is its key in the store (a hash, or a family's name: no credential).
    """

    def __init__(self, key: str, why: str):
        super().__init__(f"{key}: {why}")
        self.key, self.why = key, why


def read_mark(refresh_store: MutableMapping[str, Any], key: str) -> Any:
    """What is stored under *key*, or None when nothing is. :exc:`RevocationUnknown`
    when something is that cannot be read, or that is damaged."""
    try:
        mark = refresh_store.get(key)
        stored = getattr(refresh_store, "stored", None)
        damaged = mark is None and callable(stored) and stored(key)
    except Exception as error:  # noqa: BLE001 - whatever the store raises
        why = getattr(error, "strerror", None) or type(error).__name__
        raise RevocationUnknown(key, why) from error
    if damaged:
        raise RevocationUnknown(key, "it is damaged")
    return mark


def subject_revoked_before(
    refresh_store: Optional[MutableMapping[str, Any]], email: Optional[str]
) -> Optional[int]:
    """The time before which every authorization by *email* is revoked, if any.

    A scan-and-delete revocation cannot see a family that another worker is
    creating at that very moment (its code already consumed, its first refresh
    record not yet written), nor a code issued from a session read just before
    the change. The marker closes both: the code grant refuses codes issued at
    or before it, and the refresh grant refuses families authorized at or
    before it.

    Raises :exc:`RevocationUnknown` for a marker that cannot be read (a command run as
    another user wrote it, say): that is not "none", and nothing else may say so.
    """
    if refresh_store is None or not email:
        return None
    times = []
    # Its own, too, for an old key with capitals or spaces (``exact`` below).
    for key in dict.fromkeys((subject_marker_key(email), _marker_key(email))):
        record = read_mark(refresh_store, key)
        value = record.get("revoked_before") if isinstance(record, dict) else None
        if isinstance(value, (int, float)):
            times.append(value)
    return max(times, default=None)


def authorized_before_revocation(
    refresh_store: Optional[MutableMapping[str, Any]],
    record: dict,
    *,
    family_max_lifetime: int,
) -> bool:
    """Whether the family of a refresh *record* was authorized before its account's
    credentials changed (:func:`subject_revoked_before`): such a family has ended."""
    revoked_before = subject_revoked_before(refresh_store, record.get("email"))
    if revoked_before is None:
        return False
    auth_at = record.get("auth_at")
    if not isinstance(auth_at, (int, float)):
        # Records minted before ``auth_at`` existed: derive it from the
        # absolute ceiling, which is fixed at authorization.
        auth_at = (record.get("family_exp") or 0) - family_max_lifetime
    return auth_at <= revoked_before


def refresh_tombstone_ttl(
    *, refresh_token_ttl: int, refresh_reuse_detection: int
) -> int:
    """How long a family tombstone must live: past every token of the family."""
    return max(refresh_token_ttl, refresh_reuse_detection)


def revoke_refresh_family(
    refresh_store: MutableMapping[str, Any],
    family: str,
    *,
    reason: str,
    tombstone_ttl: int,
    now: Optional[int] = None,
) -> int:
    """Revoke one refresh-token family; return how many token records went.

    The tombstone is written FIRST: revocation expressed only as the absence of
    records loses to a worker concurrently rotating the family (its successor is
    written after our scan). A positive marker cannot be raced -- the refresh
    grant refuses any record whose family carries one.

    A record that cannot be read or removed does not stop the others from being
    removed: the first ``OSError`` is raised at the end.
    """
    now = int(time.time()) if now is None else now
    refresh_store[revoked_family_key(family)] = {
        "revoked_at": now,
        "reason": reason,
        "exp": now + tombstone_ttl,
    }
    revoked = 0
    failed: list[OSError] = []
    for key in every_key(refresh_store):
        try:
            record = refresh_store[key]
            # (the marker itself carries no "family" key)
            if isinstance(record, dict) and record.get("family") == family:
                del refresh_store[key]
                revoked += 1
        except KeyError:
            pass
        except OSError as error:
            failed.append(error)
    if failed:
        then = f"{len(failed)} record(s) could not be read or removed; "
        then += "those of this family are refused all the same."
    elif revoked:
        then = "The connector using it is now dead until a human re-authorizes it."
    else:
        then = "No token of it was found."
    _logger.warning(
        "oauth: revoked refresh family %s (%d token(s)) — %s. %s",
        family,
        revoked,
        reason,
        then,
    )
    if failed:
        raise failed[0]
    return revoked


def revoke_refresh_subject(
    refresh_store: MutableMapping[str, Any],
    email: str,
    *,
    reason: str,
    tombstone_ttl: int,
    code_store: Optional[MutableMapping[str, Any]] = None,
    marker_ttl: int = 0,
    now: Optional[int] = None,
    exact: bool = False,
) -> int:
    """Revoke every refresh family issued to *email*; return how many families.

    Matches the subject case-insensitively. First writes a subject marker (see
    :func:`subject_revoked_before`) that lives *marker_ttl* seconds -- give it
    the family max lifetime -- so authorizations racing this call are refused
    too. Then tombstones each existing family and drops the subject's
    unredeemed authorization codes from *code_store* when given. Access JWTs
    already issued are self-contained and live out their (short) TTL.

    *exact* matches the subject letter for letter, and the marker is for that spelling
    only: the address in lower case is then another account's.

    A record that cannot be read or removed does not keep the others: the ``OSError``
    is raised when all the rest is done.
    """
    if not email:
        raise ValueError("revoke_refresh_subject needs a non-empty email")
    read = str if exact else str.lower
    target = read(email)
    now = int(time.time()) if now is None else now
    refresh_store[_marker_key(target)] = {
        "revoked_before": now,
        "reason": reason,
        "exp": now + max(marker_ttl, tombstone_ttl),
    }

    def _is_subjects(record: Any) -> bool:
        subject = (record or {}).get("email") if isinstance(record, dict) else None
        return isinstance(subject, str) and read(subject) == target

    failed: list[OSError] = []
    families: set[str] = set()
    for key in every_key(refresh_store):
        try:
            record = refresh_store[key]
        except KeyError:
            continue
        except OSError as error:
            failed.append(error)
            continue
        family = record.get("family") if _is_subjects(record) else None
        if family and isinstance(family, str):
            families.add(family)
    for family in sorted(families):
        try:
            revoke_refresh_family(
                refresh_store,
                family,
                reason=reason,
                tombstone_ttl=tombstone_ttl,
                now=now,
            )
        except OSError as error:  # its tombstone, written first, has ended it
            failed.append(error)
    if code_store is not None:
        for key in every_key(code_store):
            try:
                if _is_subjects(code_store[key]):
                    del code_store[key]
            except KeyError:
                pass
            except OSError as error:
                failed.append(error)
    if failed:
        raise failed[0]
    return len(families)


def make_on_credentials_changed(
    session_store,
    *,
    refresh_store: Optional[MutableMapping[str, Any]] = None,
    code_store: Optional[MutableMapping[str, Any]] = None,
    tombstone_ttl: int = 0,
    marker_ttl: int = 0,
    reason: str = "the account's credentials changed",
) -> CredentialsChanged:
    """Return the hook every credential-changing path calls.

    Always revokes the account's browser sessions (sparing *keep*); when a
    *refresh_store* is given, also revokes the account's connector refresh
    families (and unredeemed codes in *code_store*). A failure to revoke
    connector families is logged loudly, and ``None`` in what the hook returns, but does
    not undo the password change, which has already been written by the caller.
    """
    if refresh_store is not None and tombstone_ttl <= 0:
        raise ValueError("tombstone_ttl must be positive when refresh_store is given")

    def on_credentials_changed(
        email: str, *, keep: Optional[str] = None, exact: bool = False
    ) -> dict[str, Optional[int]]:
        ended: dict[str, Optional[int]] = {}
        # Connector revocation runs even if the session revocation fails, and
        # vice versa; a session-store failure still surfaces to the caller.
        try:
            ended["sessions"] = session_store.revoke_user(email, keep=keep, exact=exact)
        finally:
            if refresh_store is not None:
                ended["connector sessions"] = None
                try:
                    ended["connector sessions"] = revoke_refresh_subject(
                        refresh_store,
                        email,
                        reason=reason,
                        tombstone_ttl=tombstone_ttl,
                        marker_ttl=marker_ttl,
                        code_store=code_store,
                        exact=exact,
                    )
                except Exception:  # noqa: BLE001 - say so loudly, don't mask
                    _logger.exception(
                        "enlace_auth: could not revoke connector sessions for %r "
                        "after a credential change; revoke them with "
                        "`enlace-auth revoke-connector-session --email`",
                        email,
                    )
        return ended

    return on_credentials_changed


def shared_password_fingerprint(password_hash: str, signing_key: str) -> str:
    """A short keyed fingerprint of an app's CURRENT shared-password hash.

    Signed into the ``shared_auth_<app>`` cookie and compared by the middleware,
    so rotating the shared password invalidates every cookie minted under the
    old one. Keyed with *signing_key* so the cookie (whose payload is readable,
    only signed) reveals nothing about the hash.
    """
    digest = hmac.new(
        signing_key.encode(), f"shared-pw:{password_hash}".encode(), hashlib.sha256
    )
    return digest.hexdigest()[:32]


def shared_cookie_valid(
    value: Optional[str], password_hash: Optional[str], signing_key: str
) -> bool:
    """True iff a verified shared-cookie *value* was minted under *password_hash*."""
    if not value or not password_hash:
        return False
    expected = shared_password_fingerprint(password_hash, signing_key)
    return hmac.compare_digest(str(value), expected)
