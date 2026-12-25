"""OAuth 2.1 authorization server — issue tokens for MCP custom connectors.

The companion to :mod:`enlace_auth.auth.oauth` (which is a login *client*, "sign in
with Google"). This module makes ``enlace_auth`` an authorization **server**: it
issues and signs the bearer tokens a Claude.ai custom connector — an OAuth
*resource server* — validates. It reuses the platform's existing user store and
session login, so a connector authenticates against the same accounts as the rest
of the platform.

The flow Claude.ai drives (OAuth 2.1 authorization-code + PKCE, RFC 7591 dynamic
client registration, RFC 8707 resource indicators):

1. The connector replies 401, pointing at its protected-resource metadata, which
   names this server as the authorization server.
2. The client discovers our endpoints via ``/.well-known/oauth-authorization-server``.
3. It registers itself (DCR) at ``/auth/oauth/register``.
4. ``GET /auth/oauth/authorize`` — the user signs in (reusing ``/auth/login``) and
   consents; we issue a short-lived, PKCE-bound authorization code.
5. ``POST /auth/oauth/token`` — the code + PKCE verifier is exchanged for a signed
   JWT whose ``aud`` is the connector (the ``resource`` parameter).
6. The connector's FastMCP ``JWTVerifier`` validates that JWT against
   ``/auth/oauth/jwks``.
7. Before the access token expires, the client exchanges its **refresh token**
   (``grant_type=refresh_token``) for a fresh pair — no browser, no human. This is
   what keeps a connector alive: without it an access token's expiry ends the
   session outright, and the only way back is for a person to re-run the whole
   browser authorization. See :func:`make_oauth_server_router` for the rotation and
   reuse-detection rules.

Endpoints (mounted on the platform root, so they sit at the issuer origin)::

    GET  /.well-known/oauth-authorization-server   metadata (RFC 8414)
    GET  /auth/oauth/jwks                            signing public keys
    POST /auth/oauth/register                        dynamic client registration
    GET  /auth/oauth/authorize                        sign-in + consent → code
    POST /auth/oauth/authorize                        consent submit → code
    POST /auth/oauth/token                            code + PKCE → JWT
                                                      refresh_token → JWT
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass
from functools import partial
from itertools import islice
from pathlib import PurePath
from typing import Any, Callable, Mapping, MutableMapping, Optional
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from enlace_auth.auth import pages
from enlace_auth.auth.cookie_policy import (
    SessionCookies,
    host_within,
    request_host,
    request_port,
)
from enlace_auth.auth.cookies import sign_cookie, verify_cookie
from enlace_auth.auth.revocation import (
    RevocationUnknown,
    authorized_before_revocation,
    read_mark,
    refresh_tombstone_ttl,
    revoke_refresh_family,
    revoked_family_key,
    subject_revoked_before,
)
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.oauth_rules import (  # the stateless rules (#98)
    OAuthKeys,
)
from enlace_auth.oauth_rules import (
    hash_refresh as _hash_refresh,
)
from enlace_auth.oauth_rules import (
    redirect_uri_problem as _redirect_uri_problem,
)
from enlace_auth.oauth_rules import (
    verify_pkce_s256 as _verify_pkce_s256,
)
from enlace_auth.refusals import RefusalRoute
from enlace_auth.resource_policy import (
    ANY_ACCOUNT,
    check_require_consent,
    normalize_resource,
    parse_resource_allowlist,
    parse_resource_display_names,
)
from enlace_auth.signup.texts import pick_lang, t
from enlace_auth.stores.validation import sanitize_key

_logger = logging.getLogger("enlace_auth")

__all__ = ["ANY_ACCOUNT", "Identity", "OAuthKeys", "make_oauth_server_router"]


_CONSENT_SALT = "oauth-consent"  # CSRF token salt for the consent form
_CONSENT_TTL = 600  # seconds a rendered consent form stays submittable (#49)
#: Sent with the consent page: a page that may not be framed cannot be clickjacked
#: into a one-click approval by a page that overlays it (#46).
#: Of every page here: no other site may frame it, and nobody keeps a copy (it is in one
#: person's language, and may name them).
_NO_FRAMING = {
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


def _lang(request: Request) -> str:
    return pick_lang(request.headers.get("accept-language"))


def _now() -> int:
    return int(time.time())


def _record(store: MutableMapping[str, Any], key: str) -> Optional[dict]:
    """The record under *key*; ``None`` when there is none, or something else there."""
    found = store.get(key)
    return found if isinstance(found, dict) else None


def _kind(error: Exception) -> str:
    """What *error* is and where it was raised, for a log that leaves out its text: that
    can hold a code or an address (a file's name)."""
    said = type(error).__name__
    try:
        said += f": {os.strerror(error.errno)}"
    except (AttributeError, TypeError, ValueError, OverflowError):
        pass  # no number that the system knows
    at = error.__traceback__
    while at is not None and at.tb_next is not None:
        at = at.tb_next
    if at is not None:
        said += f" at {PurePath(at.tb_frame.f_code.co_filename).name}:{at.tb_lineno}"
    return said


def _sweep_expired(
    store: MutableMapping[str, Any],
    *,
    now: int,
    limit: int = 500,
    cursor: Optional[dict] = None,
) -> int:
    """Drop expired records from *store*; return how many were removed.

    Both the authorization-code store and the refresh-token store are
    write-then-expire: nothing else ever deletes a record whose moment has passed.
    Without this, expired codes accumulate forever (they did in production) and —
    far worse once refresh tokens exist — the store grows an unbounded pile of
    credentials that are dead but still readable.

    Bounded by *limit* so a large store can never turn one token request into a
    long scan. *cursor* carries the position across calls and wraps at the end,
    so successive sweeps walk the whole store: the iteration order of a
    file-backed store is stable, and a fixed start would re-examine the same live
    prefix forever while expired records behind it were never reached.

    This is opportunistic housekeeping, not a correctness mechanism — expiry is
    enforced when a record is USED, never by whether it has been swept yet. So a
    record that may not be read or removed is skipped, and said in the log: once while
    it lasts (as *cursor* knows), without its name, which can be a credential. A store
    that fails otherwise is left alone until the next time.
    """
    cursor = {} if cursor is None else cursor
    removed = 0
    refused: list[OSError] = []
    # islice over the ITERATOR, never list(store): materialising every key
    # first pays the full O(n) directory walk on a request path regardless of
    # the limit, which is a denial-of-service handle on an unauthenticated
    # endpoint once the store is large.
    start = cursor.get("pos", 0)
    walked, at_the_end = 0, False
    try:
        keys = list(islice(iter(store), start, start + limit))
        at_the_end = len(keys) < limit
    except OSError as error:
        keys, refused = [], [error]
    for key in keys:
        walked += 1
        try:
            record = store[key]
            exp = record.get("exp") if isinstance(record, dict) else None
            if isinstance(exp, int) and exp <= now:
                del store[key]
                removed += 1
        except KeyError:  # concurrent delete — nothing to do
            continue
        except OSError as error:
            refused.append(error)
            if not isinstance(error, PermissionError):
                # Maybe not of this record alone: leave the store, and go on behind it.
                at_the_end = walked == len(keys) and at_the_end
                break
    for error in refused:
        cursor["refused"] = True
        said = cursor.setdefault("said", set())
        if error.errno not in said:
            said.add(error.errno)
            _logger.warning(
                "oauth: some records of the %s cannot be read or removed (%s), so they "
                "stay when they expire; if it is a permission, check who owns the "
                "files of that store",
                cursor.get("of", "authorization server"),
                error.strerror or type(error).__name__,
            )
    # Start over when the end was reached.
    cursor["pos"] = 0 if at_the_end else start + walked
    if at_the_end and not cursor.pop("refused", False):
        cursor.pop("said", None)  # over: say it again when it comes back
    return removed


@dataclass
class _Authorized:
    """A validated /authorize request (params parsed, client + redirect checked)."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    state: str
    scope: str
    resource: str


@dataclass(frozen=True)
class Identity:
    """Who is signed in, as the authorization server sees it (#98).

    *binding* is opaque: the platform's session id, or another gateway's
    revocation epoch. The consent form is bound to it, and codes and refresh
    families carry it, so *may_authorize* can re-check it on every refresh.
    """

    email: str
    binding: Optional[str] = None


#: ``may_authorize(email, resource, binding) -> reason or None``.
MayAuthorize = Callable[[str, str, Optional[str]], Optional[str]]


def make_oauth_server_router(
    *,
    session_store: SessionStore,
    signing_key: str,
    cookie_name: str,
    session_max_age: int,
    client_store: MutableMapping[str, Any],
    code_store: MutableMapping[str, Any],
    keys: OAuthKeys,
    issuer: Optional[str] = None,
    refresh_store: MutableMapping[str, Any] | None = None,
    claim_once: Optional[Callable[[str], bool]] = None,
    release_claim: Optional[Callable[[str], None]] = None,
    consent_claim_once: Optional[Callable[[str], bool]] = None,
    is_active: Optional[Callable[[str], bool]] = None,
    access_token_ttl: int = 3600,
    refresh_token_ttl: int = 2592000,
    refresh_reuse_grace: int = 60,
    refresh_reuse_detection: int = 86400,
    refresh_family_max_lifetime: int = 7776000,
    client_ttl: int = 15552000,
    code_ttl: int = 120,
    consent_ttl: int = _CONSENT_TTL,
    scopes_supported: tuple[str, ...] = ("mcp:read",),
    require_consent: bool = True,
    resource_allowlist: Mapping[str, list[str]] | None = None,
    allow_unlisted_resources: bool = False,
    resource_display_names: Mapping[str, str] | None = None,
    conditions: Any = None,
    current_identity: Optional[Callable[[Request], Optional[Identity]]] = None,
    login_url: Optional[Callable[[str], str]] = None,
    may_authorize: Optional[MayAuthorize] = None,
    cookie_domain: Optional[str] = None,
) -> APIRouter:
    """Build the OAuth 2.1 authorization-server router (see the module docstring).

    *issuer* pins the token ``iss`` and the discovery URLs; when ``None`` it is
    derived from each request's base URL (so the same code serves any domain). The
    consent step reuses the platform session — an unauthenticated ``/authorize``
    redirects to ``/auth/login`` and returns.

    *cookie_domain* is the platform's ``[auth] cookie_domain``: an app host under it
    also receives the session, but the consent page is the issuer's alone, so a request
    for it on an app host is sent there, and a decision posted to one is refused.

    *refresh_store* backs the ``refresh_token`` grant. Supply it and clients renew
    their own access tokens in the background, unattended; omit it and this server
    issues bare access tokens whose expiry silently ends the session, recoverable
    only by a human re-running the browser authorization. It is optional purely for
    backwards compatibility — **always pass it in a deployment**, and see
    :func:`enlace_auth.diagnostics.check_oauth_server` which reports its absence as
    a fault. Tokens are stored hashed (:func:`_hash_refresh`), never verbatim.

    Refresh tokens **rotate**: each use consumes the presented token and returns a
    new one. Consumption goes through *claim_once*, which must be atomic across
    PROCESSES — several workers share one store, and a plain read-then-write lets
    two concurrent redemptions both mint a live successor, which is precisely the
    double-spend rotation exists to detect.

    A spent token presented again is theft *unless* it looks like a retry. The
    token is consumed before the response is written, so a dropped response
    leaves an honest client holding a spent token; revoking there would strand
    the connector exactly as having no refresh grant does. Within
    *refresh_reuse_grace*, from the same client, with the successor still unused
    and the subject still authorized, it is reissued instead. Anything else
    revokes the whole family (OAuth 2.1 §4.3.1). Spent tokens are remembered for
    *refresh_reuse_detection* so a replay is recognised rather than merely
    unknown.

    *refresh_token_ttl* is an IDLE timeout that each rotation resets;
    *refresh_family_max_lifetime* is the absolute ceiling, fixed when the session
    is authorized. Both *resource_allowlist* and *is_active* are re-evaluated on
    every refresh — with no denylist and no revocation endpoint, they are the
    only way a session ends before its own expiry, which is why access tokens
    should stay short.

    *resource_allowlist* maps a connector resource URL to the emails permitted to
    authorize for it — per-connector access control (e.g. restrict a private
    connector to its own staff). Once it lists anything it **fails closed**: a
    resource that is not in the map is refused to everyone, at authorization, code
    exchange and every refresh, so a connector that is newly added, renamed or
    mounted at a second path stays shut until someone lists it. Opening a resource
    to every authenticated account is an explicit act: list it with
    ``[ANY_ACCOUNT]`` (``["*"]``). An empty or absent map would leave every resource
    open, so it raises ``ValueError`` unless *allow_unlisted_resources* asks for
    exactly that (and is then logged as a warning); a malformed map raises too.
    See :mod:`enlace_auth.resource_policy`. Secure to key on the resource: the
    connector only accepts tokens whose ``aud`` is that exact resource, so a denied
    user can't get a usable token another way. The ``aud`` is minted from the same
    normalized resource the allowlist was checked against, so the two never
    disagree about a trailing slash.

    *require_consent* must stay ``True``; ``False`` raises ``ValueError``.
    Registration is open to anyone, so a server that skipped the consent screen
    would hand any website a code for a signed-in visitor on a cross-site GET
    (see :func:`enlace_auth.resource_policy.check_require_consent`).

    *consent_ttl* is how long, in seconds, a rendered consent form can be
    submitted. Its CSRF token approves exactly one request — this session, this
    client, redirect URI, PKCE challenge, state, scope and resource — and nothing
    after it expires (see :func:`_consent_binding`). It must be positive. It is
    also **one-shot**: the first submit that is answered (approve or deny, not one that
    is sent to accept something first) spends it, through *consent_claim_once*, so a
    double-click or a replayed POST gets the stale-form page instead of a second code
    (#55). So is the code it leads to, spent through the
    same claim when it is exchanged. Like *claim_once* it must be atomic across
    processes. The key is the request's binding, and a page reload re-mints a token
    for the same binding, so it must remember a claim for as long as the session
    can live (the platform uses ``max(consent_ttl, session_max_age)``); when it is
    ``None`` an in-process set is used, which is one-shot only within one worker.

    *resource_display_names* maps the **same** resource URL to the human name the
    consent screen shows. One authorization server serves every connector on the
    platform, so this string must be per-connector: a name baked into the template
    is correct for one connector and wrong — and disclosing — for every other. A
    resource with no entry gets generic copy that names no product at all; never
    default to a specific connector's name, or the next connector added inherits
    it.

    *conditions* says what a person has to accept before a connector acts for them
    (:class:`~enlace_auth.conditions.connectors.ConnectorConditions`): asked after the
    checks of who may, before the consent page, and again at the code exchange and at
    every refresh. What was not accepted, or was taken back, is ``invalid_grant``, and
    the client brings its person to the page that asks. The session is not revoked: it
    goes on once they accept. What cannot be read now is a 503, and ends nothing.
    A resource that they do not name asks for nothing, so each of their ``resources``
    must be in *resource_allowlist* (``ValueError``), and then no resource outside it is
    authorized, whatever *may_authorize* says: it may be one of them, spelled otherwise.
    Conditions of your own have ``resources`` too; empty, they are asked about every
    resource, and must know each of its spellings themselves.

    Three seams let a login other than enlace's sit in front of this server
    (#98), each defaulting to the platform's own behaviour:

    - *current_identity* ``(request) -> Identity | None``: who is signed in. The
      default reads the platform session cookie (*cookie_name*, *session_store*);
      its binding is the session id.
    - *login_url* ``(next) -> url``: where an unauthenticated ``/authorize`` is
      sent. The default is ``/auth/login?login_required=1&next=...``.
    - *may_authorize* ``(email, resource, binding) -> reason | None``: why an
      identity may NOT hold a token for a resource, or ``None``. Consulted at the
      consent page, the consent submit, the code exchange and every refresh
      (with the binding the code or family recorded; ``None`` for one minted
      before #98). The default is *resource_allowlist* plus *is_active*. A
      custom one replaces both, so it must apply its own resource policy: the
      accounts in the list are not read (nor is the list, but for *conditions*). It
      must return ``None`` or a non-empty string (anything else raises), and
      should refuse a ``None`` binding when its rule depends on one. An identity
      with an empty email counts as not signed in.
    """

    check_require_consent(require_consent)
    if consent_ttl <= 0:
        # max_age 0 expires every token at once; a negative one is nonsense.
        raise ValueError(f"consent_ttl must be positive, got {consent_ttl!r}")
    _norm_resource = normalize_resource
    _allowlist = parse_resource_allowlist(
        resource_allowlist, allow_unlisted_resources=allow_unlisted_resources
    )
    _display_names = parse_resource_display_names(resource_display_names)
    _with_conditions = conditions.resources if conditions is not None else frozenset()
    if unlisted := sorted(_with_conditions - _allowlist.keys()):
        raise ValueError(
            f"conditions are asked for {unlisted}, which resource_allowlist does not "
            "list: another spelling of the resource would ask for nothing. List it, "
            "and every other resource you serve (a session on one that is not listed "
            'ends at its next refresh), with ["*"] for every account (a may_authorize '
            "of your own decides which accounts: those in the list are then not read)"
        )

    # One flag, consulted everywhere: a store with a zero TTL is NOT refresh
    # support, and metadata that says otherwise mints tokens dead on arrival.
    _refresh_enabled = refresh_store is not None and refresh_token_ttl > 0
    _tombstone_ttl = refresh_tombstone_ttl(
        refresh_token_ttl=refresh_token_ttl,
        refresh_reuse_detection=refresh_reuse_detection,
    )
    _local_claims: set[str] = set()
    _local_claim_lock = threading.Lock()
    _not_extended: set[str] = set()
    _unread_marks: set[tuple[str, str]] = set()
    _client_sweep_cursor: dict = {"pos": 0, "of": "registered clients"}
    _code_sweep_cursor: dict = {"pos": 0, "of": "authorization codes"}
    _refresh_sweep_cursor: dict = {"pos": 0, "of": "refresh tokens"}

    if not _allowlist:
        _logger.warning(
            "oauth: allow_unlisted_resources is set and no resource_allowlist is "
            "configured, so every resource is open to every authenticated account; "
            "list each connector to restrict it"
        )

    def _resource_allowed(resource: str, email: str) -> bool:
        """Whether *email* may hold a token for *resource* (see the docstring)."""
        if not _allowlist:
            return True
        key = _norm_resource(resource)
        if not key:  # no resource names no connector; a "/" key must not open it
            return False
        allowed = _allowlist.get(key)
        if allowed is None:
            return False
        return ANY_ACCOUNT in allowed or email.lower() in allowed

    def _narrow_scope(requested: Optional[str]) -> str:
        """Intersect a requested scope with what this server actually supports.

        The value reaches us from a query string and ends up verbatim in a signed
        JWT, so an unfiltered scope lets any authenticated user mint a token
        claiming privileges the server never meant to grant.
        """
        if not requested:
            return " ".join(scopes_supported)
        granted = [s for s in requested.split() if s in scopes_supported]
        return " ".join(granted or scopes_supported)

    def _display_name(resource: str) -> Optional[str]:
        return _display_names.get(_norm_resource(resource))

    def _supported_grants() -> list[str]:
        """Grants this server can actually honour, in discovery-metadata form.

        Derived from ``_refresh_enabled`` rather than hardcoded, so metadata,
        dynamic client registration and the token endpoint cannot disagree about
        what is on offer — a disagreement is what let the previous DCR hand out
        a capability the token endpoint then refused.
        """
        grants = ["authorization_code"]
        if _refresh_enabled:
            grants.append("refresh_token")
        return grants

    def _revoke_family(family: str, *, reason: str) -> int:
        """Delete every refresh token descended from one authorization.

        Called when a spent token is replayed outside the retry window (presumed
        theft) or when the subject loses access. Costs a scan of the store, which
        is fine: it runs only on revocation, never on the happy path.

        Every record of the family goes, live successors included — that is the
        point. It is safe to be that blunt only because ambiguity is never read
        as theft: ``_rotate`` writes the tombstone before the successor exists,
        a worker that loses the claim refuses to treat an unconsumed record as a
        replay, and a tombstone whose successor is merely absent is refused
        rather than revoked.

        The scan is O(store), but it is reachable only by presenting a refresh
        token this server actually issued, and store size is bounded by
        *refresh_reuse_detection* (tombstones are swept past it), so it is not an
        amplification handle for an anonymous caller.

        This is the one event that silently ends a connector session, so it logs
        at WARNING — the original outage was invisible precisely because the only
        trace of a dead session was an INFO line on a different process.
        """
        if refresh_store is None or not family:
            return 0
        try:
            return revoke_refresh_family(
                refresh_store, family, reason=reason, tombstone_ttl=_tombstone_ttl
            )
        except OSError as error:
            if not _family_revoked(family):
                raise
            # Its tombstone is written, so it has ended; what is left is refused.
            _logger.warning(
                "oauth: revoked refresh family %s — %s — but not all its records could "
                "be removed (%s)",
                family,
                reason,
                error.strerror or type(error).__name__,
            )
            return 0

    def _issue_refresh(
        *,
        family: str,
        client_id: str,
        resource: str,
        scope: str,
        email: str,
        family_exp: int,
        now: int,
        auth_at: int,
        binding: Optional[str] = None,
    ) -> str:
        """Mint one refresh token and record its hash. Returns the plaintext.

        ``exp`` is an *idle* deadline that each successor resets; ``family_exp``
        is the absolute ceiling set once at authorization and carried unchanged
        through every rotation, so an actively-refreshing session still has to
        face a human eventually. *auth_at* is when its person authorized the family:
        a change of credentials since then ends it.
        """
        token = secrets.token_urlsafe(32)
        refresh_store[_hash_refresh(token)] = {
            "family": family,
            "client_id": client_id,
            "resource": resource,
            "scope": scope,
            "email": email,
            "iat": now,
            # When the family was authorized; carried through every rotation.
            "auth_at": auth_at,
            "exp": now + refresh_token_ttl,
            "family_exp": family_exp,
            "consumed_at": None,
            "successor": None,
            "binding": binding,
        }
        return token

    def _touch_client(client_id: str, now: int) -> None:
        """Extend a client registration's expiry because it is still in use.

        The tokens are made by now: a registration that cannot be read or written is
        no reason to withhold them.
        """
        try:
            record = _record(client_store, client_id)
            if record:
                client_store[client_id] = {**record, "exp": now + client_ttl}
            _not_extended.discard(client_id)
        except OSError as error:
            if client_id not in _not_extended:  # once while it lasts
                _not_extended.add(client_id)
                _logger.warning(
                    "oauth: the registration of client %s could not be extended (%s)",
                    client_id,
                    error.strerror or type(error).__name__,
                )

    def _housekeeping(client_id: str, now: int) -> None:
        """What a grant does on the side, on a path that required a real credential.

        Sweeping before dispatch made housekeeping something an anonymous caller
        could buy on the shared event loop. The tokens are made by now, and are given
        whatever fails here.
        """
        sweeps = [
            (client_store, _client_sweep_cursor),
            (code_store, _code_sweep_cursor),
        ]
        if _refresh_enabled:
            sweeps.append((refresh_store, _refresh_sweep_cursor))
        steps = [partial(_touch_client, client_id, now)]
        steps += [partial(_sweep_expired, s, now=now, cursor=c) for s, c in sweeps]
        for step in steps:
            try:
                step()
            except Exception as error:  # noqa: BLE001 - said in the log
                _logger.warning(
                    "oauth: a store was not swept after a token (%s)", _kind(error)
                )

    def _revoked_key(family: str) -> str:
        """Store key for the tombstone that marks a whole family revoked."""
        return revoked_family_key(family)

    def _family_revoked(family: Optional[str]) -> bool:
        """Whether *family* has a tombstone: also one that this server may not read,
        or that is damaged. That it is there says it all."""
        try:
            return (
                bool(family)
                and read_mark(refresh_store, _revoked_key(family)) is not None
            )
        except RevocationUnknown as unknown:
            if isinstance(unknown.__cause__, (PermissionError, type(None))):
                return True
            raise

    def _authorized_before_revocation(record: dict) -> bool:
        """True if the subject's credentials changed after this family began."""
        return authorized_before_revocation(
            refresh_store, record, family_max_lifetime=refresh_family_max_lifetime
        )

    def _grace_key(key: str) -> str:
        """Store key for the short-lived retry copy of a successor plaintext."""
        return f"grace:{key}"

    def _claim(key: str) -> bool:
        """Atomically take ownership of consuming *key*, exactly once.

        Rotation is a read-modify-write, and production runs two gunicorn worker
        PROCESSES over one shared store: without a cross-process claim, two
        concurrent redemptions both observe ``consumed_at is None``, both mint a
        live successor, and reuse detection — the entire point of rotation —
        never fires. The default below only guards one process, which is why
        ``plugin.py`` injects a filesystem-backed claim; a single-process
        library user or a test is served correctly by the default.
        """
        if claim_once is not None:
            return claim_once(key)
        with _local_claim_lock:
            if key in _local_claims:
                return False
            _local_claims.add(key)
            return True

    def _spend(kind: str, value: str) -> bool:
        """Spend a consent approval (#55) or an authorization code, exactly once."""
        key = hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()
        if consent_claim_once is not None:
            return consent_claim_once(key)
        # Not *claim_once*: that one is the refresh grant's, with a window sized
        # for one request, and its caller may count or release what it holds.
        with _local_claim_lock:
            if key in _local_claims:
                return False
            _local_claims.add(key)
            return True

    def _access_token(
        *, iss: str, email: str, resource: str, scope: str, client_id: str, now: int
    ) -> str:
        """Sign one access token. Single source of the claim set for both grants."""
        return keys.sign(
            {
                "iss": iss,
                "sub": email,
                "aud": _norm_resource(resource) or iss,
                "scope": scope,
                "client_id": client_id,
                "iat": now,
                "exp": now + access_token_ttl,
                "jti": secrets.token_urlsafe(16),
            }
        )

    router = APIRouter(tags=["oauth-server"], route_class=RefusalRoute)
    session_cookies = SessionCookies(
        cookie_name, signing_key=signing_key, max_age=session_max_age
    )

    def _issuer(request: Request) -> str:
        return (issuer or str(request.base_url)).rstrip("/")

    def _consent_home(request: Request) -> Optional[str]:
        """Where the consent page is, when this request came to an app host instead."""
        host = request_host(request.headers)
        if host == cookie_domain or not host_within(host, cookie_domain):
            return None
        port = request_port(request.headers)
        parent = f"https://{cookie_domain}" + (f":{port}" if port else "")
        home = (issuer or parent).rstrip("/")
        return None if urlsplit(home).hostname == host else home

    def _current_session(request: Request) -> tuple[Optional[str], Optional[str]]:
        """Return ``(session_id, email)`` when signed in, else ``(None, None)``."""
        sid = session_cookies.session_id(request.headers)
        if not sid:
            return None, None
        session = session_store.get(sid)
        email = session.get("email") if session else None
        return (sid, email) if email else (None, None)

    def _platform_identity(request: Request) -> Optional[Identity]:
        sid, email = _current_session(request)
        return Identity(email=email, binding=sid) if email else None

    def _platform_login_url(next_url: str) -> str:
        return f"/auth/login?{urlencode({'login_required': 1, 'next': next_url})}"

    def _platform_may_authorize(
        email: str, resource: str, binding: Optional[str]
    ) -> Optional[str]:
        if not _resource_allowed(resource, email):
            return "subject no longer on the resource allowlist"
        if is_active is not None and not is_active(email):
            return "subject no longer has an active account"
        return None

    def _platform_consent_refusal(
        email: str, resource: str, binding: Optional[str]
    ) -> Optional[str]:
        # The platform's consent screen checks the allowlist only, as before #98:
        # a signed-in account is active, and the exchange re-checks it.
        if not _resource_allowed(resource, email):
            return "subject not on the resource allowlist"
        return None

    def _strict(check: MayAuthorize) -> MayAuthorize:
        """A gateway's check, read strictly: ``None`` allows, a reason refuses.

        Anything else (``True``/``False`` from a yes-or-no reading of the name,
        an empty string) raises instead of being guessed at, since one of the
        two guesses fails open.
        """

        def checked(email: str, resource: str, binding: Optional[str]):
            reason = check(email, resource, binding)
            if reason is None:
                return None
            if isinstance(reason, str) and reason:
                return reason
            raise TypeError(
                "may_authorize must return None (allowed) or a non-empty reason "
                f"string (refused), not {reason!r}"
            )

        return checked

    def _own_check(check: MayAuthorize) -> MayAuthorize:
        """*check*, after the one that conditions need: that the resource is listed."""
        strict = _strict(check)
        if not _with_conditions:
            return strict
        return lambda email, resource, binding: (
            strict(email, resource, binding)
            if _norm_resource(resource) in _allowlist
            else "the resource is not listed, so its conditions are not known"
        )

    def _signed_in(request: Request) -> Optional[Identity]:
        who = (current_identity or _platform_identity)(request)
        return who if who is not None and who.email else None

    _identity = _signed_in
    _login_url = login_url or _platform_login_url
    _refusal = _own_check(may_authorize) if may_authorize else _platform_may_authorize
    _consent_refusal = _refusal if may_authorize else _platform_consent_refusal
    # The platform's own binding is its session id, which only the consent
    # form needs: it is not written into codes and refresh records, which must
    # hold no credential. A gateway's binding (an epoch) is kept for its check.
    _kept = (lambda b: b) if (current_identity or may_authorize) else (lambda b: None)

    def _unaccepted(email: str, resource: str):
        """What is still to accept for *resource*; ``None`` when nothing is."""
        return None if conditions is None else conditions.refusal(email, resource)

    def _no_token_yet(resource: str, refusal) -> Optional[JSONResponse]:
        """The answer to a client whose person has something to accept, if so:
        *refusal* is what :func:`_unaccepted` said."""
        if refusal is None:
            return None
        if refusal.kind == "pending":
            _logger.info("oauth: no token for %s: conditions to accept", resource)
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        return _cannot_tell()

    def _cannot_ask(lang: str) -> HTMLResponse:
        """What a person sees where a client gets :func:`_cannot_tell`."""
        return HTMLResponse(
            _note_page(lang, "consent_unavailable_title", "consent_unavailable"),
            status_code=503,
            headers=_NO_FRAMING,
        )

    def _cannot_tell(
        why: str = "What must be accepted here cannot be read now",
    ) -> JSONResponse:
        return JSONResponse(
            {"error": "temporarily_unavailable", "error_description": why},
            status_code=503,
        )

    def _error_url(redirect_uri: str, error: str, state: str, desc: str = "") -> str:
        params = {"error": error, "state": state}
        if desc:
            params["error_description"] = desc
        return _with_query(redirect_uri, params)

    def _redirect_error(
        redirect_uri: str, error: str, state: str, desc: str = ""
    ) -> RedirectResponse:
        return RedirectResponse(
            _error_url(redirect_uri, error, state, desc), status_code=302
        )

    def _ask_first(refusal, auth: _Authorized, here: str) -> RedirectResponse:
        """To the page that asks, and from it to *here*, or back to the application
        with a no. *auth* is a request whose redirect address was checked."""
        page = conditions.page(
            refusal,
            here,
            connector=_display_name(auth.resource),
            not_now=_error_url(auth.redirect_uri, "access_denied", auth.state),
        )
        return RedirectResponse(page, status_code=303)

    # ------------------------------------------------------------------ #
    # Discovery
    # ------------------------------------------------------------------ #
    @router.get("/.well-known/oauth-authorization-server", include_in_schema=False)
    async def metadata(request: Request):
        iss = _issuer(request)
        return JSONResponse(
            {
                "issuer": iss,
                "authorization_endpoint": f"{iss}/auth/oauth/authorize",
                "token_endpoint": f"{iss}/auth/oauth/token",
                "registration_endpoint": f"{iss}/auth/oauth/register",
                "jwks_uri": f"{iss}/auth/oauth/jwks",
                "response_types_supported": ["code"],
                "grant_types_supported": _supported_grants(),
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": list(scopes_supported),
            }
        )

    @router.get("/auth/oauth/jwks", include_in_schema=False)
    async def jwks():
        return JSONResponse(keys.jwks())

    @router.get(
        "/.well-known/oauth-protected-resource/{resource_path:path}",
        include_in_schema=False,
    )
    async def protected_resource(resource_path: str, request: Request):
        """RFC 9728 protected-resource metadata, served at the platform origin.

        An MCP connector mounted on a sub-path behind a prefix-stripping reverse
        proxy advertises this metadata at the **origin root** (per RFC 9728) but
        cannot serve the origin root itself. The authorization server — which
        *does* own the root — serves it on the connector's behalf, naming itself
        as the resource's authorization server. Generic over ``resource_path`` so
        one handler covers every connector on the platform.
        """
        iss = _issuer(request)
        return JSONResponse(
            {
                "resource": f"{iss}/{resource_path}",
                "authorization_servers": [iss],
                "scopes_supported": list(scopes_supported),
                "bearer_methods_supported": ["header"],
            }
        )

    # ------------------------------------------------------------------ #
    # Dynamic client registration (RFC 7591)
    # ------------------------------------------------------------------ #
    @router.post("/auth/oauth/register", include_in_schema=False)
    async def register(request: Request):
        try:
            body = await request.json()
        except (ValueError, RecursionError, HTTPException):
            body = None
        if not isinstance(body, dict):
            return JSONResponse(
                {
                    "error": "invalid_client_metadata",
                    "error_description": "body must be a JSON object",
                },
                status_code=400,
            )
        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return JSONResponse(
                {
                    "error": "invalid_redirect_uri",
                    "error_description": "redirect_uris required",
                },
                status_code=400,
            )
        bad = next((e for e in map(_redirect_uri_problem, redirect_uris) if e), None)
        if bad:
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": bad},
                status_code=400,
            )
        client_id = secrets.token_urlsafe(24)
        # Negotiate, never dictate: echo back the intersection of what the client
        # asked for with what we support. Hardcoding the reply told a client that
        # correctly requested refresh_token it had been granted authorization_code
        # only -- a 201 that looks like success while silently removing the very
        # capability that keeps the connector alive. A client that asks for nothing
        # gets everything we offer, which is what RFC 7591 defaults to anyway.
        supported = _supported_grants()
        requested = body.get("grant_types")
        if isinstance(requested, list) and requested:
            granted = [g for g in supported if g in requested]
        else:
            granted = list(supported)
        name = body.get("client_name", "")
        record = {
            "client_id": client_id,
            "redirect_uris": redirect_uris,
            # What is no text (NaN, say) is no name, and the answer could not hold it.
            "client_name": name if isinstance(name, str) else "",
            "grant_types": granted or ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",  # public client (PKCE)
            "created_at": _now(),
        }
        # Registration is unauthenticated by design (RFC 7591 + how Claude.ai
        # connects), so without an expiry it is an anonymous, unbounded, never
        # reclaimed disk-write primitive. `exp` lets the same sweep that reaps
        # codes and tokens reclaim abandoned registrations; a client that keeps
        # being used has its expiry extended on every successful token exchange.
        client_store[client_id] = {**record, "exp": _now() + client_ttl}
        return JSONResponse(record, status_code=201)

    # ------------------------------------------------------------------ #
    # Authorization endpoint
    # ------------------------------------------------------------------ #
    def _validate_authorize(
        params, *, lang: str
    ) -> tuple[Optional[_Authorized], Optional[HTMLResponse]]:
        """Parse + validate /authorize params. Returns (ok, error_page)."""
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        # Guard the empty key explicitly: a file-backed client_store resolves an
        # empty client_id to its root directory and raises IsADirectoryError
        # (a 500) instead of returning None — so a missing/blank client_id must
        # short-circuit to the clean "unknown client" page below.
        client = client_store.get(client_id) if client_id else None
        if (
            not client
            or redirect_uri not in client.get("redirect_uris", [])
            # Re-checked here, not only at registration: clients registered
            # before the check existed must not keep an unsafe destination.
            or _redirect_uri_problem(redirect_uri) is not None
        ):
            # Cannot safely redirect to an unverified URI — show an error page.
            return None, HTMLResponse(
                _note_page(lang, "consent_error_title", "consent_error"),
                status_code=400,
                headers=_NO_FRAMING,
            )
        auth = _Authorized(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=params.get("code_challenge", ""),
            state=params.get("state", ""),
            # Never mint a token for a scope this server does not offer: the
            # value is attacker-controlled and lands verbatim in a signed JWT,
            # and the consent screen would show one scope while another was
            # submitted.
            scope=_narrow_scope(params.get("scope")),
            resource=params.get("resource", ""),
        )
        return auth, None

    def _issue_code(
        auth: _Authorized, email: str, *, issued_at: int, binding: Optional[str] = None
    ) -> str:
        """Mint a code; *issued_at* is when the session was read, not written.

        A credential change between reading the session and writing the code
        would otherwise miss this code (see ``subject_revoked_before``).
        """
        code = secrets.token_urlsafe(32)
        code_store[code] = {
            "iat": issued_at,
            "client_id": auth.client_id,
            "email": email,
            "redirect_uri": auth.redirect_uri,
            "code_challenge": auth.code_challenge,
            "scope": auth.scope,
            "resource": auth.resource,
            "exp": _now() + code_ttl,
            "binding": binding,
        }
        return code

    @router.get("/auth/oauth/authorize", include_in_schema=False)
    async def authorize(request: Request):
        if home := _consent_home(request):
            return RedirectResponse(
                f"{home}/auth/oauth/authorize?{request.url.query}", status_code=302
            )
        params, lang = dict(request.query_params), _lang(request)
        auth, err = _validate_authorize(params, lang=lang)
        if err is not None:
            return err
        if params.get("response_type") != "code":
            return _redirect_error(
                auth.redirect_uri, "unsupported_response_type", auth.state
            )
        if not auth.code_challenge or params.get("code_challenge_method") != "S256":
            return _redirect_error(
                auth.redirect_uri, "invalid_request", auth.state, "PKCE S256 required"
            )

        who = _identity(request)
        if who is None:
            # Reuse the platform login, returning here once authenticated.
            here = f"{request.url.path}?{request.url.query}"
            return RedirectResponse(_login_url(here), status_code=302)
        email, sid = who.email, who.binding

        if _consent_refusal(email, auth.resource, sid):
            return HTMLResponse(
                _note_page(
                    lang, "consent_refused_title", "consent_refused", email=email
                ),
                status_code=403,
                headers=_NO_FRAMING,
            )

        if refusal := _unaccepted(email, auth.resource):
            if refusal.kind != "pending":
                return _cannot_ask(lang)
            return _ask_first(refusal, auth, f"{request.url.path}?{request.url.query}")

        # Always a consent page, never a code: this GET is reachable by a
        # cross-site navigation from any self-registered client (#46).
        csrf = sign_cookie(
            _consent_binding(auth, email=email, session_id=sid or ""),
            signing_key,
            salt=_CONSENT_SALT,
        )
        return HTMLResponse(
            _consent_page(
                auth,
                email,
                csrf,
                display_name=_display_name(auth.resource),
                lang=lang,
            ),
            headers=_NO_FRAMING,
        )

    @router.post("/auth/oauth/authorize", include_in_schema=False)
    async def authorize_consent(
        request: Request,
        client_id: str = Form(...),
        redirect_uri: str = Form(...),
        code_challenge: str = Form(...),
        state: str = Form(""),
        scope: str = Form(""),
        resource: str = Form(""),
        csrf: str = Form(...),
        decision: str = Form(...),
    ):
        if _consent_home(request):
            return JSONResponse({"error": "access_denied"}, status_code=403)
        session_read_at = _now()
        who = _identity(request)
        if who is None:
            return JSONResponse({"error": "login_required"}, status_code=401)
        email, sid = who.email, who.binding
        auth = _Authorized(
            client_id,
            redirect_uri,
            code_challenge,
            state,
            _narrow_scope(scope),
            resource,
        )
        lang = _lang(request)
        stale = HTMLResponse(
            _note_page(lang, "consent_stale_title", "consent_stale"),
            status_code=403,
            headers=_NO_FRAMING,
        )
        # CSRF: the token approves exactly the request its page showed, for this
        # session, for consent_ttl seconds (#49). A token read once from any page
        # is worth nothing for another client, another session, or later.
        token = verify_cookie(
            csrf, signing_key, max_age=consent_ttl, salt=_CONSENT_SALT
        )
        expected = _consent_binding(auth, email=email, session_id=sid or "")
        # Bytes: compare_digest raises on a non-ASCII str (an old, pre-#49 token
        # carried the bare email), which would turn a stale page into a 500.
        if not isinstance(token, str) or not hmac.compare_digest(
            token.encode(), expected.encode()
        ):
            return stale
        _, err = _validate_authorize(  # still a client's?
            {"client_id": client_id, "redirect_uri": redirect_uri}, lang=lang
        )
        if err is not None:
            return err
        # Asked before the click is spent: once what was missing is accepted, or can be
        # read again, the same request can still be approved.
        refused = _consent_refusal(email, resource, sid)
        if decision == "approve" and not refused:
            if refusal := _unaccepted(email, resource):  # since the page was shown
                if refusal.kind != "pending":
                    return _cannot_ask(lang)
                going = {
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": code_challenge,
                    "code_challenge_method": "S256",
                    "state": state,
                    "scope": auth.scope,
                    "resource": resource,
                }
                return _ask_first(refusal, auth, _with_query(request.url.path, going))
        # One click, one code (#55): the first submit for this binding spends it,
        # whatever the decision, so a double-click or a replay within consent_ttl
        # is stale rather than a second code for the same PKCE challenge.
        if not _spend("consent", expected):
            return stale
        if refused:
            return _redirect_error(redirect_uri, "access_denied", state)
        if decision != "approve":
            return _redirect_error(redirect_uri, "access_denied", state)
        code = _issue_code(auth, email, issued_at=session_read_at, binding=_kept(sid))
        return RedirectResponse(
            _with_query(redirect_uri, {"code": code, "state": state}),
            status_code=302,
        )

    # ------------------------------------------------------------------ #
    # Token endpoint
    # ------------------------------------------------------------------ #
    @router.post("/auth/oauth/token", include_in_schema=False)
    async def token(
        request: Request,
        grant_type: str = Form(...),
        client_id: str = Form(...),
        # Per-grant fields. Every one is Optional because FastAPI validates the
        # signature BEFORE the body of this function runs: declaring the
        # authorization_code fields as required would 422 every refresh request
        # before it could ever reach its branch.
        code: Optional[str] = Form(None),
        redirect_uri: Optional[str] = Form(None),
        code_verifier: Optional[str] = Form(None),
        refresh_token: Optional[str] = Form(None),
    ):
        now = _now()
        if grant_type not in ("authorization_code", "refresh_token"):
            return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

        try:
            if grant_type == "authorization_code":
                return _grant_authorization_code(
                    request,
                    code=code,
                    redirect_uri=redirect_uri,
                    client_id=client_id,
                    code_verifier=code_verifier,
                    now=now,
                )
            if grant_type == "refresh_token" and _refresh_enabled:
                return _grant_refresh_token(
                    request, refresh_token=refresh_token, client_id=client_id, now=now
                )
        except RevocationUnknown as unknown:
            # No token for this account until it can be read; the others go on.
            _say_unread(unknown)
            return _cannot_tell("Whether this session was ended cannot be read now")
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    def _ask_again(why: str) -> JSONResponse:
        """The answer once a code is spent: only a new sign-in helps."""
        why = f"{why}: sign in again"
        return JSONResponse(
            {"error": "invalid_grant", "error_description": why}, status_code=400
        )

    def _sign_in_again(error: Exception) -> JSONResponse:
        """*error* came once a code was spent: no token, whatever it is."""
        _logger.error(
            "oauth: no token, as a step failed once a code was spent (%s)", _kind(error)
        )
        return _ask_again("This sign-in could not be finished")

    def _say_unread(unknown: RevocationUnknown) -> None:
        if (unknown.key, unknown.why) in _unread_marks:
            return
        _unread_marks.add((unknown.key, unknown.why))
        _logger.error(
            "oauth: the mark %s of the refresh tokens' store cannot be read "
            "(%s), so the sessions it may have ended get no token. Check who "
            "owns that file; a damaged one is written anew when the account's "
            "password is changed. Said once",
            unknown.key,
            unknown.why,
        )

    def _token_payload(
        *,
        iss: str,
        email: str,
        resource: str,
        scope: str,
        client_id: str,
        family: Optional[str],
        family_exp: int,
        now: int,
        auth_at: int,
        binding: Optional[str] = None,
    ) -> tuple[dict, Optional[str]]:
        """Build the token payload for both grants — one shape, one place.

        Returns ``(body, refresh_plaintext)``; the plaintext is ``None`` when
        this server cannot honour a refresh, so a client is never handed a
        credential the token endpoint would reject. Callers get the successor
        back directly rather than re-parsing the response they just built.
        """
        body: dict[str, Any] = {
            "access_token": _access_token(
                iss=iss,
                email=email,
                resource=resource,
                scope=scope,
                client_id=client_id,
                now=now,
            ),
            "token_type": "Bearer",
            "expires_in": access_token_ttl,
            "scope": scope,
        }
        if not (_refresh_enabled and family is not None):
            return body, None
        plaintext = _issue_refresh(
            family=family,
            client_id=client_id,
            resource=resource,
            scope=scope,
            email=email,
            family_exp=family_exp,
            now=now,
            auth_at=auth_at,
            binding=binding,
        )
        body["refresh_token"] = plaintext
        return body, plaintext

    def _grant_authorization_code(
        request: Request,
        *,
        code: Optional[str],
        redirect_uri: Optional[str],
        client_id: str,
        code_verifier: Optional[str],
        now: int,
    ) -> JSONResponse:
        if not code or not redirect_uri or not code_verifier:
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        try:
            # `code` is an attacker-controlled form field used directly as a
            # store key, i.e. a filesystem path component. The store guards this
            # too; rejecting here turns a hostile key into a clean invalid_grant
            # rather than relying on the backend's exception type.
            code = sanitize_key(code)
        except ValueError:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        data = _record(code_store, code)

        def presented_rightly() -> bool:
            return (
                data["exp"] >= now
                and data["client_id"] == client_id
                and data["redirect_uri"] == redirect_uri
                and _verify_pkce_s256(code_verifier, data["code_challenge"])
            )

        if data is not None and presented_rightly():
            # Asked once: a second read that failed would cost the code, spent by then.
            # What is taken back in between counts from the first refresh on.
            refusal = _unaccepted(data["email"], data["resource"])
            if refusal is not None and refusal.kind != "pending":
                return _cannot_tell()  # the code is kept, for the client to retry
            subject_revoked_before(refresh_store, data["email"])  # and here, if unknown
        # One-time use, whatever the outcome but that one. The claim says who used it:
        # two requests at once may both read the code before either has removed it.
        # Whoever holds the claim removes it; not there any more, it was used under an
        # older claim.
        if data is not None and not _spend("code", code):
            data = None
        if data is not None:
            try:
                del code_store[code]
            except KeyError:
                data = None
            except Exception as error:  # noqa: BLE001 - said in the log
                return _sign_in_again(error)
        if data is None or not presented_rightly():
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        # Issued before the account's credentials changed: dead, even if the
        # revocation's scan could not see it (i2mint/enlace_auth#26).
        try:
            revoked_before = subject_revoked_before(refresh_store, data["email"])
        except RevocationUnknown as unknown:
            # Not the 503 of the read above: the code is spent, so a client that
            # tried again would be refused. This one brings its person back.
            _say_unread(unknown)
            return _ask_again("Whether this sign-in was ended cannot be read")
        code_iat = data.get("iat", data["exp"] - code_ttl)
        if revoked_before is not None and code_iat <= revoked_before:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        # The consent step checked this too; re-checking at issuance means no
        # code minted under another configuration becomes a token under this one.
        # Deleted or disabled since the code was minted: no token, no family.
        try:
            refused = _refusal(data["email"], data["resource"], data.get("binding"))
        except Exception as error:  # noqa: BLE001 - said in the log
            return _sign_in_again(error)
        if refused:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if answer := _no_token_yet(data["resource"], refusal):
            return answer

        try:
            body, _ = _token_payload(
                iss=_issuer(request),
                email=data["email"],
                resource=data["resource"],
                scope=data["scope"],
                client_id=client_id,
                # A fresh authorization starts a new family; every token that descends
                # from it is revoked together if one of them is ever replayed.
                family=secrets.token_urlsafe(16),
                family_exp=now + refresh_family_max_lifetime,
                now=now,
                # Not now: the credentials may have changed since the code was issued,
                # and the mark of that be written while this answer is being made.
                # Nor later than now, should the clock have been set back: a change of
                # credentials from before that then ends the session: rather that than
                # not.
                auth_at=min(code_iat, now),
                binding=data.get("binding"),
            )
        except Exception as error:  # noqa: BLE001 - said in the log
            return _sign_in_again(error)
        _housekeeping(client_id, now)
        return JSONResponse(body)

    def _grant_refresh_token(
        request: Request,
        *,
        refresh_token: Optional[str],
        client_id: str,
        now: int,
    ) -> JSONResponse:
        if not refresh_token:
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        key = _hash_refresh(refresh_token)  # already hex, safe as a store key
        record = _record(refresh_store, key)
        if record is None or not record.get("family"):
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        # A revoked family stays revoked even if this record outlived the sweep
        # that was meant to delete it.
        if _family_revoked(record.get("family")):
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if _authorized_before_revocation(record):
            _revoke_family(
                record.get("family"), reason="the account's credentials changed"
            )
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        if record.get("consumed_at") is not None:
            return _replayed(
                request, key=key, record=record, client_id=client_id, now=now
            )

        family = record.get("family")

        # Absolute ceiling. `exp` is an idle timeout that every rotation resets,
        # so without this a continuously-refreshing session would never once face
        # a human again.
        family_exp = record.get("family_exp") or 0
        if family_exp and family_exp <= now:
            _revoke_family(family, reason="family reached its absolute lifetime")
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        if record.get("exp", 0) <= now:
            try:
                del refresh_store[key]
            except KeyError:
                pass
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        # Bound to the client it was issued to: a token lifted from one client
        # cannot be redeemed by another.
        if record.get("client_id") != client_id:
            _revoke_family(family, reason="presented by a different client_id")
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        # Re-check authorization on EVERY refresh. Access tokens are
        # self-contained JWTs with no denylist, so these checks are the only way
        # a session can be ended before its own expiry.
        email = record.get("email", "")
        resource = record.get("resource", "")
        if refused := _refusal(email, resource, record.get("binding")):
            _revoke_family(family, reason=refused)
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if answer := _no_token_yet(resource, _unaccepted(email, resource)):
            return answer

        # Consume atomically or not at all -- see _claim.
        if not _claim(key):
            # Another worker is mid-rotation on this exact token. That is NOT a
            # replay: its tombstone may not be written yet, and revoking here
            # would delete the successor the winner is about to hand back.
            current = _record(refresh_store, key)
            if current is None or current.get("consumed_at") is None:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            return _replayed(
                request, key=key, record=current, client_id=client_id, now=now
            )

        try:
            return _rotate(
                request, key=key, record=record, client_id=client_id, now=now
            )
        except BaseException:
            # Give the claim back. Holding it after a failed rotation makes the
            # token permanently unredeemable while its record still says
            # unconsumed -- the connector is dead and nothing explains why.
            if release_claim is not None:
                try:
                    # Must run in the same context (task or thread hop) as the
                    # _claim above: a file claim only releases what this
                    # context claimed, and elsewhere it is a silent no-op that
                    # strands the token for the claim window (#62).
                    release_claim(key)
                except Exception:  # noqa: BLE001 - never mask the real error
                    pass
            _logger.warning(
                "oauth: rotation failed for family %s; claim released",
                record.get("family"),
            )
            raise

    def _rotate(
        request: Request,
        *,
        key: str,
        record: dict,
        client_id: str,
        now: int,
    ) -> JSONResponse:
        """Consume *record*, mint its successor, and answer with the new pair.

        ORDER MATTERS. The tombstone is written before the successor record
        exists, so no concurrent reader can ever observe this token as claimed
        but unconsumed. Writing the successor first opened a window in which the
        losing worker saw ``consumed_at is None``, concluded "replay", and
        revoked the family -- destroying the successor the winner was about to
        return, and stranding the connector exactly as an absent refresh grant
        does.
        """
        family = record.get("family")
        family_exp = record.get("family_exp") or (now + refresh_family_max_lifetime)
        email = record.get("email", "")
        resource = record.get("resource", "")
        scope = record.get("scope", "")

        plaintext = secrets.token_urlsafe(32)
        successor_key = _hash_refresh(plaintext)

        # 1. Tombstone. A consumed record is kept only long enough to recognise a
        #    replay -- never its original 30-day exp, which would turn every
        #    rotation into a dead record retained for a month.
        refresh_store[key] = {
            **record,
            "consumed_at": now,
            "successor": successor_key,
            "exp": now + max(refresh_reuse_grace, refresh_reuse_detection),
        }
        # 2. A short-lived copy of the successor plaintext, so a retry can hand
        #    back the SAME credential instead of minting a replacement and
        #    deleting one that is already on the wire. Its own record so it is
        #    swept after the grace window rather than living as long as the
        #    tombstone -- a plaintext credential at rest for 24h would defeat the
        #    point of hashing the store.
        if refresh_reuse_grace > 0:
            refresh_store[_grace_key(key)] = {
                "plaintext": plaintext,
                "family": family,
                "exp": now + refresh_reuse_grace,
            }
        # 3. Then the successor it points at.
        refresh_store[successor_key] = {
            "family": family,
            "client_id": client_id,
            "resource": resource,
            "scope": scope,
            "email": email,
            "iat": now,
            "auth_at": record.get("auth_at"),
            "exp": now + refresh_token_ttl,
            "family_exp": family_exp,
            "consumed_at": None,
            "successor": None,
            "binding": record.get("binding"),
        }
        _housekeeping(client_id, now)
        _logger.info(
            "oauth: refreshed session for %s on %s (family %s)", email, resource, family
        )
        return JSONResponse(
            {
                "access_token": _access_token(
                    iss=_issuer(request),
                    email=email,
                    resource=resource,
                    scope=scope,
                    client_id=client_id,
                    now=now,
                ),
                "token_type": "Bearer",
                "expires_in": access_token_ttl,
                "scope": scope,
                "refresh_token": plaintext,
            }
        )

    def _replayed(
        request: Request,
        *,
        key: str,
        record: dict,
        client_id: str,
        now: int,
    ) -> JSONResponse:
        """Answer a re-presented token: replay the same result, or call it theft.

        A retry is served IDEMPOTENTLY — it hands back the successor the first
        attempt already returned, and destroys nothing. An earlier version minted
        a replacement and deleted the previous successor, which meant duplicate
        requests each invalidated the one before: every response carried a 200
        with a refresh token the server had already deleted, and a client that
        kept any but the last was stranded. Deleting also raced the legitimate
        client consuming that successor, forking the family into two live tokens
        with no tombstone left to link them — blinding reuse detection entirely.

        Revocation needs POSITIVE evidence of theft, and only two things qualify:
        presentation outside the retry window, or by a different client. Anything
        ambiguous is refused with a plain 400 that costs the client nothing —
        notably a successor that has already been consumed, which proves the
        client moved on and therefore *has* a working credential, and a successor
        not yet written, which is just a rotation in flight.

        ACCEPTED TRADE-OFF: inside the window a thief using the same client_id is
        indistinguishable from an honest retry, and is handed the successor the
        client already holds. It cannot evict the client or fork the family, and
        detection resumes the moment the window closes. Shrinking
        *refresh_reuse_grace* narrows it; zero closes it and restores the failure
        this exists to prevent, where one dropped response costs a manual
        re-authorization.
        """
        family = record.get("family")
        if _family_revoked(family):
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if _authorized_before_revocation(record):
            _revoke_family(family, reason="the account's credentials changed")
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        within_grace = now - (record.get("consumed_at") or 0) < refresh_reuse_grace
        same_client = record.get("client_id") == client_id

        if not within_grace or not same_client:
            _revoke_family(family, reason="a spent refresh token was replayed")
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        # The absolute ceiling binds here too, or the retry path would be an
        # indefinite bypass of it.
        family_exp = record.get("family_exp") or 0
        if family_exp and family_exp <= now:
            _revoke_family(family, reason="family reached its absolute lifetime")
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        # A retry is still a refresh: same authorization gates, or revoking
        # someone would be defeated by them simply retrying.
        email = record.get("email", "")
        resource = record.get("resource", "")
        if refused := _refusal(email, resource, record.get("binding")):
            _revoke_family(family, reason=refused)
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if answer := _no_token_yet(resource, _unaccepted(email, resource)):
            return answer

        successor_key = record.get("successor")
        successor = _record(refresh_store, successor_key) if successor_key else None
        parked = _record(refresh_store, _grace_key(key))

        if (
            successor is None
            or successor.get("consumed_at") is not None
            or not parked
            or not parked.get("plaintext")
        ):
            # Rotation still in flight, the client already moved on, or the retry
            # window has lapsed. None of these is theft, and none of them costs
            # the client anything it does not already have.
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        _logger.info(
            "oauth: replaying the refresh response for family %s "
            "(previous response presumed lost)",
            family,
        )
        return JSONResponse(
            {
                "access_token": _access_token(
                    iss=_issuer(request),
                    email=email,
                    resource=resource,
                    scope=record.get("scope", ""),
                    client_id=client_id,
                    now=now,
                ),
                "token_type": "Bearer",
                "expires_in": access_token_ttl,
                "scope": record.get("scope", ""),
                "refresh_token": parked["plaintext"],
            }
        )

    return router


# ---------------------------------------------------------------------- #
# Browser-facing pages
#
# Every template below is static markup whose values are filled in by
# ``pages.fill_template``, which HTML-escapes them. These pages interpolate
# values taken straight off the query string (``state``, ``scope``,
# ``resource``, ``code_challenge``) and off an openly-registerable client
# record (``redirect_uri``) into attribute values, so escaping is not optional;
# ``pages._page`` escapes the page *title* only. Compose a page from several
# filled fragments — never leave an un-escaped hole in a template.
# ---------------------------------------------------------------------- #

_CONSENT_FORM = """<form method="post" action="/auth/oauth/authorize">
  <input type="hidden" name="client_id" value="{client_id}">
  <input type="hidden" name="redirect_uri" value="{redirect_uri}">
  <input type="hidden" name="code_challenge" value="{code_challenge}">
  <input type="hidden" name="state" value="{state}">
  <input type="hidden" name="scope" value="{scope}">
  <input type="hidden" name="resource" value="{resource}">
  <input type="hidden" name="csrf" value="{csrf}">
"""
_CONSENT_BUTTONS = """  <button type="submit" name="decision" value="approve">
    {yes}</button>
  <button type="submit" name="decision" value="deny">{no}</button>
</form>"""


def _redirect_destination(uri: str, *, lang: str = "en") -> str:
    """The part of a redirect URI a person can judge: its origin, or scheme."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(uri)
        host, port = parts.hostname, parts.port
    except ValueError:
        return t(lang, "unknown_address")
    if parts.scheme.lower() in ("http", "https") and host:
        try:
            # Punycode, so a look-alike Unicode host cannot pass for another.
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
        if ":" in host:
            host = f"[{host}]"
        return f"{parts.scheme.lower()}://{host}" + (f":{port}" if port else "")
    return f"{parts.scheme}:"


def _with_query(uri: str, params: dict) -> str:
    """Append *params* to *uri*, respecting a query it already carries."""
    return f"{uri}{'&' if '?' in uri else '?'}{urlencode(params)}"


def _note_page(lang: str, title: str, body: str, **names: str) -> str:
    """A page of one paragraph; *title* and *body* are keys of the texts."""
    heading = pages.fill_template("<h1>{title}</h1>", title=t(lang, title))
    said = pages.say_naming(lang, body, **names)
    return pages._page(t(lang, title), f"{heading}<p>{said}</p>", lang=lang)


def _consent_binding(auth: _Authorized, *, email: str, session_id: str) -> str:
    """Digest of everything one consent approval covers: the CSRF token's payload.

    The token used to be the bare signed email: one value per account, valid
    forever, for any client. Read once by a script on the shared origin, it
    approved any client's request, in any later session, without a click (#49).
    Binding the session, every request field the form carries and (through the
    signer's timestamp) a lifetime confines a leaked token to the one request
    its page showed.

    Hashed rather than signed in the clear: the token sits in the page, and a
    raw session id there would hand a page-reading script the session itself.

    Known edge (#55): browsers normalise a bare ``\\n`` or ``\\r`` in a hidden
    input's value to CRLF on submit, so a client whose ``state`` or ``resource``
    holds a raw newline gets the stale-form page (403). Before #49 it got its value
    silently altered instead. Refusing is the better failure; no fix is planned.
    """
    fields = [
        email,
        session_id,
        auth.client_id,
        auth.redirect_uri,
        auth.code_challenge,
        auth.state,
        auth.scope,
        auth.resource,
    ]
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def _consent_page(
    auth: _Authorized,
    email: str,
    csrf: str,
    *,
    display_name: Optional[str] = None,
    lang: str = "en",
) -> str:
    """Render the approve/deny consent form (shared page shell; *csrf* pre-signed).

    *display_name* is the connector's human name, resolved from the request's
    ``resource``. When it is ``None`` the prompt falls back to generic copy —
    naming a specific connector here would show that name to everyone
    authorizing any *other* connector on the same platform.
    """
    who = {"client": auth.client_id, "email": email}
    prompt = (
        pages.say_naming(lang, "consent_named", connector=display_name, **who)
        if display_name
        else pages.say_naming(lang, "consent_generic", **who)
    )
    form = pages.fill_template(
        _CONSENT_FORM,
        client_id=auth.client_id,
        redirect_uri=auth.redirect_uri,
        code_challenge=auth.code_challenge,
        state=auth.state,
        scope=auth.scope,
        resource=auth.resource,
        csrf=csrf,
    )
    sends = pages.say_naming(
        lang,
        "consent_sends",
        destination=_redirect_destination(auth.redirect_uri, lang=lang),
    )
    buttons = pages.fill_template(
        _CONSENT_BUTTONS, yes=t(lang, "consent_yes"), no=t(lang, "consent_no")
    )
    title = t(lang, "consent_title")
    heading = pages.fill_template("<h1>{title}</h1>", title=title)
    body = f"{heading}\n<p>{prompt}</p>\n{form}  <p>{sends}</p>\n{buttons}\n"
    return pages._page(title, body, lang=lang)
