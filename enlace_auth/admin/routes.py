"""Admin HTTP routes: user CRUD, password reset, app policy + grants.

Endpoints (all under ``/_admin/api/``):

- ``GET    /users``                — list registered users
- ``POST   /users``                — create a user (admin-created)
- ``DELETE /users/{email}``        — delete a user (refuses last admin)
- ``POST   /users/{email}/password`` — admin reset another user's password
- ``POST   /users/{email}/reset-link`` — mint a one-time link the user follows
  to choose their *own* password. Preferred over the endpoint above: the admin
  never learns, transmits, or has to invent a credential. It is also the only
  recovery path that works when no SMTP sender is configured, since the admin
  delivers the link by hand.
- ``GET    /apps``                 — list apps with their access policy +
  (for ``protected:user`` apps) their runtime grants
- ``POST   /grants``               — grant a user runtime access to an app
- ``DELETE /grants/{app_id}/{email}`` — revoke a runtime grant
- ``GET    /handles``              — every account's handle, and the blocked names
- ``POST   /handles/{email}``      — an admin rename, with explicit overrides
  (``skip_reserved``, ``take_quarantined``, ``block_old``) and a ``reason``
- ``POST   /handles/{email}/release`` — take the public name away (``block``)
- ``POST   /handles/{email}/approve`` — publish a name held for review
- ``POST   /handles/{email}/reject`` — refuse it (``block``, ``reason``)
- ``POST   /handles/blocked`` — block a name nobody holds publicly
- ``DELETE /handles/blocked/{handle}`` — lift a block

With ``[auth.conditions]`` on, :mod:`enlace_auth.conditions.admin` adds ``/papers``:
agreements that were signed on paper.

A minimal HTML dashboard is also mounted at ``GET /_admin/`` (and
``/_admin/index.html``); it consumes the JSON endpoints above. The HTML
lives next to this file at ``static/index.html`` and is served via
``importlib.resources`` so it ships in the wheel without any build step.

Self-service ``POST /auth/me/password`` (change own password) lives in
``enlace_auth.auth.routes`` so it's reachable to any authenticated user — it
is NOT under ``/_admin`` because the admin access rule would block non-admins.

Access control:

- ``/_admin/*`` is gated by ``PlatformAuthMiddleware`` via the access rule the
  plugin installs (``allowed_users=admin_emails``). By the time a request
  reaches this router, the caller is an admin.

Runtime grants are ADDITIVE on top of each app's static ``app.toml``
``allowed_users`` and carry an optional UTC expiry — see
``enlace_auth.auth.grants``.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Iterable, Mapping, MutableMapping
from functools import partial
from importlib.resources import files
from typing import Annotated, Any, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, BeforeValidator, EmailStr, Field
from starlette.concurrency import run_in_threadpool

from enlace_auth.auth.accounts import (
    DISABLED_KEY,
    AddressHeld,
    account_to_delete,
    add_account,
    is_being_deleted,
    is_disabled,
    is_listed,
    revise_account,
    set_disabled,
    unfinished_deletions,
    with_new_password,
)
from enlace_auth.auth.end_dates import EndDateBody
from enlace_auth.auth.grants import GrantError, parse_expires_at
from enlace_auth.auth.passwords import hash_password, password_problem_async
from enlace_auth.auth.reset_tokens import (
    DEFAULT_HANDOFF_TTL,
    mint_reset_token,
    reset_url,
)
from enlace_auth.auth.shares import ShareError
from enlace_auth.emails import local_part_problem, normalize_email, resolve_account
from enlace_auth.refusals import RefusalRoute
from enlace_auth.resource_policy import ANY_ACCOUNT, parse_resource_allowlist

_logger = logging.getLogger("enlace_auth")


def _refuse_decomposed(value):
    """Refuse a local part ``EmailStr`` would NFC-compose onto another key (#51)."""
    if isinstance(value, str) and (problem := local_part_problem(value.strip())):
        raise ValueError(problem)
    return value


#: An address an admin names for a grant or share: ``EmailStr``, minus its fold.
_NamedAddress = Annotated[EmailStr, BeforeValidator(_refuse_decomposed)]


class _AdminHandleBody(BaseModel):
    handle: str = Field(max_length=200)
    skip_reserved: bool = False
    take_quarantined: bool = False
    block_old: bool = False
    reason: str = Field(default="", max_length=500)


class _BlockHandleBody(BaseModel):
    handle: str = Field(max_length=200)
    reason: str = Field(default="", max_length=500)


class _ReleaseHandleBody(BaseModel):
    block: bool = False
    reason: str = Field(default="", max_length=500)


class _CreateUserBody(BaseModel):
    # Keyed with normalize_email in the handler, which refuses a decomposed
    # local part rather than composing it onto another mailbox's key (#51).
    email: str
    password: str


class _ResetPasswordBody(BaseModel):
    password: str


class _CreateShareBody(EndDateBody):
    read_back = frozenset({"granted_at", "granted_by", "active"})
    app_id: str
    owner: _NamedAddress
    grantee: _NamedAddress
    access: str = "rw"
    label: Optional[str] = None
    # Key prefixes the share reaches; null = the whole store.
    prefixes: Optional[list[str]] = None


class _CreateGrantBody(EndDateBody):
    read_back = frozenset({"granted_at", "granted_by", "active"})
    app_id: str
    email: _NamedAddress
    note: Optional[str] = None


def admin_check(admin_emails: Iterable[str]):
    """``require_admin(request) -> email``: the admin who asks, in lower case, or 403.

    Defense in depth: the gate should have refused anybody else already, but a
    misconfigured access rule shouldn't expose admin.
    """
    admins = frozenset(e.lower() for e in admin_emails)

    def require_admin(request: Request) -> str:
        email = getattr(request.state, "user_email", None) or ""
        if email.lower() not in admins:
            raise HTTPException(status_code=403, detail="Admin only")
        return email.lower()

    return require_admin


def account_key(email: str, user_store: Mapping) -> str:
    """The key of the account a path's *email* names, in either spelling.

    A punycode domain and its Unicode form are one mailbox; the admin may
    type either, while the account is keyed in the one that made it. An
    exact match wins. Falls back to the lowercased path (then a 404).
    """
    return resolve_account(email, user_store.__contains__) or email.lower()


def existing_account(email: str, user_store: Mapping) -> str:
    """The key of the account that *email* names (:func:`account_key`), or 404."""
    target = account_key(email, user_store)
    if target not in user_store:
        raise HTTPException(status_code=404, detail="User not found")
    return target


def make_admin_router(
    *,
    user_store: MutableMapping,
    session_store,  # SessionStore — kept loose to avoid import cycles
    admin_emails: tuple[str, ...] = (),
    apps: list = (),
    grant_store=None,  # GrantStore — optional; grant endpoints inert without it
    protected_user_apps: Iterable[str] = (),
    share_store=None,  # ShareStore — optional; share endpoints inert without it
    store_apps: Iterable[str] = (),
    signing_key: Optional[str] = None,
    reset_link_ttl: int = DEFAULT_HANDOFF_TTL,
    resource_allowlist: Optional[Mapping[str, list[str]]] = None,
    oauth_server_enabled: bool = False,
    public_base_url: Optional[str] = None,
    on_credentials_changed=None,  # CredentialsChanged; default: sessions only
    count_passkeys=lambda _email: 0,  # count(email) -> how many passkeys it has
    delete_account=None,  # delete(email) -> {what: count}; default: built here
    handles=None,  # HandleRegistry — optional; handle endpoints 503 without it
) -> APIRouter:
    """Build a FastAPI router exposing ``/_admin/api/*`` endpoints.

    ``admin_emails`` is captured by closure so the router can enforce
    last-admin protection on delete. The middleware handles the broader
    "must be an admin to see /_admin" check.

    ``grant_store`` (a :class:`~enlace_auth.auth.grants.GrantStore`) and
    ``protected_user_apps`` enable the runtime grant endpoints. When
    ``grant_store`` is None those endpoints return 503.

    ``signing_key`` enables the reset-link endpoint (same key the auth router
    signs with, so the link it mints verifies there). Omit it and that endpoint
    returns 503, mirroring how ``grant_store`` gates the grant endpoints.
    ``public_base_url`` is the platform's public origin for minted reset links
    (falls back to the request origin).

    ``reset_link_ttl`` is how long a minted link stays usable — longer than an
    emailed one, because delivery is a human round trip.

    ``resource_allowlist`` is the OAuth server's per-connector allow-list (see
    ``enlace_auth.auth.oauth_server``). It exists here purely so ``/apps`` can
    tell the truth about connectors: an OAuth resource server is declared
    ``access = "public"`` because enlace must NOT gate it at the session layer
    — it authenticates its own bearer tokens instead. Reporting that as a bare
    "public" badge invites the reader to conclude private data is world-open
    (it isn't) or, worse, to make some *other* app public by analogy (which
    would be). Passing the allow-list lets the dashboard show who can actually
    reach each one. ``oauth_server_enabled`` lets it also say what happens to a
    resource that is NOT listed: refused to everyone while an allowlist is set,
    open to every account when the server runs without one.

    ``on_credentials_changed`` (``hook(email, *, keep=None, exact=False)``, see
    :class:`~enlace_auth.auth.revocation.CredentialsChanged`) runs after a
    user is deleted or has their password set. The default revokes the
    account's browser sessions; the plugin injects one that also revokes its
    OAuth connector refresh families (``enlace_auth.auth.revocation``).

    ``delete_account`` (``delete(email) -> {what: count}``, see
    :func:`~enlace_auth.auth.accounts.make_account_deleter`) removes a deleted
    user's account and everything that hangs off it. The default is built from
    the stores given here (the record, sessions, shares, grants); the plugin
    injects the one the self-service deletion uses, which also removes the
    account's per-user data, last sign-in and passkeys, so an operator deleting
    an account on someone's behalf erases as much as they would themselves.
    """
    from enlace_auth.auth.accounts import make_account_deleter
    from enlace_auth.auth.revocation import make_on_credentials_changed

    credentials_changed = on_credentials_changed or make_on_credentials_changed(
        session_store
    )
    delete_account = delete_account or make_account_deleter(
        user_store=user_store,
        credentials_changed=credentials_changed,
        share_store=share_store,
        grant_store=grant_store,
    )
    admin_set = frozenset(e.lower() for e in admin_emails)
    apps_snapshot = list(apps)
    app_by_name = {a.name: a for a in apps_snapshot}
    protected_set = frozenset(protected_user_apps)
    store_set = frozenset(store_apps)

    def _oauth_gates(
        allowlist: Mapping[str, frozenset[str]],
    ) -> tuple[dict[str, list[dict]], list[dict]]:
        """Index the OAuth resource allow-list by the app route it belongs to.

        A resource URL (``https://host/api/snout_mcp/mcp``) is matched to an app
        by its path prefix, so one connector app can own several resources.
        Returns ``(by_prefix, unmatched)``: the entries no app here serves (a
        stale or misspelled key, or a connector on another host) are returned
        separately, so an operator sees them rather than losing them.
        """
        from urllib.parse import urlparse

        by_prefix: dict[str, list[dict]] = {}
        unmatched: list[dict] = []
        # Longest prefix first, as enlace routes (/api/foo wins over /api):
        # first-match would hang a nested connector's entry on its parent's row.
        by_length = sorted(
            apps_snapshot,
            key=lambda a: len(getattr(a, "route_prefix", "") or ""),
            reverse=True,
        )
        base = urlparse(public_base_url or "")
        own_origin = (base.scheme, base.netloc) if base.netloc else None
        for resource, emails in allowlist.items():
            parsed = urlparse(resource)
            path = parsed.path or resource
            gate = {
                "resource": resource,
                # Parsed here, where a malformed value degrades to the raw
                # string. Doing it in the browser means one bad config key
                # throws and blanks the whole table.
                "path": path,
                "any_account": ANY_ACCOUNT in emails,
                "allowed_users": sorted(emails - {ANY_ACCOUNT}),
            }
            if own_origin and (parsed.scheme, parsed.netloc) != own_origin:
                unmatched.append(gate)  # another host: no app here serves it
                continue
            for app in by_length:
                prefix = (getattr(app, "route_prefix", "") or "").rstrip("/")
                # Segment-aware: /api/x_mcp must not claim /api/x_mcp_beta.
                if prefix and (path == prefix or path.startswith(prefix + "/")):
                    by_prefix.setdefault(app.route_prefix, []).append(gate)
                    break
            else:
                unmatched.append(gate)  # no app serves it
        return by_prefix, unmatched

    # Already validated when the config loaded; parsed again so a direct caller
    # gets the same shape (and the same refusal of a malformed one).
    _allowlist = parse_resource_allowlist(
        resource_allowlist, allow_unlisted_resources=not resource_allowlist
    )
    oauth_gates, unmatched = _oauth_gates(_allowlist)
    oauth_policy = {
        "enabled": bool(oauth_server_enabled),
        # What a resource that is not in the allowlist gets.
        "unlisted": (
            "n/a"
            if not oauth_server_enabled
            else "refused"
            if _allowlist
            else "open to every account"
        ),
        "unmatched_resources": unmatched,
    }

    router = APIRouter(prefix="/_admin/api", route_class=RefusalRoute)

    _require_admin = admin_check(admin_set)

    @router.get("/users")
    async def list_users(request: Request) -> dict[str, Any]:
        _require_admin(request)
        items = []
        for email in list(user_store):
            try:
                record = user_store[email]
            except KeyError:
                continue
            if not isinstance(record, dict):
                continue
            items.append(
                {
                    "email": email,
                    "created_at": record.get("created_at"),
                    "last_login_at": session_store.last_sign_in(email),
                    "disabled_at": record.get(DISABLED_KEY),
                    "is_admin": email.lower() in admin_set,
                }
            )
        # Their addresses are held: nobody can sign up with one until it is finished.
        unfinished = [
            {"email": email, "left": left}
            for email, left in unfinished_deletions(user_store).items()
        ]
        return {"users": items, "unfinished_deletions": unfinished}

    @router.post("/users")
    async def create_user(body: _CreateUserBody, request: Request) -> dict[str, Any]:
        _require_admin(request)
        try:
            email = normalize_email(body.email)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from None
        if email in user_store:
            raise HTTPException(status_code=409, detail="Email already registered")
        if problem := await password_problem_async(body.password):
            raise HTTPException(status_code=400, detail=problem)
        record = {
            "password_hash": hash_password(body.password),
            "created_at": time.time(),
            "created_via": "admin",
        }
        try:
            if not add_account(user_store, email, record):
                raise HTTPException(status_code=409, detail="Email already registered")
        except AddressHeld:
            raise HTTPException(
                status_code=409,
                detail="The last account with this address is not completely deleted: "
                "finish that first",
            ) from None
        return {"ok": True, "email": email}

    _account_key = partial(account_key, user_store=user_store)

    #: Held from the look for another admin to the end of what was decided on it: two
    #: admins who remove each other at once would leave none.
    changing_admins = threading.Lock()

    def _changing(target: str):
        """Its turn, for an admin's account; nobody waits to disable another one."""
        if target.lower() in admin_set:
            return changing_admins
        return contextlib.nullcontext()

    def _another_admin(target: str) -> bool:
        """Whether an admin other than *target* has an account that can sign in."""
        for other in admin_set - {target.lower()}:
            with contextlib.suppress(OSError):  # one that cannot be read cannot sign in
                record = user_store.get(other)
                if isinstance(record, dict) and not is_disabled(record):
                    return True
        return False

    @router.delete("/users/{email}")
    async def delete_user(
        email: str, request: Request, exact: bool = False
    ) -> dict[str, Any]:
        """Delete an account. With *exact*, the one stored under that very spelling: a
        retry of a finished deletion must not find the other spelling's account."""
        _require_admin(request)
        if exact and not is_listed(user_store, email):
            raise HTTPException(status_code=404, detail="User not found")
        target = email if exact else account_to_delete(user_store, email)
        # The deleter ends its sessions (an actor deleting themselves is logged out),
        # then removes its record and everything else. A share or grant never outlives
        # the account it names (ADR 0001 §2): the address is free to be registered
        # again by someone else, once nothing failed. After a failure, the same request
        # does what is left.

        def delete() -> dict:
            with _changing(target):
                there = target in user_store
                if not there and not is_being_deleted(user_store, target):
                    raise HTTPException(status_code=404, detail="User not found")
                is_admin = target.lower() in admin_set
                if there and is_admin and not _another_admin(target):
                    raise HTTPException(
                        status_code=409, detail="Cannot delete the last admin user"
                    )
                return dict(delete_account(target) or {})

        try:
            # In a thread: it can wait, and every app answers from this loop.
            removed = await run_in_threadpool(delete)
        except KeyError:  # somebody else's deletion came first
            raise HTTPException(status_code=404, detail="User not found") from None
        except OSError as e:
            _logger.exception("enlace_auth: the deletion of %r stopped", target)
            raise HTTPException(
                status_code=500,
                detail="The deletion stopped: something the server keeps cannot be "
                f"read or changed ({e.strerror or e}). Its log says what. Put that "
                "right, then delete it again.",
            ) from None
        failed = sorted(what for what, n in removed.items() if n is None)
        return {"ok": not failed, "email": target, "removed": removed, "failed": failed}

    _existing_account = partial(existing_account, user_store=user_store)

    @router.post("/users/{email}/sign-out")
    async def sign_out_everywhere(email: str, request: Request) -> dict[str, Any]:
        """End every session and connector refresh family the account holds.

        The account and its password are untouched; it can sign in again.
        """
        _require_admin(request)
        target = _existing_account(email)
        credentials_changed(target)
        return {"ok": True, "email": target}

    @router.post("/users/{email}/disable")
    async def disable_user(email: str, request: Request) -> dict[str, Any]:
        """Block sign-in by every path and end the account's sessions.

        Grants, shares and data are kept, so re-enabling restores the account
        as it was. An admin cannot disable themselves (no lock-out by mistake).
        """
        actor = _require_admin(request)
        target = _existing_account(email)
        if target.lower() == actor:
            raise HTTPException(
                status_code=409, detail="You cannot disable your own account"
            )

        def disable() -> None:
            with _changing(target):
                if target in admin_set and not _another_admin(target):
                    raise HTTPException(
                        status_code=409, detail="Cannot disable the last admin user"
                    )
                set_disabled(user_store, target, True)

        try:
            await run_in_threadpool(disable)
        except KeyError:
            raise HTTPException(status_code=404, detail="User not found") from None
        # Marked before revoking, so a sign-in that starts after this point is
        # refused, and connector refreshes are refused from now on (is_active).
        credentials_changed(target)
        return {"ok": True, "email": target, "disabled": True}

    @router.post("/users/{email}/enable")
    async def enable_user(email: str, request: Request) -> dict[str, Any]:
        _require_admin(request)
        target = _existing_account(email)
        try:
            set_disabled(user_store, target, False)
        except KeyError:
            raise HTTPException(status_code=404, detail="User not found") from None
        return {"ok": True, "email": target, "disabled": False}

    @router.post("/users/{email}/password")
    async def admin_reset_password(
        email: str, body: _ResetPasswordBody, request: Request
    ) -> dict[str, Any]:
        _require_admin(request)
        target = _account_key(email)
        try:
            record = user_store[target]
        except KeyError:
            raise HTTPException(status_code=404, detail="User not found")
        if not isinstance(record, dict):
            raise HTTPException(status_code=500, detail="Corrupt user record")
        if problem := await password_problem_async(body.password):
            raise HTTPException(status_code=400, detail=problem)
        change = with_new_password(hash_password(body.password), recovery=True)
        try:
            revise_account(user_store, target, change)
        except KeyError:
            raise HTTPException(status_code=404, detail="User not found") from None
        # An admin reset is how a compromised account is recovered: whoever
        # holds a session opened with the old password must lose it. Its passkeys
        # stay: an admin's session must not be enough to confirm things as others.
        credentials_changed(target)
        kept = count_passkeys(target)
        said = {"passkeys_kept": kept} if kept else {}
        return {"ok": True, "email": target, **said}

    @router.post("/users/{email}/reset-link")
    async def admin_reset_link(email: str, request: Request) -> dict[str, Any]:
        """Mint a one-time link letting ``email`` choose their own password.

        Returned to the admin to deliver out-of-band. Nothing is stored: the
        link is a signed token bound to the account's *current* password hash,
        so it expires on use, and any other password change kills it too.
        """
        _require_admin(request)
        if not signing_key:
            raise HTTPException(
                status_code=503,
                detail="Reset links unavailable: no signing key configured.",
            )
        target = _account_key(email)
        try:
            record = user_store[target]
        except KeyError:
            raise HTTPException(status_code=404, detail="User not found")
        if not isinstance(record, dict):
            raise HTTPException(status_code=500, detail="Corrupt user record")
        token = mint_reset_token(
            record=record,
            email=target,
            signing_key=signing_key,
            ttl_seconds=reset_link_ttl,
        )
        return {
            "ok": True,
            "email": target,
            "url": reset_url(public_base_url or str(request.base_url), token),
            "expires_in_seconds": reset_link_ttl,
        }

    def _grants_for(app_id: str, now: float) -> list[dict]:
        if grant_store is None:
            return []
        out = []
        for rec in grant_store.list_for_app(app_id):
            exp = rec.get("expires_at")
            out.append(
                {
                    "email": rec.get("email"),
                    "expires_at": exp,
                    "granted_at": rec.get("granted_at"),
                    "granted_by": rec.get("granted_by"),
                    "note": rec.get("note"),
                    "active": exp is None
                    or (isinstance(exp, (int, float)) and exp > now),
                }
            )
        out.sort(key=lambda g: g["email"] or "")
        return out

    @router.get("/apps")
    async def list_apps(request: Request) -> dict[str, Any]:
        _require_admin(request)
        now = time.time()
        items = []
        for app in apps_snapshot:
            allowed_users = list(getattr(app, "allowed_users", []) or [])
            entry = {
                "name": app.name,
                "display_name": getattr(app, "display_name", "") or app.name,
                "access": app.access,
                "allowed_users": allowed_users,
                "route_prefix": app.route_prefix,
            }
            # A connector is access="public" *because* it does its own bearer
            # auth — say so, rather than leaving a bare "public" to be misread
            # as "world-readable".
            gates = oauth_gates.get(app.route_prefix)
            if gates:
                entry["oauth_resources"] = gates
            if app.access == "protected:user":
                # An app with an empty baseline allow-list is open to ANY
                # authenticated user; a grant there would have no additive
                # effect (and would unintentionally restrict it), so the UI
                # disables granting on such apps.
                entry["is_open"] = not allowed_users
                entry["grants"] = _grants_for(app.name, now)
            items.append(entry)
        return {"apps": items, "oauth_policy": oauth_policy}

    @router.post("/grants")
    async def create_grant(body: _CreateGrantBody, request: Request) -> dict[str, Any]:
        actor = _require_admin(request)
        if grant_store is None:
            raise HTTPException(status_code=503, detail="Grants store unavailable")
        app_id = body.app_id.strip()
        if app_id not in protected_set:
            raise HTTPException(
                status_code=404,
                detail=f"No protected:user app named {app_id!r}",
            )
        app = app_by_name.get(app_id)
        config_allowed = list(getattr(app, "allowed_users", []) or []) if app else []
        if not config_allowed:
            # Open-app guard: see /apps `is_open` note above.
            raise HTTPException(
                status_code=422,
                detail=(
                    f"App {app_id!r} is open to all authenticated users "
                    "(empty allowed_users): a grant would have no additive effect "
                    "and would unintentionally restrict it. Add a baseline "
                    "allowed_users in its app.toml first."
                ),
            )
        try:
            expires_at = parse_expires_at(body.expires_at)
            record = grant_store.grant(
                app_id,
                body.email,
                expires_at=expires_at,
                granted_by=actor,
                note=body.note,
            )
        except GrantError as e:
            raise HTTPException(status_code=422, detail=str(e))
        return {"ok": True, "grant": record}

    @router.get("/shares")
    async def list_shares(request: Request) -> dict[str, Any]:
        _require_admin(request)
        if share_store is None:
            raise HTTPException(status_code=503, detail="Shares store unavailable")
        return {"shares": share_store.list_all(), "apps": sorted(store_set)}

    @router.post("/shares")
    def create_share(body: _CreateShareBody, request: Request) -> dict[str, Any]:
        actor = _require_admin(request)
        if share_store is None:
            raise HTTPException(status_code=503, detail="Shares store unavailable")
        app_id = body.app_id.strip()
        if app_id not in store_set:
            raise HTTPException(
                status_code=404, detail=f"No per-user store for app {app_id!r}"
            )
        try:
            record = share_store.share(
                app_id,
                body.owner,
                body.grantee,
                # Left out, a share keeps the access and prefixes it has.
                **body.model_dump(
                    include={"access", "prefixes"} & body.model_fields_set
                ),
                label=body.label,
                expires_at=parse_expires_at(body.expires_at),
                granted_by=actor,
            )
        except ShareError as e:
            raise HTTPException(
                status_code=409 if e.code == "no_account" else 422, detail=str(e)
            )
        except GrantError as e:
            raise HTTPException(status_code=422, detail=str(e))
        return {"ok": True, "share": record}

    @router.delete("/shares/{app_id}/{owner}/{grantee}")
    def revoke_share(
        app_id: str, owner: str, grantee: str, request: Request
    ) -> dict[str, Any]:
        _require_admin(request)
        if share_store is None:
            raise HTTPException(status_code=503, detail="Shares store unavailable")
        # Both sides typed by an admin: either spelling of each, and the
        # response says which shares went (they may be distinct accounts).
        removed = share_store.revoke(
            app_id, owner, grantee, widen_owner=True, widen_grantee=True
        )
        if not removed:
            raise HTTPException(status_code=404, detail="Share not found")
        return {
            "ok": True,
            "removed": [{"owner": o, "grantee": g} for o, g in removed],
        }

    @router.delete("/grants/{app_id}/{email}")
    async def revoke_grant(app_id: str, email: str, request: Request) -> dict[str, Any]:
        _require_admin(request)
        if grant_store is None:
            raise HTTPException(status_code=503, detail="Grants store unavailable")
        removed = grant_store.revoke(app_id, email)
        if not removed:
            raise HTTPException(status_code=404, detail="Grant not found")
        # Both spellings are revoked; they may be two distinct accounts.
        return {
            "ok": True,
            "app_id": app_id,
            "email": email.lower(),
            "removed": removed,
        }

    # ---------------------------------------------------------------- handles

    def _handles():
        if handles is None:
            raise HTTPException(status_code=503, detail="Usernames are not enabled")
        return handles

    def _handle_refusal(err) -> HTTPException:
        status = {"taken": 409, "no-account": 404}.get(err.code, 422)
        return HTTPException(
            status_code=status,
            detail={"code": err.code, "message": err.message},
        )

    @router.get("/handles")
    async def list_handles(request: Request) -> dict[str, Any]:
        _require_admin(request)
        registry = _handles()
        return {
            "handles": [
                {"email": account, "handle": handle, "chosen": chosen}
                for account, handle, chosen in registry
            ],
            "blocked": registry.blocked(),
            "pending": [
                {
                    "email": r["account"],
                    **{k: v for k, v in r.items() if k != "account"},
                }
                for r in registry.pending_reviews()
            ],
        }

    # before /handles/{email}, which would otherwise match it
    @router.post("/handles/blocked")
    async def block_handle(body: _BlockHandleBody, request: Request) -> dict[str, Any]:
        _require_admin(request)
        from enlace_auth.handles import HandleError

        try:
            new = _handles().block(body.handle, reason=body.reason.strip())
        except HandleError as err:
            raise _handle_refusal(err) from None
        return {"ok": True, "blocked": new}

    @router.post("/handles/{email}")
    async def set_handle(
        email: str, body: _AdminHandleBody, request: Request
    ) -> dict[str, Any]:
        _require_admin(request)
        from enlace_auth.handles import HandleError

        target = _existing_account(email)
        try:
            record = _handles().admin_rename(
                target,
                body.handle,
                skip_reserved=body.skip_reserved,
                take_quarantined=body.take_quarantined,
                block_old=body.block_old,
                reason=body.reason.strip(),
            )
        except HandleError as err:
            raise _handle_refusal(err) from None
        return {"ok": True, "email": target, **record}

    @router.post("/handles/{email}/release")
    async def release_handle(
        email: str, body: _ReleaseHandleBody, request: Request
    ) -> dict[str, Any]:
        _require_admin(request)
        from enlace_auth.handles import HandleError

        target = _existing_account(email)
        try:
            record = _handles().admin_release(
                target, block=body.block, reason=body.reason.strip()
            )
        except HandleError as err:
            raise _handle_refusal(err) from None
        if record is None:
            raise HTTPException(
                status_code=404, detail="The account has no public username"
            )
        return {"ok": True, "email": target, **record}

    @router.post("/handles/{email}/approve")
    async def approve_handle(email: str, request: Request) -> dict[str, Any]:
        _require_admin(request)
        from enlace_auth.handles import HandleError

        target = _existing_account(email)
        try:
            record = _handles().approve(target)
        except HandleError as err:
            raise HTTPException(
                status_code=404 if err.code == "no-review" else 409,
                detail={"code": err.code, "message": err.message},
            ) from None
        return {"ok": True, "email": target, **record}

    @router.post("/handles/{email}/reject")
    async def reject_handle(
        email: str, body: _ReleaseHandleBody, request: Request
    ) -> dict[str, Any]:
        _require_admin(request)
        target = _existing_account(email)
        if not _handles().reject(target, reason=body.reason.strip(), block=body.block):
            raise HTTPException(status_code=404, detail="Nothing waits for review")
        return {"ok": True, "email": target}

    @router.delete("/handles/blocked/{handle}")
    async def unblock_handle(handle: str, request: Request) -> dict[str, Any]:
        _require_admin(request)
        if not _handles().unblock(handle[:200]):
            raise HTTPException(status_code=404, detail="That name is not blocked")
        return {"ok": True}

    return router


def make_admin_ui_router() -> APIRouter:
    """Build a FastAPI router that serves the bundled HTML dashboard.

    Mounted at ``/_admin/``; gated by the same admin access rule as the API,
    so unauthenticated browsers get redirected to login by the auth
    middleware before they ever reach this handler.
    """
    router = APIRouter(prefix="/_admin", route_class=RefusalRoute)

    # Read once at startup — the HTML is small (~5 KB) and never changes
    # at runtime, so caching the string avoids hitting importlib.resources
    # on every request.
    html = (files("enlace_auth.admin") / "static" / "index.html").read_text()

    @router.get("/", response_class=HTMLResponse, include_in_schema=False)
    @router.get("/index.html", response_class=HTMLResponse, include_in_schema=False)
    async def admin_index() -> HTMLResponse:
        return HTMLResponse(html)

    return router
