"""Store injection middleware and per-app store router.

``StoreInjectionMiddleware`` runs after the auth middleware. It reads
``scope["state"]["user_id"]`` and ``scope["state"]["app_id"]`` (the latter set
by the per-mount wrapper in ``enlace.compose``) and attaches a
``PrefixedStore(base, f"{user_id}/{app_id}/")`` to ``scope["state"]["store"]``,
and ``PrefixedStore(base, f"{user_id}/_server/{app_id}/")`` to
``scope["state"]["server_store"]``.

``store`` is the user's own data: the browser reads and writes it through the
store router (``/api/{app_id}/store/{key}``), and so does anyone the user shares
it with read-write. ``server_store`` is the backend's alone: no route builds its
prefix, so values the backend must trust (quotas, ids it minted, records it
witnessed) go there. Both live under ``{user_id}/``, so deleting the account
deletes both.

If either id is missing, both are ``None`` — apps are expected to handle
that case gracefully (they do so naturally by providing a dict fallback in
standalone mode).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import Iterable, MutableMapping, Sequence
from contextlib import nullcontext, suppress
from typing import Any, Callable, ContextManager, Optional, Union

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.routing import BaseRoute, Match, NoMatchFound

from enlace_auth.refusals import RefusalRoute
from enlace_auth.stores.prefixed import PrefixedStore, json_size
from enlace_auth.stores.saves import SaveLog, is_save_id
from enlace_auth.stores.scope import in_scope
from enlace_auth.stores.validation import sanitize_key

#: The path segment of the server-only stores: ``{user}/_server/{app}/``. Both
#: prefix helpers refuse a user id or app id that would make a ``{user}/{app}/``
#: prefix land there (an app id with a ``/`` or named like the segment, a user id
#: with a segment named like it, in any case), so no route that builds its prefix
#: with :func:`user_store_prefix` can reach these keys.
SERVER_STORE_SEGMENT = "_server"
#: The path segment beside it for what the store routes keep about the values
#: themselves (:mod:`enlace_auth.stores.saves`): ``{user}/_saves/{app}/``.
SAVES_SEGMENT = "_saves"
#: No app may be named like one of these, and no user id may hold one, in any case.
RESERVED_SEGMENTS = frozenset({SERVER_STORE_SEGMENT, SAVES_SEGMENT})


def is_reserved_segment(name: str) -> bool:
    """Whether *name* is a segment of the store's own (so no app may have it).

    >>> is_reserved_segment("_Server"), is_reserved_segment("notes")
    (True, False)
    """
    return name.casefold() in RESERVED_SEGMENTS


def _user_part(user_id: str) -> str:
    user = sanitize_key(str(user_id))
    for part in user.split("/"):
        if is_reserved_segment(part):
            raise ValueError(f"user id has a reserved {part.casefold()!r} segment")
    return user


def _app_part(app_id: str) -> str:
    app = sanitize_key(app_id)
    if "/" in app:
        raise ValueError("app id must be a single path segment")
    if is_reserved_segment(app):
        raise ValueError(f"app id {app!r} is reserved")
    return app


def user_store_prefix(user_id: str, app_id: str) -> str:
    """The key prefix of *user_id*'s browser-writable store in *app_id*.

    >>> user_store_prefix("ann@example.com", "notes")
    'ann@example.com/notes/'

    ``ValueError`` for ids that could reach a server store:

    >>> user_store_prefix("ann@example.com/_server", "notes")
    Traceback (most recent call last):
    ...
    ValueError: user id has a reserved '_server' segment
    """
    return f"{_user_part(user_id)}/{_app_part(app_id)}/"


def server_store_prefix(user_id: str, app_id: str) -> str:
    """The key prefix of the backend-only store of *user_id* in *app_id*.

    >>> server_store_prefix("ann@example.com", "notes")
    'ann@example.com/_server/notes/'
    """
    return f"{_user_part(user_id)}/{SERVER_STORE_SEGMENT}/{_app_part(app_id)}/"


def saves_prefix(user_id: str, app_id: str) -> str:
    """The key prefix of what is kept about *user_id*'s values in *app_id*.

    >>> saves_prefix("ann@example.com", "notes")
    'ann@example.com/_saves/notes/'
    """
    return f"{_user_part(user_id)}/{SAVES_SEGMENT}/{_app_part(app_id)}/"


class StoreInjectionMiddleware:
    """Pure-ASGI middleware injecting ``request.state.store`` and ``server_store``."""

    def __init__(self, app, *, base_store: Optional[MutableMapping] = None):
        self.app = app
        self._base = base_store

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        user_id = state.get("user_id")
        app_id = state.get("app_id")

        state["store"] = state["server_store"] = None
        # Ids the prefix helpers refuse (unsafe, or able to reach a server store,
        # such as an app named like the segment) get neither store.
        if self._base is not None and user_id and app_id:
            try:
                store = PrefixedStore(self._base, user_store_prefix(user_id, app_id))
                server = PrefixedStore(self._base, server_store_prefix(user_id, app_id))
            except ValueError:
                pass
            else:
                state["store"], state["server_store"] = store, server

        await self.app(scope, receive, send)


#: The 404 details of the store routes: no (more) share for ``?owner=``, or no such key.
NO_ACCESS = "no_access"
NO_KEY = "no_key"


def _refuse_constant(name: str):
    """Refuse ``NaN``/``Infinity``: not JSON a browser can read back."""
    raise ValueError(f"non-finite number {name}")


#: How many items the list route returns before it says ``"truncated": true``.
DEFAULT_MAX_ITEMS = 5000

#: Per user and app: one value, the number of keys, and all values together.
#: Generous for settings and small collections, and well short of filling a disk.
DEFAULT_MAX_VALUE_BYTES = 1_000_000
DEFAULT_MAX_KEYS = 10_000
DEFAULT_MAX_TOTAL_BYTES = 50_000_000
#: How many locks the store's writes are spread over (see ``_lock_for``).
_LOCK_STRIPES = 64
#: The ``detail.code`` of a write refused by one of those limits (413).
OVER_LIMIT = "over_limit"


#: Every store response, refusals included: per-user data no cache may keep or share.
#: (A 412 carries the stored value, and a 404 says whether a key exists.)
PRIVATE_HEADERS = {
    "Cache-Control": "no-store, private",
    # A page on another origin (CORS) may read the version, the owner and the saves too.
    "Access-Control-Expose-Headers": "ETag, X-Store-Owner, X-Saves",
}


#: Response header naming whose store answered (see :func:`owner_tag`).
OWNER_HEADER = "X-Store-Owner"
#: Request header: refuse this write (409 ``owner_changed``) unless the store's
#: :func:`owner_tag` is this one.
#: The header a share link's token travels in (never the query string: logs, history).
SHARE_TOKEN_HEADER = "X-Share-Token"

EXPECT_OWNER_HEADER = "X-Expect-Owner"
OWNER_CHANGED = "owner_changed"

#: Response header: the ids of the last saves of this value, oldest first
#: (:class:`enlace_auth.stores.saves.SaveLog`).
SAVES_HEADER = "X-Saves"
#: Request header: the id this write is to be known by, new for each write.
SAVE_ID_HEADER = "X-Save-Id"
#: Request header: the last id ``X-Saves`` said when the value was read. The write is
#: refused (412) when another one was stored since, also if the value is the same again
#: (:mod:`enlace_auth.stores.saves` says which writes it cannot see).
SAVE_AFTER_HEADER = "X-Save-After"


def owner_tag(
    caller: str, whose: str, app_id: str, *, key: Optional[str] = None
) -> str:
    """An opaque name for "*caller* working on *whose* store in *app_id*".

    A page records it when it loads a document and sends it back with each write
    (``X-Expect-Owner``): when another account signed in meanwhile (in another
    tab, say), the tag differs and the write is refused instead of landing in
    that account's store. ETags cannot do this: they hash content, and two
    accounts can hold the same content. Only the signed-in user sees the tag.

    With *key* (the platform's signing key) it is an HMAC, so a tag that leaks (a
    saved network log) cannot be used to confirm a guessed email offline.
    Rotating the key changes every tag: each open page's next write is refused
    (409) as if another account had signed in, and its unsaved changes are
    dropped with that message. Rotate when few pages are open.

    >>> ann = owner_tag("ann@example.com", "ann@example.com", "notes")
    >>> ann == owner_tag("ann@example.com", "ann@example.com", "notes")
    True
    >>> ann == owner_tag("bob@example.com", "bob@example.com", "notes")
    False
    """
    raw = f"enlace-store-owner\n{app_id}\n{caller}\n{whose}".encode()
    if key:
        return hmac.new(key.encode(), raw, hashlib.sha256).hexdigest()[:24]
    return hashlib.sha256(raw).hexdigest()[:24]


class _PrivateRoute(RefusalRoute):
    """A store route: every response and refusal carries ``PRIVATE_HEADERS``,
    ``X-Store-Owner`` once the request's store is known, and ``X-Saves`` once its
    value was looked at."""

    def get_route_handler(self) -> Callable:
        handler = super().get_route_handler()

        def extra(request: Request) -> dict:
            tag = getattr(request.state, "store_owner_tag", None)
            saves = getattr(request.state, "store_saves", None)
            return {
                **PRIVATE_HEADERS,
                **({OWNER_HEADER: tag} if tag else {}),
                **({SAVES_HEADER: " ".join(saves)} if saves is not None else {}),
            }

        async def private(request: Request):
            try:
                response = await handler(request)
            except HTTPException as e:
                raise HTTPException(
                    status_code=e.status_code,
                    detail=e.detail,
                    headers={**(e.headers or {}), **extra(request)},
                ) from e
            response.headers.update(extra(request))
            return response

        return private


def etag_of(value: Any) -> str:
    """A strong ETag for a stored JSON value: a hash of its canonical serialisation."""
    # ensure_ascii: a lone surrogate (which a browser can send) must hash, not raise.
    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return '"' + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32] + '"'


class StoreAndNothingElse(BaseRoute):
    """Refuses what the store's own routes, which come first, left under its path.

    For an app that is mounted elsewhere: ``/api/{app}/store`` is let in by that app's
    rule, and ``POST`` there would go on to whichever app has ``/api`` or ``/``,
    past the rule of that one. *normalize* is how the gate reads a path (it decodes once
    more than the router does), so that both mean the same paths; ``None`` for one that
    the gate refuses.
    """

    def __init__(
        self, app_ids: Iterable[str], *, normalize: Callable[[str], Optional[str]]
    ):
        self._prefixes = tuple(f"/api/{app_id}/store/" for app_id in app_ids)
        self._normalize = normalize

    def matches(self, scope) -> tuple[Match, dict]:
        path = (self._normalize(scope.get("path", "")) or "").rstrip("/") + "/"
        return (Match.FULL if path.startswith(self._prefixes) else Match.NONE), {}

    def url_path_for(self, name: str, /, **path_params):
        raise NoMatchFound(name, path_params)  # as every route that is not the one

    async def handle(self, scope, receive, send) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        refusal = JSONResponse({"detail": "Method Not Allowed"}, status_code=405)
        await refusal(scope, receive, send)


def make_store_router(
    *,
    base_store_getter: Callable[[], Optional[MutableMapping]],
    protected_apps: Union[Iterable[str], Callable[[], Iterable[str]]],
    share_access: Optional[Callable[[str, str, str], Optional[str]]] = None,
    share_scope: Optional[Callable[[str, str, str], Optional[Sequence[str]]]] = None,
    link_access: Optional[Callable[[str, str], Optional[dict]]] = None,
    account_active: Optional[Callable[[str], bool]] = None,
    account_exists: Optional[Callable[[str], bool]] = None,
    signed_in: Optional[Callable[[Request], bool]] = None,
    max_items: int = DEFAULT_MAX_ITEMS,
    owner_key: Optional[str] = None,
    lock: Optional[Callable[[str], ContextManager]] = None,
    max_value_bytes: Optional[int] = DEFAULT_MAX_VALUE_BYTES,
    max_keys: Optional[int] = DEFAULT_MAX_KEYS,
    max_total_bytes: Optional[int] = DEFAULT_MAX_TOTAL_BYTES,
) -> APIRouter:
    """Return a router exposing the per-user store of each app that has one.

    Routes:

    - ``GET    /api/{app_id}/store?prefix=<p>``
      → ``{"items": {key: {"value", "etag"}}, "truncated"}``
    - ``GET    /api/{app_id}/store/{key}`` → ``{"value": v, "etag": e}``, and an
      ``ETag`` header (the body's copy survives a proxy that rewrites the header)
    - ``PUT    /api/{app_id}/store/{key}`` — conditional with ``If-Match: <etag>``
      or ``If-None-Match: *``
    - ``DELETE /api/{app_id}/store/{key}`` — ``If-Match`` likewise

    A failed precondition is **412** with the current ``{"value", "etag"}`` (``value``
    null when the key is absent), so the client can resolve and retry. Every
    response, refusals included, says ``Cache-Control: no-store, private``, and
    names whose store answered in ``X-Store-Owner`` (:func:`owner_tag`). A write
    carrying ``X-Expect-Owner`` that no longer matches is **409** ``owner_changed``;
    ``owner_key`` (the platform's signing key) makes that tag an HMAC.

    An ETag says what a value is, not which write made it: a request that arrives long
    after its page gave it up finds the ETag it asks for again once the value is back
    to what it was. So a write may carry an id (``X-Save-Id``, new for each write), and
    every read of one key, and every answer to a write with an id, says the last ids in
    ``X-Saves``, oldest first
    (:class:`enlace_auth.stores.saves.SaveLog` says how to read it). A write whose
    ``X-Save-After`` is not the last of them, or whose id is one of them, is **412**.
    All three are optional, and a listing does not say them.

    A write past ``max_value_bytes`` (one value, as JSON), ``max_keys`` or
    ``max_total_bytes`` (per user and app) is **413** with ``detail``
    ``{"code": "over_limit", "limit": <name>, "max": <n>, "message"}``. ``None``
    lifts a limit.
    The browser client is the npm package ``enlace-store`` (this repo's ``js/``).

    ``protected_apps`` names the apps with a per-user store: ``protected:user``
    apps and those whose ``app.toml`` sets ``user_store = true`` (a callable is
    re-read per request). ``?owner=<email>`` on any route acts on that user's
    data instead of the caller's, when ``share_access(app_id, owner, caller)``
    says so (``"rw"``, or ``"ro"`` for GET only); otherwise 404, as if the owner
    had nothing. Without ``share_access`` every ``?owner=`` naming someone else
    is 404. See ``misc/docs/decisions/0001-owner-granted-data-shares.md``.

    ``share_scope(app_id, owner, caller)`` narrows a share to key prefixes: ``None``
    (or no ``share_scope``) is the whole store, a list is those prefixes only
    (:func:`enlace_auth.stores.scope.in_scope`); a key outside them is 404
    ``no_access``, and a listing returns only keys inside. ``link_access(app_id,
    token)`` opens a share link: a request carrying ``X-Share-Token`` is answered, for
    GET only, from the owner and prefixes the link names (``{"owner", "prefixes"}``),
    signed in or not; a bad, expired or other-app token is 404 ``no_access``, and a
    link never writes. Both seams are optional: without them behaviour is as before.

    A write asks for the share again once its body and its turn have come,
    ``signed_in(request)`` whether the session it came with is still there, and
    ``account_active(user_id)`` whether that account may still be used (401 if not).
    The account alone would not do: an address may be given to a new account.
    ``account_exists(owner)`` (the owner in lower case) is asked right before and right
    after it: what a write or a deletion leaves while its owner's account is being
    deleted is taken out again.

    ``lock(name)`` is held around each check and write of one user's store in one app:
    give :func:`enlace_auth.locks.striped_file_locks` when several processes share the
    data. Without it a write is one unit within this process only.

    The router assumes ``PlatformAuthMiddleware`` has set ``request.state.user_id``
    (public apps get it too, when the visitor is signed in). CSRF on writes is the
    ``CSRFMiddleware``'s, through its ``enforce_prefixes``.
    """
    router = APIRouter(route_class=_PrivateRoute)

    def _apps() -> set[str]:
        return set(protected_apps() if callable(protected_apps) else protected_apps)

    def _scoped_store(request: Request, app_id: str, *, write: bool) -> PrefixedStore:
        if app_id not in _apps():
            raise HTTPException(
                status_code=404, detail=f"No user store for app '{app_id}'"
            )
        token = request.headers.get(SHARE_TOKEN_HEADER.lower())
        request.state.store_scope = None
        request.state.store_says_saves = True
        if token is not None:
            link = link_access(app_id, token.strip()) if link_access else None
            if write or not link or not link.get("owner"):
                raise HTTPException(status_code=404, detail=NO_ACCESS)
            asked = (request.query_params.get("owner") or "").strip().lower()
            if asked and asked != link["owner"]:
                raise HTTPException(status_code=404, detail=NO_ACCESS)
            if base_store_getter() is None:
                raise HTTPException(status_code=503, detail="User data store disabled")
            me, whose = "link", link["owner"]
            request.state.store_says_saves = False
            scope = link.get("prefixes")
            if scope is not None and not (
                isinstance(scope, list) and all(isinstance(x, str) and x for x in scope)
            ):
                scope = []  # malformed: reaches nothing
            request.state.store_scope = scope
        else:
            user_id = getattr(request.state, "user_id", None)
            if not user_id or user_id == "shared":
                raise HTTPException(status_code=401, detail="Not authenticated")
            if base_store_getter() is None:
                raise HTTPException(status_code=503, detail="User data store disabled")
            owner = (request.query_params.get("owner") or "").strip().lower()
            me = str(user_id).lower()
            if owner and owner != me:
                granted = share_access(app_id, owner, me) if share_access else None
                if granted not in ("rw", "ro") or (write and granted != "rw"):
                    # 404, not 403: a caller probing for owners learns nothing. Detail
                    # is "no_access", so a grantee's client can tell a revoked share
                    # from a missing key (which says "no_key"); a stranger never gets
                    # past here.
                    raise HTTPException(status_code=404, detail=NO_ACCESS)
                whose = owner
                request.state.store_says_saves = granted == "rw"
                scope = share_scope(app_id, owner, me) if share_scope else None
                request.state.store_scope = None if scope is None else list(scope)
            else:
                whose = me
        request.state.store_owner = whose
        base = base_store_getter()
        try:
            prefix = user_store_prefix(whose, app_id)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        tag = owner_tag(me, whose, app_id, key=owner_key)
        request.state.store_owner_tag = None if me == "link" else tag
        expected = request.headers.get(EXPECT_OWNER_HEADER.lower())
        if write and expected is not None and expected.strip() != tag:
            # The page loaded this document as someone else (another account signed
            # in, in another tab): refuse, rather than write into this one's store.
            raise HTTPException(
                status_code=409,
                detail={
                    "code": OWNER_CHANGED,
                    "message": "Signed in as someone else since this page loaded",
                },
            )
        store = PrefixedStore(base, prefix)
        request.state.store_log = SaveLog(
            PrefixedStore(base, saves_prefix(whose, app_id)),
            keys=store.keys_under,
            most=max_keys,
            whole=request.state.store_scope is None,
        )
        return store

    def _check_key(key: str, *, prefix: bool = False) -> None:
        try:
            sanitize_key(key, prefix=prefix)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e

    def _check_scope(request: Request, key: str) -> None:
        """404 ``no_access`` for a key outside a scoped share's prefixes."""
        if not in_scope(key, getattr(request.state, "store_scope", None)):
            raise HTTPException(status_code=404, detail=NO_ACCESS)

    def _leave_nothing(request: Request, store: PrefixedStore, key: str) -> None:
        """Take back what this request wrote for an account that is gone, and the
        folders it made: their names say whose they were."""
        request.state.store_saves = None  # said of a value that is gone
        with suppress(KeyError):
            del store[key]
        request.state.store_log.erase(key)
        prune = getattr(base_store_getter(), "prune_under", None)
        if prune is not None:
            prune(f"{request.state.store_owner}/")

    def _recheck(request: Request, app_id: str, key: str) -> None:
        """Ask again right before a write: its body or its turn can take a while, and
        the share, the session or the account it was let in for may be gone by then."""
        if signed_in is not None and not signed_in(request):
            raise HTTPException(status_code=401, detail="Not authenticated")
        user_id = getattr(request.state, "user_id", None)
        if account_active is not None and not account_active(str(user_id)):
            raise HTTPException(status_code=401, detail="Not authenticated")
        _scoped_store(request, app_id, write=True)
        _check_scope(request, key)

    def _is_shared_still(request: Request, app_id: str) -> bool:
        try:
            _scoped_store(request, app_id, write=True)
        except HTTPException:
            return False
        return True

    def _gone_meanwhile(request: Request, app_id: str, there: bool) -> bool:
        """Whether the owner's account was deleted while this request ran, and its data
        perhaps cleared already. The account goes first, its shares next and its data
        last: when it was gone from the start (not *there*), a share that is gone too by
        now says that it was being deleted."""
        owner = request.state.store_owner
        if account_exists is None or account_exists(owner):
            return False
        shared = owner != str(request.state.user_id).lower()
        return there or (shared and not _is_shared_still(request, app_id))

    def _over(limit: str, most: int, message: str) -> HTTPException:
        return HTTPException(
            status_code=413,
            detail={
                "code": OVER_LIMIT,
                "limit": limit,
                "max": most,
                "message": message,
            },
        )

    #: Room for the ``{"value": ...}`` wrapper around a value in a request body.
    body_slack = 1024

    async def _bounded_body(request: Request) -> bytes:
        """The request body, refused (413) once it is longer than one value may
        be, before it is all in memory."""
        if max_value_bytes is None:
            return await request.body()
        most = max_value_bytes + body_slack
        too_big = _over(
            "max_value_bytes",
            max_value_bytes,
            f"A request body may be at most {most} bytes (a value at most "
            f"{max_value_bytes}, sent as compact JSON)",
        )
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > most:
            raise too_big
        chunks, seen = [], 0
        async for chunk in request.stream():
            seen += len(chunk)
            if seen > most:
                raise too_big
            chunks.append(chunk)
        return b"".join(chunks)

    def _check_limits(store: PrefixedStore, key: str, value: Any) -> None:
        """Refuse (413) a write that would pass a per-user limit.

        Sizes are counted as stored (:func:`json_size`). A write that does not
        grow the store (replacing a value with one no larger) always passes, so
        a store already over a cap can still shrink.
        """
        size = json_size(value)
        if max_value_bytes is not None and size > max_value_bytes:
            raise _over(
                "max_value_bytes",
                max_value_bytes,
                f"A value may be at most {max_value_bytes} bytes; this one is {size}",
            )
        if max_keys is None and max_total_bytes is None:
            return
        # The stored size, not the decoded value: an entry that no longer
        # decodes is still a key, and its bytes are still on disk.
        old_size = store.stored_size(key)
        is_new = old_size is None
        if not is_new and size <= old_size:
            return  # does not grow the store
        keys, total = store.usage()
        if max_keys is not None and is_new and keys + 1 > max_keys:
            raise _over(
                "max_keys", max_keys, f"This store may hold at most {max_keys} keys"
            )
        after = total - (old_size or 0) + size
        if max_total_bytes is not None and after > max_total_bytes:
            raise _over(
                "max_total_bytes",
                max_total_bytes,
                f"This store may hold at most {max_total_bytes} bytes in all",
            )

    def _current(store: PrefixedStore, key: str) -> tuple[Any, Optional[str]]:
        try:
            value = store[key]
        except (KeyError, ValueError):
            # ValueError: a key the store no longer accepts (stored before a
            # rule tightened) reads as absent, not a 500 for the whole listing.
            return None, None
        return value, etag_of(value)

    def _look(request: Request, store: PrefixedStore, key: str):
        """:func:`_current`; the answer will say its last saves, to who may write."""
        value, etag = _current(store, key)
        if request.state.store_says_saves:
            request.state.store_saves = request.state.store_log.ids(key, etag)
        return value, etag

    # Striped locks: a store's writes serialise on one of a fixed set, so memory
    # stays bounded however many users write.
    locks = [asyncio.Lock() for _ in range(_LOCK_STRIPES)]

    async def _alone(store: PrefixedStore, unit: Callable[[], None]) -> None:
        """Run *unit* while no other write to this store does: here (awaited in the
        event loop, so a queue of writers holds no threads), then in other processes.
        In a thread, because counting walks the user's files."""

        def held() -> None:
            with lock(store.prefix) if lock is not None else nullcontext():
                unit()

        async with locks[hash(store.prefix) % _LOCK_STRIPES]:
            await run_in_threadpool(held)

    def _precondition(request: Request, store: PrefixedStore, key: str) -> None:
        """Raise 412 when ``If-Match`` / ``If-None-Match: *`` / ``X-Save-After`` no
        longer hold, or when this very write (``X-Save-Id``) was stored already."""
        if_match = request.headers.get("if-match")
        if_none_match = request.headers.get("if-none-match")
        after = request.headers.get(SAVE_AFTER_HEADER)
        save_id = request.headers.get(SAVE_ID_HEADER)
        if all(h is None for h in (if_match, if_none_match, after, save_id)):
            return
        value, etag = _look(request, store, key)
        saves = request.state.store_saves
        failed = (
            if_none_match is not None
            and if_none_match.strip() == "*"
            and etag is not None
        )
        failed = failed or (after is not None and saves[-1:] != (after.strip(),))
        failed = failed or save_id in saves
        if if_match is not None:
            wanted = if_match.strip()
            failed = failed or etag is None or (wanted != "*" and wanted != etag)
        if failed:
            raise HTTPException(status_code=412, detail={"value": value, "etag": etag})

    @router.get("/api/{app_id}/store")
    @router.get("/api/{app_id}/store/", include_in_schema=False)
    async def list_values(app_id: str, request: Request, prefix: str = ""):
        store = _scoped_store(request, app_id, write=False)
        if prefix:
            _check_key(prefix, prefix=True)
        items: dict[str, Any] = {}
        truncated = False
        scope = getattr(request.state, "store_scope", None)
        if scope is None:
            candidates = set(store.keys_under(prefix))
        else:
            # Only keys inside the scope, whatever the prefix asked for.
            starts = [prefix] if prefix else scope
            candidates = {
                k for p in starts for k in store.keys_under(p) if in_scope(k, scope)
            }
        for key in sorted(candidates):
            if len(items) >= max_items:
                truncated = True
                break
            value, etag = _current(store, key)
            if etag is not None:
                items[key] = {"value": value, "etag": etag}
        return {"items": items, "truncated": truncated}

    @router.get("/api/{app_id}/store/{key:path}")
    async def get_value(app_id: str, key: str, request: Request):
        store = _scoped_store(request, app_id, write=False)
        _check_key(key)
        _check_scope(request, key)
        value, etag = _look(request, store, key)
        if etag is None:
            raise HTTPException(status_code=404, detail=NO_KEY)
        # The etag in the body too: a compressing proxy may rewrite the ETag header
        # (weak W/, an encoding suffix), and If-Match must send back this one.
        return JSONResponse({"value": value, "etag": etag}, headers={"ETag": etag})

    @router.put("/api/{app_id}/store/{key:path}")
    async def put_value(app_id: str, key: str, request: Request):
        store = _scoped_store(request, app_id, write=True)
        owner = request.state.store_owner
        # Before anything is awaited: gone at any time from here on means deleted.
        there = account_exists is not None and account_exists(owner)
        _check_key(key)
        _check_scope(request, key)
        save_id = request.headers.get(SAVE_ID_HEADER)
        if save_id is not None and not is_save_id(save_id):
            raise HTTPException(status_code=400, detail=f"Not an id: {SAVE_ID_HEADER}")
        try:
            raw = await _bounded_body(request)
            body = json.loads(raw, parse_constant=_refuse_constant)
        except (ValueError, RecursionError) as e:
            raise HTTPException(
                status_code=400, detail="Body must be JSON (no NaN or Infinity)"
            ) from e
        value = (
            body.get("value") if isinstance(body, dict) and "value" in body else body
        )
        try:
            # A lone surrogate parses, but no response could send it back: refuse it
            # here, or one bad value makes every read of the collection fail.
            json.dumps(value, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError as e:
            raise HTTPException(
                status_code=400, detail="Body holds text that is not valid Unicode"
            ) from e
        etag = etag_of(value)

        def check_then_write() -> None:
            _recheck(request, app_id, key)
            _precondition(request, store, key)
            _check_limits(store, key, value)
            log = request.state.store_log
            try:
                with log.saving(
                    key, save_id, before=lambda: _current(store, key)[1], etag=etag
                ) as saves:
                    store[key] = value
                request.state.store_saves = saves
            except (KeyError, ValueError) as e:
                # "a/b" beside a value "a", or the reverse; or too long in all.
                raise HTTPException(status_code=400, detail=str(e)) from e
            finally:  # also when it failed: a store may fail once it has the value
                if _gone_meanwhile(request, app_id, there):
                    _leave_nothing(request, store, key)
                    if owner != str(request.state.user_id).lower():
                        raise HTTPException(status_code=404, detail=NO_ACCESS)
                    raise HTTPException(status_code=401, detail="Not authenticated")

        # No other write to this store can land between the checks and the write.
        await _alone(store, check_then_write)
        return JSONResponse({"ok": True, "etag": etag}, headers={"ETag": etag})

    @router.delete("/api/{app_id}/store/{key:path}")
    async def delete_value(app_id: str, key: str, request: Request):
        store = _scoped_store(request, app_id, write=True)
        owner = request.state.store_owner
        there = account_exists is not None and account_exists(owner)
        _check_key(key)
        _check_scope(request, key)

        def check_then_delete() -> None:
            _recheck(request, app_id, key)
            _precondition(request, store, key)
            request.state.store_saves = None  # said of the value that is going
            log = request.state.store_log
            if key not in store:
                raise HTTPException(status_code=404, detail=NO_KEY)
            try:
                with log.deleting(key):
                    del store[key]
            except KeyError:
                raise HTTPException(status_code=404, detail=NO_KEY)
            finally:
                if _gone_meanwhile(request, app_id, there):
                    _leave_nothing(request, store, key)

        await _alone(store, check_then_delete)
        return {"ok": True}

    return router
