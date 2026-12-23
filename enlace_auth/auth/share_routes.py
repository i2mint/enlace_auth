"""``/auth/shares/*`` — the signed-in user manages the shares of their own data.

The owner side of a share is always the signed-in user: there is no route by which
a grantee can grant onward, or anyone can share someone else's data (an admin does
that through ``/_admin/api/shares`` or the CLI). These routes live under ``/auth/``,
so the platform's double-submit CSRF check covers every write.

- ``GET    /auth/shares/{app_id}`` → ``{"owner", "granted": [...], "received": [...]}``
- ``PUT    /auth/shares/{app_id}/{grantee}``
  (body ``{"access"?, "label"?, "prefixes"?, "expires_at"?}``; another name is refused,
  unless it is one that a share has when it is read)
- ``GET/POST /auth/shares/{app_id}/links``, ``DELETE .../links/{id}`` — time-limited
  read-only share links (:mod:`enlace_auth.auth.share_links`); the token is returned
  once, by the POST
- ``DELETE /auth/shares/{app_id}/received/{owner}`` — a grantee leaves a share
- ``DELETE /auth/shares/{app_id}/{grantee}`` — the owner revokes one
- ``POST/DELETE /auth/shares/{app_id}/{grantee}/prefixes/{prefix}`` — the owner shares
  one more prefix, or one less, and the rest of the share stays as it is. The POST's
  body ``{"access"?}`` makes the share when there is none

See ``misc/docs/decisions/0001-owner-granted-data-shares.md``.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Optional, Union

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from enlace_auth.auth.end_dates import EndDateBody
from enlace_auth.auth.grants import GrantError, parse_expires_at
from enlace_auth.auth.shares import ShareError, ShareStore
from enlace_auth.refusals import RefusalRoute


class _ShareBody(EndDateBody):
    read_back = frozenset(
        {"app_id", "owner", "grantee", "granted_at", "granted_by", "active"}
    )
    # "ro" or "rw". Left out: what the share has already, "rw" for a new one.
    access: str = "rw"
    label: Optional[str] = None
    # Key prefixes the share reaches (``playlists/<id>``); null = the whole store.
    prefixes: Optional[list[str]] = None


class _LinkBody(EndDateBody):
    read_back = frozenset({"id", "app_id", "owner", "access", "created_at", "active"})
    # Its expires_at is required: a link always expires, at most 30 days out.
    prefixes: Optional[list[str]] = None
    label: Optional[str] = None


class _PrefixBody(BaseModel):
    # An end date or a label is not for one prefix: refused, or the owner would think
    # that the share they made this way ends.
    model_config = ConfigDict(extra="forbid")
    # "ro" or "rw", for the share that is made when there is none, or one that reaches
    # nothing. Another keeps its own, and "ro" is refused where it allows writing.
    # Without this, there must be a share.
    access: Optional[str] = None


#: What a refused change of a share answers; any other is a 422.
_REFUSED = {"no_account": 409, "no_share": 404, "wider": 409, "expired": 409}


def _refusal(e: ShareError) -> HTTPException:
    return HTTPException(status_code=_REFUSED.get(e.code, 422), detail=str(e))


def make_share_router(
    *,
    share_store: ShareStore,
    store_apps: Union[Iterable[str], Callable[[], Iterable[str]]],
    signed_in: Optional[Callable[[Request], bool]] = None,
) -> APIRouter:
    """Build the ``/auth/shares`` router.

    ``signed_in`` says whether the request's own session is still there. A change asks
    it once the body has come, which can take a while: by then the account may be
    deleted, and its address somebody else's.

    ``store_apps`` names the apps that have a per-user store (``protected:user``
    apps and ``user_store = true`` apps); a share in any other app is refused,
    since there would be nothing to share. A callable is re-read per request.
    """
    router = APIRouter(prefix="/auth/shares", route_class=RefusalRoute)

    def _apps() -> set[str]:
        return set(store_apps() if callable(store_apps) else store_apps)

    def _links():
        if share_store.links is None:
            raise HTTPException(status_code=404, detail="Share links are not enabled")
        return share_store.links

    def _me(request: Request) -> str:
        user = getattr(request.state, "user_id", None)
        if not user or user == "shared":
            raise HTTPException(status_code=401, detail="Not authenticated")
        if request.method != "GET" and signed_in and not signed_in(request):
            raise HTTPException(status_code=401, detail="Not authenticated")
        return str(user).lower()

    def _app(app_id: str) -> str:
        if app_id not in _apps():
            raise HTTPException(
                status_code=404, detail=f"No per-user store for app {app_id!r}"
            )
        return app_id

    @router.get("/{app_id}")
    async def list_shares(app_id: str, request: Request) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        return {
            "owner": me,
            "granted": share_store.granted(app_id, me),
            "received": share_store.received(app_id, me),
        }

    # The link routes come before "/{app_id}/{grantee}", so "links" is never a grantee.
    @router.get("/{app_id}/links")
    async def list_links(app_id: str, request: Request) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        return {"owner": me, "links": _links().granted(app_id, me)}

    @router.post("/{app_id}/links")
    async def make_link(
        app_id: str, body: _LinkBody, request: Request
    ) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        try:
            token, record = _links().create(
                app_id,
                me,
                expires_at=parse_expires_at(body.expires_at),
                **(
                    {"prefixes": body.prefixes}
                    if "prefixes" in body.model_fields_set
                    else {}
                ),
                label=body.label,
            )
        except (ShareError, GrantError) as e:
            raise HTTPException(status_code=422, detail=str(e))
        # The only time the token is shown: only its hash is kept.
        return {"ok": True, "token": token, "link": record}

    @router.delete("/{app_id}/links/{link_id}")
    async def revoke_link(
        app_id: str, link_id: str, request: Request
    ) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        if not _links().revoke(app_id, me, link_id):
            raise HTTPException(status_code=404, detail="Link not found")
        return {"ok": True}

    @router.put("/{app_id}/{grantee}")
    def put_share(
        app_id: str, grantee: str, body: _ShareBody, request: Request
    ) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        try:
            record = share_store.share(
                app_id,
                me,
                grantee,
                label=body.label,
                # Left out, a share keeps the access and prefixes it has: it is never
                # made wider by omission. Null is the whole store, and is said.
                **body.model_dump(
                    include={"access", "prefixes"} & body.model_fields_set
                ),
                expires_at=parse_expires_at(body.expires_at),
                granted_by=me,
            )
        except ShareError as e:
            raise _refusal(e) from None
        except GrantError as e:
            raise HTTPException(status_code=422, detail=str(e))
        return {"ok": True, "share": record}

    # Registered before "/{app_id}/{grantee}" so "received" is never read as a grantee.
    @router.delete("/{app_id}/received/{owner}")
    def leave_share(app_id: str, owner: str, request: Request) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        # The owner was typed; "me" is this session's own key, compared exactly.
        removed = share_store.revoke(
            app_id, owner, me, widen_owner=True, first_only=True
        )
        if not removed:
            raise HTTPException(status_code=404, detail="Share not found")
        return {"ok": True, "owner": removed[0][0]}

    @router.delete("/{app_id}/{grantee}")
    def revoke_share(app_id: str, grantee: str, request: Request) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        # The grantee was typed; "me" is this session's own key, compared exactly.
        removed = share_store.revoke(
            app_id, me, grantee, widen_grantee=True, first_only=True
        )
        if not removed:
            raise HTTPException(status_code=404, detail="Share not found")
        return {"ok": True, "grantee": removed[0][1]}

    # ``:path``: a prefix has slashes of its own.
    @router.post("/{app_id}/{grantee}/prefixes/{prefix:path}")
    def add_prefix(
        app_id: str,
        grantee: str,
        prefix: str,
        request: Request,
        body: Optional[_PrefixBody] = None,
    ) -> dict[str, Any]:
        me, app_id = _me(request), _app(app_id)
        access = body.access if body is not None else None
        try:
            record = share_store.add_prefix(app_id, me, grantee, prefix, access=access)
        except ShareError as e:
            raise _refusal(e) from None
        return {"ok": True, "share": record}

    @router.delete("/{app_id}/{grantee}/prefixes/{prefix:path}")
    def remove_prefix(
        app_id: str, grantee: str, prefix: str, request: Request
    ) -> dict[str, Any]:
        """The share stays without its last prefix, and reaches nothing."""
        me, app_id = _me(request), _app(app_id)
        try:
            record = share_store.remove_prefix(app_id, me, grantee, prefix)
        except ShareError as e:
            raise _refusal(e) from None
        return {"ok": True, "share": record}

    return router
