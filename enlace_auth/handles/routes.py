"""``/auth/handles/*``: the signed-in user's handle, the availability check, lookups.

Every route needs a signed-in account (a handle is public to the platform's users,
not to the open web) and none of them ever returns an email.

- ``GET  /auth/handles/me`` -> ``{"handle", "chosen"}``; assigns the default on
  first call. While ``chosen`` is false, a frontend offers its "choose your
  username" step.
- ``GET  /auth/handles/choose?next=<path>`` -> the platform's "choose your
  username" page (:mod:`~enlace_auth.handles.page`), for apps without their own
  step; a signed-out visitor is sent to sign in first.
- ``GET  /auth/handles/check?handle=<typed>`` -> ``{"handle", "available",
  "problem", "code", "suggestions"}``. Called as the person types.
- ``POST /auth/handles/me`` body ``{"handle"}`` -> ``{"handle", "chosen"}``; posting
  the current handle confirms it. Errors are ``{"detail": {"code", "message",
  "suggestions"}}`` with 409 (taken), 429 (cooldown) or 422 (invalid, reserved).
  Under ``/auth/``, so the platform's double-submit CSRF check covers it.
- ``GET  /auth/handles/{handle}`` -> ``{"handle"}`` or ``{"handle",
  "renamed_from"}`` (a recent rename), plus ``"display_name"`` when the account
  has one; 404 when no account holds it publicly.
- ``PUT  /auth/handles/me/display-name`` body ``{"display_name"}`` ->
  ``{"display_name"}`` (the stored form; empty clears it), 422 with
  ``{"detail": {"code": "invalid", "message"}}`` when refused. ``GET /me`` also
  returns ``"display_name"`` once the account has one (its own; others see it
  only once its handle is public).
- ``POST /me`` answers **409** ``{"detail": {"code": "review", "message",
  "suggestions": [], "pending": {"handle", "at"}}}`` when the name is held for an
  admin's review (it matched the offensive-words lists, or reads as the platform
  speaking): an error status, so a client unaware of the code shows the message.
  The account keeps its current name, nobody else can take the held one, and
  ``GET /me`` carries ``"pending": {"handle", "at"}`` until an admin decides
  (then a ``notice`` of kind ``approved`` or ``rejected``). The check answers
  ``available: true, code: "review"`` and a ``note`` (``problem`` stays null).
- ``GET /me`` also carries ``"notice"`` after an admin renamed the account or
  took its name away: ``{"kind": "renamed" | "released", "from", "to", "at",
  "reason"?}``; show it once, then ``DELETE /auth/handles/me/notice``.

Every route but ``GET /me`` is rate-limited per account (429): the check and the
lookup at *check_limit* per *check_window_seconds*, a claim at *claim_limit*.
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from hashlib import sha256
from typing import Optional
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from enlace_auth.auth.pages import PRIVATE_PAGE_HEADERS, safe_next
from enlace_auth.handles.display import DisplayNameError, DisplayNames
from enlace_auth.handles.page import render_choose_page
from enlace_auth.handles.registry import HandleError, HandleRegistry
from enlace_auth.ratelimit import AccountKey, RateLimiter, SlidingWindowLimiter
from enlace_auth.refusals import RefusalRoute
from enlace_auth.signup.texts import pick_lang

#: HTTP status of each HandleError code
_STATUS = {
    "invalid": 422,
    "reserved": 422,
    "taken": 409,
    "cooldown": 429,
    "no-account": 404,
    "exhausted": 409,
}


class _ClaimBody(BaseModel):
    handle: str


class _DisplayNameBody(BaseModel):
    display_name: str = Field(max_length=1000)


def make_handle_router(
    *,
    registry: HandleRegistry,
    signing_key: str,
    display_names: Optional[DisplayNames] = None,
    rate_limiter: Optional[RateLimiter] = None,
    check_limit: int = 120,
    check_window_seconds: float = 60.0,
    claim_limit: int = 20,
    cookie_domain: Optional[str] = None,
    signed_in: Optional[Callable[[Request], bool]] = None,
) -> APIRouter:
    """Build the ``/auth/handles`` router over *registry*.

    *rate_limiter* (``allow(key, *, limit, window)``) bounds the availability
    check and the lookup to *check_limit* calls per account per
    *check_window_seconds*, and claims, and display-name changes, each to
    *claim_limit*; the default counts in memory, per process. Without
    *display_names* there is no display-name route and ``/me`` carries none.
    *cookie_domain* (``[auth] cookie_domain``) lets the choose page return to an
    app on a sibling subdomain, as the other auth pages do. *signing_key* makes the
    mark by which the choose page knows whose an unsaved name is.

    *signed_in* says whether the request's own session is still there. A change asks it
    once the body has come, and again under the registry's lock: by then the account may
    be deleted, and its address somebody else's.
    """
    router = APIRouter(prefix="/auth/handles", route_class=RefusalRoute)
    allow = rate_limiter or SlidingWindowLimiter({})

    def _me(request: Request) -> str:
        user = getattr(request.state, "user_id", None)
        if not user or user == "shared":
            raise HTTPException(status_code=401, detail="Not authenticated")
        if request.method != "GET":
            _still(request)
        return str(user).lower()

    def _still(request: Request) -> bool:
        if signed_in is not None and not signed_in(request):
            raise HTTPException(status_code=401, detail="Not authenticated")
        return True

    def _mark(account: str) -> str:
        said = f"choose-page:{account}".encode()
        return hmac.new(signing_key.encode(), said, sha256).hexdigest()

    def _limit(what: str, account: str, limit: int) -> None:
        key = AccountKey(f"handle-{what}:{account}", account=account)
        if not allow(key, limit=limit, window=check_window_seconds):
            raise HTTPException(status_code=429, detail="Too many requests; slow down.")

    def _refuse(err: HandleError) -> HTTPException:
        return HTTPException(
            status_code=_STATUS.get(err.code, 400),
            detail={
                "code": err.code,
                "message": err.message,
                "suggestions": err.suggestions,
            },
        )

    def _with_name(account: str, record: dict) -> dict:
        name = display_names.own(account) if display_names is not None else None
        notice = registry.notice_of(account)
        pending = registry.pending_of(account)
        return {
            **record,
            **({"display_name": name} if name else {}),
            **({"notice": notice} if notice else {}),
            **({"pending": pending} if pending else {}),
        }

    @router.get("/me")
    async def my_handle(request: Request) -> dict:
        account = _me(request)
        try:
            return _with_name(account, registry.ensure(account))
        except HandleError as err:
            raise _refuse(err) from None

    @router.delete("/me/notice")
    async def dismiss_my_notice(request: Request) -> dict:
        account = _me(request)
        _limit("claim", account, claim_limit)
        return {"dismissed": registry.dismiss_notice(account)}

    if display_names is not None:

        @router.put("/me/display-name")
        async def set_my_display_name(body: _DisplayNameBody, request: Request):
            account = _me(request)
            _limit("display-name", account, claim_limit)
            try:
                name = display_names.set(
                    account, body.display_name, still=lambda: _still(request)
                )
            except DisplayNameError as err:
                raise HTTPException(
                    status_code=422,
                    detail={"code": "invalid", "message": err.message},
                ) from None
            return {"display_name": name}

    @router.post("/me")
    async def set_my_handle(body: _ClaimBody, request: Request) -> dict:
        account = _me(request)
        _limit("claim", account, claim_limit)
        try:
            return registry.claim(
                account, body.handle[:200], still=lambda: _still(request)
            )
        except HandleError as err:
            if err.code == "review":
                # an error status on purpose: a client that does not know this
                # code shows the server's words, never "saved as @<old name>"
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "review",
                        "message": err.message,
                        "suggestions": [],
                        "pending": registry.pending_of(account),
                    },
                ) from None
            raise _refuse(err) from None

    @router.get("/check")
    async def check(handle: str, request: Request) -> dict:
        account = _me(request)
        _limit("check", account, check_limit)
        return registry.check(handle[:200], account=account)

    @router.get("/choose", response_class=HTMLResponse, include_in_schema=False)
    async def choose_page(request: Request, next: str = "/"):
        # before /{handle}, which would otherwise match it ("choose" is reserved)
        safe = safe_next(next, cookie_domain=cookie_domain)
        user = getattr(request.state, "user_id", None)
        if not user or user == "shared":
            here = "/auth/handles/choose?" + urlencode({"next": safe})
            return RedirectResponse(
                "/auth/login?" + urlencode({"login_required": 1, "next": here}),
                status_code=303,
            )
        days = registry.rename_cooldown_seconds / 86400
        return HTMLResponse(
            render_choose_page(
                next_url=safe,
                cooldown_days=days,
                whose=_mark(_me(request)),
                lang=pick_lang(request.headers.get("accept-language")),
            ),
            headers=PRIVATE_PAGE_HEADERS,
        )

    @router.get("/{handle}")
    async def lookup(handle: str, request: Request) -> dict:
        _limit("check", _me(request), check_limit)
        found = registry.resolve(handle[:200])
        if found is None:
            raise HTTPException(status_code=404, detail="No such username")
        if display_names is not None:
            name = display_names.display_name_of(
                registry.account_of(found["handle"]) or ""
            )
            if name:
                found = {**found, "display_name": name}
        return found

    return router
