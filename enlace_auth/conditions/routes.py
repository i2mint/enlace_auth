"""``/auth/conditions``: read what is asked, accept it, see it again, take it back.

These routes speak of the signed-in account only, and of what the gate asked it: the
page and the acceptance need the signed question (``ask``) that the gate gave, so nobody
can list a platform's conditions, or learn what a path would ask for.

The server names the person, the time and the method. The page names the words, by their
hash, and they must be the ones in force.
"""

from __future__ import annotations

import uuid
from typing import Any, Optional
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from enlace_auth.auth.pages import (
    PRIVATE_PAGE_HEADERS,
    render_notice_page,
    safe_next,
)
from enlace_auth.conditions.pages import render_ask_page, render_mine_page, texts
from enlace_auth.conditions.service import CONDITIONS_PATH, AppConditions, Ask
from enlace_auth.signup.texts import pick_lang

_MOST = 100


class _Shown(BaseModel):
    condition: str = Field(max_length=200)
    version: int
    locale: str = Field(max_length=40)
    content_hash: str = Field(max_length=100)
    presentation_hash: str = Field(max_length=100)


class _AcceptBody(BaseModel):
    ask: str = Field(max_length=16_000)
    accepted: list[_Shown] = Field(default_factory=list, max_length=_MOST)
    declined: list[str] = Field(default_factory=list, max_length=_MOST)


class _WithdrawBody(BaseModel):
    condition: str = Field(max_length=200)


def make_conditions_router(
    conditions: AppConditions, *, cookie_domain: Optional[str] = None
) -> APIRouter:
    """The router over a platform's conditions (:func:`~.service.load_conditions`)."""
    from enlace_conditions import NotAcceptable

    router = APIRouter(prefix=CONDITIONS_PATH)
    answers, registry = conditions.answers, conditions.registry

    def _me(request: Request) -> str:
        email = getattr(request.state, "user_email", None)
        if not isinstance(email, str) or not email:
            raise HTTPException(status_code=401, detail="Not authenticated")
        return conditions.subject(email)

    def _next(raw: Optional[str]) -> str:
        return safe_next(raw, cookie_domain=cookie_domain)

    def _left(ids, subject: str) -> list[str]:
        return [c for c in ids if not answers.has_accepted(subject, c)]

    def _html(page: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(page, status_code=status, headers=PRIVATE_PAGE_HEADERS)

    @router.get("")
    def page(request: Request, ask: Optional[str] = None, next: Optional[str] = None):
        """What the gate asked; without ``ask``, what this account accepted."""
        lang = pick_lang(request.headers.get("accept-language"))
        locale = _first_language(request) or lang
        try:
            subject = _me(request)
        except HTTPException:
            here = CONDITIONS_PATH + (f"?{request.url.query}" if ask else "")
            return RedirectResponse(
                f"/auth/login?next={quote(here, safe='')}", status_code=303
            )
        if ask is None:
            return _html(render_mine_page(lang=lang, mine=_mine(subject, locale)))
        asked = conditions.unseal(ask)
        if asked is None:
            say = texts(lang)
            return _html(
                render_notice_page(
                    title=say["old_title"],
                    heading=say["old_title"],
                    message=say["old_body"],
                    links=[(say["home"], "/", True)],
                ),
                400,
            )
        going = _next(asked.next or next)
        left = _left(asked.require, subject) if asked.subject == subject else []
        if not left:
            # Accepted meanwhile, or asked of another account: the gate asks again.
            return RedirectResponse(going, status_code=303)
        standing = conditions.ledger.standing(subject)
        required = [(_shown(c, locale), c in standing) for c in left]
        offers = [_shown(c, locale) for c in _left(asked.offer, subject)]
        return _html(
            render_ask_page(
                lang=lang, ask=ask, required=required, offered=offers, next_url=going
            )
        )

    def _shown(condition: str, locale: str) -> dict[str, Any]:
        version = registry[condition].current(answers.now()).version
        return registry.show(condition, version, locale=locale)

    def _mine(subject: str, locale: str) -> list[dict[str, Any]]:
        out = []
        for name, stands in sorted(conditions.ledger.standing(subject).items()):
            condition = registry.get(name)
            if condition is None:
                continue
            version = stands.version or condition.versions[-1].version
            try:
                title = registry.show(name, version, locale=locale)["title"]
            except KeyError:  # a version that is no longer published
                title = None
            out.append(
                {
                    "condition": name,
                    "title": title,
                    "version": stands.version,
                    "at": stands.at,
                    "accepted": answers.has_accepted(subject, name),
                    "revocable": condition.revocable,
                }
            )
        return out

    @router.get("/mine")
    def mine(request: Request) -> dict:
        """What this account answered, and whether it counts now."""
        return {"conditions": _mine(_me(request), _first_language(request) or "en")}

    def _asked_of(subject: str, token: str) -> Ask:
        asked = conditions.unseal(token)
        if asked is None or asked.subject != subject:
            raise HTTPException(status_code=409, detail="Open the page again")
        return asked

    @router.post("/accept")
    def accept(body: _AcceptBody, request: Request) -> dict:
        """Accept what was on the page. All of it is recorded, or none."""
        subject = _me(request)
        asked = _asked_of(subject, body.ask)
        given = [shown.condition for shown in body.accepted]
        if not set(given) <= {*asked.require, *asked.offer} or not set(
            body.declined
        ) <= set(asked.offer):
            raise HTTPException(status_code=403, detail="This was not asked of you")
        if len(set(given + body.declined)) < len(given + body.declined):
            raise HTTPException(status_code=422, detail="One answer to each, please")
        try:
            for shown in body.accepted:
                _check(shown)
            batch = uuid.uuid4().hex
            for shown in body.accepted:
                answers.accept(
                    subject, **shown.model_dump(), context=asked.app, batch_id=batch
                )
            for condition in body.declined:
                answers.decline(subject, condition, context=asked.app)
        except NotAcceptable:
            raise HTTPException(
                status_code=409, detail="These words have changed: open the page again"
            ) from None
        return {"ok": True, "left": _left(asked.require, subject)}

    def _check(shown: _Shown) -> None:
        registry.check_acceptable(
            shown.condition,
            shown.version,
            locale=shown.locale,
            content_hash=shown.content_hash,
            now=answers.now(),
        )
        around = registry[shown.condition].presentation_hash(shown.locale)
        if shown.presentation_hash != around:
            raise NotAcceptable("the title or label has changed")

    @router.post("/withdraw")
    def withdraw(body: _WithdrawBody, request: Request) -> dict:
        """Take an acceptance back. It counts from the next request on."""
        subject = _me(request)
        try:
            fact = answers.withdraw(subject, body.condition)
        except NotAcceptable:
            fact = None
        if fact is None:
            # The same for one that does not exist, was not accepted, or stays.
            raise HTTPException(status_code=409, detail="There is nothing to withdraw")
        return {"ok": True}

    return router


def _first_language(request: Request) -> Optional[str]:
    """The language a browser asks for first, as it writes it."""
    first = request.headers.get("accept-language", "").split(",")[0]
    return first.split(";")[0].strip()[:40] or None
