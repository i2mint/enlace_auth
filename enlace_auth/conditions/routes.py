"""``/auth/conditions``: read what is asked, accept it, see it again, take it back.

These routes speak of the signed-in account only, and of what the gate asked it: the
page and the acceptance need the signed question (``ask``) that the gate gave, so nobody
can list a platform's conditions, or learn what a path would ask for.

The server names the person, the time and the method. The page names the words, by their
hash, and they must be the ones in force.
"""

from __future__ import annotations

import logging
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from enlace_auth.auth.pages import (
    PRIVATE_PAGE_HEADERS,
    render_notice_page,
    safe_next,
)
from enlace_auth.conditions.pages import (
    label_of,
    render_ask_page,
    render_mine_page,
    screen_texts,
    texts,
)
from enlace_auth.conditions.service import CONDITIONS_PATH, AppConditions, Ask
from enlace_auth.ratelimit import AccountKey, SlidingWindowLimiter
from enlace_auth.refusals import RefusalRoute
from enlace_auth.signup.texts import pick_lang

_logger = logging.getLogger("enlace_auth")
_MOST = 100
#: Why an answer or a question is not taken, for the page that asks in its own way.
_NOT_TAKEN = {
    "expired": "Open the page again",
    "other_account": "This was asked of another account",
    "changed": "These words have changed: open the page again",
    "own_page": "This is asked on a page of its own",
}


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
    conditions: AppConditions,
    *,
    signed_in: Callable[[Request], bool],
    cookie_domain: Optional[str] = None,
    rate_limiter: Optional[Callable[..., bool]] = None,
    change_limit: int = 60,
    change_window_seconds: int = 3600,
) -> APIRouter:
    """The router over a platform's conditions (:func:`~.service.load_conditions`).

    *signed_in* says whether the request's own session is still there. It is asked right
    before an answer is recorded, since the body or the turn can take a while: what a
    deleted account accepted would be the next one's with that address. Not whether the
    account is there, which may by then be that next one. A deletion ends the sessions
    before it forgets the answers: while the session is there, they will be forgotten.

    *rate_limiter* (``allow(key, *, limit, window)``) bounds how often one account may
    answer: each answer is kept for good. The default counts in memory, per process.
    """
    from enlace_conditions import (
        NotAcceptable,
        Standing,
        UnreadableLedger,
        fold,
        is_accepted,
    )

    router = APIRouter(prefix=CONDITIONS_PATH, route_class=RefusalRoute)
    answers, registry = conditions.answers, conditions.registry
    allow = rate_limiter or SlidingWindowLimiter({})

    def _limit(request: Request, subject: str) -> None:
        # The account by its key, as its deletion names it: the subject is a hash.
        key = AccountKey(f"conditions:{subject}", account=request.state.user_email)
        if not allow(key, limit=change_limit, window=change_window_seconds):
            raise HTTPException(status_code=429, detail="Too many requests; slow down.")

    def _me(request: Request) -> str:
        email = getattr(request.state, "user_email", None)
        if not isinstance(email, str) or not email:
            raise HTTPException(status_code=401, detail="Not authenticated")
        return conditions.subject(email)

    @contextmanager
    def _recording(request: Request):
        """Its turn to change what this account answered, if it still can."""
        with conditions.lock():
            if not signed_in(request):
                raise HTTPException(status_code=401, detail="Not authenticated")
            yield

    def _next(raw: Optional[str]) -> str:
        return safe_next(raw, cookie_domain=cookie_domain)

    def _standing(subject: str) -> dict:
        try:
            return conditions.ledger.standing(subject)
        except (UnreadableLedger, OSError):  # a file of another system user, say
            raise _unreadable() from None

    def _left(ids, subject: str, action: Optional[str] = None) -> list[str]:
        """Those of *ids* still to accept; what is asked each time, for *action*."""
        try:
            rights = conditions.rights(subject, action) if action else {}
        except OSError:
            raise _unreadable() from None
        return [
            c for c in ids if c not in rights and not answers.has_accepted(subject, c)
        ]

    def _html(page: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(page, status_code=status, headers=PRIVATE_PAGE_HEADERS)

    @router.get("")
    def page(request: Request, ask: Optional[str] = None, next: Optional[str] = None):
        """What the gate asked; without ``ask``, what this account accepted."""
        lang = pick_lang(request.headers.get("accept-language"))
        languages = _languages(request)
        try:
            subject = _me(request)
        except HTTPException:
            here = CONDITIONS_PATH + (f"?{request.url.query}" if ask else "")
            return RedirectResponse(
                f"/auth/login?login_required=1&next={quote(here, safe='')}",
                status_code=303,
            )
        if ask is None:
            return _html(render_mine_page(lang=lang, mine=_mine(subject, languages)))
        asked, wrong = _opened(ask, subject)
        say = texts(lang)
        if asked is None:
            return _old(lang, link=(say["home"], "/", True), status=400)
        going = _next(asked.next or next)
        if wrong == "other_account":
            # Links, not a redirect: where two hosts hold two sessions, the gate and
            # this page would send each other round for ever.
            links = [
                (say["continue"], going, True),
                (say["account"], "/auth/account", False),
            ]
            how = dict(status=409, lang=lang)
            return _notice(say["other_title"], say["other_body"], links, **how)
        if wrong:
            return _old(lang, link=(say["continue"], going, True), status=409)
        required, offers = _to_answer(asked, subject, languages)
        if not required:
            return RedirectResponse(going, status_code=303)
        return _html(
            render_ask_page(
                lang=lang,
                ask=ask,
                required=required,
                offered=offers,
                next_url=going,
                connector=asked.connector,
                not_now=asked.not_now,
                action=asked.action,
            )
        )

    @router.get("/asked")
    def what_is_asked(request: Request, response: Response, ask: str) -> dict:
        """What that page would show, for an app that asks without leaving its own.

        For the account it was asked of, and nobody else. No answer is recorded. With
        nothing left to accept, ``required`` is empty. What a connector needs is asked
        on that page only, which says so and tells the application of a no.
        """
        response.headers.update(PRIVATE_PAGE_HEADERS)
        subject, languages = _me(request), _languages(request)
        lang = pick_lang(request.headers.get("accept-language"))
        given, wrong = _opened(ask, subject)
        if wrong is None and given.not_now is not None:
            wrong = "own_page"
        if wrong:
            raise _not_taken(wrong)
        required, offers = _to_answer(given, subject, languages)

        def item(shown: dict, again: bool) -> dict:
            return {**shown, "label": label_of(shown, lang=lang), "again": again}

        return {
            "ask": ask,
            "lang": lang,
            "required": [item(*one) for one in required],
            "offered": [item(*one) for one in offers] if required else [],
            "say": screen_texts(lang, action=given.action),
        }

    def _opened(token: str, subject: str) -> tuple[Optional[Ask], Optional[str]]:
        """What a signed question asked, and why it cannot be answered, if it cannot."""
        given = conditions.unseal(token)
        if given is None:
            return None, "expired"
        if not conditions.was_asked(given, subject):
            return given, "other_account"
        return given, None if _can_be_asked(given) else "changed"

    def _to_answer(asked: Ask, subject: str, languages: list[str]):
        """What is still to accept, and what is only offered and not refused meanwhile:
        each with whether its words have changed since they accepted it."""
        standing = _standing(subject)

        def show(ids: Iterable[str]) -> list[tuple[dict[str, Any], bool]]:
            return [(_shown(c, languages), _changed(c, standing)) for c in ids]

        offers = [c for c in _left(asked.offer, subject) if not _said_no(subject, c)]
        return show(_left(asked.require, subject, asked.action)), show(offers)

    def _old(lang: str, *, link, status: int) -> HTMLResponse:
        say, how = texts(lang), dict(status=status, lang=lang)
        return _notice(say["old_title"], say["old_body"], [link], **how)

    def _notice(
        title: str, message: str, links, *, status: int, lang: str
    ) -> HTMLResponse:
        page = render_notice_page(
            title=title, heading=title, message=message, links=links, lang=lang
        )
        return _html(page, status)

    def _can_be_asked(asked: Ask) -> bool:
        """Whether all of it still is declared, in force and accepted as it was asked,
        once for all or for one act: a question outlives a restart with other files."""
        known = [registry.get(c) for c in (*asked.require, *asked.offer)]
        now, mode = answers.now(), "per_use" if asked.action else "once"
        return all(c and c.mode == mode and c.current(now) for c in known)

    def _show(condition: str, version: int, languages: Iterable[str]) -> dict[str, Any]:
        """A version in the first of *languages* it has words in, else in its own."""
        for language in languages:
            shown = registry.show(condition, version, locale=language)
            if _main(shown["locale"]) == _main(language):
                return shown
        return registry.show(condition, version)

    def _shown(condition: str, languages: Iterable[str]) -> dict[str, Any]:
        version = registry[condition].current(answers.now()).version
        return _show(condition, version, languages)

    def _changed(condition: str, standing) -> bool:
        """Whether they accepted older words than the ones shown now."""
        before = standing[condition].version if condition in standing else None
        now = registry[condition].current(answers.now()).version
        return before is not None and before < now

    def _history(subject: str) -> Optional[tuple[dict[str, Any], dict[str, list]]]:
        """The papers recorded for them, by condition, whether one counts or not; and
        where they stand without those, if there are any.

        ``None`` when that cannot be read. Where they stand may be known all the same:
        it counts, so the page goes on and it can be taken back.
        """
        papers: dict[str, list] = {}
        if not conditions.lists_papers:
            return {}, papers
        try:
            for paper in answers.papers(subject):
                papers.setdefault(paper.condition, []).append(paper)
            if not papers:
                return {}, papers
            facts = conditions.ledger.facts(subject)
        except (UnreadableLedger, OSError):
            _logger.exception("enlace_auth: the papers of an account cannot be read")
            return None
        own = [fact for fact in facts if fact.type != "recorded_offline"]
        return fold(own, registry=registry), papers

    def _counts(subject: str, condition, stands) -> bool:
        """Whether that standing is an acceptance that counts now."""
        restricted = answers.restricted(subject)
        return is_accepted(condition, stands, now=answers.now(), restricted=restricted)

    def _acts(subject: str) -> Optional[dict[str, list[dict[str, Any]]]]:
        """What they accepted for one act each, by condition, the last one first."""
        try:
            facts = conditions.ledger.facts(subject)
        except (UnreadableLedger, OSError):
            _logger.exception("enlace_auth: the acts of an account cannot be read")
            return None
        acts: dict[str, list[dict[str, Any]]] = {}
        for fact in sorted(facts, key=lambda f: f.at, reverse=True):
            if fact.type == "accepted" and fact.use_ref:
                act = {
                    "at": fact.at,
                    "version": fact.version,
                    "action": getattr(fact, "action", None),
                }
                acts.setdefault(fact.condition, []).append(act)
        return acts

    def _rights(subject: str) -> Optional[dict[str, Any]]:
        """What they accepted for one act and have not done, by condition; ``None`` when
        that cannot be read (or by an older enlace_conditions)."""
        try:
            return conditions.rights(subject)
        except Exception:  # noqa: BLE001 - the page says so, and shows the rest
            _logger.exception("enlace_auth: the rights of an account cannot be read")
            return None

    def _mine(subject: str, languages: Iterable[str]) -> list[dict[str, Any]]:
        out, standing = [], _standing(subject)
        history = _history(subject)
        own, papers = history or ({}, {})
        acts = _acts(subject)
        names = sorted({*standing, *papers, *(acts or ())})
        each_time = {n for n in names if n in registry and registry[n].mode != "once"}
        rights = _rights(subject) if each_time else {}
        for name in names:
            stands, condition = standing.get(name, Standing()), registry.get(name)
            signed = papers.get(name, [])
            did = None if acts is None else acts.get(name, [])
            if name in each_time and rights is None:
                did = None
            if condition is None and not signed and not did:
                continue
            accepted = name in (rights or ()) or answers.has_accepted(subject, name)
            here = own.get(name) if signed else stands
            if history is None or not accepted:
                here = None
            elif signed and not _counts(subject, condition, here):
                here = None
            try:
                version = stands.version or condition.versions[-1].version
                title = _show(name, version, languages)["title"]
            except (AttributeError, KeyError):  # it, or this version, is gone
                title = None
            out.append(
                {
                    "condition": name,
                    "title": title,
                    "version": stands.version,
                    "at": stands.at,
                    #: For what is asked each time: accepted, and not used yet.
                    "accepted": accepted,
                    "each_time": name in each_time,
                    #: Each acceptance for one act, also when it is asked otherwise by
                    #: now; null when that cannot be read.
                    "acts": did,
                    "taken_back_at": stands.at if stands.withdrawn else None,
                    "revocable": bool(condition and condition.revocable),
                    #: What of it is their own doing; null when only a paper counts,
                    #: when nothing does, or when that cannot be read now.
                    "accepted_here": here and {"version": here.version, "at": here.at},
                    #: All that an admin recorded for them, whether it counts or not;
                    #: null when that cannot be read now.
                    "papers": None
                    if history is None
                    else [
                        {
                            "version": paper.version,
                            "signed_on": paper.at[:10],
                            "recorded_at": paper.recorded_at,
                        }
                        for paper in signed
                    ],
                }
            )
        return out

    @router.get("/mine")
    def mine(request: Request) -> dict:
        """What this account answered, and whether it counts now."""
        return {"conditions": _mine(_me(request), _languages(request))}

    @router.post("/accept")
    def accept(body: _AcceptBody, request: Request) -> dict:
        """Accept what was on the page.

        All of it is checked before any is recorded. What stands already is not
        recorded again, so a second try after a failure is safe.
        """
        subject = _me(request)
        _limit(request, subject)
        asked, wrong = _opened(body.ask, subject)
        if wrong in ("expired", "other_account"):
            raise _not_taken(wrong)
        given = [shown.condition for shown in body.accepted]
        if not set(given) <= {*asked.require, *asked.offer} or not set(
            body.declined
        ) <= set(asked.offer):
            raise HTTPException(status_code=403, detail="This was not asked of you")
        if len(set(given + body.declined)) < len(given + body.declined):
            raise HTTPException(status_code=422, detail="One answer to each, please")
        if wrong:
            raise _not_taken(wrong)
        try:
            for shown in body.accepted:
                _check(shown)
            with _recording(request):
                # A yes and a no at once: the later sees the first.
                _record(subject, asked, body)
                # This too writes to the ledger.
                left = _left(asked.require, subject, asked.action)
            return {"ok": True, "left": left}
        except NotAcceptable:
            raise _not_taken("changed") from None
        except OSError:
            raise _not_recorded() from None

    def _record(subject: str, asked: Ask, body: _AcceptBody) -> None:
        _standing(subject)  # what cannot be read is not added to: it would not count
        to_decline = [c for c in body.declined if not _said_no(subject, c)]
        where = dict(context=asked.app, batch_id=uuid.uuid4().hex)
        for shown in body.accepted:
            if not _left([shown.condition], subject, asked.action):
                continue
            if asked.action:
                conditions.accept_for(
                    subject, asked.action, **shown.model_dump(), **where
                )
            else:
                answers.accept(subject, **shown.model_dump(), **where)
        for condition in to_decline:
            # Accepted since this was asked, in another tab: this no takes it back.
            back = _to_take_back(subject, condition)
            say_no = answers.withdraw if back else answers.decline
            say_no(subject, condition, context=asked.app)

    def _to_take_back(subject: str, condition: str) -> bool:
        """Whether their yes counts now, and is one that a no ends."""
        revocable = registry[condition].revocable
        return revocable and answers.has_accepted(subject, condition)

    def _said_no(subject: str, condition: str) -> bool:
        if _to_take_back(subject, condition):
            return False
        stands = _standing(subject).get(condition)
        current = registry[condition].current(answers.now())
        if stands is None or stands.refused is None or current is None:
            return False
        return stands.refused >= current.version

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
        _limit(request, subject)
        try:
            with _recording(request):
                fact = answers.withdraw(subject, body.condition)
        except NotAcceptable:
            fact = None
        except OSError:
            raise _not_recorded() from None
        if fact is None:
            # The same for one that does not exist, was not accepted, or stays.
            raise HTTPException(status_code=409, detail="There is nothing to withdraw")
        return {"ok": True}

    return router


def _not_taken(code: str) -> HTTPException:
    """A 409 that says which of ``_NOT_TAKEN`` it is."""
    detail = {"code": code, "message": _NOT_TAKEN[code]}
    return HTTPException(409, detail, headers=PRIVATE_PAGE_HEADERS)


def _unreadable() -> HTTPException:
    """For an error being handled: what an account accepted could not be read."""
    _logger.exception("enlace_auth: what an account accepted cannot be read")
    return HTTPException(status_code=503, detail="What you accepted cannot be read now")


def _not_recorded() -> HTTPException:
    """For an error being handled: the ledger could not be written, or read."""
    _logger.exception("enlace_auth: an answer cannot be recorded")
    return HTTPException(status_code=503, detail="This cannot be recorded now")


def _main(language: str) -> str:
    """The language without its region: ``fr`` for ``fr-CA``."""
    return language.replace("_", "-").partition("-")[0].lower()


def _languages(request: Request) -> list[str]:
    """The languages a browser asks for, in the order it writes them (ten at most)."""
    asked = request.headers.get("accept-language", "").split(",")[:10]
    return [tag for one in asked if (tag := one.partition(";")[0].strip()[:40])]
