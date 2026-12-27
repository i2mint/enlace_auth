"""Auth HTTP routes: login, logout, shared-login, csrf, recovery.

This router serves both the JSON API (``POST /auth/login`` etc., consumed by
app frontends) and the browser-facing HTML pages (``GET /auth/login``,
``GET /auth/account``, the password-recovery screens) so the platform is usable
from a bare URL with no app frontend in the way.

The three ways a password can be set, and who can use each:

- ``GET /auth/account`` — a signed-in user changing their own.
- ``GET /auth/forgot-password`` — a locked-out user, *if* SMTP is configured.
- ``enlace-auth reset-link`` — an admin, handing a link over out-of-band.

The last exists because the middle one needs a mail server. Without one the
forgot-password page says so plainly instead of promising an email that is only
written to the log.

OAuth routes live in ``enlace.auth.oauth`` and are attached separately so the
Authlib dependency stays lazy. Sign-up (``/auth/register`` and the email-code
flow) lives in :mod:`enlace_auth.signup.routes`, which verifies an address before
it creates the account.
"""

from __future__ import annotations

import functools
import hashlib
import logging
import math
import time
from typing import Any, Callable, Optional, Sequence
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, EmailStr

from enlace_auth.auth import pages
from enlace_auth.auth.accounts import (
    DISABLED_DETAIL,
    PasswordChanged,
    is_disabled,
    open_session,
    revise_account,
    with_new_password,
)
from enlace_auth.auth.cookie_policy import (
    CookiePolicy,
    SessionCookies,
    cookies_named,
    first_cookie,
    request_host,
)
from enlace_auth.auth.cookies import sign_cookie, verify_cookie
from enlace_auth.auth.email import EmailSender, make_console_sender
from enlace_auth.auth.link_previews import LinkPreviews, head_tags
from enlace_auth.auth.middleware import (
    holds_shared_pass,
    other_cookie_clears,
    shared_cookie_name,
)
from enlace_auth.auth.passwords import (
    hash_password,
    in_password_thread,
    password_length_problem,
    password_problem_async,
    verify_password,
)
from enlace_auth.auth.reset_tokens import (
    DEFAULT_EMAIL_TTL,
    mint_reset_token,
    password_fingerprint,
    reset_url,
    verify_reset_token,
)
from enlace_auth.auth.revocation import (
    CredentialsChanged,
    make_on_credentials_changed,
    shared_password_fingerprint,
)
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.auth.step_up import same_account
from enlace_auth.features import Principal
from enlace_auth.ratelimit import AccountKey, FailureLimit
from enlace_auth.refusals import RefusalRoute
from enlace_auth.signup.texts import pick_lang, t

_logger = logging.getLogger("enlace_auth")

#: What a failed password adds to: each limit, and the key it is counted under there.
Counts = list[tuple[FailureLimit, str]]

#: Seconds between two lines of the log about addresses that are refused.
_SAY_AGAIN_AFTER = 300

#: A page is in the browser's language: a cache keeps one of each.
_BY_LANGUAGE = {"Vary": "Accept-Language"}

#: Where a sign-in page just sent someone back to, and for how long that counts.
_TRIED_COOKIE = "enlace_sent_back"
_TRIED_SECONDS = 10


@functools.lru_cache(maxsize=1)
def _dummy_hash() -> str:
    """A hash to check a password against when the account has none."""
    return hash_password("no account has this password")


def _peer_host(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class _LoginBody(BaseModel):
    email: EmailStr
    password: str


class _SharedLoginBody(BaseModel):
    app: str
    password: str


class _ChangeOwnPasswordBody(BaseModel):
    old_password: str
    new_password: str


class _ResetRequestBody(BaseModel):
    email: EmailStr


class _ResetConfirmBody(BaseModel):
    token: str
    new_password: str


def make_auth_router(
    *,
    session_store: SessionStore,
    user_store,  # MutableMapping[email -> {password_hash, created_at}]
    signing_key: str,
    cookie_name: str = "enlace_session",
    session_max_age: int = 86400,
    secure_cookies: bool = True,
    cookie_domain: Optional[str] = None,
    former_cookie_domains: Sequence[str] = (),
    shared_password_for: Callable[[str], Optional[str]] = lambda _: None,
    send_email: Optional[EmailSender] = None,
    reset_token_max_age: int = DEFAULT_EMAIL_TTL,
    public_base_url: Optional[str] = None,
    on_credentials_changed: Optional[CredentialsChanged] = None,
    count_passkeys: Callable[[str], int] = lambda _email: 0,
    reset_allowed: Callable[[str, Request], bool] = lambda _email, _request: True,
    account_failures: Optional[FailureLimit] = None,
    shared_failures: Optional[FailureLimit] = None,
    address_failures: Optional[FailureLimit] = None,
    client_ip: Callable[[Request], str] = _peer_host,
    is_everybody: Callable[[Request], bool] = lambda _request: False,
    login_page_extras: Optional[Callable[[Request, str], dict]] = None,
    link_previews: Optional[LinkPreviews] = None,
    account_page_extras: Optional[Callable[[Request, str], dict]] = None,
    features_of: Optional[Callable[..., frozenset]] = None,
) -> APIRouter:
    """Build a FastAPI router exposing ``/auth/*`` endpoints.

    Args:
        session_store / user_store: backing stores.
        signing_key: HMAC key for session, CSRF, shared, and reset tokens.
        cookie_name / session_max_age / secure_cookies: session-cookie policy.
        cookie_domain: ``[auth] cookie_domain`` (#94). Sign-in cookies set on
            that host or one under it carry ``Domain``, so one sign-in serves
            apps on sibling subdomains; ``?next=`` may then name an ``https://``
            URL on such a host; and a signed-in visit to the sign-in page moves
            an older host-only session cookie onto the domain. None: host-only.
        former_cookie_domains: ``[auth] former_cookie_domains``: signing in and
            signing out end the cookies left on these.
        shared_password_for: maps an app id to its shared-password hash.
        send_email: delivers password-reset emails. ``None`` means no delivery
            channel is configured: the flow falls back to the console sender
            (which logs the link) *and* the forgot-password page says so, rather
            than telling the user to check an inbox nothing was sent to.
        reset_token_max_age: lifetime of an emailed password-reset link, in
            seconds (default 30 minutes). Links an admin mints by hand carry
            their own, longer lifetime — see ``enlace_auth.auth.reset_tokens``.
        public_base_url: the platform's public origin (``https://example.com``),
            used to build the link in a password-reset email. Set it in any
            deployment: without it the link is built from the request's
            ``Host`` header, which the requester controls -- a forged ``Host``
            would mail the victim a link that hands their reset token to
            another site, unless a proxy in front only forwards known hosts.
        on_credentials_changed: ``hook(email, *, keep=None, ...)`` called after a
            password change or reset. Defaults to revoking the account's
            browser sessions only; the plugin injects one that also revokes the
            account's OAuth connector refresh families (see
            ``enlace_auth.auth.revocation``).
        count_passkeys: ``count(email) -> int``. A reset keeps the account's
            passkeys (whoever reads its mail must not swap them for their own),
            so its answer says how many are still registered, as ``passkeys_kept``.
        reset_allowed: ``allowed(email, request)``, the rate limit on
            password-reset mail; False answers 429.
        account_failures / shared_failures: how many wrong passwords one client may
            send for one account, and for one ``protected:shared`` app; over it the
            answer is 429, whatever the password (default: 10, and 100, in 5 minutes,
            counted in memory).
        address_failures: how many wrong passwords one client may send for all accounts
            together, but for those that its browsers are signed in to. None: no limit.
            Pass *is_everybody* with it.
        client_ip: ``(request) -> str``, the client those count (the plugin reads
            ``X-Forwarded-For`` only from a trusted proxy).
        is_everybody: ``(request) -> bool``, whether that address may be every client's
            (a proxy's). *address_failures* does not apply then: anybody could shut
            everybody out.
        login_page_extras / account_page_extras: ``(request, next_url or
            email) -> kwargs`` added to the sign-in and account pages (the
            sign-up router's "continue with email" step and deletion card).
        link_previews: the gated pages whose title, line and picture the sign-in
            page may carry (:mod:`enlace_auth.auth.link_previews`). None: no page.
        features_of: ``(app_id, principal, *, gate) -> frozenset``
            (:func:`enlace_auth.plugin.features_resolver`); ``/auth/whoami?app=``
            returns its answer as ``features``, for an app in its ``declared``
            set only. ``None``: never a ``features`` field.
    """
    router = APIRouter(prefix="/auth", route_class=RefusalRoute)
    credentials_changed: CredentialsChanged = (
        on_credentials_changed or make_on_credentials_changed(session_store)
    )
    # Distinguish "no delivery channel configured" from "a sender was wired":
    # the page copy must not promise an email the platform cannot send.
    email_delivery_configured = send_email is not None
    email_sender: EmailSender = send_email or make_console_sender()

    cookies = CookiePolicy(
        secure=secure_cookies,
        domain=cookie_domain,
        former=tuple(former_cookie_domains),
    )
    session_cookies = SessionCookies(
        cookie_name, signing_key=signing_key, max_age=session_max_age, policy=cookies
    )
    previews = link_previews or LinkPreviews()

    def _safe_next(request: Request) -> str:
        return pages.safe_next(
            request.query_params.get("next"), cookie_domain=cookie_domain
        )

    def _back_again(
        request: Request, next_url: str, *, refused: bool
    ) -> Optional[RedirectResponse]:
        """Send a visitor who is already in back to *next_url*; None if just tried.

        A page that refuses what this page accepts (this host and that one, or that
        path, read different cookies) sends them back here at once. The second time
        they get the form: a browser would otherwise follow the two without end.
        *refused* says that a page sent them (a link to the sign-in page is no try).
        """
        tried = hashlib.sha256(next_url.encode("utf-8", "replace")).hexdigest()[:16]
        if refused and tried in cookies_named(request.headers, _TRIED_COOKIE):
            return None
        response = RedirectResponse(next_url, status_code=303)
        if not refused:
            return response
        response.set_cookie(
            _TRIED_COOKIE,
            tried,
            max_age=_TRIED_SECONDS,
            path=request.url.path,
            secure=secure_cookies,
            httponly=True,
            samesite="lax",
        )
        return response

    def _lang(request: Request) -> str:
        return pick_lang(request.headers.get("accept-language"))

    account_failures = account_failures or FailureLimit()
    shared_failures = shared_failures or FailureLimit(limit=100)
    address_limit_said = -math.inf  # when the log last told that it was reached

    def _live_session(request: Request) -> tuple[Optional[str], Optional[str]]:
        """``(id, email)`` of the live session this browser holds, if any."""
        session_id = session_cookies.session_id(request.headers)
        session = session_store.get(session_id) if session_id else None
        email = (session or {}).get("email")
        return (session_id, email) if email else (None, None)

    def _several_accounts(request: Request) -> bool:
        """Whether this browser holds live sessions of more than one account, on a host
        where the first would be put on the whole domain."""
        if not cookies.domain_for(request_host(request.headers)):
            return False
        held = map(session_cookies.verify, cookies_named(request.headers, cookie_name))
        sessions = [s for sid in held if sid and (s := session_store.get(sid))]
        return any(
            not same_account(sessions[0].get("email"), other.get("email"))
            for other in sessions[1:]
        )

    async def _matches(password: str, hashed: Optional[str], *, counts: Counts) -> bool:
        """Whether *password* is the one of *hashed*; 429 when one of *counts* is over.

        Without a hash there is nothing to match, which takes as long to say, and
        counts as much, as a wrong password: neither tells whether there is one.
        """

        def check() -> tuple[float, bool]:
            # Asked here and not before the wait for a thread: of many tries sent at
            # once, those that come after the last one allowed are refused too.
            if wait := max(tries.wait(who) for tries, who in counts):
                return wait, False
            right = verify_password(hashed or _dummy_hash(), password) and bool(hashed)
            if not right:
                for tries, who in counts:
                    tries.failed(who)
            return 0.0, right

        wait, right = await in_password_thread(check)
        if wait:
            _say_address_limit(counts)
            mins = math.ceil(wait / 60)
            raise HTTPException(
                status_code=429,
                detail=f"Too many wrong passwords from here. Try again in {mins} min.",
                headers={"Retry-After": str(math.ceil(wait))},
            )
        return right

    def _account_try(request: Request, email: str) -> Counts:
        """What a failed try at *email* adds to: this client's count at this account,
        and at all of them, for who tries one password on many.

        A browser signed in to the account has its own count, so that nobody who shares
        its address can keep its person from signing in again.
        """
        session_id, signed_in = _live_session(request)
        if session_id and signed_in == email:
            own = AccountKey(f"session:{session_id}", account=email)
            return [(account_failures, own)]
        address = client_ip(request)
        here = AccountKey(f"account:{email}:{address}", account=email)
        if address_failures is None or is_everybody(request):
            return [(account_failures, here)]
        return [(account_failures, here), (address_failures, f"accounts:{address}")]

    def _say_address_limit(counts: Counts) -> None:
        """Tell the operator, once in a while, that a whole address is refused."""
        nonlocal address_limit_said
        if not any(t is address_failures and t.wait(who) for t, who in counts):
            return
        now = time.monotonic()
        if now - address_limit_said >= _SAY_AGAIN_AFTER:
            address_limit_said = now
            _logger.warning(
                "enlace_auth: a client sent too many wrong passwords for all accounts "
                "together, so nobody at its address can sign in with one for now. If "
                "many people share that address, raise failures_per_address in "
                "[auth.signin_limits]; if it is a proxy's, name it in [platform] "
                "trusted_proxies"
            )

    def _shared_try(request: Request, app: str) -> Counts:
        """What a failed try at the password of *app* adds to.

        The account's, for a browser signed in to any (not the session's: one account
        may open many), else this client's, which a room behind one address shares.
        """
        _, signed_in = _live_session(request)
        who = f"app:{app}:{client_ip(request)}"
        if signed_in:
            # No AccountKey: it guards the app, so deleting the account does not end it.
            who = f"app:{app}:user:{signed_in}"
        return [(shared_failures, who)]

    @router.post("/login")
    async def login(
        body: _LoginBody, request: Request, response: Response
    ) -> dict[str, Any]:
        email = body.email.lower()
        try:
            record = user_store[email]
        except KeyError:
            record = None
        stored = record.get("password_hash") if isinstance(record, dict) else None
        counts = _account_try(request, email)
        if not await _matches(body.password, stored, counts=counts):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        # Only after the password checks out, so "disabled" reveals nothing
        # to someone who does not already hold the credentials.
        if is_disabled(record):
            raise HTTPException(status_code=403, detail=DISABLED_DETAIL)
        session_id = open_session(
            session_store,
            user_store,
            email,
            method="password",
            still=lambda now: now.get("password_hash") == stored,
        )
        session_cookies.set(request, response, session_id)
        return {"ok": True, "email": email}

    @router.post("/logout")
    async def logout(request: Request, response: Response) -> dict[str, Any]:
        # Every session this browser presents, not only the one the gate reads: a
        # duplicate (host-only and Domain cookies) must not outlive the sign-out.
        for token in cookies_named(request.headers, cookie_name):
            session_id = verify_cookie(token, signing_key, salt="session")
            if session_id:
                session_store.delete(session_id)
        cookies.clear_cookie(response, cookie_name)
        return {"ok": True}

    @router.get("/shared-login", response_class=HTMLResponse, include_in_schema=False)
    async def shared_login_page(request: Request):
        """Serve the shared-password form for a ``protected:shared`` app.

        Renders a 404 notice when ``?app=`` is missing or names an app that
        isn't shared-password protected. Skipped (303 to ``next``) if a valid
        shared cookie for the app is already present.
        """
        app = request.query_params.get("app", "")
        next_url, lang = _safe_next(request), _lang(request)
        if not app or shared_password_for(app) is None:
            return HTMLResponse(
                pages.render_notice_page(
                    title=t(lang, "shared_none_title"),
                    heading=t(lang, "shared_none"),
                    message=t(lang, "shared_none_body"),
                    links=[(t(lang, "back_to_apps"), "/", True)],
                    lang=lang,
                ),
                status_code=404,
                headers=_BY_LANGUAGE,
            )
        # The gate's own check, on the cookie it reads (the first).
        pass_name = shared_cookie_name(app)
        shared_pass = first_cookie(request.headers, pass_name) or ""
        if holds_shared_pass(
            {pass_name: shared_pass},
            app_id=app,
            password_hash=shared_password_for(app),
            signing_key=signing_key,
            max_age=session_max_age,
        ) and (response := _back_again(request, next_url, refused=True)):
            cookies.move_to_domain(
                request, response, pass_name, shared_pass, max_age=session_max_age
            )
            return response
        return HTMLResponse(
            pages.render_shared_login_page(app=app, next_url=next_url, lang=lang),
            headers=_BY_LANGUAGE,
        )

    @router.post("/shared-login")
    async def shared_login(
        body: _SharedLoginBody, request: Request, response: Response
    ) -> dict[str, Any]:
        stored_hash = shared_password_for(body.app)
        if not stored_hash:
            raise HTTPException(status_code=404, detail=f"Unknown app '{body.app}'")
        counts = _shared_try(request, body.app)
        if not await _matches(body.password, stored_hash, counts=counts):
            raise HTTPException(status_code=401, detail="Invalid password")
        # The cookie carries a fingerprint of the CURRENT password hash, so
        # rotating the shared password ends every cookie minted under the old.
        token = sign_cookie(
            shared_password_fingerprint(stored_hash, signing_key),
            signing_key,
            salt=f"shared:{body.app}",
        )
        cookies.set_cookie(
            response,
            shared_cookie_name(body.app),
            token,
            max_age=session_max_age,
            host=request_host(request.headers),
        )
        return {"ok": True, "app": body.app}

    @router.get("/whoami")
    async def whoami(request: Request, app: Optional[str] = None) -> dict[str, Any]:
        out = {
            "user_id": getattr(request.state, "user_id", None),
            "email": getattr(request.state, "user_email", None),
            # [auth.groups] names + "admins" (#108), so a frontend can show edit UI.
            "groups": sorted(getattr(request.state, "user_groups", ()) or ()),
        }
        declared = getattr(features_of, "declared", frozenset())
        if app is not None and app in declared:
            # The app's [features] this account gets (enlace_auth.features), checked
            # against the app's own gate: none for an app it cannot open. Absent for
            # an app with no [features] table ("no policy", not "nothing for you").
            principal = Principal.from_state(request.state)
            out["features"] = sorted(features_of(app, principal, gate=True))
        return out

    @router.post("/me/password")
    async def change_own_password(
        body: _ChangeOwnPasswordBody, request: Request
    ) -> dict[str, Any]:
        email = (getattr(request.state, "user_email", None) or "").lower()
        if not email:
            raise HTTPException(status_code=401, detail="Not authenticated")
        # Same floor as the reset flow — otherwise the two ways to set a
        # password disagree on what counts as one.
        if problem := await password_problem_async(body.new_password):
            raise HTTPException(status_code=400, detail=problem)
        try:
            record = user_store[email]
        except KeyError:
            raise HTTPException(status_code=404, detail="User not found")
        if not isinstance(record, dict) or "password_hash" not in record:
            raise HTTPException(status_code=500, detail="Corrupt user record")
        if not await _matches(
            body.old_password,
            record["password_hash"],
            counts=_account_try(request, email),
        ):
            raise HTTPException(status_code=401, detail="Invalid current password")
        change = with_new_password(
            hash_password(body.new_password),
            over=record["password_hash"],
            recovery=False,
        )
        try:
            revise_account(user_store, email, change)
        except KeyError:
            raise HTTPException(status_code=404, detail="User not found") from None
        except PasswordChanged:
            raise HTTPException(
                status_code=401, detail="Invalid current password"
            ) from None
        # Log out every OTHER browser holding this account: a password change
        # is what a user does when they suspect someone else is signed in.
        credentials_changed(email, keep=session_cookies.session_id(request.headers))
        return {"ok": True, "email": email}

    # ----- Password recovery ---------------------------------------------

    def _verify_reset_token(token: str) -> tuple[Optional[str], Optional[dict]]:
        """Return ``(email, record)`` for a valid token, else ``(None, None)``."""
        return verify_reset_token(token, signing_key=signing_key, user_store=user_store)

    @router.get("/login", response_class=HTMLResponse, include_in_schema=False)
    async def login_page(request: Request):
        """Serve the sign-in form. Honors ``?next=``; skipped if already in."""
        next_url = _safe_next(request)
        signed_in = getattr(request.state, "user_id", None)
        # Two accounts in one browser: which one the person means is theirs to say, so
        # neither is put on the domain. All of them end here, and they sign in once.
        unsure = bool(signed_in) and _several_accounts(request)
        if (
            signed_in
            and not unsure
            and (
                response := _back_again(
                    request, next_url, refused="login_required" in request.query_params
                )
            )
        ):
            # The cookie the gate authenticated (the first), never a duplicate a
            # sibling host planted after it.
            if token := first_cookie(request.headers, cookie_name):
                cookies.move_to_domain(
                    request, response, cookie_name, token, max_age=session_max_age
                )
            return response
        extras = login_page_extras(request, next_url) if login_page_extras else {}
        extras = {"lang": _lang(request), **extras}
        email = getattr(request.state, "user_email", None)
        notice = ""
        if unsure:
            notice = pages.several_accounts_notice(lang=extras["lang"])
        elif signed_in and email:
            notice = pages.refused_notice(
                email=email, next_url=next_url, lang=extras["lang"]
            )
        page = HTMLResponse(
            pages.render_login_page(
                next_url=next_url,
                notice=notice,
                head=head_tags(previews.for_next(next_url), base_url=public_base_url),
                **extras,
            ),
            # With a notice it says something of who asks: for no cache, then.
            headers=_BY_LANGUAGE | (pages.PRIVATE_PAGE_HEADERS if notice else {}),
        )
        if unsure:
            cookies.clear_cookie(
                page,
                cookie_name,
                also=other_cookie_clears(request.scope, cookie_domain, cookie_name),
            )
        return page

    @router.api_route(
        "/link-previews/{name}", methods=["GET", "HEAD"], include_in_schema=False
    )
    async def link_preview_image(name: str) -> Response:
        """A picture an app listed for its link previews: a lookup, never a path."""
        image = previews.images.get(name)
        if image is None:
            return Response(status_code=404)
        return Response(
            image.body,
            media_type=image.media_type,
            headers={
                "Cache-Control": "public, max-age=86400",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/account", response_class=HTMLResponse, include_in_schema=False)
    async def account_page(request: Request):
        """Serve the signed-in user's account page: sign out, change my password.

        The browser-facing counterpart to ``POST /auth/logout`` and ``POST
        /auth/me/password``. ``?next=`` (same rules as the sign-in page) is where
        "Sign out" goes. Unauthenticated visitors are bounced to sign-in and
        returned here, with their ``next``.
        """
        next_url = _safe_next(request)
        email = getattr(request.state, "user_email", None)
        if not email:
            back = quote(pages.account_url(next_url), safe="")
            return RedirectResponse(
                f"/auth/login?login_required=1&next={back}", status_code=303
            )
        extras = account_page_extras(request, email) if account_page_extras else {}
        extras = {"lang": _lang(request), **extras}
        return HTMLResponse(
            pages.render_account_page(email=email, next_url=next_url, **extras),
            headers=pages.PRIVATE_PAGE_HEADERS,
        )

    @router.get(
        "/forgot-password", response_class=HTMLResponse, include_in_schema=False
    )
    async def forgot_password_page(request: Request) -> HTMLResponse:
        """Serve the 'request a reset link' form.

        ``email_delivery_configured`` is a property of the *deployment*, not of
        any account, so telling the user about it leaks nothing — unlike the
        submit response, which must stay identical for known and unknown
        addresses.
        """
        return HTMLResponse(
            pages.render_forgot_page(
                email_delivery_configured=email_delivery_configured,
                lang=_lang(request),
            ),
            headers=_BY_LANGUAGE,
        )

    @router.get("/reset-password", response_class=HTMLResponse, include_in_schema=False)
    async def reset_password_page(request: Request) -> HTMLResponse:
        """Serve the 'set a new password' form, or a notice if the link is bad."""
        token, lang = request.query_params.get("token", ""), _lang(request)
        email, _ = _verify_reset_token(token)
        if email is None:
            return HTMLResponse(
                pages.render_notice_page(
                    title=t(lang, "reset_bad_title"),
                    heading=t(lang, "reset_bad"),
                    message=t(lang, "reset_bad_body"),
                    links=[
                        (t(lang, "reset_again"), "/auth/forgot-password", True),
                        (t(lang, "back"), "/auth/login", False),
                    ],
                    lang=lang,
                ),
                status_code=400,
                headers=_BY_LANGUAGE,
            )
        return HTMLResponse(
            pages.render_reset_page(token=token, lang=lang), headers=_BY_LANGUAGE
        )

    @router.post("/password-reset/request")
    async def password_reset_request(
        body: _ResetRequestBody, request: Request, background: BackgroundTasks
    ) -> dict[str, Any]:
        """Email a password-reset link.

        Always returns ``{"ok": true}`` whether or not the address has an
        account — otherwise the response would leak which emails are
        registered. The mail is sent after the response, so its time does
        not say so either.
        """
        email = body.email.lower()
        # Counts hits, not accounts, so a 429 says nothing about the address.
        if not reset_allowed(email, request):
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Wait a while, then try again.",
            )
        try:
            record = user_store[email]
        except KeyError:
            record = None
        if isinstance(record, dict):
            token = mint_reset_token(
                record=record,
                email=email,
                signing_key=signing_key,
                ttl_seconds=reset_token_max_age,
            )
            base = (public_base_url or str(request.base_url)).rstrip("/")
            link = reset_url(base, token)
            minutes, lang = max(1, reset_token_max_age // 60), _lang(request)
            background.add_task(
                email_sender,
                to=email,
                subject=t(lang, "reset_title"),
                body=t(lang, "mail_reset", site=base, link=link, minutes=minutes),
            )
        return {"ok": True}

    @router.post("/password-reset/confirm")
    async def password_reset_confirm(
        body: _ResetConfirmBody, request: Request, response: Response
    ) -> dict[str, Any]:
        """Set a new password from a valid reset token and sign the user in."""
        # Cheap length rule first, the token next, and only then the breach
        # query (a network call an anonymous caller must not trigger freely).
        if problem := password_length_problem(body.new_password):
            raise HTTPException(status_code=400, detail=problem)
        email, record = _verify_reset_token(body.token)
        if email is None or record is None:
            raise HTTPException(
                status_code=400,
                detail="This reset link is invalid, expired, or already used.",
            )
        if problem := await password_problem_async(body.new_password):
            raise HTTPException(status_code=400, detail=problem)
        # A disabled account cannot sign in by any path, this one included;
        # its password is left as it was for when it is re-enabled.
        if is_disabled(record):
            raise HTTPException(status_code=403, detail=DISABLED_DETAIL)
        # An account that signs in only by passkey is refused BEFORE anything
        # changes: a mailbox holder must not log it out everywhere and plant a
        # password that would work again if the policy were ever relaxed.
        admit = getattr(session_store, "admit", None)
        if callable(admit) and (refusal := admit(email, "password-reset")):
            raise HTTPException(status_code=403, detail=refusal)
        password_hash = hash_password(body.new_password)
        set_it = with_new_password(password_hash, recovery=True)

        def change(now: dict) -> dict:
            # The link may have been used, or the account replaced, since it was read.
            if password_fingerprint(now) != password_fingerprint(record):
                raise PasswordChanged
            # Asked again: either may have come to be while the password was hashed.
            refusal = admit(email, "password-reset") if callable(admit) else None
            if refusal or is_disabled(now):
                raise HTTPException(status_code=403, detail=refusal or DISABLED_DETAIL)
            return set_it(now)

        try:
            revise_account(user_store, email, change)
        except (KeyError, PasswordChanged):
            raise HTTPException(
                status_code=400,
                detail="This reset link is invalid, expired, or already used.",
            ) from None
        # A reset is the recovery path for a compromised account, so every
        # session opened with the old password ends here.
        credentials_changed(email)
        session_id = open_session(
            session_store,
            user_store,
            email,
            method="password-reset",
            still=lambda now: now.get("password_hash") == password_hash,
        )
        session_cookies.set(request, response, session_id)
        kept = count_passkeys(email)
        return {
            "ok": True,
            "email": email,
            **({"passkeys_kept": kept} if kept else {}),
        }

    @router.get("/csrf")
    async def csrf(request: Request) -> dict[str, Any]:
        """Return the unsigned CSRF token.

        Three cases, in priority order:
        1. CSRFMiddleware just minted a token for this request (no inbound
           cookie). It exposes the unsigned value via ``request.state.csrf_token``
           and sets the signed cookie in the response itself — we just echo.
        2. The request already carried a valid signed cookie — unseal it and
           return the unsigned value. No new cookie is set.
        3. No cookie and no minted token (shouldn't happen in practice, but
           defensive): fall through to a 500-like empty string. Prefer to let
           the next request set the cookie via the middleware.
        """
        minted = getattr(request.state, "csrf_token", None)
        if minted:
            return {"csrf": minted}
        # The first, which is the one the check compares the header with.
        existing = first_cookie(request.headers, "enlace_csrf")
        if existing:
            token = verify_cookie(existing, signing_key, salt="csrf")
            if token:
                return {"csrf": token}
        # Degenerate: no cookie, no minted token. Let the client retry.
        raise HTTPException(
            status_code=503, detail="CSRF token unavailable; retry this request"
        )

    return router
