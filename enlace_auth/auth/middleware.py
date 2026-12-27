"""Platform auth middleware (pure ASGI).

Runs before any mounted sub-app. Responsibilities:

1. Normalize the request path and reject known traversal bypasses.
2. Strip client-provided identity headers so apps can't be fooled by spoofed
   ``X-User-ID`` / ``X-Forwarded-User`` / similar.
3. Resolve the access level for the request by longest-prefix match on the
   route prefix of each mounted app. Deny-by-default: an unmatched path is
   treated as ``protected:user``. Where several apps claim one prefix, one rule holds,
   or the path is closed: 403 for everybody (:func:`paths_claimed_twice`).
4. For ``public`` / ``local``, pass through with ``user_id=None``.
5. For ``protected:shared``, look for a per-app signed cookie; on failure
   return 401 (JSON) or redirect browsers to ``login_redirect_path``.
6. For ``protected:user``, look for the platform session cookie, load the
   session from ``SessionStore``, set ``user_id`` / ``user_email``; on
   failure return 401 (JSON) or redirect browsers to ``login_redirect_path``.

Wherever ``user_email`` is set, ``user_groups`` is set beside it: a ``frozenset`` of the
group names the account belongs to (``[auth.groups]``, plus ``"admins"``), from the
``groups_of`` resolver, and ``user_slug``: the account's per-user directory name,
``enlace.identity.user_slug`` of the email (else the user id), injective where a
readable transform is not (i2mint/enlace#109). All four are assigned at the top of
every request, never ``setdefault``, so neither a client (headers are stripped, the
session cookie is signed) nor another app's lifespan state can seed them; with no
account they are empty. A ``protected:shared`` app reads no user session, so its
``user_groups`` is always empty (i2mint/enlace_auth#108) and its ``user_slug`` is
``None``: the shared password names no person.

``features`` (``request.state.features``) is the ``frozenset`` of the app's
``[features]`` this account gets (:mod:`enlace_auth.features`), set once the request
has passed its app's gate; empty for no account and on ``protected:shared`` apps.

Browser vs. API deny behavior: GET/HEAD navigations that look like a browser
(``Accept`` header contains ``text/html``) get a 303 redirect to the login
page with ``?login_required=1&next=<original-path>``, so the user lands
somewhere meaningful instead of seeing a raw JSON error. Non-HTML requests
(XHR, fetch with ``Accept: application/json``, curl, etc.) keep getting the
machine-readable 401.

Conditions (``[auth.conditions]``, :mod:`enlace_auth.conditions`) are looked at last,
once the rule above admitted the request: something still to accept sends a browser to
``/auth/conditions`` (303) and answers anything else 403 ``conditions_required``. The
app's own code asks for more through ``request.state.conditions``
(:mod:`enlace_auth.conditions.backend`; ``None`` when they are off), and is answered for
in the same way.

Design notes:
- Pure ASGI three-callable pattern. Never ``BaseHTTPMiddleware`` (see
  CLAUDE.md).
- Exempts ``/auth/*`` from auth checks so login/register pages stay reachable.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, replace
from itertools import accumulate
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import unquote

from enlace.access import granted_users, is_user_allowed
from enlace.identity import user_slug_from_state
from starlette.datastructures import Headers

from enlace_auth.auth.cookie_policy import SessionCookies
from enlace_auth.auth.cookies import verify_cookie
from enlace_auth.auth.revocation import shared_cookie_valid
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.features import Principal

_logger = logging.getLogger("enlace_auth.middleware")

# Headers clients could try to spoof identity with. Always stripped inbound.
_IDENTITY_HEADERS = (
    b"x-user-id",
    b"x-user-email",
    b"x-forwarded-user",
    b"x-forwarded-email",
    b"x-remote-user",
    b"x-remote-email",
    b"x-auth-user",
    b"x-user-groups",
    b"x-forwarded-groups",
    b"x-user-slug",
)

# Traversal markers that should never appear in a normalized path. We reject
# both raw and percent-encoded forms without touching the rest of the path.
_TRAVERSAL_MARKERS = ("..", "\\", "\x00")
_ENCODED_TRAVERSAL = ("%2e%2e", "%2f%2f", "%5c", "%00")


#: The level of a path that nobody may open (:func:`paths_claimed_twice`).
CLOSED = "closed"

#: What the platform's own two rules have for an app.
ADMIN_RULE, ROOT_RULE = "_admin", "_root"


@dataclass(frozen=True)
class AccessRule:
    """Auth policy for a single mount prefix."""

    prefix: str  # e.g. "/api/my_app" or "/my_app"
    level: str  # "public" | "protected:shared" | "protected:user" | "local" | CLOSED
    app_id: str
    shared_password_hash: Optional[str] = None
    # Optional user whitelist (tuple for hashability). When non-empty, only
    # sessions whose email is in this set can access the app. Evaluated after
    # the standard session check, so it's a second gate on top of level.
    allowed_users: tuple[str, ...] = ()
    # What a signed-in user outside allowed_users gets. True (the default):
    # 403, "you are signed in, this is not for you". False: the same answer as
    # a signed-out one, a sign-in redirect / 401.
    deny_signed_in: bool = True
    # Whether something of the app is served there. An app always has a rule for its
    # name, also without a page.
    serves: bool = True


def _normalize_path(raw_path: str) -> Optional[str]:
    """Return a normalized path or None if the path contains a traversal marker.

    A line break is refused too: a route's pattern matches before a final one, so the
    path would reach a handler under a name no access rule was written for.

    "Normalized" here means collapsed ``//`` and decoded once. We don't try to
    canonicalize `.` vs `./` or case; the goal is to reject known attacks, not
    to rewrite every input.
    """
    if not raw_path:
        return "/"
    lowered = raw_path.lower()
    for m in _ENCODED_TRAVERSAL:
        if m in lowered:
            return None
    decoded = unquote(raw_path)
    if "\n" in decoded or "\r" in decoded:
        return None
    for m in _TRAVERSAL_MARKERS:
        if m in decoded:
            return None
    while "//" in decoded:
        decoded = decoded.replace("//", "/")
    return decoded


def _strip_identity_headers(
    headers: list[tuple[bytes, bytes]],
) -> list[tuple[bytes, bytes]]:
    return [(k, v) for (k, v) in headers if k.lower() not in _IDENTITY_HEADERS]


def _parse_cookies(header_value: bytes) -> dict[str, str]:
    """Light RFC-6265 cookie parser that only returns the first occurrence per name."""
    out: dict[str, str] = {}
    for part in header_value.decode("latin-1").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, value = part.partition("=")
        name = name.strip()
        if name not in out:
            out[name] = value.strip()
    return out


def _get_cookies(scope) -> dict[str, str]:
    for k, v in scope.get("headers", []):
        if k.lower() == b"cookie":
            return _parse_cookies(v)
    return {}


def _longest_prefix(path: str, rules: Iterable[AccessRule]) -> Optional[AccessRule]:
    best: Optional[AccessRule] = None
    best_len = -1
    for r in rules:
        if path == r.prefix or path.startswith(r.prefix.rstrip("/") + "/"):
            if len(r.prefix) > best_len:
                best = r
                best_len = len(r.prefix)
    return best


def _bare(prefix: str) -> str:
    return prefix.rstrip("/") or "/"


def paths_claimed_twice(
    rules: Iterable[AccessRule], *, with_conditions: Iterable[str] = ()
) -> dict[str, tuple[AccessRule, list[str]]]:
    """For each path that several apps claim: the one rule that holds there, and the
    apps.

    An app answers under its name and under its route, and a route may be written like
    another app's name; which of the two serves the path is not known here. The one that
    asks something of a visitor (a sign-in, a password, a condition, which the apps in
    *with_conditions* have) decides for all. Where several do, none can speak for the
    others: the path is :data:`CLOSED`, unless one alone serves anything there. The
    platform's ``/_admin`` stays its own, and
    its public root gives way to an app that is served there.

    >>> free = AccessRule("/a", "public", "a")
    >>> asks = AccessRule("/a", "protected:user", "b")
    >>> paths_claimed_twice([free, asks])["/a"][0].app_id
    'b'
    >>> rule, apps = paths_claimed_twice([asks, replace(asks, app_id="c")])["/a"]
    >>> rule.level, apps
    ('closed', ['b', 'c'])
    """
    by_path: dict[str, list[AccessRule]] = {}
    for rule in rules:
        if rule.app_id != ROOT_RULE:
            by_path.setdefault(_bare(rule.prefix), []).append(rule)
    conditional = frozenset(with_conditions)
    twice = {}
    for path, claims in by_path.items():
        apps = sorted({r.app_id for r in claims})
        if len(apps) < 2:
            continue
        asking = [
            r
            for r in claims
            if r.level not in ("public", "local") or r.app_id in conditional
        ]
        if len({r.app_id for r in asking if r.serves}) == 1:
            asking = [r for r in asking if r.serves]
        own = [r for r in claims if r.app_id == ADMIN_RULE]
        if own or len({r.app_id for r in asking}) < 2:
            first = min(own or asking or claims, key=lambda r: r.app_id)
            holds = replace(first, prefix=path)
        else:
            holds = AccessRule(prefix=path, level=CLOSED, app_id=apps[0])
        twice[path] = holds, apps
    return twice


def said_twice(path: str, rule: AccessRule, apps: Iterable[str]) -> str:
    """A path of :func:`paths_claimed_twice`, for the log and for ``enlace doctor``."""
    movable = [repr(app) for app in apps if app != ADMIN_RULE]
    if rule.app_id == ADMIN_RULE:
        return (
            f"{path} is the platform's own, and {' and '.join(movable)} claims it too: "
            "give it another route"
        )
    holds = (
        "it is closed"
        if rule.level == CLOSED
        else f"the access of {rule.app_id!r} holds there"
    )
    return (
        f"{path} is claimed by {' and '.join(movable)}, so {holds}: give one of them "
        "another route or name"
    )


def _mount_of(rule: AccessRule) -> str:
    """Where the app that *rule* is for starts.

    Its per-user store may have a rule of its own (an app mounted elsewhere), and is
    still ``/store/`` in the app.
    """
    store = f"/api/{rule.app_id}/store"
    return rule.prefix[: -len("/store")] if rule.prefix == store else rule.prefix


async def _send_json_response(send, status: int, body: dict):
    import json as _json

    data = _json.dumps(body).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": data})


async def _send_html_response(send, status: int, html: str, *, head: bool = False):
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"text/html; charset=utf-8"),
                (b"cache-control", b"no-store"),
                (b"x-frame-options", b"DENY"),
                (b"content-security-policy", b"frame-ancestors 'none'"),
            ],
        }
    )
    body = b"" if head else html.encode("utf-8")
    await send({"type": "http.response.body", "body": body})


async def _send_redirect(send, location: str, *, set_cookies: Iterable[str] = ()):
    await send(
        {
            "type": "http.response.start",
            "status": 303,
            "headers": [
                (b"location", location.encode("latin-1")),
                (b"content-type", b"text/html; charset=utf-8"),
                (b"cache-control", b"no-store"),
                *((b"set-cookie", c.encode("latin-1")) for c in set_cookies),
            ],
        }
    )
    await send({"type": "http.response.body", "body": b""})


async def _reject_websocket(send):
    await send({"type": "websocket.close", "code": 1008})


def _wants_html(scope) -> bool:
    """True if the request looks like a browser HTML navigation.

    Heuristic: GET/HEAD with an ``Accept`` header that prefers ``text/html``.
    XHR/fetch calls typically send ``Accept: application/json`` (or ``*/*``
    with ``X-Requested-With`` / ``Sec-Fetch-Mode: cors``), so they still get
    the JSON 401.
    """
    if scope.get("method", "GET").upper() not in ("GET", "HEAD"):
        return False
    for k, v in scope.get("headers", []):
        if k.lower() == b"accept":
            return b"text/html" in v.lower()
    return False


def _fetches_a_page(scope) -> bool:
    """True if a request that names no type may be after a page: a crawler's.

    Many link-preview crawlers send ``Accept: */*`` or none. A script's request is
    told apart by what browsers add to it, by a cookie (a crawler has none) or by asking
    for JSON, and keeps its JSON 401. Asked only of the pages an app lists for link
    previews.
    """
    if scope.get("method", "GET").upper() not in ("GET", "HEAD"):
        return False
    headers = {k.lower(): v.lower() for k, v in scope.get("headers", [])}
    if b"x-requested-with" in headers or b"cookie" in headers:
        return False
    if headers.get(b"sec-fetch-mode", b"navigate") != b"navigate":
        return False
    accept = headers.get(b"accept", b"*/*")
    return b"*/*" in accept and b"json" not in accept


def _original_target(scope) -> str:
    """The path (and query string) the denied request asked for."""
    raw_path = scope.get("path", "/") or "/"
    raw_qs = scope.get("query_string", b"") or b""
    return f"{raw_path}?{raw_qs.decode('latin-1')}" if raw_qs else raw_path


def _sign_in_origins(scope, cookie_domain: Optional[str]) -> Optional[tuple[str, str]]:
    """``(this origin, the sign-in origin)`` for an app host under *cookie_domain*.

    Such a request is sent to sign in on *cookie_domain* itself, with an absolute
    ``next`` back to this host (#94); the parent host and any host outside the
    domain sign in where they are, as before (None). A port in ``Host`` is kept
    on both: the parent is served where its apps are.
    """
    if not cookie_domain:
        return None
    from enlace_auth.auth.cookie_policy import host_within, request_host, request_port

    headers = scope.get("headers", [])
    host = request_host(headers)
    if host and host != cookie_domain and host_within(host, cookie_domain):
        port = request_port(headers)
        suffix = f":{port}" if port else ""
        return f"https://{host}{suffix}", f"https://{cookie_domain}{suffix}"
    return None


#: How many segments of a refused page's path a hidden cookie is looked for under, and
#: how many bytes of ``Set-Cookie`` that may take (a proxy's buffer can be 4 KB). What
#: this does not reach is stopped by the sign-in page, which sends nobody back twice.
_CLEAR_DEPTH = 4
_CLEAR_BYTES = 3000
_COOKIE_PATH = re.compile(r"[A-Za-z0-9._~%!$&'()*+,=:@/-]+")


def _cookie_paths(scope) -> list[str]:
    """Every ``Path`` a cookie sent with this request can have, but the deepest.

    >>> _cookie_paths({"raw_path": b"/notes/page"})
    ['/', '/notes', '/notes/', '/notes/page', '/notes/page/']
    """
    raw = (scope.get("raw_path") or b"/").decode("latin-1").partition("?")[0]
    paths = ["/"]
    for segment in raw.split("/")[1 : _CLEAR_DEPTH + 1]:
        here = paths[-1] + segment
        if not segment or not _COOKIE_PATH.fullmatch(here):
            break
        paths += [here, here + "/"]
    return paths


def other_cookie_clears(scope, cookie_domain: Optional[str], name: str) -> list[str]:
    """What ends the *name* cookies that can hide the one sign-in uses.

    The gate reads the first cookie of a name. When that one no longer opens the app and
    hides a good one behind it, the parent, where the person is signed in, sends them
    straight back, and so on without end. One from before *cookie_domain* was set is
    host-only. When the request carries several, the first can also have a
    longer path or another ``Domain``, so every place it can have come from is cleared,
    except the one sign-in uses: ``Path=/`` on *cookie_domain*, which always stays.
    """
    from enlace_auth.auth.cookie_policy import (
        CookiePolicy,
        cookies_named,
        host_within,
        request_host,
    )

    headers = scope.get("headers", [])
    host, carried = request_host(headers), len(cookies_named(headers, name))
    if not carried or not cookie_domain or not host_within(host, cookie_domain):
        return []
    secure = _is_https(scope)
    if carried == 1:
        # Nothing is hidden. On the parent, signing in replaces it.
        return [] if host == cookie_domain else CookiePolicy(secure).clear_headers(name)
    labels = host.split(".")
    domains = [".".join(labels[i:]) for i in range(len(labels) - 1)]
    clears = []
    for path in _cookie_paths(scope):
        clears += CookiePolicy(secure).clear_headers(name, path=path)
        clears += [
            CookiePolicy(secure, domain).clear_headers(name, path=path)[1]
            for domain in domains
            if (path, domain) != ("/", cookie_domain)
        ]
    room = accumulate(len("set-cookie: ") + len(c) + 2 for c in clears)
    return [c for c, used in zip(clears, room) if used <= _CLEAR_BYTES]


def _redirect_target(
    scope, login_path: str, *, cookie_domain: Optional[str] = None
) -> str:
    """Build the login-redirect URL, preserving the original path as ``next``.

    On an app host under *cookie_domain*, the sign-in page is the parent's and
    ``next`` is this request's absolute ``https://`` URL.
    """
    from urllib.parse import quote

    sep = "&" if "?" in login_path else "?"
    target = _original_target(scope)
    prefix = ""
    if origins := _sign_in_origins(scope, cookie_domain):
        target, prefix = origins[0] + target, origins[1]
    nxt = quote(target, safe="")
    return f"{prefix}{login_path}{sep}login_required=1&next={nxt}"


def _shared_redirect_target(
    scope, shared_login_path: str, app_id: str, *, cookie_domain: Optional[str] = None
) -> str:
    """Build the shared-password redirect URL: the app's form, then ``next``.

    A ``protected:shared`` app is opened with its shared password, never with a
    user account. Sending it to the USER sign-in page instead looped forever for
    anyone already signed in: that page 303s a signed-in visitor straight back
    to ``next``, which denied them again (no shared cookie), and so on.
    """
    from urllib.parse import quote

    sep = "&" if "?" in shared_login_path else "?"
    target = _original_target(scope)
    prefix = ""
    if origins := _sign_in_origins(scope, cookie_domain):
        target, prefix = origins[0] + target, origins[1]
    nxt = quote(target, safe="")
    return f"{prefix}{shared_login_path}{sep}app={quote(app_id, safe='')}&next={nxt}"


def shared_cookie_name(app_id: str) -> str:
    """The cookie a ``protected:shared`` app's password form sets."""
    return f"shared_auth_{app_id}"


def holds_shared_pass(
    cookies: Mapping[str, str],
    *,
    app_id: str,
    password_hash: Optional[str],
    signing_key: str,
    max_age: int,
) -> bool:
    """Whether *cookies* open the ``protected:shared`` app *app_id*: the gate's check.

    The cookie must carry the fingerprint of the app's CURRENT shared password
    hash: rotating the password ends every older cookie, and an app with no
    configured password admits no cookie at all. The launcher asks the same
    question (through ``enlace.access.SHARED_PASS_STATE_ATTR``) before it shows
    when such an app was last deployed.
    """
    token = cookies.get(shared_cookie_name(app_id))
    if not token:
        return False
    value = verify_cookie(token, signing_key, max_age=max_age, salt=f"shared:{app_id}")
    return shared_cookie_valid(value, password_hash, signing_key)


class PlatformAuthMiddleware:
    """Pure-ASGI auth middleware. See module docstring for behavior."""

    def __init__(
        self,
        app,
        *,
        access_rules: Iterable[AccessRule],
        session_store: SessionStore,
        signing_key: str,
        cookie_name: str = "enlace_session",
        max_age: int = 86400,
        auth_path_prefix: str = "/auth",
        login_redirect_path: str = "/",
        shared_login_path: Optional[str] = None,
        dynamic_allowed_users: Optional[Callable[[str], set[str]]] = None,
        cookie_domain: Optional[str] = None,
        groups_of: Optional[Callable[[Optional[str]], frozenset[str]]] = None,
        features_of: Optional[Callable[..., frozenset]] = None,
        conditions: Any = None,
        has_link_preview: Optional[Callable[[str], bool]] = None,
    ):
        self.app = app
        claimed = [replace(r, prefix=_bare(r.prefix)) for r in access_rules]
        twice = paths_claimed_twice(
            claimed, with_conditions=getattr(conditions, "apps", ())
        )
        for path, (rule, apps) in twice.items():
            level = logging.ERROR if rule.level == CLOSED else logging.WARNING
            _logger.log(level, "enlace_auth: %s", said_twice(path, rule, apps))
        self._rules = [r for r in claimed if _bare(r.prefix) not in twice]
        self._rules += [rule for rule, _apps in twice.values()]
        self._sessions = session_store
        self._signing_key = signing_key
        self._cookie = cookie_name
        self._max_age = max_age
        self._session_cookies = SessionCookies(
            cookie_name, signing_key=signing_key, max_age=max_age
        )
        self._auth_prefix = auth_path_prefix
        self._login_redirect = login_redirect_path
        # Where a browser denied a ``protected:shared`` app goes: that app's
        # shared-password form (served by the auth router), never the user
        # sign-in page, which cannot admit it.
        self._shared_login = shared_login_path or f"{auth_path_prefix}/shared-login"
        # Optional resolver: ``app_id -> set[email]`` of currently-active runtime
        # grants, consulted live per request. Layered ON TOP of each rule's
        # static ``allowed_users``. When None (the default), behavior is
        # identical to a config-only whitelist.
        self._dynamic = dynamic_allowed_users
        # ``[auth] cookie_domain`` (#94): a browser denied on an app host under it
        # is sent to sign in on the domain itself, which sets the shared cookie.
        self._cookie_domain = cookie_domain
        # ``email -> frozenset[group name]`` for ``request.state.user_groups``
        # (#108); None means no groups are configured, so every account is in none.
        self._groups_of = groups_of
        # ``(app_id, Principal) -> frozenset`` for ``request.state.features``: the
        # app's [features] this account gets (enlace_auth.features). Set only once
        # the request has passed its app's gate; None means no features anywhere.
        self._features_of = features_of
        # What else must hold once an app's gate said yes: a condition to accept
        # (enlace_auth.conditions.service.AppConditions). None means nothing.
        self._conditions = conditions
        # ``path -> bool``: a page the sign-in page has a link preview for, so a
        # signed-out crawler is sent there too (enlace_auth.auth.link_previews).
        self._has_link_preview = has_link_preview or (lambda path: False)
        # Every prefix each app may be served at: an app at "/" also has a rule for
        # "/{app}", and what is under that may be a path of its own.
        self._mounts: dict[str, set[str]] = {}
        for rule in claimed:
            self._mounts.setdefault(rule.app_id, set()).add(_mount_of(rule))

    def _session_of(self, cookies: Mapping[str, str]) -> Optional[Mapping]:
        """The live session of the request's cookie, or None."""
        session_id = self._session_cookies.verify(cookies.get(self._cookie))
        return self._sessions.get(session_id) if session_id else None

    async def _kept_out(self, scope, send, rule, normalized, email) -> bool:
        """Answer a request that its app's conditions keep out; False to let it go on.

        Asked only once the gate said yes: a visitor who may not open the app never
        learns that it has conditions. Whatever goes wrong here keeps out too.
        """
        if self._conditions is None or rule is None:
            return False
        try:
            refusal = self._conditions.check(
                rule.app_id,
                mounts=self._mounts[rule.app_id],
                path=scope.get("path", "/"),
                normalized=normalized,
                email=email if isinstance(email, str) else None,
            )
        except Exception:  # noqa: BLE001 - fail closed
            _logger.exception("conditions of %r could not be checked", rule.app_id)
            kind, refusal = "unavailable", None
        else:
            if refusal is None:
                return False
            kind = refusal.kind
        await self._refuse(scope, send, kind, refusal)
        return True

    async def _refuse(self, scope, send, kind: str, refusal) -> None:
        """Answer a request that conditions refuse, for the reason *kind*."""
        if kind == "sign_in":
            await self._deny(scope, send, "user")
        elif scope["type"] == "websocket":
            await _reject_websocket(send)
        elif kind == "pending":
            await self._ask(scope, send, refusal)
        elif kind == "unclear":
            await _send_json_response(send, 400, {"detail": "Bad request path"})
        else:
            await _send_json_response(
                send,
                503,
                {
                    "detail": "What this app asks you to accept cannot be read now",
                    "auth": "conditions_unavailable",
                },
            )

    def _with_conditions(self, scope, send, rule, email):
        """Set ``request.state.conditions``, what the app's own code asks of conditions;
        return the ``send`` that answers for it when they refuse."""
        if self._conditions is None or rule is None:
            return send
        from enlace_auth.conditions.backend import HereAndNow, without_mark

        here = HereAndNow(
            self._conditions,
            app=rule.app_id,
            email=email if isinstance(email, str) and email else None,
            method=scope.get("method"),
        )
        scope["state"]["conditions"] = here
        asked = dict(scope)  # as it came: an app may write to its own
        answered = False

        async def answering(message):
            nonlocal answered
            if message["type"] == "http.response.start":
                headers, status = message.get("headers") or (), message["status"]
                refusal = here.instead(headers)
                if refusal is not None:
                    answered = True
                    await self._refuse(asked, send, refusal.kind, refusal)
                elif here.passed_over(status):
                    _logger.warning(
                        "enlace_auth: %r answered %s after its code required a "
                        "condition, without the headers of that refusal. If it is that "
                        "refusal, a handler of HTTPException must pass exc.headers on: "
                        "nobody is asked to accept otherwise",
                        rule.app_id,
                        status,
                    )
            if message["type"].endswith("http.response.start"):  # a websocket's too
                message = {
                    **message,
                    "headers": without_mark(message.get("headers") or ()),
                }
            if not answered:
                await send(message)

        return answering

    async def _ask(self, scope, send, refusal) -> None:
        """Send a browser to the page that asks; tell anything else what is asked."""
        from enlace_auth.conditions.service import CONDITIONS_PATH, LONGEST_ASK

        page, going = "", _original_target(scope)
        if origins := _sign_in_origins(scope, self._cookie_domain):
            page, going = origins[1], origins[0] + going
        # A fetch is no place to send a person back to: its page says where to go.
        html = _wants_html(scope)
        # Nor is an address too long to be sent on: they come back to the page alone.
        for target in (going, going.partition("?")[0], None):
            sealed = self._conditions.seal(
                replace(refusal.ask, next=target if html else None)
            )
            if len(sealed) <= LONGEST_ASK:
                break
        url = f"{page}{CONDITIONS_PATH}?ask={sealed}"
        if html:
            await _send_redirect(send, url)
            return
        await _send_json_response(
            send,
            403,
            {
                "detail": "There are conditions to accept first",
                "auth": "conditions_required",
                "pending": list(refusal.pending),
                "accept_url": url,
            },
        )

    def _set_identity(self, state, session) -> None:
        """Copy the session's account into *state*, with its groups and slug."""
        state["user_id"] = session.get("user_id")
        state["user_email"] = session.get("email")
        # The account's per-user directory name (enlace.identity.user_slug):
        # injective, so apps need not invent a lossy one of their own.
        try:
            state["user_slug"] = user_slug_from_state(state)
        except TypeError:  # a damaged session (non-str email): no slug, no 500
            _logger.warning("session identity is not a string; user_slug unset")
            state["user_slug"] = None
        if self._groups_of is not None:
            state["user_groups"] = frozenset(self._groups_of(state["user_email"]))

    def _set_features(self, state, rule: Optional[AccessRule]) -> None:
        """``request.state.features`` for a request that passed *rule*'s gate."""
        if self._features_of is None or rule is None or not state.get("user_email"):
            return
        try:
            state["features"] = frozenset(
                self._features_of(rule.app_id, Principal.from_state(state))
            )
        except Exception:  # noqa: BLE001 - fail closed: no features, never a 500
            _logger.warning("features lookup failed for %r", rule.app_id, exc_info=True)

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        raw_path = scope.get("path", "/")
        normalized = _normalize_path(raw_path)
        if normalized is None:
            if scope["type"] == "websocket":
                await _reject_websocket(send)
            else:
                await _send_json_response(send, 400, {"detail": "Bad request path"})
            return

        scope["headers"] = _strip_identity_headers(scope.get("headers", []))
        state = scope.setdefault("state", {})
        # Assigned, never setdefault: scope["state"] starts as a copy of the lifespan
        # state, which any app's lifespan can add keys to, so identity seeded there
        # would reach every request. Only _set_identity sets these (#108).
        state["user_id"] = None
        state["user_email"] = None
        state["user_slug"] = None
        state["user_groups"] = frozenset()
        state["features"] = frozenset()
        state["conditions"] = None

        # /auth/* endpoints bypass the access-rule check (login/register/etc.
        # must stay reachable to anonymous users), but we still opportunistically
        # populate user_id/user_email so endpoints like /auth/whoami and
        # /auth/me/password can act on the authenticated user.
        if (
            normalized.startswith(self._auth_prefix + "/")
            or normalized == self._auth_prefix
        ):
            cookies = _get_cookies(scope)
            session = self._session_of(cookies)
            if session is not None:
                self._set_identity(state, session)
            await self.app(scope, receive, send)
            return

        # Resolve auth rule for this path.
        rule = _longest_prefix(normalized, self._rules)
        level = rule.level if rule is not None else "protected:user"
        if rule is not None:
            state["app_id"] = rule.app_id

        if level == CLOSED:
            # No sign-in would open it, so nobody is sent to one.
            if scope["type"] == "websocket":
                await _reject_websocket(send)
            else:
                body = {"detail": "This page is not available", "auth": CLOSED}
                await _send_json_response(send, 403, body)
            return

        cookies = _get_cookies(scope)

        if level in ("public", "local"):
            # Public paths still opportunistically populate user_id if the
            # session cookie is valid, so downstream handlers (e.g. /_apps)
            # can filter by access level for authenticated users.
            session = self._session_of(cookies)
            if session is not None:
                self._set_identity(state, session)
            email = state["user_email"]
            if await self._kept_out(scope, send, rule, normalized, email):
                return
            self._set_features(state, rule)
            send = self._with_conditions(scope, send, rule, email)
            await self.app(scope, receive, send)
            return

        if level == "protected:shared":
            app_id = rule.app_id if rule is not None else ""
            expected_hash = rule.shared_password_hash if rule is not None else None
            if not holds_shared_pass(
                cookies,
                app_id=app_id,
                password_hash=expected_hash,
                signing_key=self._signing_key,
                max_age=self._max_age,
            ):
                return await self._deny(scope, send, "shared", app_id=app_id)
            if self._conditions is not None:
                # The app sees "shared", but only an account can accept something.
                email = (self._session_of(cookies) or {}).get("email")
                if await self._kept_out(scope, send, rule, normalized, email):
                    return
                send = self._with_conditions(scope, send, rule, email)
            state["user_id"] = "shared"
            await self.app(scope, receive, send)
            return

        if level == "protected:user":
            session = self._session_of(cookies)
            if session is None:
                return await self._deny(scope, send, "user")
            self._set_identity(state, session)
            # Per-app user whitelist = static config ``allowed_users`` ∪ active
            # runtime grants (the dynamic resolver, when wired), decided by
            # enlace core's ``is_user_allowed`` — the SAME predicate the /_apps
            # launcher calls, so a user sees in the launcher exactly the apps
            # this gate lets them open (enlace issue #35). ``granted_users``
            # resolves grants live, per request, and fails closed on a
            # grants-store error (config users still work).
            if rule is not None and not is_user_allowed(
                state.get("user_id"),
                state.get("user_email"),
                allowed_users=rule.allowed_users,
                granted=granted_users(self._dynamic, rule.app_id),
            ):
                return await self._deny(
                    scope, send, "forbidden", signed_in_403=rule.deny_signed_in
                )
            email = state["user_email"]
            if await self._kept_out(scope, send, rule, normalized, email):
                return
            self._set_features(state, rule)
            send = self._with_conditions(scope, send, rule, email)
            await self.app(scope, receive, send)
            return

        # Unknown level — deny by default.
        await self._deny(scope, send, "unknown")

    async def _deny(
        self,
        scope,
        send,
        kind: str,
        *,
        signed_in_403: bool = False,
        app_id: Optional[str] = None,
    ):
        if scope["type"] == "websocket":
            await _reject_websocket(send)
            return
        if signed_in_403:
            # Signed in, but this account may not open it: 403, not a sign-in
            # redirect ("you are signed in, this is not for you").
            if _wants_html(scope):
                from enlace_auth.auth.pages import render_forbidden_page
                from enlace_auth.signup.texts import pick_lang

                email = (scope.get("state") or {}).get("user_email")
                page = render_forbidden_page(
                    email=email,
                    switch_url=_redirect_target(
                        scope, self._login_redirect, cookie_domain=self._cookie_domain
                    ),
                    lang=pick_lang(Headers(scope=scope).get("accept-language")),
                )
                head = scope.get("method", "GET").upper() == "HEAD"
                await _send_html_response(send, 403, page, head=head)
                return
            await _send_json_response(
                send, 403, {"detail": "Not allowed for this account", "auth": kind}
            )
            return
        if _wants_html(scope) or (
            kind == "user"
            and self._has_link_preview(scope.get("path", "/"))
            and _fetches_a_page(scope)
        ):
            if kind == "shared" and app_id:
                refused = shared_cookie_name(app_id)
                target = _shared_redirect_target(
                    scope,
                    self._shared_login,
                    app_id,
                    cookie_domain=self._cookie_domain,
                )
            else:
                refused = self._cookie
                target = _redirect_target(
                    scope, self._login_redirect, cookie_domain=self._cookie_domain
                )
            clears = other_cookie_clears(scope, self._cookie_domain, refused)
            await _send_redirect(send, target, set_cookies=clears)
            return
        await _send_json_response(
            send, 401, {"detail": "Not authenticated", "auth": kind}
        )


# ---------------------------------------------------------------------------
# CSRF middleware
# ---------------------------------------------------------------------------


def _is_https(scope) -> bool:
    """Whether the request came over HTTPS (directly, or per the proxy's header).

    ``X-Forwarded-Proto`` is trusted only to *add* ``Secure``, which a forged
    header can do no harm with.
    """
    if scope.get("scheme") == "https":
        return True
    for k, v in scope.get("headers", []):
        if k.lower() == b"x-forwarded-proto":
            return v.decode("latin-1").split(",")[0].strip().lower() == "https"
    return False


_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _path_spellings(path: str) -> set[str]:
    """The forms of *path* an upstream router might resolve to the same handler.

    Compared against enforced prefixes so that a spelling the browser sends
    verbatim (``//``, a different case, a ``;param`` suffix) cannot step out
    from under one. Every form only ever adds enforcement.

    >>> sorted(_path_spellings("/api/X//edit;v=1/"))
    ['/api/x//edit/', '/api/x//edit;v=1/', '/api/x/edit/', '/api/x/edit;v=1/']
    """
    from enlace.ratelimit import normalize_path

    forms = {path, unquote(path)}  # unquote: an upstream that decodes twice
    forms |= {normalize_path(f) for f in forms}
    forms |= {"/".join(seg.split(";", 1)[0] for seg in f.split("/")) for f in forms}
    forms |= {normalize_path(f) for f in forms}
    return {f.lower() for f in forms}


def _cross_origin_handshake(scope) -> bool:
    """Whether a websocket handshake names an ``Origin`` other than its ``Host``.

    Browsers always send ``Origin`` on a websocket handshake and the CSRF
    header cannot ride on one, so a page on another host (a sibling under
    ``cookie_domain``) is told apart by its origin. No ``Origin`` is not a
    browser, hence not a forgery. A proxy that rewrites ``Host`` must pass the
    public one on, or same-origin handshakes there are refused (fails closed).

    >>> _cross_origin_handshake({"headers": [(b"host", b"a.io"), (b"origin", b"https://a.io")]})
    False
    >>> _cross_origin_handshake({"headers": [(b"host", b"a.io"), (b"origin", b"https://b.a.io")]})
    True
    >>> _cross_origin_handshake({"headers": [(b"host", b"a.io:443"), (b"origin", b"https://a.io")]})
    False
    """
    from urllib.parse import urlsplit

    headers = {k.lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
    origin = headers.get(b"origin")
    if origin is None:
        return False
    try:
        parts = urlsplit(origin.strip())
        scheme, netloc = parts.scheme.lower(), parts.netloc.lower()
    except ValueError:
        return True
    host = headers.get(b"host", "").strip().lower()
    default = {"http": ":80", "https": ":443", "ws": ":80", "wss": ":443"}.get(scheme)
    if default:  # a.io and a.io:443 are the same origin over https
        netloc, host = netloc.removesuffix(default), host.removesuffix(default)
    return netloc != host


def _under_any(path: str, prefixes: tuple[str, ...]) -> bool:
    """Whether some spelling of *path* is one of *prefixes* or below it.

    Prefixes are lower-case with no trailing slash; matching is by whole
    segments, so ``/api/x/edit`` never covers ``/api/x/editor``.

    >>> _under_any("/API/x/Edit/1", ("/api/x/edit",))
    True
    >>> _under_any("/api/x/editor", ("/api/x/edit",))
    False
    """
    return any(
        f == p or f.startswith(p + "/") for f in _path_spellings(path) for p in prefixes
    )


class CSRFMiddleware:
    """Signed double-submit CSRF for state-changing requests.

    On safe-method requests, sets an ``enlace_csrf`` cookie if one isn't
    present. On state-changing requests, requires the cookie and an
    ``X-CSRF-Token`` header to match after signature verification.

    ``mint_prefixes`` narrows *where* the cookie is set (not where the check
    runs): a request outside every prefix never receives one. The default,
    ``None``, mints on every safe request. The platform plugin passes the
    places a state-changing request can follow, so a ``public`` app's pages
    set no cookie (i2mint/enlace_auth#31).

    Exempt paths skip the check entirely. Defaults exempt sub-app APIs
    under ``/api/`` because the ``enlace_session`` cookie is ``SameSite=Lax``:
    a cross-site POST from an attacker site arrives without credentials and
    is rejected by PlatformAuthMiddleware regardless of CSRF. This keeps
    pre-enlace apps working out of the box without each having to implement
    the ``/auth/csrf`` double-submit flow. The auth endpoints themselves
    (``/auth/login``, ``/auth/register``, ``/auth/logout``) stay protected.
    """

    def __init__(
        self,
        app,
        *,
        signing_key: str,
        cookie_name: str = "enlace_csrf",
        header_name: str = "X-CSRF-Token",
        exempt_prefixes: Iterable[str] = (
            "/auth/callback",
            "/auth/login/",
            "/api/",
        ),
        exempt_mounts: Mapping[str, Iterable[str]] = MappingProxyType({}),
        enforce_prefixes: Iterable[str] = (),
        mint_prefixes: Optional[Iterable[str]] = None,
        mint_never: Iterable[str] = (),
        secure: bool = False,
    ):
        """``exempt_mounts``: ``{mount: [prefixes in it that are still checked]}``
        for apps whose every path is exempt (``""`` is the site root). The prefixes are
        matched as ``enforce_prefixes`` are, ignoring case (a looser match only checks
        more); unlike them, they leave alone what ``exempt_prefixes`` names.

        ``enforce_prefixes`` are checked even under an exempt prefix: the per-user
        store routes (``/api/{app}/store``) sit under ``/api/`` but carry data a
        share can expose to someone else's cookie, so they never skip the check,
        and neither do the paths an app opts in with app.toml ``csrf``
        (i2mint/enlace_auth#110). They match by whole segments, ignoring case,
        repeated slashes, dot segments and ``;params``: a looser match only
        enforces more.

        ``mint_prefixes``: path prefixes (whole segments: ``/auth`` matches
        ``/auth`` and ``/auth/x``, not ``/authors``) where the cookie may be
        set. ``None`` means everywhere. ``mint_never``: prefixes inside those
        where it is not, for answers a shared cache may keep.

        ``secure`` marks the cookie ``Secure`` (the plugin passes ``[auth]
        secure_cookies``); it is marked so on any HTTPS request regardless (#78).
        The cookie stays host-only under ``cookie_domain``: each host mints its
        own, and the double-submit check works per host."""
        self.app = app
        self._signing_key = signing_key
        self._cookie = cookie_name
        self._secure = secure
        self._enforce = tuple(p.rstrip("/").lower() for p in enforce_prefixes)
        if "" in self._enforce:
            raise ValueError(
                "an enforce prefix cannot be the site root: it would put the "
                "check on every path, the exempt auth callbacks included"
            )
        self._header = header_name.lower().encode("latin-1")
        self._exempt = tuple(exempt_prefixes)
        self._exempt_mounts = {
            mount.rstrip("/"): tuple(p.rstrip("/").lower() for p in kept)
            for mount, kept in exempt_mounts.items()
        }
        self._mint_never = tuple(p.rstrip("/") for p in mint_never)
        self._mint = (
            None
            if mint_prefixes is None
            else tuple(p.rstrip("/") for p in mint_prefixes)
        )

    def _is_exempt(self, path: str) -> bool:
        """Whether a state-changing request to *path* needs no token."""
        if _under_any(path, self._enforce):
            return False
        return any(path.startswith(p) for p in self._exempt) or any(
            path.startswith(mount + "/") and not _under_any(path, kept)
            for mount, kept in self._exempt_mounts.items()
        )

    def _may_mint(self, path: str) -> bool:
        if any(path == p or path.startswith(p + "/") for p in self._mint_never):
            return False
        if self._mint is None:
            return True
        return any(path == p or path.startswith(p + "/") for p in self._mint)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            # A handshake carries no CSRF header; under an enforced prefix a
            # page on another origin must not open one with the visitor's
            # cookies (#110).
            if _under_any(scope.get("path", "/"), self._enforce) and (
                _cross_origin_handshake(scope)
            ):
                await _reject_websocket(send)
                return
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        path = scope.get("path", "/")

        # Exempt paths skip the check entirely.
        is_exempt = self._is_exempt(path)

        cookies = _get_cookies(scope)
        existing = cookies.get(self._cookie)
        existing_value = (
            verify_cookie(existing, self._signing_key, salt="csrf")
            if existing
            else None
        )

        if method in _SAFE_METHODS or is_exempt:
            # Ensure a token is present on safe requests, where one can be
            # needed (see ``mint_prefixes``).
            if existing_value is None and self._may_mint(path):
                await self._send_with_csrf_cookie(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return

        # State-changing request — enforce double-submit.
        header_value = None
        for k, v in scope.get("headers", []):
            if k.lower() == self._header:
                header_value = v.decode("latin-1")
                break

        if (
            existing_value is None
            or header_value is None
            or header_value != existing_value
        ):
            await _send_json_response(send, 403, {"detail": "CSRF check failed"})
            return

        await self.app(scope, receive, send)

    async def _send_with_csrf_cookie(self, scope, receive, send):
        """Wrap the downstream response to inject a Set-Cookie for CSRF."""
        import secrets

        from enlace_auth.auth.cookies import sign_cookie

        new_value = secrets.token_urlsafe(32)
        signed = sign_cookie(new_value, self._signing_key, salt="csrf")
        attrs = f"{self._cookie}={signed}; Path=/; SameSite=Lax"
        if self._secure or _is_https(scope):
            attrs += "; Secure"
        cookie_header = attrs.encode("latin-1")

        # Expose the minted unsigned value to downstream handlers (e.g.
        # /auth/csrf) so they can return it in the body without minting a
        # second token — otherwise two Set-Cookie headers race and the
        # body-vs-cookie values disagree.
        state = scope.setdefault("state", {})
        state["csrf_token"] = new_value

        async def wrapped_send(message):
            if message["type"] == "http.response.start":
                message = dict(message)
                headers = list(message.get("headers", []))
                headers.append((b"set-cookie", cookie_header))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, wrapped_send)
