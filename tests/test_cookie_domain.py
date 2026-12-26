"""One sign-in for apps on sibling subdomains: ``[auth] cookie_domain`` (#94).

Apps served on ``a.apps.example.com`` and ``b.apps.example.com`` (each its own
browser origin) share the sign-in made on ``apps.example.com``: the session cookie
carries ``Domain=apps.example.com``, an app host sends its visitors to sign in on
the parent, and the parent may return them to an ``https://`` URL under it. Unset,
nothing changes; those tests are here too, with the denials that must hold either way.
"""

from __future__ import annotations

import re
import textwrap
from urllib.parse import parse_qs, urlsplit

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import hash_password
from enlace_auth.auth.cookie_policy import CookiePolicy, absolute_next_problem
from enlace_auth.auth.cookies import verify_cookie
from enlace_auth.auth.pages import PRIVATE_PAGE_HEADERS, safe_next
from enlace_auth.config import AuthConfig
from enlace_auth.stores import make_file_store_factory

KEY = "cookie-domain-key-32bytes-minimum!"
DOMAIN = "apps.example.com"
PARENT = f"https://{DOMAIN}"
APP_HOST = f"https://a.{DOMAIN}"
USER, PW = "ann@example.com", "ann-password-long-enough"
_SERVER = textwrap.dedent(
    """
    from fastapi import FastAPI
    app = FastAPI()
    @app.get("/page")
    def page():
        return {"ok": True}
    """
).strip()


@pytest.fixture
def platform(tmp_path, monkeypatch):
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("SHARED_PW", hash_password("open-sesame-long-enough"))
    apps_dir = tmp_path / "apps"
    apps_dir.mkdir()
    for name, toml in {
        "priv": 'access = "protected:user"\n',
        "shr": 'access = "protected:shared"\nshared_password_env = "SHARED_PW"\n',
    }.items():
        d = apps_dir / name
        d.mkdir()
        (d / "server.py").write_text(_SERVER)
        (d / "app.toml").write_text(toml)
    users = make_file_store_factory(str(tmp_path / "platform"))("users")
    users[USER] = {"password_hash": hash_password(PW)}

    def make(*, cookie_domain=DOMAIN, base_url=PARENT, **extra) -> TestClient:
        auth = {
            "enabled": True,
            "secure_cookies": True,
            "stores": {"backend": "file", "path": str(tmp_path / "platform")},
            **extra,
        }
        if cookie_domain:
            auth["cookie_domain"] = cookie_domain
        config = PlatformConfig(apps_dir=apps_dir, auth=auth)
        app = build_backend(discover_apps(config), plugins=[auth_plugin])
        return TestClient(app, base_url=base_url, follow_redirects=False)

    return make


def _csrf(client: TestClient) -> dict:
    assert client.get("/auth/csrf").status_code == 200
    raw = verify_cookie(client.cookies.get("enlace_csrf"), KEY, salt="csrf")
    return {"X-CSRF-Token": raw}


def _session_cookies(response, name="enlace_session") -> list[str]:
    return [v for v in response.headers.get_list("set-cookie") if v.startswith(name)]


def _set_cookie(response, name="enlace_session") -> str:
    """The one cookie a response SETS (not the clears that go with it)."""
    (cookie,) = [c for c in _session_cookies(response, name) if "Max-Age=0" not in c]
    return cookie


def _login(client):
    return client.post(
        "/auth/login", json={"email": USER, "password": PW}, headers=_csrf(client)
    )


# -- the session cookie --------------------------------------------------------


def test_signing_in_on_the_parent_sets_a_domain_cookie(platform):
    r = _login(platform())
    assert r.status_code == 200, r.text
    cookie = _set_cookie(r)
    assert f"Domain={DOMAIN}" in cookie and "Secure" in cookie and "HttpOnly" in cookie


def test_signing_in_on_an_app_host_sets_the_domain_cookie_too(platform):
    cookie = _set_cookie(_login(platform(base_url=APP_HOST)))
    assert f"Domain={DOMAIN}" in cookie


def test_a_host_outside_the_domain_gets_a_host_only_cookie(platform):
    """A browser would refuse Domain=apps.example.com there, and sign-in would fail."""
    cookie = _set_cookie(_login(platform(base_url="https://10.0.0.5")))
    assert "Domain=" not in cookie


def test_unset_the_cookie_is_host_only_as_before(platform):
    r = _login(platform(cookie_domain=None))
    assert len(_session_cookies(r)) == 1  # no clearing either: unchanged
    cookie = _set_cookie(r)
    assert "Domain=" not in cookie


def test_the_shared_password_cookie_carries_the_domain(platform):
    client = platform()
    r = client.post(
        "/auth/shared-login",
        json={"app": "shr", "password": "open-sesame-long-enough"},
        headers=_csrf(client),
    )
    assert r.status_code == 200, r.text
    cookie = _set_cookie(r, "shared_auth_shr")
    assert f"Domain={DOMAIN}" in cookie


def test_logout_clears_the_domain_and_the_host_only_cookie(platform):
    client = platform()
    _login(client)
    r = client.post("/auth/logout", headers=_csrf(client))
    cleared = _session_cookies(r)
    assert len(cleared) == 2
    assert all("Max-Age=0" in c for c in cleared)
    assert sum(f"Domain={DOMAIN}" in c for c in cleared) == 1


def test_the_session_reaches_the_app_host(platform):
    """The point of it all: a sign-in on the parent opens an app on a subdomain."""
    parent = platform()
    _login(parent)
    app_client = platform(base_url=APP_HOST)
    app_client.cookies.set(
        "enlace_session", parent.cookies.get("enlace_session"), domain=DOMAIN
    )
    assert app_client.get("/api/priv/page").status_code == 200


def test_a_signed_in_visit_to_the_sign_in_page_moves_a_host_only_session(platform):
    """A session made before cookie_domain was set needs no new sign-in."""
    old = platform(cookie_domain=None)
    _login(old)
    client = platform()
    client.cookies.set("enlace_session", old.cookies.get("enlace_session"))
    r = client.get("/auth/login?next=/priv/")
    assert r.status_code == 303
    cookies = _session_cookies(r)
    assert any("Max-Age=0" in c and "Domain=" not in c for c in cookies)
    (moved,) = [c for c in cookies if f"Domain={DOMAIN}" in c]
    assert moved.startswith(f"enlace_session={old.cookies.get('enlace_session')};")


def test_a_visit_with_a_host_only_shared_pass_moves_it(platform):
    """The same for a shared password: the app's own host gets the pass too."""
    old = platform(cookie_domain=None)
    r = old.post(
        "/auth/shared-login",
        json={"app": "shr", "password": "open-sesame-long-enough"},
        headers=_csrf(old),
    )
    held = _set_cookie(r, "shared_auth_shr").partition(";")[0]
    r = platform().get(
        f"/auth/shared-login?app=shr&next={APP_HOST}/shr/page", headers={"cookie": held}
    )
    assert (r.status_code, r.headers["location"]) == (303, f"{APP_HOST}/shr/page")
    moved = _set_cookie(r, "shared_auth_shr")
    assert moved.startswith(f"{held};") and f"Domain={DOMAIN}" in moved
    (cleared,) = [c for c in _session_cookies(r, "shared_auth_shr") if "Max-Age=0" in c]
    assert "Domain=" not in cleared
    stays = old.get("/auth/shared-login?app=shr", headers={"cookie": held})
    assert stays.status_code == 303 and not _session_cookies(stays, "shared_auth_shr")
    there = platform(base_url=APP_HOST)
    assert there.get("/api/shr/page", headers={"cookie": held}).status_code == 200
    assert there.get("/api/shr/page").status_code == 401


def test_a_signed_out_visit_to_the_sign_in_page_sets_nothing(platform):
    r = platform().get("/auth/login?next=/priv/")
    assert r.status_code == 200
    assert not _session_cookies(r)


# -- where an app host sends its visitors ------------------------------------------


def _browser_get(client, path):
    return client.get(path, headers={"accept": "text/html"})


def test_an_app_host_sends_its_visitor_to_sign_in_on_the_parent(platform):
    r = _browser_get(platform(base_url=APP_HOST), "/priv/page?x=1")
    assert r.status_code in (302, 303, 307)
    target = urlsplit(r.headers["location"])
    assert (target.scheme, target.netloc, target.path) == (
        "https",
        DOMAIN,
        "/auth/login",
    )
    assert parse_qs(target.query)["next"] == [f"{APP_HOST}/priv/page?x=1"]


@pytest.mark.parametrize(
    "app, name", [("priv", "enlace_session"), ("shr", "shared_auth_shr")]
)
def test_an_app_host_ends_the_host_only_cookie_it_refuses(platform, app, name):
    """One from before cookie_domain is sent first, and the gate reads the first: kept,
    it hides the parent's sign-in, and the two hosts redirect to each other for ever."""
    r = platform(base_url=APP_HOST).get(
        f"/{app}/page",
        headers={"accept": "text/html", "cookie": f"{name}=dead; {name}=domain-one"},
    )
    assert r.status_code == 303
    clears = _session_cookies(r, name)
    assert all("Max-Age=0" in c for c in clears)
    at_root = [c for c in clears if "; Path=/;" in c]
    assert [c for c in at_root if "Domain=" not in c]
    # The one sign-in uses is never touched.
    assert not [c for c in at_root if c.endswith(f"Domain={DOMAIN}")]


def test_a_refused_cookie_that_hides_nothing_gets_one_host_only_clear(platform):
    r = platform(base_url=APP_HOST).get(
        "/priv/page", headers={"accept": "text/html", "cookie": "enlace_session=dead"}
    )
    (clear,) = _session_cookies(r)
    assert "; Path=/;" in clear and "Max-Age=0" in clear and "Domain=" not in clear


def test_the_clears_stay_small_whatever_the_address(platform):
    for path in (
        "/priv/page",
        "/priv/" + "/".join(["s" * 80] * 6),
        "/priv/" + "s" * 9000,
    ):
        r = platform(base_url=APP_HOST).get(
            path,
            headers={
                "accept": "text/html",
                "cookie": "enlace_session=a; enlace_session=b",
            },
        )
        assert _session_cookies(r)
        assert sum(len(c) + 14 for c in _session_cookies(r)) <= 3000


class _Browser:
    """One cookie jar across the platform's hosts, sent as a browser sends it: the
    longest path first, then the oldest."""

    def __init__(self, platform):
        self._clients = {h: platform(base_url=h) for h in (PARENT, APP_HOST)}
        self.jar: dict[tuple, str] = {}

    def keep(self, header: str, host: str):
        pair, *attrs = [part.strip() for part in header.split(";")]
        name, _, value = pair.partition("=")
        attrs = dict(a.partition("=")[::2] for a in attrs)
        domain = attrs.get("Domain", "")
        if domain and not (host == domain or host.endswith("." + domain)):
            return
        key = (name, domain or f"only:{host}", attrs["Path"])
        if attrs.get("Max-Age") == "0":
            self.jar.pop(key, None)
        else:
            self.jar[key] = value

    def _sent(self, host: str, path: str) -> str:
        def matches(key):
            _, domain, at = key
            on_host = domain == f"only:{host}" or f".{host}".endswith(f".{domain}")
            on_path = path == at or path.startswith(at.rstrip("/") + "/")
            return on_host and on_path

        sent = sorted(filter(matches, self.jar), key=lambda k: -len(k[2]))
        return "; ".join(f"{k[0]}={self.jar[k]}" for k in sent)

    def visit(self, url: str, *, hops: int = 6):
        """``(where, answer)`` *url* ends at, or None when it is still redirecting."""
        for _ in range(hops):
            parts = urlsplit(url)
            client = self._clients[f"{parts.scheme}://{parts.netloc}"]
            client.cookies.clear()
            headers = {"accept": "text/html"}
            if sent := self._sent(parts.netloc, parts.path):
                headers["cookie"] = sent
            r = client.get(
                f"{parts.path}?{parts.query}" if parts.query else parts.path,
                headers=headers,
            )
            for header in r.headers.get_list("set-cookie"):
                self.keep(header, parts.netloc)
            if r.status_code not in (302, 303, 307):
                return f"{parts.scheme}://{parts.netloc}{parts.path}", r
            to = r.headers["location"]
            url = to if "://" in to else f"{parts.scheme}://{parts.netloc}{to}"
        return None


@pytest.mark.parametrize("start", [APP_HOST, PARENT])
@pytest.mark.parametrize(
    "attrs",
    [
        "Path=/",
        "Path=/priv",
        "Path=/priv/",
        "Path=/api/priv/page",
        "Path=/api",
        f"Path=/api/priv; Domain={DOMAIN}",
        "Path=/api; Domain=example.com",
        "Path=/; Domain=example.com",
    ],
)
def test_a_dead_cookie_never_sends_a_signed_in_person_round_and_round(
    platform, start, attrs
):
    browser = _Browser(platform)
    browser.keep(f"enlace_session=dead; {attrs}", urlsplit(start).netloc)
    good = _set_cookie(_login(platform()))
    browser.keep(good, DOMAIN)
    for page in ("/priv/page", "/api/priv/page"):
        ended = browser.visit(f"{start}{page}")
        assert ended is not None, "still redirecting"
        assert ended[0] == f"{start}{page}", "asked to sign in again"
    assert ended[1].json() == {"ok": True}
    # The sign-in itself is still there.
    assert browser.jar[("enlace_session", DOMAIN, "/")] in good


@pytest.mark.parametrize("cookie_domain", [DOMAIN, None])
@pytest.mark.parametrize("app, name", [("priv", "enlace_session"), ("shr", None)])
def test_a_page_that_keeps_refusing_ends_at_the_form(
    platform, cookie_domain, app, name
):
    """Whatever the cookie that a page refuses (here one that no clear can name), its
    visitor sees the form the second time, not an endless redirect."""
    browser = _Browser(lambda **kw: platform(cookie_domain=cookie_domain, **kw))
    signed_in = platform(cookie_domain=cookie_domain)
    if app == "priv":
        browser.keep(_set_cookie(_login(signed_in)), DOMAIN)
    else:
        name = "shared_auth_shr"
        r = signed_in.post(
            "/auth/shared-login",
            json={"app": "shr", "password": "open-sesame-long-enough"},
            headers=_csrf(signed_in),
        )
        browser.keep(_set_cookie(r, name), DOMAIN)
    sent = browser._sent

    def with_more(host, path):
        # The dead cookie at the page; at the form, a stray copy of the form's own.
        dead = path.startswith(f"/api/{app}")
        return (f"{name}=dead; " if dead else "enlace_sent_back=x; ") + sent(host, path)

    browser._sent = with_more
    where, answer = browser.visit(f"{PARENT}/api/{app}/page")
    form = "/auth/login" if app == "priv" else "/auth/shared-login"
    assert (where, answer.status_code) == (f"{PARENT}{form}", 200)
    if app == "priv":  # and why they see it, though they are signed in
        assert f"You are signed in as {USER}, but the page" in answer.text
        assert ' href="/api/priv/page">Try again</a>' in answer.text
        assert _is_private(answer)
        assert "e.persisted" in answer.text  # nor shown again by Back
        # The way back keeps what follows a "#"; the field in focus names the notice.
        assert "again.href = nextUrl(" in answer.text
        assert "setAttribute('aria-describedby', 'why')" in answer.text
    # Another page is not held up by it.
    browser._sent = sent
    where, answer = browser.visit(f"{PARENT}/api/{app}/page")
    assert answer.json() == {"ok": True}


@pytest.mark.parametrize("path", ["/auth/account", "/auth/handles/choose"])
def test_the_platforms_own_pages_end_at_the_form_too(platform, path):
    browser = _Browser(platform)
    browser.keep(_set_cookie(_login(platform())), DOMAIN)
    sent = browser._sent
    browser._sent = lambda host, at: (
        ("enlace_session=dead; " if at.startswith(path) else "") + sent(host, at)
    )
    where, answer = browser.visit(f"{PARENT}{path}")
    assert (where, answer.status_code) == (f"{PARENT}/auth/login", 200)


@pytest.mark.parametrize(
    "module",
    ["auth/routes", "auth/oauth_server", "handles/routes", "conditions/routes"],
)
def test_a_redirect_to_sign_in_says_that_a_page_sent_the_visitor(module):
    """Without ``login_required`` the sign-in page cannot tell it from a link, and the
    two could send a visitor to each other without end."""
    from pathlib import Path

    import enlace_auth

    source = (Path(enlace_auth.__file__).parent / f"{module}.py").read_text("utf-8")
    code = re.sub(r"``.*?``", "", source, flags=re.S)
    targets = re.findall(r"""/auth/login\?[^\n]*""", code)
    assert targets and all("login_required" in t for t in targets), targets


def _is_private(answer) -> bool:
    private = {k.lower(): v for k, v in PRIVATE_PAGE_HEADERS.items()}
    return private.items() <= dict(answer.headers).items()


def test_the_form_says_why_only_to_who_is_signed_in(platform):
    client = platform()
    asked = "/auth/login?login_required=1&next=/priv/page"
    for headers in ({}, {"cookie": "enlace_sent_back=x"}):
        r = client.get(asked, headers=headers)
        assert 'id="why"' not in r.text and "cache-control" not in r.headers
    _login(client)
    client.get(asked)
    page = client.get(asked, headers={"Accept-Language": "fr"}).text
    assert f"Le compte {USER} est bien connecté, mais la page" in page
    assert ' href="/priv/page">Réessayer</a>' in page and "cookies de ce site" in page


@pytest.mark.parametrize(
    "asked, link",
    [
        ("javascript:alert(1)", "/"),
        ("//evil.example", "/"),
        ("https://evil.example/", "/"),
        ("/p?b=%22%3E%3Cscript%3E", "/p?b=&quot;&gt;&lt;script&gt;"),
    ],
)
def test_the_way_back_in_the_notice_is_checked_and_escaped(platform, asked, link):
    client = platform()
    _login(client)
    url = f"/auth/login?login_required=1&next={asked}"
    client.get(url)
    [found] = re.findall(r'<a id="again" href="([^"]*)">', client.get(url).text)
    assert found == link


def test_the_notice_escapes_the_address_and_is_first_in_every_layout():
    from enlace_auth.auth.pages import refused_notice, render_login_page

    notice = refused_notice(email="o'b&<c>{x}@example.com", next_url="/", lang="en")
    assert "as o&#x27;b&amp;&lt;c&gt;{x}@example.com, but" in notice
    more = dict(email_section="<i>email</i>", passkey_section="<i>key</i>")
    for sections in ({}, more):
        page = render_login_page(notice=notice, **sections)
        assert page.index('id="why"') < page.index('id="email"')
        assert page.index('id="why"') < page.find("<i>key") % len(page)
        assert page.replace(notice, "") == render_login_page(**sections)


def test_whoever_holds_only_a_shared_password_gets_no_notice(platform):
    client = platform()
    client.post(
        "/auth/shared-login",
        json={"app": "shr", "password": "open-sesame-long-enough"},
        headers=_csrf(client),
    )
    for _ in range(2):
        r = client.get("/auth/login?login_required=1&next=/priv/page")
        assert r.status_code == 200 and 'id="why"' not in r.text


def test_a_link_to_the_sign_in_page_opens_as_often_as_one_likes(platform):
    client = platform()
    _login(client)
    client.get("/auth/login?login_required=1&next=/priv/page")
    for _ in range(3):
        r = client.get("/auth/login?next=/priv/page")
        assert (r.status_code, r.headers["location"]) == (303, "/priv/page")


def test_the_consent_page_is_on_the_parent_only(platform, tmp_path):
    oauth = {
        "enabled": True,
        "issuer": PARENT,
        "key_dir": str(tmp_path / "keys"),
        "resource_allowlist": {f"{PARENT}/api/c/mcp": [USER]},
    }
    there = platform(base_url=APP_HOST, oauth_server=oauth)
    r = there.get("/auth/oauth/authorize", params={"client_id": "x", "state": "a b"})
    assert r.status_code == 302
    assert r.headers["location"] == (
        f"{PARENT}/auth/oauth/authorize?client_id=x&state=a+b"
    ) or r.headers["location"].endswith("/auth/oauth/authorize?client_id=x&state=a%20b")
    form = dict.fromkeys(
        ("client_id", "redirect_uri", "code_challenge", "csrf", "decision"), "x"
    )
    assert there.post("/auth/oauth/authorize", data=form).status_code == 403
    # With no issuer set, the parent is on the port the request came to.
    ported = platform(
        base_url=f"{APP_HOST}:8443", oauth_server={**oauth, "issuer": None}
    )
    to = ported.get("/auth/oauth/authorize?x=1").headers["location"]
    assert to == f"{PARENT}:8443/auth/oauth/authorize?x=1"
    # On the parent, and on a host outside the domain, it answers as before.
    for base in (PARENT, "https://10.0.0.5"):
        here = platform(base_url=base, oauth_server=oauth)
        assert here.get("/auth/oauth/authorize").status_code == 400
        assert here.post("/auth/oauth/authorize", data=form).status_code == 401


def test_the_parent_and_a_visitor_without_the_cookie_get_no_clear(platform):
    refused = {"accept": "text/html", "cookie": "enlace_session=dead"}
    assert not _session_cookies(platform().get("/priv/page", headers=refused))
    assert not _session_cookies(_browser_get(platform(base_url=APP_HOST), "/priv/page"))


def test_an_app_host_sends_a_shared_app_visitor_to_the_parents_form(platform):
    r = _browser_get(platform(base_url=APP_HOST), "/shr/page")
    target = urlsplit(r.headers["location"])
    assert (target.netloc, target.path) == (DOMAIN, "/auth/shared-login")
    assert parse_qs(target.query)["next"] == [f"{APP_HOST}/shr/page"]


def test_the_parent_and_outside_hosts_redirect_relatively_as_before(platform):
    for client in (platform(), platform(base_url="https://10.0.0.5")):
        location = _browser_get(client, "/priv/page").headers["location"]
        assert location.startswith("/auth/login?")


def test_the_sign_in_page_returns_to_an_app_host(platform):
    client = platform()
    _login(client)
    r = client.get("/auth/login", params={"next": f"{APP_HOST}/priv/page"})
    assert r.status_code == 303
    assert r.headers["location"] == f"{APP_HOST}/priv/page"


@pytest.mark.parametrize(
    "bad",
    [
        "https://evil.example.com/",
        f"https://evil{DOMAIN}/",  # a suffix, not a subdomain
        f"http://a.{DOMAIN}/",  # not https
        f"https://evil.com\\.{DOMAIN}/",  # a browser reads \\ as /
        f"https://evil.com@a.{DOMAIN}/",
        f"https://a.{DOMAIN}%2F@evil.com/",
        f"https://a.{DOMAIN}:x/",
        f"https://a.{DOMAIN}/\n",
        f"//a.{DOMAIN}/",
        f"javascript://a.{DOMAIN}/",
    ],
)
def test_the_sign_in_page_never_returns_outside_the_domain(platform, bad):
    client = platform()
    _login(client)
    r = client.get("/auth/login", params={"next": bad})
    assert r.headers["location"] == "/"
    assert safe_next(bad, cookie_domain=DOMAIN) == "/"
    assert absolute_next_problem(bad, DOMAIN) or not bad.startswith("https://")


def test_without_cookie_domain_no_absolute_next_is_accepted(platform):
    client = platform(cookie_domain=None)
    _login(client)
    r = client.get("/auth/login", params={"next": f"{APP_HOST}/priv/page"})
    assert r.headers["location"] == "/"


# -- the CSRF cookie (#78) --------------------------------------------------------


def test_the_csrf_cookie_is_secure_and_host_only(platform):
    r = platform().get("/auth/csrf")
    (cookie,) = [
        v for v in r.headers.get_list("set-cookie") if v.startswith("enlace_csrf")
    ]
    assert "Secure" in cookie and "Domain=" not in cookie


def test_the_csrf_cookie_is_secure_on_https_even_with_secure_cookies_off(tmp_path):
    from enlace_auth.auth.middleware import CSRFMiddleware

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    for base, want in (
        ("https://x.example.com", True),
        ("http://x.example.com", False),
    ):
        client = TestClient(CSRFMiddleware(app, signing_key=KEY), base_url=base)
        cookie = client.get("/").headers["set-cookie"]
        assert ("Secure" in cookie) is want, base
    forwarded = TestClient(CSRFMiddleware(app, signing_key=KEY)).get(
        "/", headers={"x-forwarded-proto": "https"}
    )
    assert "Secure" in forwarded.headers["set-cookie"]


# -- the configuration ------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "https://apps.example.com",
        ".apps.example.com",
        "Apps.Example.com",
        "apps.example.com:443",
        "localhost",
        "apps example.com",
        "",
    ],
)
def test_a_malformed_cookie_domain_is_refused_at_load(bad):
    with pytest.raises(ValueError, match="cookie_domain"):
        AuthConfig(cookie_domain=bad)


def test_the_policy_clears_only_the_host_only_form_when_unset():
    assert len(CookiePolicy(secure=False).clear_headers("s")) == 1


# -- review of #102: stale and duplicate cookies, every sign-in path -----------


def test_a_domain_sign_in_clears_an_older_host_only_cookie(platform):
    """Else the browser keeps sending the dead host-only one first, and the parent
    host never sees the new session (a reset revokes the old one: a lock-out)."""
    r = _login(platform())
    cookies = _session_cookies(r)
    assert len(cookies) == 2
    clear, new = cookies
    assert "Max-Age=0" in clear and "Domain=" not in clear
    assert f"Domain={DOMAIN}" in new


def test_the_parent_sees_the_new_session_past_a_dead_host_only_cookie(platform):
    old = platform(cookie_domain=None)
    _login(old)
    dead = old.cookies.get("enlace_session")
    old.post("/auth/logout", headers=_csrf(old))  # the session behind it ends
    client = platform()
    r = _login(client)
    fresh = _set_cookie(r).split(";", 1)[0].split("=", 1)[1]
    # What the browser holds after that response: only the Domain cookie.
    assert any("Max-Age=0" in c and "Domain=" not in c for c in _session_cookies(r))
    me = platform().get("/auth/whoami", headers={"cookie": f"enlace_session={fresh}"})
    assert me.json()["email"] == USER
    stale = platform().get("/auth/whoami", headers={"cookie": f"enlace_session={dead}"})
    assert stale.json()["email"] is None


def test_the_move_reissues_the_authenticated_cookie_not_a_planted_one(platform):
    client = platform()
    _login(client)
    good = client.cookies.get("enlace_session")
    r = platform().get(
        "/auth/login?next=/priv/",
        headers={"cookie": f"enlace_session={good}; enlace_session=planted"},
    )
    assert r.status_code == 303
    moved = _set_cookie(r)
    assert moved.startswith(f"enlace_session={good};")
    assert "planted" not in " ".join(r.headers.get_list("set-cookie"))


def _session_of(platform, tmp_path, email) -> str:
    """The cookie value of a live session of *email*, made an account here."""
    users = make_file_store_factory(str(tmp_path / "platform"))("users")
    users[email] = {"password_hash": hash_password(PW)}
    client = platform()
    r = client.post(
        "/auth/login", json={"email": email, "password": PW}, headers=_csrf(client)
    )
    return _set_cookie(r).split(";", 1)[0].split("=", 1)[1]


def test_two_accounts_in_one_browser_get_the_form_and_neither_is_moved(
    platform, tmp_path
):
    mine = _session_of(platform, tmp_path, USER)
    other = _session_of(platform, tmp_path, "bob@example.com")
    browser = _Browser(platform)
    browser.keep(f"enlace_session={mine}; Path=/; Domain={DOMAIN}", DOMAIN)
    browser.keep(f"enlace_session={other}; Path=/auth; Domain={DOMAIN}", DOMAIN)
    where, r = browser.visit(f"{PARENT}/auth/login?next=/api/priv/page")
    assert (where, r.status_code) == (f"{PARENT}/auth/login", 200)
    assert "This browser held more than one account here." in r.text
    assert "bob@example.com" not in r.text and USER not in r.text
    assert _is_private(r)
    # Neither is left: whoever it is signs in, and that account is the one used.
    assert not [k for k in browser.jar if k[0] == "enlace_session"]


def test_two_sessions_of_one_account_are_no_question(platform, tmp_path):
    one = _session_of(platform, tmp_path, USER)
    two = _session_of(platform, tmp_path, USER)
    r = platform().get(
        "/auth/login?next=/priv/",
        headers={"cookie": f"enlace_session={one}; enlace_session={two}"},
    )
    assert r.status_code == 303
    assert _set_cookie(r).startswith(f"enlace_session={one};")


def test_an_email_code_sign_in_sets_the_domain_cookie(platform):
    from tests.signup_helpers import challenge, mailed_code

    client = platform(signup={"default": "open"})
    body = {"email": USER, "challenge": challenge(KEY)}
    r, code = mailed_code(client, "/auth/email/start", body, csrf=_csrf(client))
    assert r.status_code == 202 and code, r.text
    v = client.post(
        "/auth/email/verify", json={"email": USER, "code": code}, headers=_csrf(client)
    )
    assert v.status_code == 200, v.text
    assert f"Domain={DOMAIN}" in _set_cookie(v)


def test_a_passkey_sign_in_sets_the_domain_cookie(platform):
    from tests.passkey_helpers import SoftAuthenticator

    client = platform(passkeys={"enabled": True, "origins": [PARENT]})
    _login(client)
    device = SoftAuthenticator(PARENT)
    csrf = _csrf(client)
    options = client.post("/auth/passkeys/register/options", json={}, headers=csrf)
    assert options.status_code == 200, options.text
    added = client.post(
        "/auth/passkeys/register/verify",
        json={"credential": device.create(options.json()), "name": "Mac"},
        headers=csrf,
    )
    assert added.status_code == 200, added.text
    login = client.post("/auth/passkeys/login/options", json={}, headers=csrf).json()
    r = client.post(
        "/auth/passkeys/login/verify",
        json={"credential": device.get(login), "next": f"{APP_HOST}/priv/page"},
        headers=csrf,
    )
    assert r.status_code == 200, r.text
    assert f"Domain={DOMAIN}" in _set_cookie(r)
    assert r.json()["next"] == f"{APP_HOST}/priv/page"


def test_an_app_host_on_a_port_keeps_it_both_ways(platform):
    r = _browser_get(platform(base_url=f"{APP_HOST}:8443"), "/priv/page")
    target = urlsplit(r.headers["location"])
    assert target.netloc == f"{DOMAIN}:8443"
    assert parse_qs(target.query)["next"] == [f"{APP_HOST}:8443/priv/page"]


def test_ending_a_cookie_cannot_set_one():
    from starlette.responses import Response

    policy = CookiePolicy(domain=DOMAIN)
    good = policy.clear_headers("s", path="/x")
    r = Response()
    policy.clear_cookie(r, "s", also=good)
    assert r.headers.getlist("set-cookie") == policy.clear_headers("s") + good
    for bad in (policy.set_header("s", "v", max_age=9), *policy.clear_headers("t")):
        with pytest.raises(ValueError):
            policy.clear_cookie(Response(), "s", also=[bad])


def test_no_sign_in_cookie_is_written_around_the_policy():
    """Every session or shared-password Set-Cookie goes through CookiePolicy."""
    from pathlib import Path

    import enlace_auth

    root = Path(enlace_auth.__file__).parent
    allowed = {
        "auth/cookie_policy.py",  # the policy itself
        "auth/middleware.py",  # the CSRF cookie, host-only by design
        "auth/oauth.py",  # the OAuth state cookie, Path=/auth
        "signup/routes.py",  # the sign-up nonce cookie, Path=/auth
    }
    writers = {
        str(p.relative_to(root))
        for p in root.rglob("*.py")
        if "set-cookie" in p.read_text("utf-8").lower()
    }
    assert writers <= allowed, writers - allowed
