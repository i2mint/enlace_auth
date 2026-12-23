"""How many wrong passwords one client may send, and who that must not disturb.

``POST /auth/login``, ``/auth/shared-login`` and ``/auth/me/password`` count failures
per client and account (or app) together: ``[auth.signin_limits]``.
"""

from __future__ import annotations

import asyncio
import textwrap
import threading

import httpx
import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import hash_password
from enlace_auth.auth import routes as auth_routes
from enlace_auth.auth.cookies import sign_cookie
from enlace_auth.auth.passwords import verify_password
from enlace_auth.config import SigninLimitsConfig
from enlace_auth.ratelimit import FailureLimit
from enlace_auth.stores import make_file_store_factory
from tests.test_admin import _seed_account

KEY = "password-attempts-key-32bytes-min!"
ANN, BEA = "ann@example.com", "bea@example.com"
NO_PASSWORD = "cleo@example.com"  # an account made by signing in with Google, say
PW, SHARED = "correct horse battery staple", "open-sesame-long-enough"
HERE, ELSEWHERE = "192.0.2.10", "198.51.100.7"
CSRF = {
    "x-csrf-token": "token",
    "cookie": f"enlace_csrf={sign_cookie('token', KEY, salt='csrf')}",
}
SERVER = textwrap.dedent(
    """
    from fastapi import FastAPI
    app = FastAPI()
    @app.get("/ping")
    def ping():
        return {"ok": True}
    """
).strip()


@pytest.fixture
def platform(tmp_path, monkeypatch):
    """``make(**signin_limits) -> app``: two accounts and two shared-password apps."""
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("SHARED_PW", hash_password(SHARED))
    apps_dir, root = tmp_path / "apps", tmp_path / "platform"
    for name in ("one", "two"):
        (apps_dir / name).mkdir(parents=True)
        (apps_dir / name / "server.py").write_text(SERVER)
        (apps_dir / name / "app.toml").write_text(
            'access = "protected:shared"\nshared_password_env = "SHARED_PW"\n'
        )
    for email in (ANN, BEA):
        _seed_account(root, email, PW)
    users = make_file_store_factory(str(root))("users")
    users[NO_PASSWORD] = {k: v for k, v in users[ANN].items() if k != "password_hash"}

    def make(**limits):
        config = PlatformConfig(
            apps_dir=apps_dir,
            trusted_proxies=["127.0.0.1"],
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(root)},
                **({"signin_limits": limits} if limits else {}),
            },
        )
        return build_backend(discover_apps(config), plugins=[auth_plugin])

    return make


def _browser(app, address=HERE):
    """A browser at *address*, behind the proxy that the platform trusts."""
    return TestClient(
        app, client=("127.0.0.1", 1), headers={"x-forwarded-for": address}
    )


def _headers(browser) -> dict:
    session = browser.cookies.get("enlace_session")
    more = f"; enlace_session={session}" if session else ""
    return {**CSRF, "cookie": CSRF["cookie"] + more}


def _login(browser, password=PW, email=ANN):
    return browser.post(
        "/auth/login",
        json={"email": email, "password": password},
        headers=_headers(browser),
    )


def _shared(browser, password=SHARED, app="one"):
    return browser.post(
        "/auth/shared-login",
        json={"app": app, "password": password},
        headers=_headers(browser),
    )


def _codes(answers) -> list[int]:
    return [r.status_code for r in answers]


def test_too_many_wrong_passwords_are_refused_whatever_comes_next(platform):
    browser = _browser(platform(failures_per_account=3))
    assert _codes(_login(browser, "wrong") for _ in range(4)) == [401, 401, 401, 429]
    r = _login(browser)
    assert r.status_code == 429 and "set-cookie" not in r.headers


def test_the_wait_is_the_one_configured_and_is_said(platform):
    browser = _browser(platform(failures_per_account=1, window_seconds=600))
    _login(browser, "wrong")
    r = _login(browser)
    assert 570 < int(r.headers["retry-after"]) <= 600
    said = "Too many wrong passwords from here. Try again in 10 min."
    assert r.json() == {"detail": said}
    page = browser.get("/auth/login", headers={"accept-language": "fr"}).text
    assert "Trop de mots de passe incorrects" in page


def test_the_numbers_a_platform_gets_when_it_sets_none(platform):
    limits = SigninLimitsConfig()
    assert limits.model_dump() == {
        "window_seconds": 300,
        "failures_per_account": 10,
        "failures_per_shared_app": 100,
    }
    browser = _browser(platform())
    assert _codes(_login(browser, "wrong") for _ in range(11)) == [401] * 10 + [429]


def test_a_stranger_shuts_nobody_out(platform):
    app = platform(failures_per_account=3)
    stranger = _browser(app, ELSEWHERE)
    assert _codes(_login(stranger, "wrong") for _ in range(4))[-1] == 429
    assert _login(_browser(app)).status_code == 200
    # Nor does the count of one account touch another.
    assert _login(stranger, email=BEA).status_code == 200


def test_an_address_that_a_client_only_claims_is_not_believed(platform):
    app = platform(failures_per_account=3)

    def direct(claimed):
        return TestClient(
            app, client=("203.0.113.5", 1), headers={"x-forwarded-for": claimed}
        )

    answers = [_login(direct(f"192.0.2.{n}"), "wrong") for n in range(4)]
    assert _codes(answers) == [401, 401, 401, 429]


def test_a_browser_signed_in_to_the_account_has_its_own_count(platform):
    app = platform(failures_per_account=3)
    known = _browser(app)
    assert _login(known).status_code == 200
    neighbour = _browser(app)
    assert _codes(_login(neighbour, "wrong") for _ in range(4))[-1] == 429
    assert _login(known).status_code == 200
    # It is limited as well: a session is no licence to guess the password.
    assert _codes(_login(known, "wrong") for _ in range(4))[-1] == 429
    # Each session its own, so that one left open elsewhere does not stop this one.
    fresh = _browser(app, ELSEWHERE)
    assert _login(fresh).status_code == 200 and _login(fresh).status_code == 200
    # And one of another account is no session of this one.
    other = _browser(app)
    assert _login(other, email=BEA).status_code == 200
    assert _login(other, email=ANN).status_code == 429


def test_an_address_without_an_account_is_answered_the_same(platform):
    app = platform(failures_per_account=3)
    answers = [_login(_browser(app), "wrong", email="no@example.com") for _ in range(4)]
    assert _codes(answers) == [401, 401, 401, 429]
    assert answers[0].json() == _login(_browser(app), "wrong").json()


def test_a_password_is_checked_whether_or_not_there_is_an_account(
    platform, monkeypatch
):
    """The check is what takes the time."""
    browser, checked, checking = _browser(platform()), [], auth_routes.verify_password

    def noted(hashed, password):
        checked.append(hashed)
        return checking(hashed, password)

    monkeypatch.setattr(auth_routes, "verify_password", noted)
    for email in ("no@example.com", NO_PASSWORD, ANN):
        _login(browser, "wrong", email=email)
    assert len(checked) == 3 and all(checked)


def test_no_password_opens_an_account_that_has_none(platform):
    """Not even the one that stands in for it, so that the answer takes as long."""
    app = platform(failures_per_account=2)
    stand_in = "no account has this password"
    assert verify_password(auth_routes._dummy_hash(), stand_in)
    tries = (_login(_browser(app), stand_in, email=NO_PASSWORD) for _ in range(3))
    assert _codes(tries) == [401, 401, 429]


def test_right_passwords_are_not_counted(platform):
    app = platform(failures_per_account=2, failures_per_shared_app=2)
    assert set(_codes(_login(_browser(app)) for _ in range(5))) == {200}
    assert set(_codes(_shared(_browser(app)) for _ in range(5))) == {200}


def test_a_shared_password_is_limited_per_client_and_app(platform):
    app = platform(failures_per_shared_app=3)
    guest = _browser(app)
    assert _codes(_shared(guest, "wrong") for _ in range(4)) == [401, 401, 401, 429]
    assert _shared(guest).status_code == 429
    assert _shared(guest, app="two").status_code == 200
    friend = _browser(app, ELSEWHERE)
    assert _shared(friend).status_code == 200
    assert friend.get("/api/one/ping").status_code == 200


def test_a_room_behind_one_address_may_mistype_the_shared_password(platform):
    app = platform()
    room = [_browser(app) for _ in range(30)]
    assert set(_codes(_shared(b, "mistyped") for b in room)) == {401}
    assert set(_codes(_shared(b) for b in room)) == {200}


def test_a_shared_password_is_counted_apart_for_who_is_signed_in(platform):
    app = platform(failures_per_shared_app=3)
    known, same = _browser(app), _browser(app)
    for browser in (known, same):
        assert _login(browser).status_code == 200
    neighbour = _browser(app)
    assert _codes(_shared(neighbour, "wrong") for _ in range(4))[-1] == 429
    assert _shared(known).status_code == 200
    # One count per account, however many sessions it opens.
    tries = [_shared(b, "wrong") for b in (known, same, known, same)]
    assert _codes(tries) == [401, 401, 401, 429]


def test_every_line_of_the_forwarded_addresses_is_read(platform):
    """A proxy may add the address it saw as a line of its own."""
    proxy = TestClient(platform(failures_per_account=3), client=("127.0.0.1", 1))

    def forwarded(claimed):
        lines = [("x-forwarded-for", claimed), ("x-forwarded-for", ELSEWHERE)]
        body = {"email": ANN, "password": "wrong"}
        return proxy.post("/auth/login", json=body, headers=[*lines, *CSRF.items()])

    answers = [forwarded(f"192.0.2.{n}") for n in range(4)]
    assert _codes(answers) == [401, 401, 401, 429]


@pytest.mark.parametrize(
    "peer, said",
    [("10.0.0.1", 1), (None, 1), ("127.0.0.1", 0), ("::ffff:127.0.0.1", 0)],
)
def test_a_proxy_that_the_platform_does_not_name_is_said_once(
    platform, caplog, peer, said
):
    app = platform()

    async def at_peer(scope, receive, send):
        if scope["type"] == "http":
            scope["client"] = peer and (peer, 1)
        await app(scope, receive, send)

    browser = TestClient(at_peer, headers={"x-forwarded-for": HERE})
    _login(browser), _login(browser)
    browser.post("/auth/password-reset/request", json={"email": ANN}, headers=CSRF)
    assert sum("trusted_proxies" in r.getMessage() for r in caplog.records) == said


def test_a_client_that_the_server_told_apart_is_no_proxy(platform, caplog):
    """uvicorn may read the header itself: the peer is then the client already."""
    middleware = pytest.importorskip("uvicorn.middleware.proxy_headers")
    app = middleware.ProxyHeadersMiddleware(platform(), trusted_hosts="127.0.0.1")
    visitor = {"x-forwarded-for": "192.168.1.20"}
    _login(TestClient(app, client=("127.0.0.1", 1), headers=visitor))
    assert "trusted_proxies" not in caplog.text


def test_a_store_that_fails_does_not_end_the_limit():
    class Broken(dict):
        def _fail(self, *_):
            raise OSError("disk full")

        __getitem__ = __setitem__ = _fail

    tries = FailureLimit(Broken(), limit=2)
    tries.failed("ann"), tries.failed("ann")
    assert tries.wait("ann") > 0 and tries.wait("bea") == 0


def test_a_change_of_password_is_limited_too(platform):
    app = platform(failures_per_account=3)
    browser = _browser(app)
    _login(browser)
    neighbour = _browser(app)
    assert _codes(_login(neighbour, "wrong") for _ in range(4))[-1] == 429

    def change(old):
        return browser.post(
            "/auth/me/password",
            json={"old_password": old, "new_password": "a new and longer passphrase 7"},
            headers=_headers(browser),
        )

    assert _codes(change("wrong") for _ in range(4)) == [401, 401, 401, 429]
    assert change(PW).status_code == 429


def test_the_workers_of_one_platform_share_the_count(platform):
    first, second = (_browser(platform(failures_per_account=3)) for _ in range(2))
    assert _codes(_login(b, "wrong") for b in (first, second, first)) == [401] * 3
    assert _login(second).status_code == 429


def _at_once(app, *calls):
    """The answers to *calls* ``(method, path, json)`` sent together from one client."""

    async def ask():
        wire = httpx.ASGITransport(app=app, client=("192.0.2.99", 1))
        async with httpx.AsyncClient(transport=wire, base_url="http://test") as client:
            return await asyncio.gather(
                *(client.request(m, p, json=j, headers=CSRF) for m, p, j in calls)
            )

    return asyncio.run(ask())


def test_many_tries_at_once_are_not_all_answered(platform):
    app = platform(failures_per_account=3)
    guess = ("POST", "/auth/login", {"email": ANN, "password": "wrong"})
    codes = _codes(_at_once(app, *[guess] * 40))
    # What was being checked when the last one failed is answered: a few, not all.
    assert set(codes) == {401, 429} and codes.count(401) < 10


def test_other_requests_do_not_wait_for_a_password_check(platform, monkeypatch):
    app, checking = platform(), auth_routes.verify_password
    begun, asked = threading.Event(), threading.Event()

    def slow(hashed, password):
        begun.set()
        assert asked.wait(20), "nothing else was answered while a password was checked"
        return checking(hashed, password)

    monkeypatch.setattr(auth_routes, "verify_password", slow)

    async def then_ask(client):
        while not begun.is_set():
            await asyncio.sleep(0.01)
        r = await client.get("/auth/whoami")
        asked.set()
        return r

    async def both():
        wire = httpx.ASGITransport(app=app, client=("192.0.2.99", 1))
        async with httpx.AsyncClient(transport=wire, base_url="http://test") as client:
            body = {"email": ANN, "password": PW}
            return await asyncio.gather(
                client.post("/auth/login", json=body, headers=CSRF), then_ask(client)
            )

    assert _codes(asyncio.run(both())) == [200, 200]
