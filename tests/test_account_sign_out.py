"""``/auth/account`` has a "Sign out" button that returns to a safe ``next`` (#148).

The page is checked as served by a real platform; ``test_account_browser.py`` drives
the click itself, where Playwright is installed.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth.passwords import hash_password
from enlace_auth.stores import make_file_store_factory

_EMAIL, _PASSWORD = "ann@example.com", "annpw1!-long-enough"


@pytest.fixture
def make_client(tmp_path, monkeypatch):
    """``make_client(**auth)`` -> a client on a platform with one account."""
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "account-test-key-thirtytwobytes-long!")

    def make(*, base_url="http://testserver", **auth):
        (tmp_path / "apps").mkdir(exist_ok=True)
        store = str(tmp_path / "platform")
        config = discover_apps(
            PlatformConfig(
                apps_dir=tmp_path / "apps",
                auth={
                    "enabled": True,
                    "secure_cookies": False,
                    "stores": {"backend": "file", "path": store},
                    **auth,
                },
            )
        )
        app = build_backend(config, plugins=[auth_plugin])
        make_file_store_factory(store)("users")[_EMAIL] = {
            "password_hash": hash_password(_PASSWORD),
            "created_at": 0,
        }
        return TestClient(app, base_url=base_url)

    return make


def _post(client, path, body):
    token = client.get("/auth/csrf").json()["csrf"]
    return client.post(path, json=body, headers={"X-CSRF-Token": token})


def _signed_in(client):
    r = _post(client, "/auth/login", {"email": _EMAIL, "password": _PASSWORD})
    assert r.status_code == 200
    return client


def _leaves_for(html: str) -> str:
    """The JS literal "Sign out" navigates to."""
    assert "window.location.replace(NEXT)" in html
    return re.search(r"const NEXT = (\".*?\");", html).group(1)


def test_the_account_page_offers_sign_out(make_client):
    html = _signed_in(make_client()).get("/auth/account").text
    assert re.search(r'<button id="signout"[^>]*type="button"[^>]*>Sign out<', html)
    assert "postJSON('/auth/logout'" in html
    assert _leaves_for(html) == '"/"'


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("/studio/?a=1&b=2#x", '"/studio/?a=1\\u0026b=2#x"'),
        ("https://evil.example/", '"/"'),
        ("//evil.example/", '"/"'),
        ("/\\evil.example/", '"/"'),
        ("javascript:alert(1)", '"/"'),
        ("/</script><script>x", '"/\\u003c/script\\u003e\\u003cscript\\u003ex"'),
    ],
)
def test_sign_out_returns_to_a_safe_next_only(make_client, raw, expected):
    client = _signed_in(make_client())
    html = client.get("/auth/account", params={"next": raw}).text
    assert _leaves_for(html) == expected


def test_next_may_be_a_sibling_host_under_cookie_domain(make_client):
    client = _signed_in(
        make_client(
            base_url="http://apps.example.com", cookie_domain="apps.example.com"
        )
    )
    for raw, expected in [
        ("https://a.apps.example.com/x", '"https://a.apps.example.com/x"'),
        ("https://evil.example.com/x", '"/"'),
    ]:
        html = client.get("/auth/account", params={"next": raw}).text
        assert _leaves_for(html) == expected


def test_a_signed_out_visitor_comes_back_with_their_next(make_client):
    client = make_client()
    r = client.get(
        "/auth/account", params={"next": "/studio/?a=1&b=2"}, follow_redirects=False
    )
    assert r.status_code == 303
    target = urlsplit(r.headers["location"])
    assert target.path == "/auth/login"
    # Followed as the sign-in page does: its next is the account page, whose own
    # next is the app's.
    back = parse_qs(target.query)["next"][0]
    html = _signed_in(client).get(back).text
    assert _leaves_for(html) == '"/studio/?a=1\\u0026b=2"'

    r = client.get("/auth/account", params={"next": "//evil.example/"})
    assert "evil.example" not in r.text
    client.cookies.clear()
    r = client.get(
        "/auth/account", params={"next": "//evil.example/"}, follow_redirects=False
    )
    assert r.headers["location"] == "/auth/login?next=%2Fauth%2Faccount"
