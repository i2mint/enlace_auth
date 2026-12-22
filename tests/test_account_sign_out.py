"""``/auth/account`` has a "Sign out" button that returns to a safe ``next`` (#148).

The page is checked as served by a real platform; ``test_account_browser.py`` drives
the click itself, where Playwright is installed, and ``test_the_click`` runs the page's
script in Node on a stand-in page, where Node is.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from html import unescape
from urllib.parse import parse_qs, urlsplit

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth.pages import render_account_page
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


@pytest.mark.parametrize("page", ["/auth/account", "/auth/handles/choose"])
def test_a_page_about_the_account_is_neither_kept_nor_framed(make_client, page):
    r = _signed_in(make_client()).get(page)
    assert r.status_code == 200 and "'pageshow'" in r.text
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-security-policy"] == "frame-ancestors 'none'"


@pytest.mark.parametrize("first", ["garbage", None])
def test_sign_out_ends_every_session_the_browser_presents(make_client, first):
    client = make_client()
    names = []
    for _ in range(2):
        _signed_in(client)
        names.append(client.cookies.get("enlace_session"))
        client.cookies.clear()
    one, two = first or names[0], names[1]
    csrf = client.get("/auth/csrf").json()["csrf"]
    mine = "; ".join(f"{c.name}={c.value}" for c in client.cookies.jar)
    client.cookies.clear()
    r = client.post(
        "/auth/logout",
        headers={
            "X-CSRF-Token": csrf,
            "Cookie": f"{mine}; enlace_session={one}; enlace_session={two}",
        },
    )
    assert r.status_code == 200
    for token in {one, two}:
        who = client.get("/auth/whoami", headers={"Cookie": f"enlace_session={token}"})
        assert who.json()["email"] is None


def test_the_username_step_comes_back_with_the_same_next(make_client):
    client = _signed_in(make_client())
    html = client.get("/auth/account", params={"next": "/studio/?a=1&b=2"}).text
    choose = unescape(re.search(r'href="(/auth/handles/choose[^"]*)"', html).group(1))
    back = parse_qs(urlsplit(choose).query)["next"][0]
    assert _leaves_for(client.get(back).text) == '"/studio/?a=1\\u0026b=2"'


#: A stand-in page: what the account page's script touches, recording what it did.
_STAND_IN = """
const done = [], els = {}, onWindow = {};
const document = {
  getElementById: (id) => els[id] ||= {
    id, on: {}, addEventListener(kind, f) { this.on[kind] = f; },
    focus() { done.push("focus " + id); },
  },
  querySelectorAll: () => [],
};
const window = {
  addEventListener(kind, f) { onWindow[kind] = f; },
  location: {
    replace: (to) => done.push("leave " + to), reload: () => done.push("reload"),
  },
};
const fetch = async (url, o = {}) => {
  const token = (o.headers || {})["X-CSRF-Token"] || "";
  done.push((o.method || "GET") + " " + url + " " + token);
  if (STATUS === null && url !== "/auth/csrf") throw new TypeError("Failed to fetch");
  const ok = url === "/auth/csrf" || STATUS === 200;
  return { ok, status: ok ? 200 : STATUS, json: async () => ({ csrf: "tok" }) };
};
"""


def _in_node(tmp_path, then: str, *, status=200) -> dict:
    """What the page's script did, after *then* (JavaScript giving a promise)."""
    html = render_account_page(email=_EMAIL, next_url="/studio/?a=1&b=2")
    [script] = re.findall(r"<script>(.*?)</script>", html, re.S)
    (tmp_path / "page.js").write_text(
        f"const STATUS = {json.dumps(status)};{_STAND_IN}{script}\n"
        f"({then}).then(() => console.log(JSON.stringify("
        "{done, disabled: els.signout.disabled, msg: els['signout-msg']})));"
    )
    out = subprocess.run(
        ["node", str(tmp_path / "page.js")],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(out.stdout)


needs_node = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is not installed"
)


@needs_node
@pytest.mark.parametrize("persisted, done", [("true", ["reload"]), ("false", [])])
def test_a_page_the_browser_restores_is_asked_for_again(tmp_path, persisted, done):
    then = f"(async () => onWindow.pageshow({{persisted: {persisted}}}))()"
    assert _in_node(tmp_path, then)["done"] == done


@needs_node
@pytest.mark.parametrize("status", [200, 503, None])  # None: no answer at all
def test_the_click(tmp_path, status):
    got = _in_node(tmp_path, "els.signout.on.click()", status=status)
    asked = ["GET /auth/csrf ", "POST /auth/logout tok"]
    if status == 200:
        assert got["done"] == [*asked, "leave /studio/?a=1&b=2"]
        assert got["disabled"] is True
    else:
        assert got["done"] == [*asked, "focus signout"]
        assert got["disabled"] is False
        assert got["msg"]["className"] == "msg err"  # hidden without it
        said = "Sign out failed (503)." if status else "may still be signed in"
        assert said in got["msg"]["textContent"]


def test_sign_in_again_comes_back_to_the_page_as_it_was_opened():
    from enlace_auth.passkeys.pages import render_account_section

    script = render_account_section(lang="en")
    assert "'/auth/login?next='" in script
    assert "encodeURIComponent(window.location.pathname + window.location.search)" in (
        script
    )
