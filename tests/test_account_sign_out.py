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
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth.pages import render_account_page
from enlace_auth.auth.passwords import hash_password
from enlace_auth.signup import texts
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
const done = [], els = {}, onWindow = {}, SAYS = globalThis.SAYS || {};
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
  const ok = STATUS === 200 || (url === "/auth/csrf" && STATUS !== "no csrf");
  const says = { csrf: "tok", ...SAYS };
  return { ok, status: ok ? 200 : STATUS, json: async () => says };
};
"""


def _in_node(tmp_path, then: str, *, status=200, lang="en") -> dict:
    """What the page's script did, after *then* (JavaScript giving a promise)."""
    html = render_account_page(email=_EMAIL, next_url="/studio/?a=1&b=2", lang=lang)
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
@pytest.mark.parametrize(
    "status", [200, 503, None, "no csrf"]
)  # None: no answer at all
def test_the_click(tmp_path, status):
    got = _in_node(tmp_path, "els.signout.on.click()", status=status)
    asked = ["GET /auth/csrf ", "POST /auth/logout tok"][
        : 1 if status == "no csrf" else 2
    ]
    if status == 200:
        assert got["done"] == [*asked, "leave /studio/?a=1&b=2"]
        assert got["disabled"] is True
    else:
        assert got["done"] == [*asked, "focus signout"]
        assert got["disabled"] is False
        assert got["msg"]["className"] == "msg err"  # hidden without it
        maybe = " You may still be signed in: please try again."
        said = {
            503: "Sign out failed (503).",
            None: "No answer from the server." + maybe,  # it may have been done
            "no csrf": "Sign out did not go through." + maybe,  # never asked for
        }
        assert got["msg"]["textContent"] == said[status]


@needs_node
@pytest.mark.parametrize(
    "lang, status, says, said",
    [
        (
            "fr",
            401,
            "Invalid current password",
            "Le mot de passe actuel est incorrect.",
        ),
        ("fr", 400, "Something new", "Something new"),  # shown as it came
        ("fr", 400, "constructor", "constructor"),
        ("fr", 503, "", "Le changement a échoué (503)."),
        ("fr", None, "", "Pas de réponse du serveur. Veuillez réessayer."),
        ("en", 401, "Invalid current password", "Invalid current password"),
        ("en", None, "", "No answer from the server. Please try again."),
    ],
)
def test_what_a_refused_password_change_says(tmp_path, lang, status, says, said):
    then = f"""(async () => {{
      SAYS.detail = {json.dumps(says)};
      for (const id of ["old", "pw", "pw2"])
        document.getElementById(id).value = "long enough to be tried";
      await els.f.on.submit({{ preventDefault() {{}} }});
      els["signout-msg"] = els.msg;
    }})()"""
    assert (
        _in_node(tmp_path, then, status=status, lang=lang)["msg"]["textContent"] == said
    )


# --- the page itself ------------------------------------------------------------------

_LONG = "a-rather-long-name" * 3 + "@example.com"


class _Page(HTMLParser):
    """The elements of a page, as ``(tag, attributes)``."""

    def __init__(self, html: str):
        super().__init__()
        self.found: list[tuple[str, dict]] = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.found.append((tag, dict(attrs)))


def _whole_page(client) -> str:
    """The account page with the cards of passkeys and of deleting the account."""
    return _signed_in(client).get("/auth/account").text


_EVERY_CARD = {"signup": {"email_code": True}, "passkeys": {"enabled": True}}


def test_the_page_has_one_title_and_leaves_the_focus_alone(make_client):
    html = _whole_page(make_client(**_EVERY_CARD))
    page = _Page(html).found
    assert [tag for tag, _ in page].count("h1") == 1
    assert sum(attrs.get("class") == "card" for _, attrs in page) >= 3
    # A reader starts at the top, and a phone's keyboard stays down.
    assert not [tag for tag, attrs in page if "autofocus" in attrs]


def test_the_cards_are_apart_whatever_stands_between_them(make_client):
    html = _whole_page(make_client(**_EVERY_CARD))
    assert re.search(r"</div>\s*<(style|script)", html)  # so "+" would not do
    assert ".card~.card{margin-top:16px}" in html


def test_a_long_address_wraps(make_client):
    html = render_account_page(email=_LONG)
    assert f'<p class="sub">Signed in as {_LONG}</p>' in html
    [rule] = re.findall(r"^\.sub\{(.*?)\}", html, re.S | re.M)
    assert "overflow-wrap:anywhere" in rule


def test_the_account_page_is_in_the_browser_s_language(make_client):
    client = _signed_in(make_client())
    french = {"Accept-Language": "fr-CH, fr;q=0.9, en;q=0.8"}
    html = client.get("/auth/account", headers=french).text
    assert '<html lang="fr">' in html and "<title>Votre compte</title>" in html
    for text in (
        "Se déconnecter",
        "Mot de passe actuel",
        "Votre nom d&#x27;utilisateur",
    ):
        assert text in html, text
    for text in (
        "Sign out",
        "Current password",
        ">Show<",
        "Back to apps",
        "Signed in as",
    ):
        assert text not in html, text
    assert '<html lang="en">' in client.get("/auth/account").text


@pytest.mark.parametrize("email_code", [True, False])
def test_the_sign_in_page_is_in_the_browser_s_language(make_client, email_code):
    client = make_client(signup={"email_code": email_code})
    html = client.get("/auth/login", headers={"Accept-Language": "fr"}).text
    assert '<html lang="fr">' in html and "<h1>Connexion</h1>" in html
    assert "Mot de passe oublié ?" in html and "Mot de passe</label>" in html
    for text in ("Password", "Forgot", "Access your apps", "No account?", ">Show<"):
        assert text not in re.sub(r"<script>.*?</script>", "", html, flags=re.S), text


def test_every_server_sentence_with_a_translation_is_still_the_server_s():
    """A sentence reworded in the code would be shown in English without a sound."""
    package = Path(texts.__file__).parents[1]
    code = "".join(
        p.read_text("utf-8") for p in package.rglob("*.py") if p.name != "texts.py"
    )
    for sentence in texts.server_texts("fr"):
        assert sentence in code, sentence


def test_both_languages_say_the_same_things():
    assert texts._EN.keys() == texts._FR.keys()
    holes = lambda text: sorted(re.findall(r"\{\w+\}", text))  # noqa: E731
    for key in texts._EN:
        assert holes(texts._EN[key]) == holes(texts._FR[key]), key


def test_sign_in_again_comes_back_to_the_page_as_it_was_opened():
    from enlace_auth.passkeys.pages import render_account_section

    script = render_account_section(lang="en")
    assert "'/auth/login?next='" in script
    assert "encodeURIComponent(window.location.pathname + window.location.search)" in (
        script
    )
