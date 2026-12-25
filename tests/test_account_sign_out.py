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
from urllib.parse import parse_qs, urlsplit

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth.pages import (
    render_account_page,
    render_login_page,
    render_reset_page,
)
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
    assert r.headers["location"] == (
        "/auth/login?login_required=1&next=%2Fauth%2Faccount"
    )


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
delete Object.hasOwn;  // a browser may be older than it
const done = [], els = {}, onWindow = {}, SAYS = globalThis.SAYS || {};
const TOGGLES = globalThis.TOGGLES || [], location = { hash: "" };
const document = {
  getElementById: (id) => els[id] ||= {
    id, on: {}, style: {}, addEventListener(kind, f) { this.on[kind] = f; },
    focus() { done.push("focus " + id); },
  },
  querySelectorAll: () => TOGGLES,
};
const window = {
  addEventListener(kind, f) { onWindow[kind] = f; },
  location: {
    replace: (to) => done.push("leave " + to), assign: (to) => done.push("go " + to),
    reload: () => done.push("reload"),
  },
};
const fetch = async (url, o = {}) => {
  const token = (o.headers || {})["X-CSRF-Token"] || "";
  done.push((o.method || "GET") + " " + url + " " + token);
  if (STATUS === "offline" || (STATUS === null && url !== "/auth/csrf"))
    throw new TypeError("Failed to fetch");
  const ok = STATUS === 200 || (url === "/auth/csrf" && STATUS !== "no csrf");
  const says = async () => {
    if (STATUS === "odd csrf") throw new SyntaxError("Unexpected token '<'");
    return { csrf: "tok", ...SAYS };
  };
  return { ok, status: ok ? 200 : STATUS, json: says };
};
"""


def _in_node(
    tmp_path, then: str, *, status=200, lang="en", html=None, first=""
) -> dict:
    """What the script of the account page (or *html*) did, after *then* (JavaScript
    giving a promise); *first* runs before it."""
    html = html or render_account_page(
        email=_EMAIL, next_url="/studio/?a=1&b=2", lang=lang
    )
    [script] = re.findall(r"<script>(.*?)</script>", html, re.S)
    (tmp_path / "page.js").write_text(
        f"const STATUS = {json.dumps(status)};{first}{_STAND_IN}{script}\n"
        f"({then}).then(() => console.log(JSON.stringify("
        "{done, disabled: els.signout?.disabled, msg: els['signout-msg'],"
        " said: els.msg?.textContent, looks: els.msg?.className,"
        " button: els.submit?.textContent, stuck: els.submit?.disabled,"
        " toggles: TOGGLES})));"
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
# None: no answer at all. The last two: no token to ask with.
@pytest.mark.parametrize("status", [200, 503, None, "no csrf", "odd csrf"])
def test_the_click(tmp_path, status):
    got = _in_node(tmp_path, "els.signout.on.click()", status=status)
    asked = ["GET /auth/csrf ", "POST /auth/logout tok"]
    if "csrf" in str(status):
        asked.pop()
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
            "odd csrf": "Sign out did not go through." + maybe,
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
        ("fr", 422, [{"msg": "a list"}], "Le changement a échoué (422)."),
        ("fr", 503, "", "Le changement a échoué (503)."),
        (
            "fr",
            None,
            "",
            "Pas de réponse du serveur. Votre mot de passe a peut-être été changé :"
            " déconnectez-vous, puis essayez le nouveau.",
        ),
        ("fr", 200, "", "Mot de passe changé."),
        ("en", 401, "Invalid current password", "Invalid current password"),
        (
            "en",
            None,
            "",
            "No answer from the server. Your password may have been changed:"
            " sign out, then try the new one.",
        ),
        (
            "en",
            504,  # the proxy's, without a word of the server
            "",
            "No answer from the server. Your password may have been changed:"
            " sign out, then try the new one.",
        ),
        ("en", 504, "The server's own", "The server's own"),
        ("en", "offline", "", "No answer from the server. Please try again."),
        ("fr", "offline", "", "Pas de réponse du serveur. Veuillez réessayer."),
        (
            "en",
            "no csrf",
            "",
            "Could not get a security token. Reload and retry.",
        ),
    ],
)
def test_what_a_refused_password_change_says(tmp_path, lang, status, says, said):
    then = f"""(async () => {{
      SAYS.detail = {json.dumps(says)};
      for (const id of ["old", "pw", "pw2"])
        document.getElementById(id).value = "long enough to be tried";
      await els.f.on.submit({{ preventDefault() {{}} }});
    }})()"""
    got = _in_node(tmp_path, then, status=status, lang=lang)
    assert got["said"] == said
    assert got["looks"] == ("msg ok" if status == 200 else "msg err")
    assert got["stuck"] == (status == 200)


_TYPED = """(async () => {{
  document.getElementById("old").value = "old";
  document.getElementById("pw").value = {pw};
  document.getElementById("pw2").value = {pw2};
  await els.f.on.submit({{ preventDefault() {{}} }});
}})()"""


@needs_node
@pytest.mark.parametrize(
    "pw, pw2, said",
    [
        ("a" * 20, "b" * 20, "The two new passwords don't match."),
        ("a" * 14, "a" * 14, "Use at least 15 characters."),
        (
            "\U0001f600" * 8,
            "\U0001f600" * 8,
            "Use at least 15 characters.",
        ),  # 8, not 16
    ],
)
def test_what_is_wrong_with_a_new_password_is_said_first(tmp_path, pw, pw2, said):
    then = _TYPED.format(pw=json.dumps(pw), pw2=json.dumps(pw2))
    got = _in_node(tmp_path, then)
    assert got["said"] == said and got["done"] == []


@needs_node
@pytest.mark.parametrize("typed, sent", [("\U0001f600" * 8, 0), ("\U0001f600" * 15, 1)])
def test_the_reset_page_counts_characters_too(tmp_path, typed, sent):
    then = f"""(async () => {{
      for (const id of ["pw", "pw2"])
        document.getElementById(id).value = {json.dumps(typed)};
      await els.f.on.submit({{ preventDefault() {{}} }});
    }})()"""
    got = _in_node(tmp_path, then, html=render_reset_page(token="t"), status=400)
    assert len([d for d in got["done"] if d.startswith("POST")]) == sent


@needs_node
@pytest.mark.parametrize(
    "status, says, said",
    [
        (401, "Invalid credentials", "Adresse ou mot de passe incorrect."),
        (503, "", "La connexion a échoué (503)."),
        ("offline", "", "Pas de réponse du serveur. Veuillez réessayer."),
        (502, "", "Pas de réponse du serveur. Veuillez réessayer."),
        (None, "", "Pas de réponse du serveur. Veuillez réessayer."),
        (
            "no csrf",
            "",
            "Impossible d'obtenir un jeton de sécurité."
            " Rechargez la page et réessayez.",
        ),
        (
            "odd csrf",
            "",
            "Impossible d'obtenir un jeton de sécurité."
            " Rechargez la page et réessayez.",
        ),
        (200, "", None),
    ],
)
def test_what_a_refused_sign_in_says(tmp_path, status, says, said):
    then = f"""(async () => {{
      SAYS.detail = {json.dumps(says)};
      document.getElementById("email").value = "ann@example.com";
      document.getElementById("password").value = "pw";
      const answer = els.f.on.submit({{ preventDefault() {{}} }});
      done.push(els.submit.textContent);
      await answer;
    }})()"""
    html = render_login_page(next_url="/studio/", lang="fr")
    got = _in_node(tmp_path, then, status=status, html=html)
    assert "Connexion…" in got["done"]
    if said is None:
        assert got["done"][-1] == "go /studio/"
    else:
        assert (got["said"], got["looks"]) == (said, "msg err")
        assert (got["button"], got["stuck"]) == ("Se connecter", False)


@needs_node
def test_the_button_that_shows_a_password(tmp_path):
    [button] = [
        attrs
        for _, attrs in _Page(render_login_page(lang="fr")).found
        if attrs.get("class") == "pw-toggle"
    ]
    camel = {
        re.sub(r"-(\w)", lambda m: m[1].upper(), k[5:]): v
        for k, v in button.items()
        if k.startswith("data-")
    }
    first = f"""
    globalThis.TOGGLES = [{{
      dataset: {json.dumps(camel)}, on: {{}},
      addEventListener(kind, f) {{ this.on[kind] = f; }},
      setAttribute(name, value) {{ this[name] = value; }},
    }}];"""
    for presses, shown, label in (
        (1, "Masquer", "Masquer le mot de passe"),
        (2, "Afficher", "Afficher le mot de passe"),
    ):
        then = f"""(async () => {{
          document.getElementById("password").type = "password";
          for (let i = 0; i < {presses}; i++) TOGGLES[0].on.click();
          done.push(els.password.type);
        }})()"""
        html = render_login_page(lang="fr")
        got = _in_node(tmp_path, then, html=html, first=first)
        assert got["done"] == ["text" if presses == 1 else "password"]
        [toggle] = got["toggles"]
        assert (toggle["textContent"], toggle["aria-label"]) == (shown, label)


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


def test_what_the_server_refuses_with_has_a_translation(make_client, tmp_path):
    """A sentence reworded in the code would be shown in English without a sound."""
    from enlace_auth.auth.passwords import password_problem
    from enlace_auth.passkeys.core import PasskeyPolicy

    client = make_client()
    said = set()

    def refused(path, body, status, **kw):
        r = _post(client, path, body) if not kw else client.post(path, json=body)
        assert r.status_code == status, r.text
        said.add(r.json()["detail"])

    wrong = {"email": _EMAIL, "password": "not it at all"}
    change = {"old_password": "not it", "new_password": "a new one, long enough"}
    refused("/auth/login", wrong, 401)
    refused("/auth/login", wrong, 403, without_token=True)
    refused("/auth/me/password", change, 401)
    _signed_in(client)
    refused("/auth/me/password", change, 401)
    client.cookies.clear()
    users = make_file_store_factory(str(tmp_path / "platform"))("users")
    users[_EMAIL] = {**users[_EMAIL], "disabled_at": 1}
    refused("/auth/login", {"email": _EMAIL, "password": _PASSWORD}, 403)
    said.add(password_problem("a long enough password", breached=lambda pw: True))
    policy = PasskeyPolicy(required=[_EMAIL], count=lambda email: 1, enforce_from=1)
    said.add(policy.refusal(_EMAIL, "password"))
    # and what the script itself says, on whatever page it runs
    said |= set(re.findall(r"new Error\('(.*?)'\)", render_login_page()))
    assert said == texts.server_texts("fr").keys()


def test_a_cache_keeps_the_languages_apart(make_client):
    assert "Accept-Language" in make_client().get("/auth/login").headers["vary"]


def test_two_accounts_proposed_one_name_are_told_apart(
    make_client, tmp_path, monkeypatch
):
    client = make_client()
    users = make_file_store_factory(str(tmp_path / "platform"))("users")
    twin = "ann@other.example"
    users[twin] = dict(users[_EMAIL])
    seen = []
    for email in (_EMAIL, twin, _EMAIL):
        client.cookies.clear()
        r = _post(client, "/auth/login", {"email": email, "password": _PASSWORD})
        assert r.status_code == 200
        html = client.get("/auth/handles/choose").text
        name = client.get("/auth/handles/me").json()["handle"]
        seen.append((name, re.search(r'const WHOSE = "(\w{64})";', html)[1]))
        assert email not in html
    assert seen[0] == seen[2] and seen[0][0] == seen[1][0] and seen[0][1] != seen[1][1]

    # Nobody can work it out from an address: the platform's key is in it.
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "another-test-key-thirtytwobytes-long!")
    html = _signed_in(make_client()).get("/auth/handles/choose").text
    assert re.search(r'const WHOSE = "(\w{64})";', html)[1] not in dict(seen).values()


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
