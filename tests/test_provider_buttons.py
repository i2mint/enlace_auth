"""The outside providers' buttons on a sign-in page without the email step, and the
doctor's warning about a provider whose keys are not set."""

from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from enlace.doctor import PASS, WARN
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.diagnostics import check_oauth_importable

pytest.importorskip("authlib")

PROVIDERS = {
    name: {
        "client_id_env": f"{name.upper()}_KEYS_ID",
        "client_secret_env": f"{name.upper()}_KEYS_SECRET",
    }
    for name in ("google", "github")
}
#: Both keys of both providers.
ALL_SET = {env: f"the-{env}" for keys in PROVIDERS.values() for env in keys.values()}


@pytest.fixture
def sign_in(tmp_path, monkeypatch):
    """``sign_in(signup=..., **env)``: a client of a platform with two providers."""
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "provider-buttons-key-32-bytes-min!!")
    monkeypatch.delenv("ENLACE_SMTP_HOST", raising=False)
    for name in ALL_SET:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "apps").mkdir()

    def make(*, signup, **env) -> TestClient:
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        config = PlatformConfig(
            apps_dir=tmp_path / "apps",
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(tmp_path / "platform")},
                "signup": signup,
                "oauth": PROVIDERS,
            },
        )
        return TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))

    return make


def _page(client, next_url="/app/page/", **headers) -> str:
    headers = {"Accept": "text/html", **headers}
    return client.get("/auth/login", params={"next": next_url}, headers=headers).text


#: A browser, as far as the sign-in page's scripts look at one while it loads.
_BROWSER = """
const location = {hash: %s, pathname: '/auth/login', search: ''};
const history = {replaceState: (_s, _t, url) => {
  location.hash = url.includes('#') ? url.slice(url.indexOf('#')) : '';
}};
const links = %s.map(href => ({dataset: {oauth: href}, href}));
const element = () => new Proxy({dataset: {}, style: {}}, {
  get: (o, k) => k in o ? o[k] : () => undefined,
  set: (o, k, v) => { o[k] = v; return true; },
});
const document = {
  querySelectorAll: q => q === 'a[data-oauth]' ? links : [],
  getElementById: element, querySelector: element,
  addEventListener: () => {}, cookie: '',
};
const window = {location, document, addEventListener: () => {}};
"""


def _after_loading(html: str, fragment: str) -> tuple[list[str], str]:
    """Where the provider buttons of *html* lead once its scripts have run, in one scope
    as in a browser, on a page opened with *fragment*; and the fragment that is left."""
    hrefs = re.findall(r'data-oauth="([^"]+)"', html)
    scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
    said = (
        "process.stdout.write(JSON.stringify([links.map(a => a.href), location.hash]));"
    )
    browser = _BROWSER % (json.dumps(fragment), json.dumps(hrefs))
    out = subprocess.run(
        ["node", "-e", "\n".join([browser, *scripts, said])],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert out.returncode == 0, out.stderr
    links, left = json.loads(out.stdout)
    return links, left


needs_node = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is not installed"
)


@needs_node
@pytest.mark.parametrize("email_code", [False, None, True])
def test_the_token_of_an_invitation_is_not_sent_with_a_button(sign_in, email_code):
    """The server and its logs never see it, with the email step or without."""
    html = _page(sign_in(signup={"email_code": email_code}, **ALL_SET))
    for fragment, left in [("#invite=T0KEN", ""), ("#a=1&invite=T0KEN", "#a=1")]:
        links, now = _after_loading(html, fragment)
        want = "%2Fapp%2Fpage%2F" + left.replace("#", "%23").replace("=", "%3D")
        assert now == left and links == [
            f"/auth/login/{name}?next={want}" for name in ("github", "google")
        ]


@needs_node
def test_a_button_carries_the_fragment_of_the_page_asked_for(sign_in):
    html = _page(sign_in(signup={"email_code": False}, **ALL_SET))
    links, left = _after_loading(html, "#state=abc")
    assert left == "#state=abc"
    assert links[0] == "/auth/login/github?next=%2Fapp%2Fpage%2F%23state%3Dabc"


def test_what_next_says_stays_a_text_in_the_script(sign_in):
    client = sign_in(signup={"email_code": False}, **ALL_SET)
    html = _page(client, next_url="/a</script><script>alert(1)//\"';")
    assert "<script>alert(1)" not in html and html.count("data-oauth=") == 2


def test_the_note_is_of_the_app_the_person_comes_for(sign_in, tmp_path):
    (tmp_path / "apps" / "studio").mkdir()
    (tmp_path / "apps" / "studio" / "server.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n"
    )
    signup = {"email_code": False, "default": "closed", "apps": {"studio": "open"}}
    client = sign_in(signup=signup, **ALL_SET)
    assert "Continuing creates your account" in _page(client, next_url="/studio/")
    assert "Accounts are created by" in _page(client, next_url="/elsewhere/")


def test_a_page_with_the_email_step_has_one_set_of_buttons_and_its_own_note(sign_in):
    signup = {"email_code": True, "default": "open"}
    html = _page(sign_in(signup=signup, **ALL_SET))
    assert html.count("data-oauth=") == 2 and html.count("New here?") == 1
    assert "Enter your email to create an account" in html


@pytest.mark.parametrize("email_code", [False, None])
def test_the_buttons_are_there_without_the_email_step(sign_in, email_code):
    client = sign_in(signup={"email_code": email_code}, **ALL_SET)
    html = _page(client)
    assert all(f'href="/auth/login/{name}"' in html for name in PROVIDERS)
    assert "Continue with email" not in html
    # Each once, and it carries where the person is going, the fragment included.
    assert html.count("data-oauth=") == 2
    assert 'const NEXT = "/app/page/";' in html.split("data-oauth=")[-1]
    assert "encodeURIComponent(nextUrl(NEXT))" in html
    # The password form is the first thing to fill in, and not folded.
    assert "<details" not in html and "autofocus" in html


def test_a_page_with_neither_is_as_it_was(sign_in):
    html = _page(sign_in(signup={"email_code": False}))
    assert "data-oauth" not in html and "Accounts are created by" in html


@pytest.mark.parametrize(
    "mode, says",
    [
        ("open", "Continuing creates your account. For people aged 15 and over."),
        ("invite", "Sign-up here is by invitation."),
        ("closed", "Accounts are created by the platform admin."),
    ],
)
def test_the_buttons_say_who_may_sign_up(sign_in, mode, says):
    signup = {"email_code": False, "default": mode, "terms_url": "/terms"}
    html = _page(sign_in(signup=signup, **ALL_SET))
    assert html.count(says) == 1 and html.count("New here?") <= 1
    assert html.count("No account?") == (mode == "closed")
    assert ('href="/terms"' in html) == (mode != "closed")


def test_the_buttons_speak_french(sign_in):
    signup = {"email_code": False, "default": "open"}
    html = _page(sign_in(signup=signup, **ALL_SET), **{"Accept-Language": "fr"})
    assert "Continuer avec Google" in html and "Continuer crée votre compte" in html
    assert "New here?" not in html


@pytest.mark.parametrize("keys", [ALL_SET, {**ALL_SET, "GITHUB_KEYS_SECRET": ""}])
def test_the_doctor_warns_of_a_provider_that_lacks_a_key(monkeypatch, keys):
    for name, value in keys.items():
        monkeypatch.setenv(name, value)
    config = PlatformConfig(auth={"enabled": True, "oauth": PROVIDERS})
    (check,) = check_oauth_importable(config)
    if keys is ALL_SET:
        assert check.status == PASS and "github, google" in check.detail
    else:
        assert check.status == WARN
        assert "[auth.oauth.github] lacks" in check.detail
        assert "client_secret_env" in check.detail
        assert "client_id_env" not in check.detail and "google" not in check.detail
    assert not any(value in check.detail for value in ALL_SET.values())
