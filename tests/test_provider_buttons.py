"""The outside providers' buttons on a sign-in page without the email step, and the
doctor's warning about a provider whose keys are not set."""

from __future__ import annotations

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
ALL_SET = {env: "x" for keys in PROVIDERS.values() for env in keys.values()}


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


def _page(client, **headers) -> str:
    headers = {"Accept": "text/html", **headers}
    return client.get("/auth/login?next=/app/page/", headers=headers).text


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
