"""The sign-in page offers the outside providers whose keys are set, and no other."""

from __future__ import annotations

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import oauth

pytest.importorskip("authlib")

KEYS = {name: f"{name.upper()}_KEYS" for name in ("google", "github")}


@pytest.fixture
def sign_in(tmp_path, monkeypatch):
    """``sign_in(**env)``: a client of a platform with Google and GitHub configured."""
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "oauth-ready-key-32bytes-minimum!!")
    for keys in KEYS.values():
        monkeypatch.delenv(f"{keys}_ID", raising=False)
        monkeypatch.delenv(f"{keys}_SECRET", raising=False)
    (tmp_path / "apps").mkdir()

    def make(**env) -> TestClient:
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        config = PlatformConfig(
            apps_dir=tmp_path / "apps",
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(tmp_path / "platform")},
                "signup": {"email_code": True},
                "oauth": {
                    name: {
                        "client_id_env": f"{keys}_ID",
                        "client_secret_env": f"{keys}_SECRET",
                    }
                    for name, keys in KEYS.items()
                },
            },
        )
        return TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))

    return make


def _offered(client) -> set[str]:
    page = client.get("/auth/login", headers={"Accept": "text/html"}).text
    return {name for name in KEYS if f'href="/auth/login/{name}"' in page}


def test_a_provider_with_both_keys_is_offered(sign_in):
    keys = {f"{k}_{part}": "x" for k in KEYS.values() for part in ("ID", "SECRET")}
    assert _offered(sign_in(**keys)) == {"google", "github"}


@pytest.mark.parametrize("secret", [{}, {"GITHUB_KEYS_SECRET": ""}])
def test_one_that_lacks_a_key_is_not_and_the_log_says_which(sign_in, caplog, secret):
    client = sign_in(
        GOOGLE_KEYS_ID="x", GOOGLE_KEYS_SECRET="x", GITHUB_KEYS_ID="the-id", **secret
    )
    assert _offered(client) == {"google"}
    (said,) = [r.getMessage() for r in caplog.records if "auth.oauth." in r.msg]
    assert "github" in said and "client_secret_env" in said
    assert "client_id_env" not in said and "the-id" not in said


def test_its_address_still_says_that_it_is_not_available(sign_in):
    r = sign_in().get("/auth/login/github", headers={"Accept": "text/html"})
    assert r.status_code == 404 and "not available" in r.text


def test_none_is_offered_without_authlib(sign_in, monkeypatch):
    def missing():
        raise ImportError("authlib")

    monkeypatch.setattr(oauth, "_import_authlib", missing)
    client = sign_in(GOOGLE_KEYS_ID="x", GOOGLE_KEYS_SECRET="x")
    assert _offered(client) == set()
    assert client.get("/auth/login/google").status_code == 404


def test_a_platform_with_no_keys_does_not_need_authlib(sign_in, monkeypatch):
    def broken():
        raise AttributeError("an Authlib that does not import")

    monkeypatch.setattr(oauth, "_import_authlib", broken)
    assert oauth.ready_providers({}) == {}
    keys = {"client_id_env": "GITHUB_KEYS_ID", "client_secret_env": "GITHUB_KEYS_ID"}
    config = oauth.OAuthProviderConfig(**keys)
    assert oauth.ready_providers({"github": config}) == {}
