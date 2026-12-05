"""``request.state.user_slug``: the account's per-user directory name, for apps.

enlace.identity.user_slug of the email: injective, so apps need not build a lossy
readable name (i2mint/enlace#109).
"""

from __future__ import annotations

import hashlib

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from tests.test_admin import _SIGNING_KEY, _csrf, _register

_SERVER = (
    "from fastapi import FastAPI, Request\napp = FastAPI()\n"
    "@app.get('/me')\ndef me(request: Request):\n"
    "    return {'slug': request.state.user_slug}\n"
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    apps_dir = tmp_path / "apps"
    for name, toml in {
        "pub": 'access = "public"\n',
        "priv": 'access = "protected:user"\n',
    }.items():
        (apps_dir / name).mkdir(parents=True)
        (apps_dir / name / "server.py").write_text(_SERVER)
        (apps_dir / name / "app.toml").write_text(toml)
    monkeypatch.setenv("ENLACE_SIGNING_KEY", _SIGNING_KEY)
    config = PlatformConfig(
        apps_dir=apps_dir,
        auth={
            "enabled": True,
            "secure_cookies": False,
            "registration_open": True,
            "stores": {"backend": "file", "path": str(tmp_path / "platform")},
        },
    )
    return TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))


def _sign_in(client, email):
    r = _register(client, email, "password-123-long-enough", _csrf(client))
    assert r.status_code == 200


def _sha(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()


@pytest.mark.parametrize("app", ["pub", "priv"])
def test_a_signed_in_account_gets_its_slug(client, app):
    _sign_in(client, "ann@x.io")
    assert client.get(f"/api/{app}/me").json() == {"slug": _sha("ann@x.io")}


def test_lookalike_accounts_get_different_slugs(client):
    _sign_in(client, "a+b@x.io")
    first = client.get("/api/priv/me").json()["slug"]
    client.cookies.clear()
    _sign_in(client, "a-b@x.io")
    assert client.get("/api/priv/me").json()["slug"] != first


def test_anonymous_gets_none(client):
    assert client.get("/api/pub/me").json() == {"slug": None}


def test_a_forged_header_sets_nothing(client):
    r = client.get("/api/pub/me", headers={"X-User-Slug": "f" * 64})
    assert r.json() == {"slug": None}


def test_a_session_with_a_non_string_email_gets_no_slug_and_no_500():
    from enlace_auth.auth.middleware import PlatformAuthMiddleware

    state = {}
    session = {"user_id": "u1", "email": 123}
    PlatformAuthMiddleware._set_identity(_NoGroups(), state, session)
    assert state["user_slug"] is None


class _NoGroups:
    _groups_of = None
