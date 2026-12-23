"""Sign-in with GitHub for an account whose profile shows no address.

GitHub's ``/user`` leaves ``email`` null unless the person made it public. The address
is then the one that ``/user/emails`` marks primary and verified. The real Authlib
client runs here; only the wire is ours.
"""

from __future__ import annotations

import importlib
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("authlib")

from fastapi import FastAPI  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from enlace_auth.auth import oauth  # noqa: E402
from enlace_auth.auth.sessions import SessionStore  # noqa: E402
from enlace_auth.config import OAuthProviderConfig  # noqa: E402

KEY = "github-address-key-32bytes-minimum!"
ANN, OLD = "ann@example.com", "ann.old@example.com"
SHOWN_NONE = {"id": 42, "login": "ann", "email": None}
ADDRESSES = [
    {"email": OLD, "primary": False, "verified": True, "visibility": None},
    {"email": ANN, "primary": True, "verified": True, "visibility": "private"},
]


def _http_library(client):
    """The library Authlib's *client* speaks HTTP with: httpx, or httpx2 where it is."""
    speaks = next(c for c in client.client_cls.__mro__ if c.__name__ == "AsyncClient")
    return importlib.import_module(speaks.__module__.partition(".")[0])


@pytest.fixture
def github(monkeypatch):
    """``sign_in(user=, emails=, users=, **config) -> (response, users, asked)``."""
    monkeypatch.setenv("GH_ID", "id")
    monkeypatch.setenv("GH_SECRET", "secret")

    def sign_in(*, user=SHOWN_NONE, emails=ADDRESSES, users=None, admins=(), **config):
        users, asked = {} if users is None else users, []

        def answer(request, http):
            asked.append(request.url.path)
            if request.url.path.endswith("/access_token"):
                return http.Response(
                    200, json={"access_token": "t", "token_type": "bearer"}
                )
            assert request.headers["authorization"] == "Bearer t"
            body = emails if request.url.path.endswith("/emails") else user
            if isinstance(body, int):
                return http.Response(body, json={"message": "no"})
            return http.Response(200, json=body)

        build = oauth._build_oauth_registry

        def over_our_wire(providers):
            registry = build(providers)
            client = registry.github
            http = _http_library(client)
            client.client_kwargs["transport"] = http.MockTransport(
                lambda request: answer(request, http)
            )
            return registry

        monkeypatch.setattr(oauth, "_build_oauth_registry", over_our_wire)
        app = FastAPI()
        app.include_router(
            oauth.make_oauth_router(
                providers={
                    "github": OAuthProviderConfig(
                        client_id_env="GH_ID", client_secret_env="GH_SECRET", **config
                    )
                },
                session_store=SessionStore({}),
                user_store=users,
                signing_key=KEY,
                secure_cookies=False,
                can_register=lambda email: True,
                admin_emails=admins,
            )
        )
        monkeypatch.setattr(oauth, "_build_oauth_registry", build)
        browser = TestClient(app, follow_redirects=False)
        away = browser.get("/auth/login/github").headers["location"]
        state = parse_qs(urlsplit(away).query)["state"][0]
        r = browser.get(f"/auth/callback/github?code=c&state={state}")
        return r, users, asked

    return sign_in


def test_the_primary_verified_address_signs_in(github):
    r, users, asked = github()
    assert r.status_code == 200 and r.json()["email"] == ANN
    assert list(users) == [ANN]
    assert users[ANN]["oauth_links"] == {"github": "42"}
    assert users[ANN]["email_verified_by_provider"] is True
    assert asked[-1] == "/user/emails"


def test_it_opens_the_account_it_opened_before(github):
    _, users, _ = github(user={**SHOWN_NONE, "email": ANN})
    r, users, _ = github(users=users)
    assert r.status_code == 200 and list(users) == [ANN]


def test_an_admin_can_sign_in_so(github):
    r, users, _ = github(admins=[ANN])
    assert r.status_code == 200 and list(users) == [ANN]


def test_a_public_address_is_taken_as_before(github):
    r, _, asked = github(user={**SHOWN_NONE, "email": OLD})
    assert r.json()["email"] == OLD and "/user/emails" not in asked


@pytest.mark.parametrize(
    "emails",
    [
        [],
        [{"email": ANN, "primary": True, "verified": False}],
        [{"email": OLD, "primary": False, "verified": True}],
        [{"email": ANN, "primary": "true", "verified": "true"}],
        [{"email": None, "primary": True, "verified": True}, "odd"],
        {"message": "odd"},
        403,
        404,
        500,
    ],
)
def test_without_such_an_address_nobody_signs_in(github, emails):
    r, users, _ = github(emails=emails)
    assert r.status_code == 401 and users == {}
    assert "enlace_session" not in r.headers.get("set-cookie", "")


@pytest.mark.parametrize("user", [500, {"email": None}, {"id": None, "email": None}])
def test_an_identity_the_provider_does_not_name_is_not_signed_in(github, user):
    r, users, asked = github(user=user)
    assert r.status_code == 401 and users == {} and "/user/emails" not in asked


def test_another_identity_does_not_open_a_linked_account(github):
    users = {ANN: {"password_hash": None, "oauth_links": {"github": "7"}}}
    r, _, _ = github(users=users)
    assert r.status_code == 403


def test_a_password_account_is_not_opened(github):
    r, _, _ = github(users={ANN: {"password_hash": "h"}})
    assert r.status_code == 403


def test_a_server_of_another_name_is_not_asked(github):
    r, users, asked = github(userinfo_url="https://ghe.example.com/api/v3/user")
    assert r.status_code == 401 and users == {}
    assert not [path for path in asked if path.endswith("/emails")]
