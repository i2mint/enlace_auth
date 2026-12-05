"""OAuth routes with a mocked Authlib registry."""

import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import RedirectResponse

from enlace_auth.auth import SessionStore
from enlace_auth.auth.cookies import verify_cookie
from enlace_auth.config import OAuthProviderConfig

SIGNING_KEY = "oauth-signing-key-32bytes-minlen"


def _make_app(providers, user_store, session_store, *, userinfo=None):
    """Build a FastAPI app with the OAuth router and env vars set."""
    os.environ["G_ID"] = "fake-client-id"
    os.environ["G_SECRET"] = "fake-client-secret"
    from enlace_auth.auth.oauth import make_oauth_router

    # Patch Authlib's OAuth registry so we don't hit the network.
    fake_client = MagicMock()
    fake_client.authorize_redirect = AsyncMock(
        return_value=RedirectResponse("http://example.com/fake-authorize")
    )
    fake_client.authorize_access_token = AsyncMock(
        return_value={
            # Google's ID token always carries email_verified.
            "userinfo": userinfo
            or {"email": "alice@example.com", "email_verified": True}
        }
    )
    fake_registry = MagicMock()
    fake_registry.google = fake_client

    with patch(
        "enlace_auth.auth.oauth._build_oauth_registry", return_value=fake_registry
    ):
        router = make_oauth_router(
            providers=providers,
            session_store=session_store,
            user_store=user_store,
            signing_key=SIGNING_KEY,
            secure_cookies=False,
            # OAuth first-login creates the account; allow it in these tests.
            can_register=lambda _email: True,
        )

    app = FastAPI()
    app.include_router(router)
    return app, fake_client


def test_oauth_login_redirects():
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    users: dict = {}
    sessions = SessionStore({})
    app, _ = _make_app(providers, users, sessions)
    client = TestClient(app)
    r = client.get("/auth/login/google", follow_redirects=False)
    assert r.status_code in (302, 307)


def test_oauth_callback_creates_session_and_cookie():
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    users: dict = {}
    sessions = SessionStore({})
    app, _ = _make_app(providers, users, sessions)
    client = TestClient(app)

    r = client.get("/auth/callback/google")
    assert r.status_code == 200
    assert "alice@example.com" in users
    # A session cookie should be set, pointing at a valid session.
    set_cookie = r.headers.get("set-cookie", "")
    assert "enlace_session=" in set_cookie
    token = set_cookie.split("enlace_session=")[1].split(";")[0]
    sid = verify_cookie(token, SIGNING_KEY, salt="session")
    assert sid is not None
    assert sessions.get(sid) is not None


def test_no_providers_returns_none():
    from enlace_auth.auth.oauth import make_oauth_router

    assert (
        make_oauth_router(
            providers={},
            session_store=SessionStore({}),
            user_store={},
            signing_key=SIGNING_KEY,
        )
        is None
    )


def test_unverified_provider_email_is_refused():
    """An unverified address must not sign in as (or create) that account."""
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    users = {"alice@example.com": {"password_hash": "x", "created_at": 0}}
    sessions = SessionStore({})
    app, _ = _make_app(
        providers,
        users,
        sessions,
        userinfo={"email": "alice@example.com", "email_verified": False},
    )
    r = TestClient(app).get("/auth/callback/google")
    assert r.status_code == 401
    assert "enlace_session=" not in r.headers.get("set-cookie", "")
    assert sessions.list_all() == []


@pytest.mark.parametrize(
    "provider_cfg, claims, ok",
    [
        ({}, {"email": "alice@example.com"}, False),  # claim omitted, not trusted
        ({"trust_unverified_email": True}, {"email": "alice@example.com"}, True),
        ({}, {"email": "alice@example.com", "email_verified": "true"}, True),
        ({}, {"email": "alice@example.com", "email_verified": "false"}, False),
        (
            {"trust_unverified_email": True},
            {"email": "a@x.io", "email_verified": False},
            False,
        ),
    ],
)
def test_email_must_be_affirmed_unless_trusted(provider_cfg, claims, ok):
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET", **provider_cfg
        )
    }
    app, _ = _make_app(providers, {}, SessionStore({}), userinfo=claims)
    r = TestClient(app).get("/auth/callback/google")
    assert (r.status_code == 200) is ok


def test_github_preset_is_trusted_without_the_claim():
    from enlace_auth.auth.oauth import _email_trusted

    assert _email_trusted("github", None, {"email": "a@x.io"})
    assert not _email_trusted(
        "github", None, {"email": "a@x.io", "email_verified": False}
    )
    assert not _email_trusted("azure", None, {"email": "a@x.io"})


def test_verified_provider_email_signs_in():
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    users: dict = {}
    app, _ = _make_app(
        providers,
        users,
        SessionStore({}),
        userinfo={"email": "alice@example.com", "email_verified": True},
    )
    assert TestClient(app).get("/auth/callback/google").status_code == 200


@pytest.mark.parametrize(
    "email",
    [
        "kid@example.com/x",
        "kid@localhost",
        "ann <mallory@evil.com>",
        "kid@",
        "ann@\uff45xample.com",  # fullwidth e: valid only once folded
        "ann@bu\u0308cher.example",  # decomposed u-umlaut
        "a%41@example.com",  # the store refuses percent-escapes
        "ann@\u039a\u0391\u03a3-\u039a\u0391.gr",  # str.lower and IDNA disagree
    ],
)
def test_a_new_account_needs_an_address_registration_would_accept(email):
    """The provider's word is not enough to mint an account key that is no email."""
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    users: dict = {}
    app, _ = _make_app(
        providers,
        users,
        SessionStore({}),
        userinfo={"email": email, "email_verified": True},
    )
    r = TestClient(app).get("/auth/callback/google")
    assert r.status_code == 403, r.text
    assert users == {}


def test_a_valid_new_address_is_keyed_as_the_provider_spelled_it():
    """Validated, never folded: the key is the provider's spelling, lowercased."""
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    users: dict = {}
    app, _ = _make_app(
        providers,
        users,
        SessionStore({}),
        userinfo={"email": "Kid@XN--BCHER-KVA.example", "email_verified": True},
    )
    assert TestClient(app).get("/auth/callback/google").status_code == 200
    assert list(users) == ["kid@xn--bcher-kva.example"]


def test_an_existing_account_still_signs_in_whatever_its_key():
    """Only new keys are checked: an account made before still signs in."""
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    users = {
        "kid@corp.local": {
            "password_hash": None,
            "oauth_provider": "google",
            "created_at": 0,
        }
    }
    app, _ = _make_app(
        providers,
        users,
        SessionStore({}),
        userinfo={"email": "kid@corp.local", "email_verified": True},
    )
    assert TestClient(app).get("/auth/callback/google").status_code == 200


_SIGMA_KEY = "ann@\u03ba\u03b1\u03c2-\u03ba\u03b1.gr"  # lowercased with a final ς
_SIGMA_SPELLING = "ann@\u039a\u0391\u03a3-\u039a\u0391.gr"  # IDNA reads σ


def _sign_in(users, email, subject):
    providers = {
        "google": OAuthProviderConfig(
            client_id_env="G_ID", client_secret_env="G_SECRET"
        )
    }
    app, _ = _make_app(
        providers,
        users,
        SessionStore({}),
        userinfo={"email": email, "email_verified": True, "sub": subject},
    )
    return TestClient(app).get("/auth/callback/google")


def test_an_unlinked_account_is_not_opened_by_a_spelling_naming_another_mailbox():
    """Lowercasing the final capital sigma gives the key of a different mailbox."""
    users = {
        _SIGMA_KEY: {"password_hash": None, "oauth_provider": "google", "created_at": 0}
    }
    r = _sign_in(users, _SIGMA_SPELLING, "someone-else")
    assert r.status_code == 403, r.text
    assert "oauth_links" not in users[_SIGMA_KEY]  # not bound to that identity


def test_a_linked_account_is_guarded_by_its_subject_whatever_the_spelling():
    users = {
        _SIGMA_KEY: {
            "password_hash": None,
            "oauth_provider": "google",
            "oauth_links": {"google": "owner"},
            "created_at": 0,
        }
    }
    assert _sign_in(users, _SIGMA_SPELLING, "someone-else").status_code == 403
    assert _sign_in(users, _SIGMA_SPELLING, "owner").status_code == 200


def test_the_owner_of_an_unlinked_sigma_key_still_signs_in_with_its_spelling():
    """Sent exactly as keyed (a lowercase final ς), it names that mailbox: bound."""
    users = {
        _SIGMA_KEY: {"password_hash": None, "oauth_provider": "google", "created_at": 0}
    }
    assert _sign_in(users, _SIGMA_KEY, "owner").status_code == 200
    assert users[_SIGMA_KEY]["oauth_links"] == {"google": "owner"}


def test_an_unlinked_legacy_key_that_idna_only_folds_still_signs_in():
    """A fullwidth letter names the same mailbox lowercased or not: no refusal."""
    key = "a@\uff45xample.com"
    users = {key: {"password_hash": None, "oauth_provider": "google", "created_at": 0}}
    assert _sign_in(users, key, "owner").status_code == 200


def test_an_unlinked_record_with_empty_links_is_refused_for_a_misnaming_spelling():
    users = {
        _SIGMA_KEY: {
            "password_hash": None,
            "oauth_provider": "google",
            "oauth_links": {},
            "created_at": 0,
        }
    }
    assert _sign_in(users, _SIGMA_SPELLING, "someone-else").status_code == 403
