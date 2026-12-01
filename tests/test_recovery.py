"""Tests for the browser-facing auth pages and the password-recovery flow.

Exercises ``make_auth_router`` directly (no middleware) for the sign-in page,
the forgot/reset endpoints, single-use token semantics, and the shared page
renderers in ``enlace_auth.auth.pages``.
"""

from __future__ import annotations

import re

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from enlace_auth.auth import SessionStore, hash_password, pages
from enlace_auth.auth.routes import make_auth_router

KEY = "recovery-test-key-32bytes-minimum!!!"


def _make(users=None):
    """Build a TestClient over a bare auth router plus a capturing email sink."""
    users = {} if users is None else users
    sessions = SessionStore({})
    sent: list[dict] = []

    def sender(*, to, subject, body):
        sent.append({"to": to, "subject": subject, "body": body})

    router = make_auth_router(
        session_store=sessions,
        user_store=users,
        signing_key=KEY,
        secure_cookies=False,
        send_email=sender,
        reset_token_max_age=1800,
    )
    app = FastAPI()
    app.include_router(router)
    return TestClient(app), users, sent


def _make_shared(app="xa", password="letmein-long-enough"):
    """Build a TestClient over an auth router with one shared-password app."""
    sessions = SessionStore({})
    stored = hash_password(password)

    def shared_password_for(name):
        return stored if name == app else None

    router = make_auth_router(
        session_store=sessions,
        user_store={},
        signing_key=KEY,
        secure_cookies=False,
        shared_password_for=shared_password_for,
    )
    fastapi_app = FastAPI()
    fastapi_app.include_router(router)
    return TestClient(fastapi_app)


def _one_user():
    return {
        "alice@example.com": {
            "password_hash": hash_password("oldpw123-long-enough"),
            "created_at": 0,
        }
    }


def _token_from(sent: list[dict]) -> str:
    match = re.search(r"token=(\S+)", sent[-1]["body"])
    assert match, f"no token in email body: {sent[-1]['body']!r}"
    return match.group(1)


# --- sign-in page ----------------------------------------------------------


def test_login_page_renders():
    client, _, _ = _make()
    r = client.get("/auth/login")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "Sign in" in r.text and 'id="password"' in r.text


def test_login_page_threads_next_into_form():
    client, _, _ = _make()
    r = client.get("/auth/login", params={"next": "/xa/"})
    assert 'NEXT = "/xa/"' in r.text


def test_login_page_rejects_external_next():
    client, _, _ = _make()
    r = client.get("/auth/login", params={"next": "https://evil.example/x"})
    assert "evil.example" not in r.text  # open-redirect guarded


def test_forgot_password_page_renders():
    client, _, _ = _make()
    r = client.get("/auth/forgot-password")
    assert r.status_code == 200
    assert "reset" in r.text.lower()


# --- shared-login page -----------------------------------------------------


def test_shared_login_page_renders_for_known_app():
    client = _make_shared(app="xa")
    r = client.get("/auth/shared-login", params={"app": "xa"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert 'id="password"' in r.text
    assert 'APP = "xa"' in r.text
    assert "xa" in r.text


def test_shared_login_page_threads_next():
    client = _make_shared(app="xa")
    r = client.get("/auth/shared-login", params={"app": "xa", "next": "/xa/page"})
    assert 'NEXT = "/xa/page"' in r.text


def test_shared_login_page_rejects_external_next():
    client = _make_shared(app="xa")
    r = client.get(
        "/auth/shared-login",
        params={"app": "xa", "next": "https://evil.example/x"},
    )
    assert "evil.example" not in r.text


def test_shared_login_page_unknown_app_404():
    client = _make_shared(app="xa")
    r = client.get("/auth/shared-login", params={"app": "ghost"})
    assert r.status_code == 404
    assert "No such shared app" in r.text


def test_shared_login_page_missing_app_404():
    client = _make_shared(app="xa")
    r = client.get("/auth/shared-login")
    assert r.status_code == 404


def test_shared_login_page_redirects_when_already_authed():
    client = _make_shared(app="xa", password="letmein-long-enough")
    # Authenticate first (sets the shared_auth_xa cookie on the client).
    posted = client.post(
        "/auth/shared-login", json={"app": "xa", "password": "letmein-long-enough"}
    )
    assert posted.status_code == 200
    # Revisiting the form with the cookie present should bounce to next.
    r = client.get(
        "/auth/shared-login",
        params={"app": "xa", "next": "/xa/"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"].endswith("/xa/")  # newer httpx returns absolute


def test_shared_login_post_still_returns_json():
    client = _make_shared(app="xa", password="letmein-long-enough")
    ok = client.post(
        "/auth/shared-login", json={"app": "xa", "password": "letmein-long-enough"}
    )
    assert ok.status_code == 200 and ok.json()["ok"] is True
    bad = client.post(
        "/auth/shared-login", json={"app": "xa", "password": "wrong-long-enough"}
    )
    assert bad.status_code == 401


# --- reset request ---------------------------------------------------------


def test_reset_request_known_user_sends_link():
    client, _, sent = _make(_one_user())
    r = client.post("/auth/password-reset/request", json={"email": "alice@example.com"})
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert len(sent) == 1
    assert "/auth/reset-password?token=" in sent[0]["body"]


def test_reset_request_unknown_user_is_silent():
    client, _, sent = _make()
    r = client.post(
        "/auth/password-reset/request", json={"email": "nobody@example.com"}
    )
    # Same 200 response, but no email — so it can't be used to enumerate users.
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert sent == []


# --- reset confirm ---------------------------------------------------------


def test_reset_confirm_changes_password_and_signs_in():
    client, _, sent = _make(_one_user())
    client.post("/auth/password-reset/request", json={"email": "alice@example.com"})
    token = _token_from(sent)

    r = client.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": "brandnewpw-long-enough"},
    )
    assert r.status_code == 200
    assert "enlace_session" in r.cookies  # confirm logs the user straight in

    old = client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "oldpw123-long-enough"},
    )
    assert old.status_code == 401
    new = client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "brandnewpw-long-enough"},
    )
    assert new.status_code == 200


def test_reset_token_is_single_use():
    client, _, sent = _make(_one_user())
    client.post("/auth/password-reset/request", json={"email": "alice@example.com"})
    token = _token_from(sent)

    first = client.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": "firstnewpw-long-enough"},
    )
    assert first.status_code == 200
    # The same token no longer verifies — the password fingerprint changed.
    again = client.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": "secondpw99-long-enough"},
    )
    assert again.status_code == 400


def test_reset_confirm_rejects_garbage_token():
    client, _, _ = _make(_one_user())
    r = client.post(
        "/auth/password-reset/confirm",
        json={"token": "not-a-real-token", "new_password": "whatever123-long-enough"},
    )
    assert r.status_code == 400


def test_reset_confirm_rejects_short_password():
    client, _, sent = _make(_one_user())
    client.post("/auth/password-reset/request", json={"email": "alice@example.com"})
    token = _token_from(sent)
    r = client.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": "short-pw"},
    )
    assert r.status_code == 400


# --- reset page ------------------------------------------------------------


def test_reset_page_bad_token_shows_notice():
    client, _, _ = _make()
    r = client.get("/auth/reset-password", params={"token": "garbage"})
    assert r.status_code == 400
    assert "invalid or expired" in r.text.lower()


def test_reset_page_good_token_shows_form():
    client, _, sent = _make(_one_user())
    client.post("/auth/password-reset/request", json={"email": "alice@example.com"})
    token = _token_from(sent)
    r = client.get("/auth/reset-password", params={"token": token})
    assert r.status_code == 200
    assert "new password" in r.text.lower()


# --- open-redirect guard ---------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("/xa/", "/xa/"),
        ("//evil.com", "/"),
        ("https://evil.com", "/"),
        ("/ok?x=1", "/ok?x=1"),
        (None, "/"),
        ("", "/"),
    ],
)
def test_safe_next_guards_open_redirect(raw, expected):
    assert pages.safe_next(raw) == expected


# --- account page (self-service change password) ---------------------------


def _make_with_session(users):
    """Auth router plus a middleware that fakes an authenticated request.

    ``PlatformAuthMiddleware`` normally populates ``request.state.user_email``;
    the account page reads it. These tests exercise the page, not the
    middleware, so a two-line stand-in keeps them focused.
    """
    sessions = SessionStore({})
    router = make_auth_router(
        session_store=sessions,
        user_store=users,
        signing_key=KEY,
        secure_cookies=False,
    )
    app = FastAPI()

    @app.middleware("http")
    async def _fake_session(request, call_next):
        who = request.headers.get("x-test-user")
        if who:
            request.state.user_email = who
        return await call_next(request)

    app.include_router(router)
    return TestClient(app)


def test_account_page_redirects_anonymous_to_login():
    client = _make_with_session(_one_user())
    r = client.get("/auth/account", follow_redirects=False)
    assert r.status_code == 303
    # Comes back here after signing in, rather than dumping them at /.
    assert "next=%2Fauth%2Faccount" in r.headers["location"]


def test_account_page_renders_form_for_signed_in_user():
    client = _make_with_session(_one_user())
    r = client.get("/auth/account", headers={"x-test-user": "alice@example.com"})
    assert r.status_code == 200
    assert "Change your password" in r.text
    # All three fields, and the email shown so you know which account you're on.
    for field in ('id="old"', 'id="pw"', 'id="pw2"'):
        assert field in r.text
    assert "alice@example.com" in r.text


def test_account_page_escapes_the_email():
    users = {
        "<script>x</script>@e.com": {
            "password_hash": hash_password("p"),
            "created_at": 0,
        }
    }
    client = _make_with_session(users)
    r = client.get("/auth/account", headers={"x-test-user": "<script>x</script>@e.com"})
    assert "<script>x</script>" not in r.text
    assert "&lt;script&gt;" in r.text


# --- forgot-password honesty about email delivery --------------------------


def test_forgot_page_offers_the_form_when_email_is_configured():
    client, _, _ = _make()  # _make passes a real sender
    r = client.get("/auth/forgot-password")
    assert r.status_code == 200
    assert 'id="email"' in r.text


def test_forgot_page_says_so_when_no_email_sender_is_wired():
    """Without SMTP the link only reaches the log — don't promise an inbox."""
    router = make_auth_router(
        session_store=SessionStore({}),
        user_store=_one_user(),
        signing_key=KEY,
        secure_cookies=False,
        send_email=None,
    )
    app = FastAPI()
    app.include_router(router)
    r = TestClient(app).get("/auth/forgot-password")
    assert r.status_code == 200
    assert "admin" in r.text.lower()
    assert 'id="email"' not in r.text  # no form that can't do anything
    assert "inbox" not in r.text.lower()


def test_reset_request_response_is_identical_with_and_without_a_sender():
    """Delivery config may show on the page; it must not show in the response."""
    with_sender, _, _ = _make(_one_user())
    router = make_auth_router(
        session_store=SessionStore({}),
        user_store=_one_user(),
        signing_key=KEY,
        secure_cookies=False,
        send_email=None,
    )
    app = FastAPI()
    app.include_router(router)
    without_sender = TestClient(app)
    body = {"email": "alice@example.com"}
    a = with_sender.post("/auth/password-reset/request", json=body)
    b = without_sender.post("/auth/password-reset/request", json=body)
    assert (a.status_code, a.json()) == (b.status_code, b.json())


def test_long_lived_handoff_link_redeems_on_the_short_ttl_http_surface():
    """The point of embedding the expiry in the payload.

    The router is built with the 30-minute emailed-link default, but an admin
    mints a 72-hour link out-of-band. One verifier must honour both, or the
    no-SMTP onboarding path silently issues links that die in 30 minutes.
    """
    from enlace_auth.auth.reset_tokens import (
        DEFAULT_HANDOFF_TTL,
        mint_reset_token,
    )

    users = _one_user()
    client, _, _ = _make(users)  # reset_token_max_age=1800
    token = mint_reset_token(
        record=users["alice@example.com"],
        email="alice@example.com",
        signing_key=KEY,
        ttl_seconds=DEFAULT_HANDOFF_TTL,
    )
    assert (
        client.get("/auth/reset-password", params={"token": token}).status_code == 200
    )
    r = client.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": "chosen-by-alice"},
    )
    assert r.status_code == 200, r.text
    assert (
        client.post(
            "/auth/login",
            json={"email": "alice@example.com", "password": "chosen-by-alice"},
        ).status_code
        == 200
    )
