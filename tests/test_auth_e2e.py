"""End-to-end test for the auth + stores pipeline.

Builds a platform with two apps — one public, one ``protected:user`` — and
exercises register/login/protected-access/store-roundtrip/logout through a
live ``TestClient``.
"""

from __future__ import annotations

import textwrap

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from tests.signup_helpers import sign_up
from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import hash_password


def _make_apps(apps_dir):
    """Write two apps: one public, one protected, plus one shared-password."""
    public = apps_dir / "public_app"
    public.mkdir()
    (public / "server.py").write_text(
        textwrap.dedent(
            """
            from fastapi import FastAPI, Request
            app = FastAPI()
            @app.get("/ping")
            def ping():
                return {"ok": True}
            @app.get("/who")
            def who(request: Request):
                return {"user_id": getattr(request.state, "user_id", None)}
            """
        ).strip()
    )

    private = apps_dir / "private_app"
    private.mkdir()
    (private / "server.py").write_text(
        textwrap.dedent(
            """
            from fastapi import FastAPI, Request
            app = FastAPI()
            @app.get("/me")
            def me(request: Request):
                store = getattr(request.state, "store", None)
                return {
                    "user_id": request.state.user_id,
                    "email": getattr(request.state, "user_email", None),
                    "store_kind": type(store).__name__ if store is not None else None,
                }
            """
        ).strip()
    )
    (private / "app.toml").write_text('access = "protected:user"\n')

    shared = apps_dir / "shared_app"
    shared.mkdir()
    (shared / "server.py").write_text(
        textwrap.dedent(
            """
            from fastapi import FastAPI
            app = FastAPI()
            @app.get("/peek")
            def peek():
                return {"ok": True}
            """
        ).strip()
    )
    (shared / "app.toml").write_text(
        'access = "protected:shared"\nshared_password_env = "SHARED_APP_PW"\n'
    )


@pytest.fixture
def e2e_client(tmp_path, monkeypatch):
    apps_dir = tmp_path / "apps"
    apps_dir.mkdir()
    _make_apps(apps_dir)

    # Signing key + shared password hash live in env vars.
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "e2e-key-32bytes-minimumlength!!!")
    monkeypatch.setenv("SHARED_APP_PW", hash_password("open-sesame-long-enough"))

    platform_store = tmp_path / "platform_store"
    user_data = tmp_path / "user_data"

    config = PlatformConfig(
        apps_dir=apps_dir,
        auth={
            "enabled": True,
            "secure_cookies": False,
            # The e2e flow exercises self-registration end to end.
            "registration_open": True,
            "stores": {"backend": "file", "path": str(platform_store)},
        },
        stores={"user_data": {"backend": "file", "path": str(user_data)}},
    )
    config = discover_apps(config)
    app = build_backend(config, plugins=[auth_plugin])
    return TestClient(app)


def _csrf_pair(client: TestClient) -> tuple[str, str]:
    """GET /auth/csrf so the server issues a CSRF cookie, then extract it."""
    r = client.get("/auth/csrf")
    assert r.status_code == 200
    signed = client.cookies.get("enlace_csrf")
    assert signed is not None
    from enlace_auth.auth.cookies import verify_cookie

    raw = verify_cookie(signed, "e2e-key-32bytes-minimumlength!!!", salt="csrf")
    assert raw is not None
    return raw, signed


def test_public_app_accessible_without_login(e2e_client):
    r = e2e_client.get("/api/public_app/ping")
    assert r.status_code == 200
    assert r.json() == {"ok": True}


def test_protected_app_denied_without_session(e2e_client):
    r = e2e_client.get("/api/private_app/me")
    assert r.status_code == 401


def test_protected_app_html_navigation_lands_on_login(e2e_client):
    """A browser navigation to a gated app is redirected to the sign-in page."""
    r = e2e_client.get(
        "/api/private_app/me",
        headers={"Accept": "text/html"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith("/auth/login")
    assert "next=" in loc
    # Following the redirect renders the actual sign-in form.
    page = e2e_client.get(loc)
    assert page.status_code == 200
    assert "Sign in" in page.text


def test_register_login_access_store_logout(e2e_client):
    raw, _ = _csrf_pair(e2e_client)
    headers = {"X-CSRF-Token": raw}

    r = sign_up(
        e2e_client, "alice@example.com", "secretpw123-long-enough", csrf=headers
    )
    assert r.status_code == 200, r.text

    # Now a protected endpoint works.
    r = e2e_client.get("/api/private_app/me")
    assert r.status_code == 200
    body = r.json()
    assert body["user_id"] == "alice@example.com"

    # Store round-trip via the platform /api/{app}/store endpoint.
    r = e2e_client.put(
        "/api/private_app/store/settings",
        json={"value": {"color": "blue"}},
        headers=headers,
    )
    assert r.status_code == 200
    r = e2e_client.get("/api/private_app/store/settings")
    assert r.status_code == 200
    assert r.json()["value"] == {"color": "blue"}

    # Logout clears the session.
    r = e2e_client.post("/auth/logout", headers=headers)
    assert r.status_code == 200
    # Protected access now denied again.
    e2e_client.cookies.clear()
    r = e2e_client.get("/api/private_app/me")
    assert r.status_code == 401


def test_login_wrong_password_rejected(e2e_client):
    raw, _ = _csrf_pair(e2e_client)
    headers = {"X-CSRF-Token": raw}
    r = sign_up(e2e_client, "bob@example.com", "correct-pw-long-enough", csrf=headers)
    assert r.status_code == 200
    e2e_client.cookies.clear()
    raw, _ = _csrf_pair(e2e_client)
    headers = {"X-CSRF-Token": raw}
    r = e2e_client.post(
        "/auth/login",
        json={"email": "bob@example.com", "password": "wrong-long-enough"},
        headers=headers,
    )
    assert r.status_code == 401


def test_shared_password_flow(e2e_client):
    raw, _ = _csrf_pair(e2e_client)
    headers = {"X-CSRF-Token": raw}
    r = e2e_client.get("/api/shared_app/peek")
    assert r.status_code == 401

    r = e2e_client.post(
        "/auth/shared-login",
        json={"app": "shared_app", "password": "open-sesame-long-enough"},
        headers=headers,
    )
    assert r.status_code == 200

    r = e2e_client.get("/api/shared_app/peek")
    assert r.status_code == 200


def test_signed_in_browser_reaches_shared_form_without_a_redirect_loop(e2e_client):
    """A signed-in user opening a shared-password app gets that app's form.

    Regression: the middleware sent the browser to the USER sign-in page, which
    303s a signed-in visitor straight back to ``next``, which was denied again:
    an endless loop ("too many redirects"). Follow the redirects by hand so a
    loop fails here instead of hanging.
    """
    raw, _ = _csrf_pair(e2e_client)
    r = sign_up(
        e2e_client,
        "carol@example.com",
        "secretpw123-long-enough",
        csrf={"X-CSRF-Token": raw},
    )
    assert r.status_code == 200, r.text

    url = "/api/shared_app/peek"
    for _ in range(5):
        r = e2e_client.get(url, headers={"Accept": "text/html"}, follow_redirects=False)
        if r.status_code != 303:
            break
        url = r.headers["location"]
    else:
        pytest.fail(f"still redirecting after 5 hops, last to {url}")
    assert r.status_code == 200
    assert url.startswith("/auth/shared-login?app=shared_app")
    assert "shared password" in r.text


def test_identity_header_stripped(e2e_client):
    """A spoofed X-User-ID header must not leak into request.state.user_id."""
    r = e2e_client.get(
        "/api/public_app/who",
        headers={"X-User-ID": "attacker"},
    )
    assert r.status_code == 200
    # Public app sets no session, so user_id is None even with header present.
    assert r.json()["user_id"] is None


def test_password_recovery_end_to_end(e2e_client, caplog):
    """Forgot-password flow through the full stack, incl. the CSRF dance."""
    import logging
    import re

    raw, _ = _csrf_pair(e2e_client)
    headers = {"X-CSRF-Token": raw}

    reg = sign_up(
        e2e_client, "recover@example.com", "original-pw-long-enough", csrf=headers
    )
    assert reg.status_code == 200

    # Request a reset link — the console email sender logs it.
    with caplog.at_level(logging.WARNING, logger="enlace_auth.email"):
        req = e2e_client.post(
            "/auth/password-reset/request",
            json={"email": "recover@example.com"},
            headers=headers,
        )
    assert req.status_code == 200
    logged = "\n".join(rec.getMessage() for rec in caplog.records)
    match = re.search(r"token=(\S+)", logged)
    assert match, f"no reset link logged: {logged!r}"
    token = match.group(1)

    assert (
        e2e_client.get("/auth/reset-password", params={"token": token}).status_code
        == 200
    )

    confirm = e2e_client.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": "a-fresh-pw-long-enough"},
        headers=headers,
    )
    assert confirm.status_code == 200

    e2e_client.post("/auth/logout", headers=headers)
    bad = e2e_client.post(
        "/auth/login",
        json={"email": "recover@example.com", "password": "original-pw-long-enough"},
        headers=headers,
    )
    assert bad.status_code == 401
    good = e2e_client.post(
        "/auth/login",
        json={"email": "recover@example.com", "password": "a-fresh-pw-long-enough"},
        headers=headers,
    )
    assert good.status_code == 200


def test_the_launcher_learns_who_holds_a_shared_pass(e2e_client):
    """enlace's /_apps asks the gate's own check before showing a deploy time."""
    import enlace.access

    attr = getattr(enlace.access, "SHARED_PASS_STATE_ATTR", None)
    if attr is None:
        pytest.skip("this enlace does not read a shared-pass checker yet")
    checker = getattr(e2e_client.app.state, attr)
    assert checker("shared_app", dict(e2e_client.cookies)) is False
    raw, _ = _csrf_pair(e2e_client)
    r = e2e_client.post(
        "/auth/shared-login",
        json={"app": "shared_app", "password": "open-sesame-long-enough"},
        headers={"X-CSRF-Token": raw},
    )
    assert r.status_code == 200
    cookies = dict(e2e_client.cookies)
    assert checker("shared_app", cookies) is True
    assert checker("public_app", cookies) is False  # not a shared app at all
    forged = {"shared_auth_shared_app": "forged"}
    assert checker("shared_app", forged) is False
