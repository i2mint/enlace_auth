"""OAuth first sign-in applies the sign-up policy of the app named by ``next`` (#85).

Reuses the real-Authlib harness of ``test_oauth_state_and_links``: only the two
network calls are stubbed, so the state cookie that carries ``next`` is real.
"""

from __future__ import annotations

from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from tests import test_oauth_state_and_links as base

CLAIMS = {"sub": "s-1", "email": "newbie@example.com"}
OPEN_APPS = {"game"}


def _client(users, *, claims=CLAIMS):
    from enlace_auth.auth import oauth as oauth_mod

    real = oauth_mod.make_oauth_router

    def make(**kw):
        return real(
            **kw,
            can_register_for_app=lambda email, app: app in OPEN_APPS,
            known_apps=["game", "vault"],
        )

    with patch.object(oauth_mod, "make_oauth_router", make):
        return base._make_app(users, claims=claims, can_register=lambda _e: False)


def _login(client, next_=None):
    url = "/auth/login/stub" + (f"?next={next_}" if next_ is not None else "")
    r = client.get(url, follow_redirects=False)
    assert r.status_code in (302, 303, 307), r.text
    return parse_qs(urlparse(r.headers["location"]).query)["state"][0]


def _callback(client, state):
    return client.get(
        f"/auth/callback/stub?code=c&state={state}", follow_redirects=False
    )


def test_an_open_app_lets_a_first_sign_in_create_the_account_and_lands_on_next():
    users: dict = {}
    client, sessions = _client(users)
    r = _callback(client, _login(client, "/game/level/2"))
    assert r.status_code == 303 and r.headers["location"] == "/game/level/2"
    assert "newbie@example.com" in users
    assert len(sessions.list_all()) == 1


def test_a_closed_app_and_the_default_still_deny():
    for next_ in ("/vault/x", None, "/unknown/x"):
        users: dict = {}
        client, sessions = _client(users)
        r = _callback(client, _login(client, next_))
        assert r.status_code == 403, (next_, r.text)
        assert users == {} and sessions.list_all() == []


def test_an_unverified_provider_email_is_still_refused_for_an_open_app():
    users: dict = {}
    client, _ = _client(users, claims={**CLAIMS, "email_verified": False})
    r = _callback(client, _login(client, "/game/"))
    assert r.status_code == 401 and users == {}


def test_an_evil_next_is_dropped_at_login():
    users = {
        "newbie@example.com": {"password_hash": None, "oauth_links": {"stub": "s-1"}}
    }
    client, _ = _client(users)
    r = _callback(client, _login(client, "https://evil.example/"))
    assert r.status_code == 200 and r.json()["ok"] is True  # JSON, no redirect


def test_next_does_not_leak_to_a_later_login():
    users = {
        "newbie@example.com": {"password_hash": None, "oauth_links": {"stub": "s-1"}}
    }
    client, _ = _client(users)
    assert _callback(client, _login(client, "/game/")).status_code == 303
    assert _callback(client, _login(client)).status_code == 200


# ---- review follow-ups -------------------------------------------------------


def test_a_superseded_logins_next_does_not_apply_to_the_newer_login():
    users: dict = {}
    client, _ = _client(users)
    _login(client, "/game/")  # replaced by the next login of the same provider
    plain = _login(client)
    r = _callback(client, plain)
    assert r.status_code == 403 and users == {}  # default policy, not game's


def test_an_admin_address_is_still_refused_through_an_open_app():
    from enlace_auth.auth import oauth as oauth_mod

    real = oauth_mod.make_oauth_router

    def make(**kw):
        return real(
            **kw,
            admin_emails=["newbie@example.com"],
            can_register_for_app=lambda e, a: True,
            known_apps=["game"],
        )

    users: dict = {}
    with patch.object(oauth_mod, "make_oauth_router", make):
        client, _ = base._make_app(
            users, claims={"email": "newbie@example.com"}, can_register=lambda _e: True
        )
    # No stable subject: an admin is never created by a first sign-in.
    r = _callback(client, _login(client, "/game/"))
    assert r.status_code == 403 and users == {}


def test_a_first_sign_in_uses_up_the_invitation_and_records_where_from():
    from enlace_auth.auth import oauth as oauth_mod

    real = oauth_mod.make_oauth_router
    used = []

    def make(**kw):
        return real(
            **kw,
            can_register_for_app=lambda e, a: True,
            known_apps=["game"],
            on_created=used.append,
            terms_version="2026-12",
        )

    users: dict = {}
    with patch.object(oauth_mod, "make_oauth_router", make):
        client, _ = base._make_app(users, claims=CLAIMS, can_register=lambda _e: False)
    assert _callback(client, _login(client, "/game/")).status_code == 303
    assert used == ["newbie@example.com"]
    rec = users["newbie@example.com"]
    assert rec["signup_app"] == "game" and rec["terms_version"] == "2026-12"


def test_a_first_sign_in_from_no_app_keeps_the_terms_there_are_then():
    from enlace_auth.auth import oauth as oauth_mod

    real = oauth_mod.make_oauth_router

    def make(**kw):
        return real(**kw, known_apps=["game"], terms_version=lambda: "terms@3")

    users: dict = {}
    with patch.object(oauth_mod, "make_oauth_router", make):
        client, _ = base._make_app(users, claims=CLAIMS, can_register=lambda _e: True)
    assert _callback(client, _login(client, "/")).status_code == 303
    rec = users["newbie@example.com"]
    assert rec["terms_version"] == "terms@3" and rec["terms_accepted_at"]
    assert "signup_app" not in rec
