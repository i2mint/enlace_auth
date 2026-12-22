"""Accounts that change while a request about them is on its way.

Most tests let the other request land at the worst moment: after this one has checked
what it checks, before it writes. The last ones run several workers over one file store.
"""

from __future__ import annotations

import textwrap
import threading
from urllib.parse import unquote

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from fastapi import HTTPException
from starlette.testclient import TestClient

import enlace_auth.admin.routes as admin_routes
import enlace_auth.auth.routes as auth_routes
import enlace_auth.signup.routes as signup_routes
from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import oauth
from enlace_auth.auth.accounts import (
    accounts_lock,
    make_account_records,
    open_session,
    revise_account,
    with_new_password,
)
from enlace_auth.auth.reset_tokens import mint_reset_token
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.stores import make_file_store_factory
from tests.signup_helpers import sign_up
from tests.test_admin import _seed_account
from tests.test_oauth_state_and_links import _make_app, _start_login

KEY = "account-races-key-32bytes-minimum!!!"
BOSS, ANN, ZED = "boss@example.com", "ann@example.com", "zed@example.com"
OLD, NEW, OTHER = (
    "correct horse battery",
    "another long password",
    "a third long password",
)
APP = textwrap.dedent(
    """
    from fastapi import FastAPI
    app = FastAPI()
    @app.get("/ping")
    def ping():
        return {"ok": True}
    """
)


@pytest.fixture
def platform(tmp_path, monkeypatch):
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", BOSS)
    desk = tmp_path / "apps" / "desk"
    desk.mkdir(parents=True)
    (desk / "server.py").write_text(APP)
    (desk / "app.toml").write_text('access = "protected:user"\n')
    root = tmp_path / "platform"

    def worker():
        """One worker process, as far as the store can tell."""
        config = PlatformConfig(
            apps_dir=tmp_path / "apps",
            auth={
                "enabled": True,
                "secure_cookies": False,
                "registration_open": True,
                "stores": {"backend": "file", "path": str(root)},
            },
        )
        return build_backend(discover_apps(config), plugins=[auth_plugin])

    worker.root = root
    worker.users = make_file_store_factory(str(root))("users")
    for who in (BOSS, ANN):
        _seed_account(root, who, OLD)
    return worker


def _client(app):
    c = TestClient(app, base_url="https://testserver")
    c.headers["X-CSRF-Token"] = c.get("/auth/csrf").json()["csrf"]
    return c


def _login(app, email, password=OLD):
    c = _client(app)
    r = c.post("/auth/login", json={"email": email, "password": password})
    return c, r.status_code


def _reset(c, token, password=NEW):
    return c.post(
        "/auth/password-reset/confirm", json={"token": token, "new_password": password}
    )


def _token(platform, email=ANN):
    return mint_reset_token(
        record=platform.users[email], email=email, signing_key=KEY, ttl_seconds=3600
    )


def _once_after(monkeypatch, module, name, act):
    """*act* lands right after the next call of ``module.name``."""
    real = getattr(module, name)

    def patched(*args):
        monkeypatch.setattr(module, name, real)
        out = real(*args)
        act()
        return out

    monkeypatch.setattr(module, name, patched)


def _once_before(monkeypatch, owner, name, act):
    """*act* lands just before the next call of ``owner.name``."""
    real = getattr(owner, name)

    def patched(*args, **kwargs):
        monkeypatch.setattr(owner, name, real)
        act()
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, patched)


# ----- signing in -------------------------------------------------------------


@pytest.mark.parametrize("what", ["deleted", "reset", "changed", "set by an admin"])
def test_a_sign_in_overtaken_by_the_account_opens_nothing(platform, monkeypatch, what):
    app = platform()
    boss, _ = _login(app, BOSS)
    ann, _ = _login(app, ANN)
    token = _token(platform)

    def act():
        r = {
            "deleted": lambda: boss.delete(f"/_admin/api/users/{ANN}"),
            "reset": lambda: _reset(_client(app), token),
            "changed": lambda: ann.post(
                "/auth/me/password", json={"old_password": OLD, "new_password": NEW}
            ),
            "set by an admin": lambda: boss.post(
                f"/_admin/api/users/{ANN}/password", json={"password": NEW}
            ),
        }[what]()
        assert r.status_code == 200, r.text

    _once_after(monkeypatch, auth_routes, "verify_password", act)
    late, status = _login(app, ANN)
    assert status == 401
    assert late.get("/api/desk/ping").status_code == 401
    if what == "changed":
        assert ann.get("/api/desk/ping").status_code == 200  # who changed it stays in
    if what != "deleted":
        assert _login(app, ANN, NEW)[1] == 200


def test_a_reset_overtaken_by_an_admin_does_not_sign_in(platform, monkeypatch):
    app = platform()
    boss, _ = _login(app, BOSS)
    late = _client(app)
    token = _token(platform)

    def act():
        r = boss.post(f"/_admin/api/users/{ANN}/password", json={"password": OTHER})
        assert r.status_code == 200

    _once_before(monkeypatch, SessionStore, "create", act)
    assert _reset(late, token).status_code == 401
    assert late.get("/api/desk/ping").status_code == 401
    assert _login(app, ANN, OTHER)[1] == 200


CLAIMS = {"sub": "subject-1", "email": ANN}


def _external_sign_in(users):
    client, sessions = _make_app(users, claims=CLAIMS)
    state = _start_login(client)
    return client.get(f"/auth/callback/stub?code=c&state={state}"), sessions


def test_an_external_sign_in_unlinked_meanwhile_opens_nothing(monkeypatch):
    users = {ANN: {"password_hash": "old", "oauth_links": {"stub": "subject-1"}}}

    def reset():
        revise_account(users, ANN, with_new_password("new", recovery=True))

    _once_before(monkeypatch, SessionStore, "create", reset)
    r, sessions = _external_sign_in(users)
    assert r.status_code == 401 and sessions.list_all() == []
    assert users == {ANN: {"password_hash": "new"}}


def test_an_external_sign_in_does_not_take_an_account_made_meanwhile(monkeypatch):
    users: dict = {}
    theirs = {"password_hash": "h", "created_at": 1.0}
    _once_before(
        monkeypatch, oauth, "add_account", lambda: users.update({ANN: dict(theirs)})
    )
    r, sessions = _external_sign_in(users)
    assert r.status_code == 409 and sessions.list_all() == []
    assert users == {ANN: theirs}


@pytest.mark.parametrize("what", ["password set", "deleted"])
def test_an_external_sign_in_links_only_the_account_it_checked(monkeypatch, what):
    users = {ANN: {"password_hash": None, "oauth_provider": "stub"}}

    def act():
        if what == "deleted":
            del users[ANN]
        else:
            users[ANN] = {**users[ANN], "password_hash": "theirs"}

    _once_before(monkeypatch, oauth, "revise_account", act)
    r, sessions = _external_sign_in(users)
    assert r.status_code == {"password set": 403, "deleted": 401}[what]
    assert sessions.list_all() == []
    assert "oauth_links" not in users.get(ANN, {})


def test_open_session_leaves_nothing_behind_when_it_refuses():
    kept: dict = {}
    sessions = SessionStore(kept)
    with pytest.raises(HTTPException) as gone:
        open_session(sessions, {}, ANN)
    assert gone.value.status_code == 401 and not kept

    users = {ANN: {"password_hash": "new"}}
    with pytest.raises(HTTPException):
        open_session(
            sessions, users, ANN, still=lambda now: now["password_hash"] == "old"
        )
    assert not kept
    assert open_session(sessions, users, ANN)

    class Broken(dict):
        def get(self, *_):
            raise OSError("disk")

    kept.clear()
    with pytest.raises(OSError):
        open_session(sessions, Broken(), ANN)
    assert not kept


# ----- setting a password -----------------------------------------------------


def test_a_change_with_the_old_password_does_not_undo_a_reset(platform, monkeypatch):
    app = platform()
    platform.users[ANN] = {**platform.users[ANN], "oauth_links": {"google": "thief"}}
    thief, _ = _login(app, ANN)
    token, owner = _token(platform), _client(app)

    def act():
        assert _reset(owner, token).status_code == 200

    _once_after(monkeypatch, auth_routes, "hash_password", act)
    r = thief.post(
        "/auth/me/password", json={"old_password": OLD, "new_password": OTHER}
    )
    assert r.status_code == 401
    assert _login(app, ANN, NEW)[1] == 200
    assert _login(app, ANN, OTHER)[1] == 401
    assert "oauth_links" not in platform.users[ANN]
    assert owner.get("/api/desk/ping").status_code == 200


@pytest.mark.parametrize("what", ["change", "reset", "admin"])
def test_setting_a_password_does_not_bring_a_deleted_account_back(
    platform, monkeypatch, what
):
    app = platform()
    boss, _ = _login(app, BOSS)
    ann, _ = _login(app, ANN)
    token = _token(platform)

    def act():
        assert boss.delete(f"/_admin/api/users/{ANN}").status_code == 200

    module = admin_routes if what == "admin" else auth_routes
    _once_after(monkeypatch, module, "hash_password", act)
    if what == "change":
        r = ann.post(
            "/auth/me/password", json={"old_password": OLD, "new_password": NEW}
        )
    elif what == "reset":
        r = _reset(_client(app), token)
    else:
        r = boss.post(f"/_admin/api/users/{ANN}/password", json={"password": NEW})
    assert r.status_code == {"change": 404, "reset": 400, "admin": 404}[what]
    assert ANN not in platform.users


def test_a_reset_link_used_twice_at_once_works_once(platform):
    workers = [platform(), platform()]
    for _ in range(5):
        _seed_account(platform.root, ANN, OLD)
        token = _token(platform)
        clients = [_client(app) for app in workers]
        start, out = threading.Barrier(2), {}

        def use(n):
            start.wait()
            out[n] = _reset(clients[n], token, f"{NEW} {n}").status_code

        threads = [threading.Thread(target=use, args=(n,)) for n in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(out.values()) == [200, 400]
        won = min(out, key=out.get)
        assert _login(workers[0], ANN, f"{NEW} {won}")[1] == 200


def test_a_reset_link_does_not_open_the_next_account_of_the_address(platform):
    app = platform()
    boss, _ = _login(app, BOSS)
    assert sign_up(_client(app), ZED).status_code == 200  # by code: no password
    link = boss.post(f"/_admin/api/users/{ZED}/reset-link").json()["url"]
    token = unquote(link.split("token=")[1])
    assert boss.delete(f"/_admin/api/users/{ZED}").status_code == 200
    assert sign_up(_client(app), ZED).status_code == 200
    assert _reset(_client(app), token).status_code == 400
    assert _reset(_client(app), _token(platform, ZED)).status_code == 200


# ----- making an account ------------------------------------------------------


def test_an_admin_does_not_replace_an_account_made_meanwhile(platform, monkeypatch):
    app = platform()
    boss, _ = _login(app, BOSS)
    made = {"password_hash": None, "created_at": 1.0, "created_via": "email-code"}

    def act():
        platform.users[ZED] = made

    _once_after(monkeypatch, admin_routes, "hash_password", act)
    r = boss.post("/_admin/api/users", json={"email": ZED, "password": NEW})
    assert r.status_code == 409
    assert platform.users[ZED] == made


def test_a_sign_up_does_not_replace_an_account_made_meanwhile(platform, monkeypatch):
    app = platform()
    made = {"password_hash": "theirs", "created_at": 1.0, "created_via": "admin"}

    def act():
        platform.users[ZED] = made

    _once_before(monkeypatch, signup_routes, "add_account", act)
    r = sign_up(_client(app), ZED, NEW)
    assert r.status_code == 200 and r.json()["created"] is False
    assert platform.users[ZED] == made


# ----- the lock ---------------------------------------------------------------


@pytest.mark.parametrize("what", ["delete", "create", "set password"])
def test_the_platform_waits_for_whoever_is_writing_an_account(platform, what):
    boss, _ = _login(platform(), BOSS)
    act = {
        "delete": lambda: boss.delete(f"/_admin/api/users/{ANN}"),
        "create": lambda: boss.post(
            "/_admin/api/users", json={"email": ZED, "password": NEW}
        ),
        "set password": lambda: boss.post(
            f"/_admin/api/users/{ANN}/password", json={"password": NEW}
        ),
    }[what]
    before = {who: platform.users[who] for who in platform.users}
    out = []
    thread = threading.Thread(target=lambda: out.append(act().status_code))
    with accounts_lock(platform.root)():  # another process, as far as flock can tell
        thread.start()
        thread.join(1.0)
        assert not out
        assert {who: platform.users[who] for who in platform.users} == before
    thread.join(10)
    assert out == [200]
    assert {who: platform.users[who] for who in platform.users} != before


def test_workers_that_revise_one_account_lose_nothing(tmp_path):
    def records():
        return make_account_records(
            make_file_store_factory(str(tmp_path)), lock=accounts_lock(tmp_path)
        )

    workers = [records() for _ in range(4)]
    assert workers[0].add(ANN, {"n": 0})

    def count(users):
        for _ in range(25):
            users.revise(ANN, lambda record: {**record, "n": record["n"] + 1})

    threads = [threading.Thread(target=count, args=(users,)) for users in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert workers[0][ANN] == {"n": 100}
    # No lock file that a command run as another user would leave behind.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["disabled_accounts", "users"]
