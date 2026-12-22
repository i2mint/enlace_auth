"""Accounts that change while a request about them is on its way.

Most tests let the other request land at the worst moment: after this one has checked
what it checks, before it writes. The last ones run several workers over one file store.
"""

from __future__ import annotations

import textwrap
import threading
import time
from types import SimpleNamespace
from urllib.parse import unquote

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from fastapi import FastAPI, HTTPException
from starlette.testclient import TestClient

import enlace_auth.__main__ as cli
import enlace_auth.admin.routes as admin_routes
import enlace_auth.auth.routes as auth_routes
import enlace_auth.signup.routes as signup_routes
from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import oauth
from enlace_auth.auth.accounts import (
    AccountRecords,
    accounts_lock,
    make_account_records,
    open_session,
    revise_account,
    set_disabled,
    with_new_password,
)
from enlace_auth.auth.passwords import verify_password
from enlace_auth.auth.reset_tokens import mint_reset_token
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.passkeys.core import PasskeyService
from enlace_auth.stores import make_file_store_factory
from tests import test_passkeys as pk
from tests.passkey_helpers import SoftAuthenticator
from tests.signup_helpers import sign_up
from tests.test_admin import _seed_account
from tests.test_cli import _make_platform_toml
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


passkeys = pk.platform  # ``make(**[auth.passkeys]) -> TestClient``, OWNER and ALICE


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


def test_an_external_sign_in_sent_twice_signs_in_twice(monkeypatch):
    users: dict = {}
    first = []
    _once_before(
        monkeypatch,
        oauth,
        "add_account",
        lambda: first.append(_external_sign_in(users)[0].status_code),
    )
    r, sessions = _external_sign_in(users)
    assert first == [200] and r.status_code == 200, r.text
    assert len(sessions.list_all()) == 1
    assert users[ANN]["oauth_links"] == {"stub": "subject-1"}


def test_an_external_sign_in_does_not_take_an_account_made_meanwhile(monkeypatch):
    users: dict = {}
    theirs = {"password_hash": "h", "created_at": 1.0}
    _once_before(
        monkeypatch, oauth, "add_account", lambda: users.update({ANN: dict(theirs)})
    )
    r, sessions = _external_sign_in(users)
    assert r.status_code == 403 and sessions.list_all() == []
    assert users == {ANN: theirs}


@pytest.mark.parametrize("what", ["password set", "disabled", "deleted"])
def test_an_external_sign_in_links_only_the_account_it_checked(monkeypatch, what):
    users = {ANN: {"password_hash": None, "oauth_provider": "stub"}}

    def act():
        if what == "deleted":
            del users[ANN]
        elif what == "disabled":
            set_disabled(users, ANN, True)
        else:
            users[ANN] = {**users[ANN], "password_hash": "theirs"}

    _once_before(monkeypatch, oauth, "revise_account", act)
    r, sessions = _external_sign_in(users)
    assert r.status_code == {"deleted": 401}.get(what, 403)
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


def test_a_reset_leaves_the_password_of_an_account_disabled_meanwhile(
    platform, monkeypatch
):
    app = platform()
    boss, _ = _login(app, BOSS)
    token, user = _token(platform), f"/_admin/api/users/{ANN}"

    def act():
        assert boss.post(f"{user}/disable").status_code == 200

    _once_after(monkeypatch, auth_routes, "hash_password", act)
    assert _reset(_client(app), token).status_code == 403
    assert boss.post(f"{user}/enable").status_code == 200
    assert [_login(app, ANN, pw)[1] for pw in (OLD, NEW)] == [200, 401]


@pytest.mark.parametrize("what", ["deleted", "disabled"])
def test_a_refused_sign_in_is_not_noted_as_one(platform, monkeypatch, what):
    app = platform()
    boss, _ = _login(app, BOSS)
    noted = make_file_store_factory(str(platform.root))("sign_ins")
    user = f"/_admin/api/users/{ANN}"

    def act():
        r = boss.delete(user) if what == "deleted" else boss.post(f"{user}/disable")
        assert r.status_code == 200

    _once_before(monkeypatch, SessionStore, "create", act)
    assert _login(app, ANN)[1] in (401, 403)
    assert list(noted) == [BOSS]


def test_the_second_of_two_deletions_finds_nobody(platform, monkeypatch):
    app = platform()
    boss, _ = _login(app, BOSS)
    url = f"/_admin/api/users/{ANN}"

    def act():
        assert boss.delete(url).status_code == 200

    _once_before(monkeypatch, AccountRecords, "deleting", act)
    assert boss.delete(url).status_code == 404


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


# ----- passkeys ---------------------------------------------------------------


def test_a_passkey_removed_meanwhile_does_not_sign_in(passkeys, monkeypatch):
    owner, late, device = passkeys(), passkeys(), SoftAuthenticator()
    assert pk._sign_in(owner).status_code == 200
    assert pk._enrol(owner, device).status_code == 200
    assert pk._passkey_sign_in(owner, device).status_code == 200
    [mine] = owner.get("/auth/passkeys").json()["passkeys"]

    def act():
        r = owner.delete(f"/auth/passkeys/{mine['id']}", headers=pk._csrf(owner))
        assert r.status_code == 200, r.text

    _once_before(monkeypatch, SessionStore, "create", act)
    assert pk._passkey_sign_in(late, device).status_code == 401
    assert late.get("/api/desk/ping").status_code == 401


def test_a_password_does_not_open_an_account_that_became_passkey_only(
    passkeys, monkeypatch
):
    rule = {"required": [pk.OWNER], "enforce_from": 1}
    owner, late = passkeys(**rule), passkeys(**rule)
    assert pk._sign_in(owner).status_code == 200

    def act():
        assert pk._enrol(owner, SoftAuthenticator()).status_code == 200

    _once_before(monkeypatch, SessionStore, "create", act)
    assert pk._sign_in(late).status_code == 403
    assert late.get("/api/desk/ping").status_code == 401


def test_a_reset_does_not_plant_a_password_beside_a_required_passkey(
    passkeys, monkeypatch
):
    rule = {"required": [pk.OWNER], "enforce_from": 1}
    owner, late = passkeys(**rule), passkeys(**rule)
    assert pk._sign_in(owner).status_code == 200
    users = make_file_store_factory(str(passkeys.root))("users")
    before = users[pk.OWNER]
    token = mint_reset_token(
        record=before, email=pk.OWNER, signing_key=pk.KEY, ttl_seconds=600
    )

    def act():
        assert pk._enrol(owner, SoftAuthenticator()).status_code == 200

    _once_after(monkeypatch, auth_routes, "hash_password", act)
    r = late.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": NEW},
        headers=pk._csrf(late),
    )
    assert r.status_code == 403, r.text
    assert users[pk.OWNER] == before
    assert owner.get("/api/desk/ping").status_code == 200


def test_a_session_opened_by_a_passkey_that_is_not_kept_ends_with_it(
    passkeys, monkeypatch
):
    boss, alice, thief = passkeys(), passkeys(), passkeys()
    device, opened = SoftAuthenticator(), []
    assert pk._sign_in(boss).status_code == 200
    assert pk._sign_in(alice, pk.ALICE).status_code == 200
    csrf = pk._csrf(boss)

    def signed_out():
        r = boss.post(f"/_admin/api/users/{pk.ALICE}/sign-out", headers=csrf)
        assert r.status_code == 200

    def use_it():
        opened.append(pk._passkey_sign_in(thief, device).status_code)

    _once_before(monkeypatch, PasskeyService, "register", signed_out)
    _once_before(monkeypatch, PasskeyService, "remove", use_it)
    assert pk._enrol(alice, device).status_code == 401
    assert opened == [200]
    assert thief.get("/api/desk/ping").status_code == 401


def test_a_passkey_left_behind_does_not_open_the_next_account(passkeys, monkeypatch):
    boss, alice, device = passkeys(), passkeys(), SoftAuthenticator()
    assert pk._sign_in(boss).status_code == 200
    assert pk._sign_in(alice, pk.ALICE).status_code == 200
    assert pk._enrol(alice, device).status_code == 200
    csrf = pk._csrf(boss)
    monkeypatch.setattr(PasskeyService, "remove_account", lambda *_: 0)
    r = boss.delete(f"/_admin/api/users/{pk.ALICE}", headers=csrf)
    assert r.status_code == 200
    new = {"email": pk.ALICE, "password": NEW}
    r = boss.post("/_admin/api/users", json=new, headers=csrf)
    assert r.status_code == 200
    late = passkeys()
    assert pk._passkey_sign_in(late, device).status_code == 401
    assert late.get("/api/desk/ping").status_code == 401


@pytest.mark.parametrize("at", [time.time() + 3600, "2026-01-01", None])
def test_a_clock_set_back_or_an_odd_record_locks_nobody_out(passkeys, at):
    users = make_file_store_factory(str(passkeys.root))("users")
    users[pk.ALICE] = {**users[pk.ALICE], "created_at": at}
    alice, late, device = passkeys(), passkeys(), SoftAuthenticator()
    assert pk._sign_in(alice, pk.ALICE).status_code == 200
    assert pk._enrol(alice, device).status_code == 200
    assert pk._passkey_sign_in(late, device).status_code == 200


def test_a_passkey_is_not_kept_when_nobody_can_say_whose_it_is(passkeys, monkeypatch):
    alice = passkeys()
    assert pk._sign_in(alice, pk.ALICE).status_code == 200
    get, register = SessionStore.get, PasskeyService.register

    def unreadable(self, sid):
        monkeypatch.setattr(SessionStore, "get", get)
        raise OSError("disk")

    def registered(self, *args, **kw):
        made = register(self, *args, **kw)
        monkeypatch.setattr(SessionStore, "get", unreadable)
        return made

    monkeypatch.setattr(PasskeyService, "register", registered)
    assert pk._enrol(alice, SoftAuthenticator()).status_code == 401
    assert not list(make_file_store_factory(str(passkeys.root))("passkeys"))


@pytest.mark.parametrize("what", ["deleted", "signed out everywhere"])
def test_a_passkey_is_not_kept_for_an_account_that_ended(passkeys, monkeypatch, what):
    boss, alice, device = passkeys(), passkeys(), SoftAuthenticator()
    assert pk._sign_in(boss).status_code == 200
    assert pk._sign_in(alice, pk.ALICE).status_code == 200
    user, csrf = f"/_admin/api/users/{pk.ALICE}", pk._csrf(boss)

    def act():
        if what == "deleted":
            r = boss.delete(user, headers=csrf)
        else:
            r = boss.post(f"{user}/sign-out", headers=csrf)
        assert r.status_code == 200, r.text

    _once_before(monkeypatch, PasskeyService, "register", act)
    assert pk._enrol(alice, device).status_code == 401
    if what == "deleted":
        new = {"email": pk.ALICE, "password": NEW}
        r = boss.post("/_admin/api/users", json=new, headers=csrf)
        assert r.status_code == 200
    assert pk._passkey_sign_in(passkeys(), device).status_code == 400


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


def test_only_the_sign_up_that_makes_the_account_uses_up_an_invitation(monkeypatch):
    used, users, sessions = [], {}, SessionStore({})
    policy = SimpleNamespace(
        admit=lambda *_, **__: True,
        on_created=used.append,
    )
    codes = SimpleNamespace(ttl=600, check=lambda *_, **__: {"lang": "en"})
    router = signup_routes.make_signup_router(
        user_store=users,
        session_store=sessions,
        signing_key=KEY,
        policy=policy,
        codes=codes,
        send_email=lambda **_: None,
        secure_cookies=False,
    )
    app = FastAPI()
    app.include_router(router)

    def verify():
        r = TestClient(app).post(
            "/auth/email/verify", json={"email": ZED, "code": "123456"}
        )
        assert r.status_code == 200, r.text

    _once_before(monkeypatch, signup_routes, "add_account", verify)
    verify()
    assert used == [ZED]


# ----- the command line ---------------------------------------------------------


def test_set_password_keeps_what_was_written_while_it_asked(tmp_path, monkeypatch):
    toml = _make_platform_toml(tmp_path)
    store = cli._load_user_store(toml)
    store[ANN] = {"password_hash": "old", "created_at": 1.0}

    def typed(_):
        store[ANN] = {**store[ANN], "terms_version": "2"}
        return NEW

    monkeypatch.setattr(cli, "getpass", typed)
    cli.set_password(ANN, toml=str(toml))
    assert store[ANN]["terms_version"] == "2"
    assert verify_password(store[ANN]["password_hash"], NEW)


@pytest.mark.parametrize("verb", ["add_user", "set_password"])
def test_a_command_does_not_write_over_what_happened_while_it_asked(
    tmp_path, monkeypatch, verb
):
    toml = _make_platform_toml(tmp_path)
    store = cli._load_user_store(toml)
    if verb == "set_password":
        store[ANN] = {"password_hash": "old"}

    def typed(_):
        if verb == "add_user":
            store[ANN] = {"password_hash": "theirs"}
        else:
            store.pop(ANN, None)
        return NEW

    monkeypatch.setattr(cli, "getpass", typed)
    with pytest.raises(SystemExit):
        getattr(cli, verb)(ANN, toml=str(toml))
    assert store.get(ANN) == (
        {"password_hash": "theirs"} if verb == "add_user" else None
    )


def test_a_deletion_by_command_that_comes_second_says_so(tmp_path, monkeypatch, capsys):
    toml = _make_platform_toml(tmp_path)
    cli._load_user_store(toml)[ANN] = {"password_hash": "x"}
    _once_before(
        monkeypatch,
        AccountRecords,
        "deleting",
        lambda: cli._load_user_store(toml).pop(ANN),
    )
    with pytest.raises(SystemExit):
        cli.delete_user(ANN, toml=str(toml))
    assert "No user" in capsys.readouterr().err


def test_the_commands_wait_for_the_platform(tmp_path):
    toml = _make_platform_toml(tmp_path)
    store = cli._load_user_store(toml)
    writes = [
        lambda: store.add(ANN, {}),
        lambda: store.__setitem__(ANN, {}),
        lambda: store.__delitem__(ANN),
    ]
    for write in writes:
        thread = threading.Thread(target=write)
        with accounts_lock(tmp_path / "platform_store")():
            thread.start()
            thread.join(0.3)
            assert thread.is_alive()
        thread.join(10)
        assert not thread.is_alive()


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
    # A folder that went away (a restore, say) is made again, and as a folder.
    (tmp_path / "users").rename(tmp_path / "away")
    assert workers[1].add(ANN, {"n": 1}) and workers[0][ANN] == {"n": 1}
    (tmp_path / "away").rename(tmp_path / "disabled_accounts" / "away")
    # No lock file that a command run as another user would leave behind.
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "disabled_accounts",
        "unfinished_deletions",
        "users",
    ]
