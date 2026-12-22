"""A deletion that stops halfway can be finished, and leaves nothing to the next one.

An account hangs off many stores, and any of them can fail. Until all of them are done
its address is held: nobody can sign up with it, and asking again does what is left.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

import pytest

import enlace_auth.__main__ as cli
from enlace_auth.auth.accounts import (
    ADDRESS_HELD_DETAIL,
    AccountRecords,
    AddressHeld,
    make_account_deleter,
)
from enlace_auth.auth.revocation import make_on_credentials_changed
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.auth.share_links import ShareLinkStore
from enlace_auth.auth.shares import ShareError, ShareStore
from enlace_auth.handles import DisplayNames
from enlace_auth.handles.display import DisplayNameError
from enlace_auth.signup import texts
from enlace_auth.stores import make_file_store_factory
from tests.signup_helpers import sign_up
from tests.test_account_races import (  # noqa: F401 - the platform fixture
    ANN,
    BOSS,
    NEW,
    ZED,
    _client,
    _login,
    platform,
)
from tests.test_cli import _make_platform_toml
from tests.test_oauth_state_and_links import CLAIMS, _make_app, _start_login

URL = f"/_admin/api/users/{ANN}"


def _broken(*_, **__):
    raise OSError("the disk")


def _shares(platform):  # noqa: F811
    return make_file_store_factory(str(platform.root))("shares")


def _share(platform):  # noqa: F811
    """A share that ann's address is part of, straight into the store."""
    ShareStore(_shares(platform)).share("desk", BOSS, ANN)


# ----- a retry finishes it ------------------------------------------------------


def test_sessions_that_cannot_be_ended_stop_it_before_anything_is_removed(
    platform,  # noqa: F811
    monkeypatch,
):
    app = platform()
    boss, _ = _login(app, BOSS)
    ann, _ = _login(app, ANN)
    _share(platform)
    with monkeypatch.context() as patch:
        patch.setattr(SessionStore, "revoke_user", _broken)
        with pytest.raises(OSError):  # a 500, where a server answers
            boss.delete(URL)
    assert ANN in platform.users and list(_shares(platform))
    assert boss.get("/_admin/api/users").json()["unfinished_deletions"] == []

    done = boss.delete(URL).json()
    assert done["ok"] and done["removed"]["sessions"] == 1
    assert done["removed"]["shares"] == 1
    assert ANN not in platform.users and not list(_shares(platform))
    assert ann.get("/auth/whoami").json()["email"] is None
    assert boss.delete(URL).status_code == 404


def test_an_address_is_held_until_its_deletion_is_finished(
    platform,  # noqa: F811
    monkeypatch,
):
    app = platform()
    boss, _ = _login(app, BOSS)
    _share(platform)
    with monkeypatch.context() as patch:
        patch.setattr(ShareStore, "remove_account", _broken)
        first = boss.delete(URL).json()
        assert (first["ok"], first["failed"]) == (False, ["shares"])
        again = boss.delete(URL).json()  # still broken: still unfinished
        assert (again["ok"], again["failed"]) == (False, ["shares"])

    for worker in (app, platform()):  # held for every worker, and after a restart
        refused = sign_up(_client(worker), ANN)
        assert refused.status_code == 409
        assert refused.json()["detail"] == ADDRESS_HELD_DETAIL
    body = {"email": ANN, "password": NEW}
    refused = boss.post("/_admin/api/users", json=body)
    assert refused.status_code == 409 and "finish that first" in refused.text
    listed = boss.get("/_admin/api/users").json()
    assert listed["unfinished_deletions"] == [{"email": ANN}]
    assert ANN not in [u["email"] for u in listed["users"]]
    assert ANN not in platform.users
    assert sign_up(_client(app), ZED).status_code == 200  # nobody else waits

    assert boss.delete(URL).json()["ok"] is True
    assert boss.get("/_admin/api/users").json()["unfinished_deletions"] == []
    assert not list(_shares(platform))
    assert sign_up(_client(app), ANN).status_code == 200


def test_the_last_admin_is_not_asked_for_to_finish_a_deletion(
    platform,  # noqa: F811
    monkeypatch,
):
    """The record is gone already: refusing would only leave the rest."""
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", f"{BOSS},{ANN}")
    app = platform()
    boss, _ = _login(app, BOSS)
    with monkeypatch.context() as patch:
        patch.setattr(ShareStore, "remove_account", _broken)
        assert boss.delete(URL).json()["ok"] is False
    assert boss.delete(URL).json()["ok"] is True
    assert boss.delete(f"/_admin/api/users/{BOSS}").status_code == 409


def test_a_server_that_stops_halfway_leaves_a_deletion_to_finish():
    def stopped(email):
        raise KeyboardInterrupt

    users = AccountRecords({"a@x.io": {}}, {})
    parts = dict(user_store=users, credentials_changed=lambda email: None)
    with pytest.raises(KeyboardInterrupt):
        make_account_deleter(**parts, forget_conditions=stopped)("a@x.io")
    with pytest.raises(AddressHeld):
        users.add("a@x.io", {})
    delete = make_account_deleter(**parts, forget_conditions=lambda email: 3)
    assert delete("a@x.io") == {"sessions": 0, "conditions": 3}
    with pytest.raises(KeyError):
        delete("a@x.io")
    assert users.add("a@x.io", {})


def test_a_hold_that_cannot_be_read_still_holds(tmp_path):
    marks = make_file_store_factory(str(tmp_path))("unfinished_deletions")
    users = AccountRecords({"a@x.io": {}}, {}, deletions=marks)
    users.start_deletion("a@x.io")
    (tmp_path / "unfinished_deletions" / "a@x.io").write_text("{")
    with pytest.raises(AddressHeld):
        users["a@x.io"] = {}


def test_the_other_spelling_of_an_address_is_held_too():
    """A grant that is left admits the account in either."""
    users = AccountRecords({"ann@bücher.example": {}}, {})
    users.start_deletion("ann@bücher.example")
    with pytest.raises(AddressHeld):
        users.add("ann@xn--bcher-kva.example", {})


def test_sessions_of_whoever_signs_in_meanwhile_are_counted_and_reported():
    counts = iter([2, 1])
    users = AccountRecords({"a@x.io": {}, "b@x.io": {}}, {})

    def end(email):
        n = next(counts, None)
        if n is None:
            raise OSError("the disk")
        return {"sessions": n, "connector sessions": None if n == 2 else 0}

    delete = make_account_deleter(user_store=users, credentials_changed=end)
    # what failed the first time went through the second
    assert delete("a@x.io") == {"sessions": 3, "connector sessions": 0}
    counts = iter([5])
    assert delete("b@x.io") == {"sessions": None}
    assert users.is_being_deleted("b@x.io") and "b@x.io" not in users


def test_connector_sessions_that_remain_are_said(monkeypatch):
    """They would open the next account of the address."""
    from enlace_auth.auth import revocation

    refresh = {"t": {"email": "a@x.io", "family": "f"}}
    users = AccountRecords({"a@x.io": {}}, {})
    ended = make_on_credentials_changed(
        SessionStore({}), refresh_store=refresh, tombstone_ttl=60
    )
    delete = make_account_deleter(user_store=users, credentials_changed=ended)
    with monkeypatch.context() as patch:
        patch.setattr(revocation, "revoke_refresh_subject", _broken)
        assert delete("a@x.io") == {"sessions": 0, "connector sessions": None}
    with pytest.raises(AddressHeld):
        users.add("a@x.io", {})
    assert delete("a@x.io") == {"sessions": 0, "connector sessions": 1}
    assert "t" not in refresh and users.add("a@x.io", {})


# ----- what comes in meanwhile --------------------------------------------------


def test_a_second_deletion_waits_and_touches_nothing_of_the_next_account(
    platform,  # noqa: F811
    monkeypatch,
):
    app = platform()
    boss, _ = _login(app, BOSS)
    here, go = threading.Event(), threading.Event()
    remove = ShareStore.remove_account

    def held(self, email):
        here.set()
        assert go.wait(20)
        return remove(self, email)

    monkeypatch.setattr(ShareStore, "remove_account", held)
    with ThreadPoolExecutor() as pool:
        first = pool.submit(boss.delete, URL)
        assert here.wait(20)
        assert sign_up(_client(app), ANN).status_code == 409
        second = pool.submit(_login(app, BOSS)[0].delete, URL)
        with pytest.raises(FutureTimeout):
            second.result(0.5)
        go.set()
        assert first.result(20).json()["ok"] is True
        assert second.result(20).status_code == 404


class _Late(dict):
    """A store where the owner's account goes just as a value is written, after its
    deletion has looked here."""

    def __init__(self, accounts, owner):
        super().__init__()
        self.accounts, self.owner = accounts, owner

    def __setitem__(self, key, value):
        self.accounts.discard(self.owner)
        super().__setitem__(key, value)


@pytest.mark.parametrize("gone", ["owner@x.io", "friend@x.io"])
def test_a_share_that_comes_too_late_is_taken_back(gone):
    accounts = {"owner@x.io", "friend@x.io"}
    store = _Late(accounts, gone)
    shares = ShareStore(store, account_exists=accounts.__contains__)
    with pytest.raises(ShareError) as refused:
        shares.share("desk", "owner@x.io", "friend@x.io")
    assert refused.value.code == "no_account" and not store


def test_a_share_link_that_comes_too_late_is_taken_back():
    accounts = {"owner@x.io"}
    store = _Late(accounts, "owner@x.io")
    links = ShareLinkStore(store, account_exists=accounts.__contains__)
    with pytest.raises(ShareError):
        links.create("desk", "owner@x.io", now=0, expires_at=60)
    assert not store


def test_a_display_name_that_comes_too_late_is_taken_back():
    from enlace_auth.handles import HandleRegistry

    accounts = {"owner@x.io"}
    store = _Late(accounts, "owner@x.io")
    names = DisplayNames(
        store,
        registry=HandleRegistry({}, {}, account_exists=accounts.__contains__),
        account_exists=accounts.__contains__,
    )
    with pytest.raises(DisplayNameError):
        names.set("owner@x.io", "Ann Lee")
    assert not store


# ----- the other ways in and out ------------------------------------------------


def test_an_external_sign_in_makes_no_account_for_a_held_address():
    users = AccountRecords({CLAIMS["email"]: {}}, {})
    users.start_deletion(CLAIMS["email"])
    client, sessions = _make_app(users, claims=CLAIMS)
    state = _start_login(client)
    r = client.get(f"/auth/callback/stub?code=c&state={state}")
    assert r.status_code == 409 and r.json()["detail"] == ADDRESS_HELD_DETAIL
    assert not sessions.list_all() and CLAIMS["email"] not in users


def test_the_command_finishes_a_deletion(tmp_path, monkeypatch, capsys):
    toml = _make_platform_toml(tmp_path)
    users = cli._load_user_store(toml)
    users[ANN] = {"password_hash": "x"}
    names = make_file_store_factory(str(tmp_path / "platform_store"))(
        "handle_display_names"
    )
    names[ANN] = {"name": "Ann Lee", "at": 0}
    with monkeypatch.context() as patch:
        patch.setattr(ShareStore, "remove_account", _broken)
        with pytest.raises(SystemExit) as stopped:
            cli.delete_user(ANN, toml=str(toml))
    out, err = capsys.readouterr()
    assert stopped.value.code == 1
    assert "but not all of it" in out and "shares: FAILED" in out
    assert "run this again" in err
    assert ANN not in names  # the next one would have shown it beside their handle
    with pytest.raises(AddressHeld):
        cli._load_user_store(toml).add(ANN, {})

    cli.delete_user(ANN.upper(), toml=str(toml))
    assert f"Deleted {ANN}.\n" in capsys.readouterr().out
    assert users.add(ANN, {})
    cli.delete_user(ANN, toml=str(toml))
    with pytest.raises(SystemExit):
        cli.delete_user(ANN, toml=str(toml))
    assert "No user" in capsys.readouterr().err


def test_the_refusal_is_said_in_french():
    assert ADDRESS_HELD_DETAIL in texts._SERVER_FR_ABOUT["email"]
