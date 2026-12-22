"""A deletion that stops halfway can be finished, and leaves nothing to the next one.

An account hangs off many stores, and any of them can fail. Until all of them are done
its address is held: nobody can sign up with it, and asking again does what is left.
"""

from __future__ import annotations

import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone

import pytest

import enlace_auth.__main__ as cli
from enlace_auth.auth.accounts import (
    ADDRESS_HELD_DETAIL,
    AccountRecords,
    AddressHeld,
    account_to_delete,
    accounts_lock,
    deletions_lock,
    make_account_deleter,
    make_account_records,
)
from enlace_auth.auth.revocation import make_on_credentials_changed
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.auth.share_links import ShareLinkStore
from enlace_auth.auth.shares import ShareError, ShareStore
from enlace_auth.handles import DisplayNames
from enlace_auth.handles.display import DisplayNameError
from enlace_auth.signup import texts
from enlace_auth.signup.pages import render_email_section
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
from tests.test_account_sign_out import _in_node, needs_node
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
        r = boss.delete(URL)
    assert r.status_code == 500 and "the disk" in r.json()["detail"]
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
    assert listed["unfinished_deletions"] == [{"email": ANN, "left": ["shares"]}]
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


def test_the_command_says_what_holds_an_address(tmp_path, monkeypatch, capsys):
    toml = _make_platform_toml(tmp_path)
    cli._load_user_store(toml).start_deletion(ANN)
    monkeypatch.setattr(cli, "getpass", lambda _: pytest.fail("asked for a password"))
    with pytest.raises(SystemExit):
        cli.add_user(ANN, toml=str(toml))
    assert f"delete-user {ANN}" in capsys.readouterr().err
    for json_too in (False, True):
        cli.list_users(json=json_too, toml=str(toml))
        assert f"{ANN} is deleted, but not all of it" in capsys.readouterr().err


# ----- it is the account that was meant, and all that was meant ------------------

UNICODE, PUNYCODE = "ann@bücher.example", "ann@xn--bcher-kva.example"


@pytest.mark.parametrize("half, other", [(UNICODE, PUNYCODE), (PUNYCODE, UNICODE)])
def test_finishing_a_deletion_leaves_the_other_spelling_s_account(
    platform,  # noqa: F811
    monkeypatch,
    half,
    other,
):
    app = platform()
    boss, _ = _login(app, BOSS)
    for email in (half, other):
        platform.users[email] = {"password_hash": "x"}
    with monkeypatch.context() as patch:
        patch.setattr(ShareStore, "remove_account", _broken)
        assert boss.delete(f"/_admin/api/users/{half}").json()["failed"] == ["shares"]
    done = boss.delete(f"/_admin/api/users/{half}").json()
    assert done["ok"] and done["email"] == half
    assert other in platform.users
    # The page asks for the very account it lists, also when somebody finished it.
    again = boss.delete(f"/_admin/api/users/{half}?exact=true")
    assert again.status_code == 404 and other in platform.users
    # Without that, asking for the one that is gone means the other, as before.
    assert boss.delete(f"/_admin/api/users/{half}").json()["email"] == other


def test_the_command_leaves_the_other_spelling_s_account(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    users = cli._load_user_store(toml)
    for email in (UNICODE, PUNYCODE):
        users[email] = {"password_hash": "x"}
    users.start_deletion(UNICODE)
    cli.delete_user(UNICODE, toml=str(toml))
    said = capsys.readouterr().out
    assert f"Deleted {UNICODE}." in said and "kept" not in said  # there was no data
    assert list(users) == [PUNYCODE]
    with pytest.raises(SystemExit):  # run once more than needed
        cli.delete_user(UNICODE, toml=str(toml))
    assert f"there is {PUNYCODE!r}" in capsys.readouterr().err
    assert list(users) == [PUNYCODE]


def test_data_that_was_to_be_kept_is_kept_when_the_deletion_is_finished(
    tmp_path, monkeypatch, capsys
):
    toml = _make_platform_toml(tmp_path)
    with toml.open("a") as f:
        f.write(f'\n[stores.user_data]\nbackend = "file"\npath = "{tmp_path / "ud"}"\n')
    cli._load_user_store(toml)[ANN] = {"password_hash": "x"}
    data = cli._load_user_data(toml)
    data[f"{ANN}/game/progress"] = 1
    with monkeypatch.context() as patch:
        patch.setattr(ShareStore, "remove_account", _broken)
        with pytest.raises(SystemExit):
            cli.delete_user(ANN, keep_data=True, toml=str(toml))
    cli.delete_user(ANN, toml=str(toml))
    assert "user data: kept" in capsys.readouterr().out
    assert data[f"{ANN}/game/progress"] == 1
    # A later account's own deletion starts afresh.
    cli._load_user_store(toml)[ANN] = {"password_hash": "x"}
    cli.delete_user(ANN, toml=str(toml))
    assert "user data: 1" in capsys.readouterr().out and not list(data)


def test_an_account_that_is_still_there_is_not_called_deleted(platform):  # noqa: F811
    """A server that stopped between holding the address and removing the record."""
    app = platform()
    boss, _ = _login(app, BOSS)
    make_file_store_factory(str(platform.root))("unfinished_deletions")[ANN] = {"at": 0}
    assert boss.get("/_admin/api/users").json()["unfinished_deletions"] == []
    _login(app, ANN)
    assert boss.delete(URL).json()["ok"]
    platform.users[ANN] = {}


def test_what_can_never_be_removed_is_given_up_by_name(tmp_path, monkeypatch, capsys):
    toml = _make_platform_toml(tmp_path)
    users = cli._load_user_store(toml)
    users[ANN] = {"password_hash": "x"}
    monkeypatch.setattr(DisplayNames, "release_account", _broken)
    for other in ("", "handle, grants"):  # not what failed: still held
        with pytest.raises(SystemExit):
            cli.delete_user(ANN, give_up=other, toml=str(toml))
        assert "--give-up" in capsys.readouterr().err
        with pytest.raises(AddressHeld):
            users.add(ANN, {})
    cli.delete_user(ANN, give_up="display name", toml=str(toml))
    assert "display name: FAILED" in capsys.readouterr().out
    assert users.add(ANN, {})
    for refused, said in {
        "sessions": "cannot be given up",
        "grants, connector sessions": "cannot be given up",
        "shares": "cannot be given up",  # a link of theirs still reads
        "passkeys": "cannot be given up",  # the old device would open the next account
        "Grants": "not one of grants, user data",
    }.items():
        with pytest.raises(SystemExit):
            cli.delete_user(ANN, give_up=refused, toml=str(toml))
        assert said in capsys.readouterr().err and ANN in users


def test_an_address_is_held_before_its_account_goes():
    """A stop between the two must leave an account that can still be deleted."""

    class Stops(dict):
        def __delitem__(self, key):
            raise KeyboardInterrupt

    users = AccountRecords(Stops({"a@x.io": {}}), {})
    with pytest.raises(KeyboardInterrupt):
        users.start_deletion("a@x.io")
    assert "a@x.io" in users and users.is_being_deleted("a@x.io")


def test_the_server_and_the_command_take_turns_at_deleting(
    platform,  # noqa: F811
    monkeypatch,
):
    """The same lock in both: each deletion waits while another process deletes."""
    app = platform()
    boss, _ = _login(app, BOSS)
    other = make_account_records(
        make_file_store_factory(str(platform.root)),
        lock=accounts_lock(platform.root),
        deletion_lock=deletions_lock(platform.root),
    )
    with ThreadPoolExecutor(1) as pool:
        with other.deleting():
            waits = pool.submit(boss.delete, URL)
            with pytest.raises(FutureTimeout):
                waits.result(timeout=0.5)
            assert ANN in platform.users
        assert waits.result(timeout=30).json()["ok"]


def test_the_command_waits_for_another_deletion(tmp_path):
    toml = _make_platform_toml(tmp_path)
    cli._load_user_store(toml)[ANN] = {"password_hash": "x"}
    with ThreadPoolExecutor(1) as pool:
        with deletions_lock(tmp_path / "platform_store")():
            waits = pool.submit(cli.delete_user, ANN, toml=str(toml))
            with pytest.raises(FutureTimeout):
                waits.result(timeout=0.5)
        waits.result(timeout=30)
    assert ANN not in cli._load_user_store(toml)


def test_no_link_is_made_for_an_account_that_is_gone(platform):  # noqa: F811
    """Its session is still open: the deletion is between the two."""
    app = platform()
    ann, _ = _login(app, ANN)
    del platform.users[ANN]
    tomorrow = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    r = ann.post("/auth/shares/desk/links", json={"expires_at": tomorrow})
    assert r.status_code == 422 and "No account" in r.text
    assert not list(make_file_store_factory(str(platform.root))("share_links"))


@needs_node
@pytest.mark.parametrize(
    "status, detail, said",
    [
        (409, ADDRESS_HELD_DETAIL, ADDRESS_HELD_DETAIL),
        (400, "x", texts.t("en", "wrong_code")),
        (403, "", texts.t("en", "signup_closed")),
        (503, "", texts.t("en", "failed", status=503)),
    ],
)
def test_the_page_says_why_a_code_was_refused(tmp_path, status, detail, said):
    """A held address is not a wrong code: another code would not help."""
    html = render_email_section(
        next_url="/",
        app=None,
        mode="open",
        challenge="c",
        lang="en",
        min_seconds=0,
        code_minutes=10,
    )
    got = _in_node(
        tmp_path,
        "els.cf.on.submit({preventDefault() {}}).then(() => { els.msg = els.emsg; })",
        status=status,
        html=html,
        first=f"globalThis.SAYS = {json.dumps({'detail': detail})};",
    )
    assert got["said"] == said


# ----- a folder that cannot be listed is not an empty one -------------------------


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
@pytest.mark.parametrize("mode", [0o300, 0o600], ids=["not listed", "not entered"])
@pytest.mark.parametrize(
    "folder, key, what",
    [
        ("grants/desk", ANN, "grants"),
        (f"shares/desk/{BOSS}", ANN, "shares"),
        ("share_links", "abc", "shares"),
        ("passkeys", "abc", "passkeys"),
        ("handles", "ann", "handle"),
        ("oauth_refresh_tokens", "abc", "connector sessions"),
        ("oauth_codes", "abc", "connector sessions"),
    ],
)
def test_what_cannot_be_listed_is_not_taken_for_nothing(
    tmp_path, capsys, folder, key, what, mode
):
    toml = _make_platform_toml(tmp_path)
    users = cli._load_user_store(toml)
    users[ANN] = {"password_hash": "x"}
    shut = tmp_path / "platform_store" / folder
    shut.mkdir(parents=True, exist_ok=True)
    (shut / key).write_text("{}")
    shut.chmod(mode)
    try:
        with pytest.raises(SystemExit):
            cli.delete_user(ANN, toml=str(toml))
        assert f"{what}: FAILED" in capsys.readouterr().out
        with pytest.raises(AddressHeld):
            users.add(ANN, {})
    finally:
        shut.chmod(0o700)
    cli.delete_user(ANN, toml=str(toml))
    assert users.add(ANN, {})


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_sessions_that_cannot_be_listed_keep_the_account(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    users = cli._load_user_store(toml)
    users[ANN] = {"password_hash": "x"}
    shut = tmp_path / "platform_store" / "sessions"
    shut.mkdir(exist_ok=True)
    shut.chmod(0o300)
    try:
        with pytest.raises(SystemExit):
            cli.delete_user(ANN, toml=str(toml))
    finally:
        shut.chmod(0o700)
    assert ANN in users and "still has its account" in capsys.readouterr().err


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_a_hold_that_another_user_wrote_is_listed_and_explained(
    platform,  # noqa: F811
    capsys,
):
    """The command, run as another system user than the server, leaves such a file."""
    app = platform()
    boss, _ = _login(app, BOSS)
    users = make_account_records(make_file_store_factory(str(platform.root)))
    users.start_deletion(ANN)
    mark = platform.root / "unfinished_deletions" / ANN
    mark.chmod(0)
    listed = boss.get("/_admin/api/users").json()
    assert listed["unfinished_deletions"] == [{"email": ANN, "left": []}]
    r = boss.delete(URL)
    assert r.status_code == 500 and "Permission denied" in r.json()["detail"]
    mark.chmod(0o600)
    assert boss.delete(URL).json()["ok"]


def test_the_command_does_not_say_that_a_deleted_account_is_there(
    tmp_path, monkeypatch, capsys
):
    toml = _make_platform_toml(tmp_path)
    cli._load_user_store(toml).start_deletion(ANN)
    monkeypatch.setattr(AccountRecords, "start_deletion", _broken)
    with pytest.raises(SystemExit):
        cli.delete_user(ANN, toml=str(toml))
    said = capsys.readouterr().err
    assert "is still not finished: the disk" in said and "its account" not in said


def test_a_hold_that_is_damaged_does_not_erase_what_was_to_be_kept(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    users = cli._load_user_store(toml)
    users[ANN] = {"password_hash": "x"}
    users.start_deletion(ANN, keep_data=True)
    hold = tmp_path / "platform_store" / "unfinished_deletions" / ANN
    hold.write_text("{")
    with pytest.raises(SystemExit):
        cli.delete_user(ANN, toml=str(toml))
    assert "--keep-data to keep it, or write {}" in capsys.readouterr().err
    assert users.is_being_deleted(ANN)
    hold.write_text("{}")
    cli.delete_user(ANN, toml=str(toml))
    assert not users.is_being_deleted(ANN)


@pytest.mark.parametrize("odd", ["Ann@example.com", " ann@example.com"])
def test_an_account_is_deleted_under_the_very_key_that_is_listed(tmp_path, capsys, odd):
    """Of two that read the same, the one that was typed."""
    records = AccountRecords({ANN: {}, odd: {}}, {})
    assert account_to_delete(records, odd) == odd
    assert account_to_delete(records, ANN) == ANN
    del records[odd]
    assert account_to_delete(records, odd) == ANN  # typed so, as before
    toml = _make_platform_toml(tmp_path)
    cli._load_user_store(toml)[odd] = {"password_hash": "x"}
    cli.delete_user(odd, toml=str(toml))
    assert f"Deleted {odd}." in capsys.readouterr().out
    assert not list(cli._load_user_store(toml))


def test_the_page_asks_for_the_very_account_it_lists(platform):  # noqa: F811
    app = platform()
    boss, _ = _login(app, BOSS)
    page = boss.get("/_admin/").text
    assert "`/users/${encodeURIComponent(email)}?exact=true`" in page
    # A disk that ignores case has a file for this one too.
    other = BOSS.replace("b", "B", 1)
    assert boss.delete(f"/_admin/api/users/{other}?exact=true").status_code == 404
    assert BOSS in platform.users


def test_a_deletion_that_removed_nothing_yet_decides_nothing():
    """Stopped before the record went: what is asked next is what is done."""
    users = AccountRecords({"a@x.io": {}}, {})
    users.deletions["a@x.io"] = {"at": 0, "keep_data": True}
    assert users.start_deletion("a@x.io") is False
    assert users.start_deletion("a@x.io", keep_data=True) is True


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_connector_sessions_that_cannot_be_listed_are_not_called_none(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    shut = tmp_path / "platform_store" / "oauth_refresh_tokens"
    shut.mkdir(parents=True, exist_ok=True)
    shut.chmod(0o300)
    try:
        with pytest.raises(SystemExit):
            cli.revoke_connector_session(email=ANN, toml=str(toml))
    finally:
        shut.chmod(0o700)
    assert "cannot be listed" in capsys.readouterr().err


def test_the_refusal_is_said_in_french():
    assert ADDRESS_HELD_DETAIL in texts._SERVER_FR_ABOUT["email"]
