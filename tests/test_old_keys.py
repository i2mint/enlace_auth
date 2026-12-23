"""An account whose old key reads as another's address (capitals, a space) is deleted
alone, and a username or display name is not written for whoever has the address next."""

from __future__ import annotations

import contextlib
import time

import pytest
from fastapi import HTTPException

import enlace_auth.__main__ as cli
from enlace_auth.auth.accounts import (
    AccountRecords,
    AddressHeld,
    make_account_deleter,
    open_session,
    reads_as_another,
)
from enlace_auth.auth.grants import GrantStore
from enlace_auth.auth.revocation import (
    make_on_credentials_changed,
    revoke_refresh_subject,
    subject_marker_key,
    subject_revoked_before,
)
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.auth.share_links import ShareLinkStore
from enlace_auth.auth.shares import ShareStore
from enlace_auth.handles import DisplayNames
from enlace_auth.handles.registry import HandleRegistry
from enlace_auth.plugin import _make_is_active
from enlace_auth.stores import make_file_store_factory
from tests.test_cli import _make_platform_toml
from tests.test_handles import _sign_in, platform  # noqa: F401

ANN, BOB = "ann@example.com", "bob@example.com"
ODD = ["Ann@example.com", " ann@example.com"]


class _Platform:
    """Every store that a deletion clears, with something of *live* in each."""

    def __init__(self, *accounts, live=ANN):
        self.users = AccountRecords({a: {"password_hash": "x"} for a in accounts}, {})
        self.sign_ins, self.refresh, self.codes, self.data = {}, {}, {}, {}
        self.sessions = SessionStore({}, sign_ins=self.sign_ins)
        self.links = ShareLinkStore({})
        there = self.users.__contains__
        self.shares = ShareStore({}, account_exists=there, links=self.links)
        self.grants = GrantStore({})
        self.handles = HandleRegistry({}, {}, account_exists=there)
        self.names = DisplayNames({}, registry=self.handles, account_exists=there)
        self.delete = make_account_deleter(
            user_store=self.users,
            credentials_changed=make_on_credentials_changed(
                self.sessions,
                refresh_store=self.refresh,
                code_store=self.codes,
                tombstone_ttl=60,
            ),
            share_store=self.shares,
            grant_store=self.grants,
            user_data=self.data,
            sign_ins=self.sign_ins,
            handles=self.handles,
            display_names=self.names,
        )
        self.give(live)
        self.shares.share("practice", live, BOB)
        self.shares.share("practice", BOB, live)
        self.links.create(
            "practice", live, prefixes=["a/"], expires_at=time.time() + 60
        )
        self.grants.grant("practice", live)
        self.handles.claim(live, "annie")
        self.names.set(live, "Ann Lee")

    def give(self, account):
        """What is stored under exactly the key of the account."""
        self.sessions.create(account, account)
        self.refresh[f"token:{account}"] = {"email": account, "family": account}
        self.codes[f"code:{account}"] = {"email": account}
        self.data[f"{account}/game/a"] = 1

    def kept(self):
        """Everything there is, but for the ids and times of what is stored."""
        return {
            "sessions": sorted(r["email"] for _, r in self.sessions.list_all()),
            "connectors": sorted(k for k in self.refresh if k.startswith("token:")),
            "marked": subject_marker_key(ANN) in self.refresh,
            "codes": sorted(self.codes),
            "data": sorted(self.data),
            "signed in": sorted(self.sign_ins),
            "shares": sorted(
                (r["owner"], r["grantee"]) for r in self.shares.list_all()
            ),
            "links": sorted(r["owner"] for _, r in self.links._records()),
            "grants": sorted(r["email"] for r in self.grants.list_all()),
            "handles": sorted(self.handles.owners),
            "names": dict.fromkeys(self.names.names),
        }


@pytest.mark.parametrize("odd", ODD)
def test_an_old_key_is_deleted_and_the_account_it_reads_as_keeps_everything(odd):
    site = _Platform(ANN, odd, BOB)
    before = site.kept()
    assert all(before[what] for what in before if what != "marked")
    site.give(odd)
    site.sign_ins.pop(odd, None)
    removed = site.delete(odd)
    assert None not in removed.values()
    assert removed["sessions"] == removed["user data"] == 1
    assert removed["connector sessions"] == 1
    assert site.kept() == before
    assert sorted(site.users) == sorted([ANN, BOB])


@pytest.mark.parametrize("odd", ODD)
def test_an_old_key_alone_takes_what_is_under_its_address(odd):
    """No other account reads as it: what is under the address is its own."""
    site = _Platform(odd, ANN, BOB)
    del site.users[ANN]
    site.give(odd)
    site.delete(odd)
    kept = site.kept()
    assert f"{odd}/game/a" not in kept["data"]
    assert not kept["shares"] and not kept["links"]
    if odd.strip() == odd:  # sessions and the like were kept under a lower-case key
        assert not kept["sessions"] and not kept["connectors"]
        assert not kept["codes"] and not kept["signed in"] and not kept["names"]
        assert not kept["data"] and not kept["handles"]


@pytest.mark.parametrize(
    "first, last",
    [("Ann@example.com", "ANN@example.com"), (" Ann@example.com", " ann@example.com")],
)
def test_of_two_old_keys_the_last_one_takes_what_they_share(first, last):
    site = _Platform(ANN, first, last, BOB)
    del site.users[ANN]
    site.data[f"{last.lower()}/game/b"] = 1
    before = site.kept()
    site.delete(first)
    assert site.kept() == before
    site.delete(last)
    kept = site.kept()
    assert f"{last.lower()}/game/b" not in kept["data"] and not kept["shares"]


def test_what_is_under_the_address_goes_even_when_the_rest_cannot():
    odd = "Ann@example.com"

    class Half(dict):
        def __delitem__(self, key):
            if key.startswith(odd):
                raise OSError("the disk")
            super().__delitem__(key)

    data = Half({f"{odd}/game/a": 1, f"{ANN}/game/a": 1})
    removed = make_account_deleter(
        user_store={odd: {}}, credentials_changed=lambda *a, **k: None, user_data=data
    )(odd)
    assert removed["user data"] is None and list(data) == [f"{odd}/game/a"]


def test_the_account_itself_is_deleted_as_before():
    site = _Platform(ANN, BOB)
    site.delete(ANN)
    kept = site.kept()
    assert kept.pop("marked")
    assert not any(kept.values())


@pytest.mark.parametrize("odd", ODD)
def test_the_command_spares_the_other_account_too(tmp_path, capsys, odd):
    toml = _make_platform_toml(tmp_path)
    users, sessions = cli._load_user_store(toml), cli._load_session_store(toml)
    listed = set(users) | {ANN, odd}
    users[ANN] = users[odd] = {"password_hash": "x"}
    if set(users) != listed:
        pytest.skip("this disk ignores case: the two cannot both be there")
    sid = sessions.create(ANN, ANN)
    refresh = make_file_store_factory(str(tmp_path / "platform_store"))(
        "oauth_refresh_tokens"
    )
    refresh["t"] = {"email": ANN, "family": "f"}
    shares = cli._load_share_store(toml)
    shares._store[f"practice/{ANN}/{BOB}"] = {"app_id": "practice"}
    cli.delete_user(odd, toml=str(toml))
    assert f"Deleted {odd}." in capsys.readouterr().out
    assert sessions.get(sid) and "t" in refresh
    assert subject_marker_key(ANN) not in refresh
    assert f"practice/{ANN}/{BOB}" in shares._store


@pytest.mark.parametrize("odd", ODD)
def test_an_unfinished_deletion_of_an_old_key_holds_the_address_it_reads_as(odd):
    """What it leaves is mostly stored under the address: it is not for a new account."""
    users = AccountRecords({odd: {}}, {})
    users.start_deletion(odd)
    with pytest.raises(AddressHeld):
        users.add(ANN, {})
    assert users.add(BOB, {})
    users.finish_deletion(odd)
    assert users.add(ANN, {})


def test_who_adds_the_address_is_told_which_deletion_to_finish(tmp_path, capsys):
    odd = " ann@example.com"
    toml = _make_platform_toml(tmp_path)
    cli._load_user_store(toml).start_deletion(odd)
    with pytest.raises(SystemExit):
        cli.add_user(ANN, toml=str(toml))
    assert f"delete-user '{odd}'`" in capsys.readouterr().err
    cli.delete_user(odd, toml=str(toml))
    assert cli._load_user_store(toml).add(ANN, {})


def test_deletions_that_cannot_be_listed_free_no_address():
    class Shut(dict):
        def every_key(self):
            raise PermissionError("unfinished_deletions")

    users = AccountRecords({}, {}, deletions=Shut())
    with pytest.raises(PermissionError):
        users.add(ANN, {})


def test_an_old_key_reads_as_another_only_beside_that_one():
    odd = "Ann@example.com"

    class CaseBlind(dict):
        """As a file store is where file names ignore case."""

        def __contains__(self, key):
            return key.lower() in {k.lower() for k in self}

    assert not reads_as_another(CaseBlind({odd: {}}), odd)
    users = AccountRecords({odd: {}, ANN: {}}, {})
    users.start_deletion(ANN)  # and not finished: what is left is for it to erase
    assert reads_as_another(users, odd)


def test_a_grant_in_the_other_spelling_of_the_domain_is_the_live_accounts():
    live, odd = "ann@b\u00fccher.example", "Ann@b\u00fccher.example"
    other = "ann@xn--bcher-kva.example"
    for accounts, left in (([live, odd], [other]), ([odd], [])):
        users = {account: {} for account in accounts}
        grants = GrantStore({})
        grants.grant("practice", other)
        make_account_deleter(
            user_store=users,
            credentials_changed=lambda *a, **k: None,
            grant_store=grants,
        )(odd)
        assert [r["email"] for r in grants.list_all()] == left


def test_names_are_written_and_removed_under_the_registrys_lock():
    held = []

    @contextlib.contextmanager
    def lock():
        assert not held, "the lock is not reentrant"
        held.append(True)
        try:
            yield
        finally:
            held.clear()

    class Names(dict):
        def __setitem__(self, key, value):
            assert held
            super().__setitem__(key, value)

        def __delitem__(self, key):
            assert held
            super().__delitem__(key)

    asked = []

    def still():
        asked.append(bool(held))
        return True

    registry = HandleRegistry(
        {}, {}, account_exists=lambda a: True, lock=lambda: lock()
    )
    names = DisplayNames(Names(), registry=registry)
    registry.claim(ANN, "annie", still=still)
    names.set(ANN, "Ann Lee", still=still)
    names.set(ANN, "", still=still)
    names.set(ANN, "Ann Lee")
    assert names.release_account(ANN) == 1
    assert asked == [True] * 3


def test_an_old_key_beside_the_account_it_reads_as_cannot_sign_in():
    odd = "Ann@example.com"
    site = _Platform(ANN, odd, BOB)
    before = site.kept(), dict(site.sign_ins)
    with pytest.raises(HTTPException) as refused:
        open_session(site.sessions, site.users, odd, method="passkey")
    assert refused.value.status_code == 403
    assert (site.kept(), site.sign_ins) == before
    del site.users[ANN]  # alone, it is an account like any other
    assert open_session(site.sessions, site.users, odd, method="passkey")


def test_a_session_is_none_when_either_of_its_names_is_not_usable():
    sessions = SessionStore({}, usable=lambda name: name != "Ann@example.com")
    for names in (("Ann@example.com", None), (ANN, "Ann@example.com")):
        assert sessions.get(sessions.create(*names)) is None
    assert sessions.get(sessions.create(ANN, ANN))
    assert sessions.get(sessions.create(ANN))


def test_nor_do_its_connectors_get_new_tokens():
    odd = "Ann@example.com"
    assert not _make_is_active({odd: {}, ANN: {}})(odd)
    assert _make_is_active({odd: {}, ANN: {}})(ANN)
    assert _make_is_active({odd: {}})(odd)


@pytest.mark.parametrize("odd", ODD)
def test_a_session_of_an_old_key_is_none_beside_the_account_it_reads_as(
    platform,  # noqa: F811
    tmp_path,
    odd,
):
    """Shares, stores and names are kept under the address in lower case: with such a
    session, one account would act as the other."""
    client = platform()
    csrf = _sign_in(client, ANN)
    stores = make_file_store_factory(str(tmp_path / "platform"))
    sessions = stores("sessions")
    ((session_id, record),) = sessions.items()
    sessions[session_id] = {**record, "user_id": odd, "email": odd}
    r = client.put(
        "/auth/handles/me/display-name", json={"display_name": "Odd"}, headers=csrf
    )
    assert r.status_code == 401
    assert client.get("/auth/whoami").json().get("email") is None
    assert client.get("/market/", follow_redirects=False).status_code in (303, 401)

    users = stores("users")
    del users[ANN]
    users[odd] = {"password_hash": "x"}
    assert client.get("/auth/whoami").json()["email"] == odd  # alone, as before


def test_the_mark_of_a_deleted_old_key_is_its_own():
    """A connector that was being authorized as the old key was deleted is refused."""
    refresh, odd = {}, "Ann@example.com"
    revoke_refresh_subject(refresh, odd, reason="t", tombstone_ttl=60, exact=True)
    assert subject_revoked_before(refresh, odd)
    assert subject_revoked_before(refresh, ANN) is None
    revoke_refresh_subject(refresh, ANN, reason="t", tombstone_ttl=60)
    assert (
        subject_revoked_before(refresh, ANN) and subject_revoked_before({}, ANN) is None
    )


def test_who_deletes_an_old_key_is_told_of_the_shares_that_stay(caplog):
    odd = "Ann@example.com"
    _Platform(ANN, odd, BOB).delete(odd)
    assert "are kept under the address 'ann@example.com'" in caplog.text
    caplog.clear()
    _Platform(ANN, BOB).delete(ANN)
    assert "are kept under the address" not in caplog.text


def test_accounts_that_cannot_be_listed_delete_no_old_key():
    """It could be beside another account: nothing says that it is not."""
    odd = "Ann@example.com"

    class Shut(dict):
        def every_key(self):
            raise PermissionError("users")

    users = AccountRecords(Shut({odd: {}, ANN: {}}), {})
    with pytest.raises(PermissionError):
        make_account_deleter(
            user_store=users, credentials_changed=lambda *a, **k: None
        )(odd)
    assert odd in users


def test_a_sign_in_overtaken_by_a_deletion_leaves_no_time_behind():
    site = _Platform(ANN, BOB)
    note = site.sessions.note_sign_in

    def deleted_first(account):
        site.delete(account)
        note(account)

    site.sessions.note_sign_in = deleted_first
    with pytest.raises(HTTPException) as refused:
        open_session(site.sessions, site.users, ANN, method="password")
    assert refused.value.status_code == 401
    assert ANN not in site.sign_ins and not site.sessions.list_all()


NAMES = {
    "username": ("POST", "/auth/handles/me", {"handle": "annplays"}),
    "display name": ("PUT", "/auth/handles/me/display-name", {"display_name": "Old"}),
}


@pytest.mark.parametrize("asked", [1, 2], ids=["as the body comes", "at the lock"])
@pytest.mark.parametrize("what", NAMES)
def test_a_name_is_not_written_once_its_session_is_over(
    platform,  # noqa: F811
    monkeypatch,
    what,
    asked,
):
    """The account is there, but may be a new one that got the same address."""
    method, url, body = NAMES[what]
    client = platform()
    csrf = _sign_in(client, ANN)
    before = client.get("/auth/handles/me").json()
    seen, get = [], SessionStore.get

    def ends(self, session_id):
        session = get(self, session_id)
        if session:
            seen.append(session_id)
            if len(seen) == asked:
                self.delete(session_id)
        return session

    with monkeypatch.context() as patched:
        patched.setattr(SessionStore, "get", ends)
        r = client.request(method, url, json=body, headers=csrf)
    assert (r.status_code, len(seen)) == (401, asked)

    csrf = _sign_in(client, ANN)
    assert client.get("/auth/handles/me").json() == before
    assert client.request(method, url, json=body, headers=csrf).status_code == 200
    assert client.get("/auth/handles/me").json() != before
