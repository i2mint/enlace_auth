"""An account whose old key reads as another's address (capitals, a space) is deleted
alone, and a username or display name is not written for whoever has the address next."""

from __future__ import annotations

import time

import pytest

import enlace_auth.__main__ as cli
from enlace_auth.auth.accounts import (
    AccountRecords,
    AddressHeld,
    make_account_deleter,
    open_session,
)
from enlace_auth.auth.grants import GrantStore
from enlace_auth.auth.revocation import make_on_credentials_changed, subject_marker_key
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.auth.share_links import ShareLinkStore
from enlace_auth.auth.shares import ShareStore
from enlace_auth.handles import DisplayNames
from enlace_auth.handles.registry import HandleRegistry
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
    site.delete(odd)
    kept = site.kept()
    assert not kept["shares"] and not kept["links"]
    if odd.strip() == odd:  # sessions and the like were kept under a lower-case key
        assert not kept["sessions"] and not kept["connectors"]
        assert not kept["codes"] and not kept["signed in"] and not kept["names"]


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
    assert sessions.get(sid) and list(refresh) == ["t"]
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


def test_a_sign_in_overtaken_by_a_deletion_leaves_no_time_behind():
    site = _Platform(ANN, BOB)
    note = site.sessions.note_sign_in

    def deleted_first(account):
        site.delete(account)
        note(account)

    site.sessions.note_sign_in = deleted_first
    with pytest.raises(Exception) as refused:
        open_session(site.sessions, site.users, ANN, method="password")
    assert refused.value.status_code == 401
    assert ANN not in site.sign_ins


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
