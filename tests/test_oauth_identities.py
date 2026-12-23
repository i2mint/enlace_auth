"""An outside identity opens the account it is linked to, whatever address it shows."""

from __future__ import annotations

import os
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("authlib")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from enlace_auth.__main__ import delete_user  # noqa: E402
from enlace_auth.auth import SessionStore, oauth  # noqa: E402
from enlace_auth.auth.accounts import (  # noqa: E402
    AccountRecords,
    make_account_deleter,
    revise_account,
    set_disabled,
    with_new_password,
)
from enlace_auth.auth.identities import LinkedIdentities  # noqa: E402
from enlace_auth.config import OAuthProviderConfig  # noqa: E402
from enlace_auth.stores import make_file_store_factory  # noqa: E402
from tests.test_cli import _make_platform_toml  # noqa: E402

KEY = "oauth-identities-key-32bytes-min!"
ANN, NEW, BEA = "ann@example.com", "ann@example.org", "bea@example.com"


class World:
    """One provider, one platform; :meth:`sign_in` as whoever *claims* say."""

    def __init__(self):
        self.users = AccountRecords({}, {})
        self.entries: dict = {}
        self.known = LinkedIdentities(self.entries, self.users)
        self.sessions = SessionStore({})
        self.open = True

    def client(self, claims, *, trust=False, place="https://idp.example/userinfo"):
        config = OAuthProviderConfig(
            client_id_env="STUB_ID",
            client_secret_env="STUB_SECRET",
            authorize_url="https://idp.example/authorize",
            token_url="https://idp.example/token",
            userinfo_url=place,
            trust_unverified_email=trust,
        )
        build = oauth._build_oauth_registry

        def over_our_wire(providers):
            registry = build(providers)
            token = {"access_token": "at", "token_type": "Bearer"}
            registry.stub.fetch_access_token = AsyncMock(return_value=token)
            registry.stub.userinfo = AsyncMock(return_value=claims)
            return registry

        with patch.object(oauth, "_build_oauth_registry", over_our_wire):
            router = oauth.make_oauth_router(
                providers={"stub": config},
                session_store=self.sessions,
                user_store=self.users,
                signing_key=KEY,
                secure_cookies=False,
                can_register=lambda _email: self.open,
                identities=self.known,
            )
        app = FastAPI()
        app.include_router(router)
        return TestClient(app, follow_redirects=False)

    def sign_in(self, email, sub="1", *, verified=True, **config):
        claims = {"sub": sub, "email": email, "email_verified": verified}
        client = self.client(claims, **config)
        away = client.get("/auth/login/stub").headers["location"]
        state = parse_qs(urlparse(away).query)["state"][0]
        return client.get(f"/auth/callback/stub?code=c&state={state}")


@pytest.fixture
def world(monkeypatch):
    monkeypatch.setenv("STUB_ID", "id")
    monkeypatch.setenv("STUB_SECRET", "secret")
    return World()


def _opened(r) -> str:
    assert r.status_code == 200, r.text
    return r.json()["email"]


def test_another_address_opens_the_same_account(world):
    assert _opened(world.sign_in(ANN)) == ANN
    world.open = False  # and it is no sign-up
    assert _opened(world.sign_in(NEW)) == ANN
    assert list(world.users) == [ANN]
    assert {s["user_id"] for _, s in world.sessions.list_all()} == {ANN}


@pytest.mark.parametrize(
    "email, verified",
    [(None, True), (NEW, False), (BEA, False), ("ann@e\u212axample.com", True)],
    ids=["none", "not verified", "not verified, another's", "a look-alike letter"],
)
def test_nor_does_an_address_that_says_nothing_matter(world, email, verified):
    world.sign_in(ANN)
    world.sign_in(BEA, "2")
    assert _opened(world.sign_in(email, verified=verified)) == ANN
    # Of an identity that opened nothing, it is still required.
    r = world.sign_in(email, "3", verified=verified)
    assert r.status_code == 401 and set(world.users) == {ANN, BEA}


def test_an_address_that_is_another_account_does_not_open_it(world):
    world.sign_in(ANN)
    world.users.add(BEA, {"password_hash": "h"})
    assert _opened(world.sign_in(BEA)) == ANN
    assert world.users[BEA] == {"password_hash": "h"}


def test_another_identity_with_the_old_address_is_refused(world):
    world.sign_in(ANN)
    world.sign_in(NEW)
    r = world.sign_in(ANN, "2")
    assert r.status_code == 403 and "does not match" in r.json()["detail"]


def test_a_disabled_account_stays_closed(world):
    world.sign_in(ANN)
    set_disabled(world.users, ANN, True)
    r = world.sign_in(NEW)
    assert r.status_code == 403 and "disabled" in r.json()["detail"]
    assert list(world.users) == [ANN]


def test_a_reset_unlinks_here_too(world):
    world.sign_in(ANN)
    revise_account(world.users, ANN, with_new_password("new", recovery=True))
    assert world.sign_in(ANN).status_code == 403
    world.open = False
    assert world.sign_in(NEW).status_code == 403
    world.open = True
    assert _opened(world.sign_in(NEW)) == NEW  # an account of its own, from now on
    assert _opened(world.sign_in(BEA)) == NEW


def test_an_account_from_before_is_learned_at_its_next_sign_in(world):
    world.users[ANN] = {"password_hash": None, "oauth_links": {"stub": "1"}}
    legacy = {"password_hash": None, "oauth_provider": "stub"}
    world.users[BEA] = legacy  # from before links, too
    assert not world.entries
    assert _opened(world.sign_in(ANN)) == ANN and _opened(world.sign_in(NEW)) == ANN
    assert _opened(world.sign_in(BEA, "2")) == BEA
    assert _opened(world.sign_in("bea@example.org", "2")) == BEA


def test_two_accounts_of_one_identity_open_by_the_address(world, caplog):
    for email in (ANN, NEW):
        world.users[email] = {"password_hash": None, "oauth_links": {"stub": "1"}}
    assert _opened(world.sign_in(ANN)) == ANN
    assert _opened(world.sign_in(NEW)) == NEW
    assert "linked to one identity" in caplog.text
    assert _opened(world.sign_in(ANN)) == ANN


def test_the_same_number_at_another_server_is_somebody_else(world):
    world.sign_in(ANN)
    elsewhere = {"place": "https://other.example/userinfo"}
    assert _opened(world.sign_in(BEA, **elsewhere)) == BEA
    assert _opened(world.sign_in(NEW)) == ANN


def test_an_index_that_cannot_be_read_makes_no_second_account(world, monkeypatch):
    world.sign_in(ANN)

    def closed(*_):
        raise PermissionError("not yours")

    monkeypatch.setattr(world.known, "_entries", type("Closed", (), {"get": closed})())
    assert world.sign_in(NEW).status_code == 503
    assert list(world.users) == [ANN]


def test_an_index_that_cannot_be_written_costs_no_sign_in(world):
    class Full(dict):
        def __setitem__(self, *_):
            raise OSError("no space")

    world.known = LinkedIdentities(Full(), world.users)
    assert _opened(world.sign_in(ANN)) == ANN


def test_a_deletion_forgets_the_identity(world):
    delete = make_account_deleter(
        user_store=world.users,
        credentials_changed=lambda *_: None,
        identities=world.known,
    )
    world.sign_in(ANN)
    world.sign_in(BEA, "2")
    assert delete(ANN)["linked identities"] == 1
    assert list(world.entries.values()) == [BEA]
    assert _opened(world.sign_in(NEW)) == NEW


def test_an_entry_written_beside_a_deletion_is_taken_back():
    entries: dict = {}
    LinkedIdentities(entries, {}).remember("stub", "", "1", account=ANN)
    assert not entries


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_a_deletion_that_cannot_forget_it_is_not_finished(tmp_path):
    from enlace_auth.stores.backends import every_key

    entries = make_file_store_factory(str(tmp_path))("linked_identities")
    users = AccountRecords({ANN: {"oauth_links": {"stub": "1"}}}, {})
    known = LinkedIdentities(entries, users, list_keys=every_key)
    known.remember("stub", "", "1", account=ANN)
    delete = make_account_deleter(
        user_store=users, credentials_changed=lambda *_: None, identities=known
    )
    folder = tmp_path / "linked_identities"
    folder.chmod(0o300)
    try:
        assert delete(ANN)["linked identities"] is None
    finally:
        folder.chmod(0o700)
    assert users.is_being_deleted(ANN)
    assert delete(ANN)["linked identities"] == 1 and not list(entries)


def test_the_command_line_forgets_it(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    stores = make_file_store_factory(str(tmp_path / "platform_store"))
    stores("users")[ANN] = {"oauth_links": {"stub": "1"}}
    entries = stores("linked_identities")
    LinkedIdentities(entries, stores("users")).remember("stub", "", "1", account=ANN)
    delete_user(ANN, toml=str(toml))
    assert "linked identities: 1" in capsys.readouterr().out and not list(entries)
