"""An outside identity opens the account it is linked to, whatever address it shows."""

from __future__ import annotations

import os
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("authlib")

from enlace import PlatformConfig, build_backend, discover_apps  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from enlace_auth import plugin as auth_plugin  # noqa: E402
from enlace_auth.__main__ import delete_user  # noqa: E402
from enlace_auth.auth import SessionStore, oauth  # noqa: E402
from enlace_auth.auth.accounts import (  # noqa: E402
    AccountRecords,
    disabled_accounts,
    make_account_deleter,
    revise_account,
    set_disabled,
    with_new_password,
)
from enlace_auth.auth.identities import LinkedIdentities  # noqa: E402
from enlace_auth.config import OAuthProviderConfig  # noqa: E402
from enlace_auth.stores import make_file_store_factory  # noqa: E402
from enlace_auth.stores.backends import every_key  # noqa: E402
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

    def client(
        self,
        claims,
        *,
        trust=False,
        place="https://idp.example/userinfo",
        id_token=None,
        admins=(),
        provider="stub",
    ):
        config = OAuthProviderConfig(
            client_id_env="STUB_ID",
            client_secret_env="STUB_SECRET",
            authorize_url="https://idp.example/authorize",
            token_url="https://idp.example/token",
            userinfo_url=place,
            trust_unverified_email=trust,
        )
        if provider == "github":  # as it comes
            config = OAuthProviderConfig(
                client_id_env="STUB_ID", client_secret_env="STUB_SECRET"
            )
        build = oauth._build_oauth_registry

        def over_our_wire(providers):
            registry = build(providers)
            token = {"access_token": "at", "token_type": "Bearer"}
            if id_token is not None:
                token["userinfo"] = id_token
            client = getattr(registry, provider)
            client.fetch_access_token = AsyncMock(return_value=token)
            client.userinfo = AsyncMock(return_value=claims)
            return registry

        with patch.object(oauth, "_build_oauth_registry", over_our_wire):
            router = oauth.make_oauth_router(
                providers={provider: config},
                session_store=self.sessions,
                user_store=self.users,
                signing_key=KEY,
                secure_cookies=False,
                can_register=lambda _email: self.open,
                identities=self.known,
                admin_emails=admins,
            )
        app = FastAPI()
        app.include_router(router)
        return TestClient(app, follow_redirects=False)

    def sign_in(self, email, sub="1", *, verified=True, **config):
        claims = {"sub": sub, "email": email, "email_verified": verified}
        return self.sign_in_as(claims, **config)

    def sign_in_as(self, claims, *, provider="stub", **config):
        client = self.client(claims, provider=provider, **config)
        away = client.get(f"/auth/login/{provider}").headers["location"]
        state = parse_qs(urlparse(away).query)["state"][0]
        return client.get(f"/auth/callback/{provider}?code=c&state={state}")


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


@pytest.mark.parametrize("at_its_own_address_first", [True, False])
def test_so_does_one_that_no_sign_in_has_shown_yet(world, at_its_own_address_first):
    world.users[ANN] = {"password_hash": None, "oauth_links": {"stub": "1"}}
    set_disabled(world.users, ANN, True)
    if at_its_own_address_first:
        assert world.sign_in(ANN).status_code == 403
        assert list(world.entries.values()) == [ANN]
    r = world.sign_in(NEW)
    assert r.status_code == 403 and "disabled" in r.json()["detail"]
    assert list(world.users) == [ANN]
    assert _opened(world.sign_in(BEA, "2")) == BEA  # nobody else is concerned
    set_disabled(world.users, ANN, False)
    assert _opened(world.sign_in(ANN)) == ANN


def test_nor_is_an_older_account_linked_to_it(world):
    world.users[ANN] = {"password_hash": None, "oauth_links": {"stub": "1"}}
    set_disabled(world.users, ANN, True)
    old = {"password_hash": None, "oauth_provider": "stub"}  # from before links
    world.users[NEW] = old
    assert world.sign_in(NEW).status_code == 403 and world.users[NEW] == old


def test_a_damaged_record_of_a_disabled_account_stops_nobody_else(tmp_path, caplog):
    stores = make_file_store_factory(str(tmp_path))
    users = AccountRecords(stores("users"), stores("disabled_accounts"))
    for email in (ANN, BEA):
        users[email] = {"oauth_links": {"stub": email}}
        set_disabled(users, email, True)
    (tmp_path / "users" / ANN).write_text("{")
    assert [email for email, _ in disabled_accounts(users)] == [BEA]
    assert "cannot be read" in caplog.text


def test_an_address_taken_on_the_operator_s_word_is_no_proof(world):
    """``trust_unverified_email``: with the setting gone, so is the way in."""
    claims = {"sub": "1", "email": ANN}
    assert _opened(world.sign_in_as(claims, trust=True)) == ANN
    assert not world.entries
    assert world.sign_in_as(claims).status_code == 401
    assert _opened(world.sign_in(NEW)) == NEW


def test_a_name_that_may_be_given_to_somebody_else_is_no_proof(world):
    """A bare ``id``, of a server that nobody knows: a login name, maybe."""
    ann = {"id": "ann", "email": ANN, "email_verified": True}
    assert _opened(world.sign_in_as(ann)) == ANN
    assert not world.entries
    assert _opened(world.sign_in_as({**ann, "email": BEA})) == BEA
    # Nor does it stand for a ``sub`` that says the same.
    world.sign_in(NEW, "9")
    assert world.sign_in_as({"id": "9"}).status_code == 401


def test_the_number_of_a_github_account_is(world):
    ann = {"id": 42, "login": "ann", "email": ANN}
    assert _opened(world.sign_in_as(ann, provider="github")) == ANN
    renamed = {"id": 42, "login": "anna", "email": NEW}
    assert _opened(world.sign_in_as(renamed, provider="github")) == ANN
    other = {"id": 43, "login": "ann", "email": NEW}  # who took the old name
    assert _opened(world.sign_in_as(other, provider="github")) == NEW


def test_an_admin_s_account_opens_for_its_address_only(world):
    assert _opened(world.sign_in(ANN)) == ANN
    assert _opened(world.sign_in(ANN, admins=[ANN])) == ANN
    assert _opened(world.sign_in(NEW, admins=[ANN])) == NEW
    assert world.sign_in(None, admins=[NEW]).status_code == 401


def test_an_id_token_without_an_address_still_says_who_it_is(world):
    """Entra's own words for a person are in the ID token, not in the profile."""
    entra = {
        "iss": "https://login.microsoftonline.com/T/v2.0",
        "tid": "T",
        "oid": "O",
        "sub": "pairwise",
    }
    shown = {**entra, "email": ANN, "email_verified": True}
    assert _opened(world.sign_in_as({}, id_token=shown)) == ANN
    assert _opened(world.sign_in_as({"sub": "pairwise"}, id_token=entra)) == ANN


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


@pytest.fixture
def on_disk(world, tmp_path):
    """The same world, over files."""
    stores = make_file_store_factory(str(tmp_path))
    world.users = AccountRecords(stores("users"), stores("disabled_accounts"))
    world.entries = stores("linked_identities")
    world.known = LinkedIdentities(world.entries, world.users, list_keys=every_key)
    world.root = tmp_path
    return world


def _file(world, store):
    (path,) = (world.root / store).iterdir()
    return path


def _empty(path):
    path.write_text("")


def _close(path):
    path.chmod(0)


needs_modes = pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="needs file modes"
)


@pytest.mark.parametrize("harm", [_empty, pytest.param(_close, marks=needs_modes)])
def test_an_entry_that_cannot_be_read_makes_no_second_account(on_disk, harm):
    on_disk.sign_in(ANN)
    harm(_file(on_disk, "linked_identities"))
    assert on_disk.sign_in(NEW).status_code == 503
    assert list(on_disk.users) == [ANN]
    assert _opened(on_disk.sign_in(ANN)) == ANN  # who needs no index asks none
    assert _opened(on_disk.sign_in(BEA, "2")) == BEA


def test_an_unchanged_address_mends_a_damaged_entry(on_disk):
    on_disk.sign_in(ANN)
    _empty(_file(on_disk, "linked_identities"))
    on_disk.sign_in(ANN)
    assert _opened(on_disk.sign_in(NEW)) == ANN


def test_a_damaged_account_is_not_made_anew(on_disk):
    on_disk.sign_in(ANN)
    _empty(_file(on_disk, "users"))
    assert on_disk.sign_in(NEW).status_code == 503


@needs_modes
def test_a_deletion_does_all_it_can_and_drops_what_is_damaged(on_disk, caplog):
    for n, email in enumerate([ANN, BEA, NEW]):
        on_disk.sign_in(email, str(n))
    files = {f.read_text(): f for f in (on_disk.root / "linked_identities").iterdir()}
    ann, bea, new = (files[f'"{email}"'] for email in (ANN, BEA, NEW))
    _close(bea)
    _empty(new)
    in_this_order = [bea.name, new.name, ann.name]
    known = LinkedIdentities(
        on_disk.entries, on_disk.users, list_keys=lambda _: in_this_order
    )
    with pytest.raises(OSError):
        known.forget_account(ANN)
    bea.chmod(0o600)
    assert list(on_disk.entries.values()) == [BEA]
    assert "1 damaged entries" in caplog.text


@needs_modes
@pytest.mark.parametrize("harm, status", [(0o300, 503), (0o700, 403)])
def test_marks_that_cannot_be_read_are_not_taken_for_none(on_disk, harm, status):
    """The folder that cannot be listed, or the one mark in it that cannot be read."""
    on_disk.users[ANN] = {"password_hash": None, "oauth_links": {"stub": "1"}}
    set_disabled(on_disk.users, ANN, True)
    mark = _file(on_disk, "disabled_accounts")
    _close(mark)
    mark.parent.chmod(harm)
    try:
        assert on_disk.sign_in(NEW).status_code == status
    finally:
        mark.parent.chmod(0o700)
    assert list(on_disk.users) == [ANN]


def test_an_account_deleted_during_the_sign_in_is_not_made_again(world, monkeypatch):
    world.sign_in(ANN)
    found = world.known.account_of

    def then_deleted(*identity):
        account = found(*identity)
        del world.users[ANN]
        return account

    monkeypatch.setattr(world.known, "account_of", then_deleted)
    assert world.sign_in(NEW).status_code == 401 and not list(world.users)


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


def test_a_platform_keeps_what_it_learned_until_the_account_goes(tmp_path, monkeypatch):
    """Through ``build_backend``: what one start learned, the next one knows."""
    monkeypatch.setenv("STUB_ID", "id")
    monkeypatch.setenv("STUB_SECRET", "secret")
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", BEA)
    (tmp_path / "apps").mkdir()
    build = oauth._build_oauth_registry
    shown: dict = {}

    def over_our_wire(providers):
        registry = build(providers)
        token = {"access_token": "at", "token_type": "Bearer"}
        registry.stub.fetch_access_token = AsyncMock(return_value=token)
        registry.stub.userinfo = AsyncMock(side_effect=lambda **_: dict(shown))
        return registry

    monkeypatch.setattr(oauth, "_build_oauth_registry", over_our_wire)
    stub = {
        "client_id_env": "STUB_ID",
        "client_secret_env": "STUB_SECRET",
        "authorize_url": "https://idp.example/authorize",
        "token_url": "https://idp.example/token",
        "userinfo_url": "https://idp.example/userinfo",
    }
    auth = {
        "enabled": True,
        "secure_cookies": False,
        "registration_open": True,
        "stores": {"backend": "file", "path": str(tmp_path / "platform")},
        "oauth": {"stub": stub},
    }
    data = {"user_data": {"backend": "file", "path": str(tmp_path / "data")}}

    def sign_in(email, sub="1"):
        shown.update(sub=sub, email=email, email_verified=True)
        config = PlatformConfig(apps_dir=tmp_path / "apps", auth=auth, stores=data)
        app = build_backend(discover_apps(config), plugins=[auth_plugin])
        client = TestClient(app, follow_redirects=False)
        away = client.get("/auth/login/stub").headers["location"]
        state = parse_qs(urlparse(away).query)["state"][0]
        return client, client.get(f"/auth/callback/stub?code=c&state={state}")

    assert _opened(sign_in(ANN)[1]) == ANN
    assert _opened(sign_in(NEW)[1]) == ANN
    entries = tmp_path / "platform" / "linked_identities"
    assert len(list(entries.iterdir())) == 1

    admin, r = sign_in(BEA, "2")
    assert _opened(r) == BEA
    csrf = {"X-CSRF-Token": admin.get("/auth/csrf").json()["csrf"]}
    r = admin.delete(f"/_admin/api/users/{ANN}", headers=csrf)
    assert r.status_code == 200 and r.json()["removed"]["linked identities"] == 1
    assert [f.read_text() for f in entries.iterdir()] == [f'"{BEA}"']
