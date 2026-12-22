"""What a recovery says, what a deletion removes, and what one request only can use.

The races are made certain rather than likely: the second request runs at the moment the
first one is about to remove what both have read.
"""

from __future__ import annotations

import base64
import hashlib
import time

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

import enlace_auth.__main__ as cli
from enlace_auth import plugin as auth_plugin
from enlace_auth.auth.accounts import make_account_records
from enlace_auth.auth.reset_tokens import mint_reset_token
from enlace_auth.auth.shares import ShareError, ShareStore
from enlace_auth.plugin import _make_file_claim
from enlace_auth.signup.codes import PendingCodes
from enlace_auth.signup.invite_tokens import InviteTokenStore
from enlace_auth.stores import make_file_store_factory
from enlace_auth.stores.backends import _FileDict
from tests.passkey_helpers import SoftAuthenticator
from tests.test_passkeys import (
    ALICE,
    KEY,
    ORIGIN,
    OWNER,
    _csrf,
    _enrol,
    _passkey_sign_in,
    _sign_in,
    platform,  # noqa: F401 - a fixture
)

NEW = "a brand new long password"


def _reset(client, root, email=ALICE):
    users = make_account_records(make_file_store_factory(str(root)))
    token = mint_reset_token(record=users[email], email=email, signing_key=KEY)
    return client.post(
        "/auth/password-reset/confirm",
        json={"token": token, "new_password": NEW},
        headers=_csrf(client),
    )


def _admin_set(client, root, email=ALICE):
    assert _sign_in(client).status_code == 200
    return client.post(
        f"/_admin/api/users/{email}/password",
        json={"password": NEW},
        headers=_csrf(client),
    )


def _planted(platform, email=ALICE, **config):  # noqa: F811
    """A passkey added by whoever knew the password, and their client."""
    thief, device = platform(**config), SoftAuthenticator(ORIGIN)
    assert _sign_in(thief, email).status_code == 200
    assert _enrol(thief, device).status_code == 200
    return thief, device


# ----- a recovered account ------------------------------------------------------


@pytest.mark.parametrize("recover", [_reset, _admin_set])
@pytest.mark.parametrize("on", [True, False])
def test_a_recovery_says_that_passkeys_are_left(platform, recover, on):  # noqa: F811
    """They are not removed: whoever reads the mail could then add their own."""
    thief, device = _planted(platform)
    r = recover(platform(enabled=on), platform.root)
    assert r.status_code == 200 and r.json()["passkeys_kept"] == 1
    assert not thief.get("/auth/whoami").json().get("email")
    owner = platform()
    assert _sign_in(owner, ALICE, NEW).status_code == 200
    refused = owner.post(
        "/auth/passkeys/register/options", json={}, headers=_csrf(owner)
    )
    assert refused.status_code == 403
    assert _passkey_sign_in(platform(), device).status_code == 200


def test_a_recovery_speaks_of_that_accounts_passkeys_only(platform):  # noqa: F811
    _planted(platform, OWNER)
    r = _reset(platform(), platform.root)
    assert r.status_code == 200 and "passkeys_kept" not in r.json()


def test_the_commands_password_says_that_passkeys_are_left(
    platform,  # noqa: F811
    tmp_path,
    monkeypatch,
    capsys,
):
    toml = tmp_path / "platform.toml"
    toml.write_text(
        f'[auth]\nenabled = true\n[auth.stores]\npath = "{platform.root}"\n'
    )
    monkeypatch.setattr(cli, "getpass", lambda _: NEW)
    cli.set_password(ALICE, toml=str(toml))
    assert "passkey" not in capsys.readouterr().out
    owner = platform()
    assert _sign_in(owner, ALICE, NEW).status_code == 200
    _enrol(owner, SoftAuthenticator(ORIGIN))
    cli.set_password(ALICE, toml=str(toml))
    assert f"remove-passkey {ALICE}" in capsys.readouterr().out


def test_both_pages_show_how_many_are_left(platform):  # noqa: F811
    from enlace_auth.auth.pages import render_reset_page

    assert "passkeys_kept" in render_reset_page(token="t")
    client = platform()
    assert _sign_in(client).status_code == 200
    assert "passkeys_kept" in client.get("/_admin/").text


def test_passkeys_go_with_their_account_while_the_feature_is_off(platform):  # noqa: F811
    _, device = _planted(platform)
    off = platform(enabled=False)
    assert _sign_in(off).status_code == 200
    r = off.delete(f"/_admin/api/users/{ALICE}", headers=_csrf(off))
    assert r.status_code == 200, r.text
    assert not list(make_file_store_factory(str(platform.root))("passkeys"))
    assert _passkey_sign_in(platform(), device).status_code == 400


# ----- used once ----------------------------------------------------------------


@pytest.fixture
def at_removal(monkeypatch):
    """Run something when a key is about to be removed; removing it again is no error.

    That is how macOS answers several processes that unlink one file at once.
    """

    def when(name, do):
        remove, once = _FileDict.__delitem__, []

        def removing(self, key):
            if name in key and not once:
                once.append(key)
                do()
            try:
                remove(self, key)
            except KeyError:
                pass

        monkeypatch.setattr(_FileDict, "__delitem__", removing)
        return once

    return when


def test_an_authorization_code_is_exchanged_once(tmp_path, monkeypatch, at_removal):
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", OWNER)
    root = tmp_path / "platform"
    (tmp_path / "apps").mkdir()
    factory = make_file_store_factory(str(root))
    factory("users")[ALICE] = {"created_at": 0}

    def worker():
        config = PlatformConfig(
            apps_dir=tmp_path / "apps",
            auth={
                "enabled": True,
                "stores": {"backend": "file", "path": str(root)},
                "oauth_server": {
                    "enabled": True,
                    "issuer": ORIGIN,
                    "key_dir": str(tmp_path / "keys"),
                    "allow_unlisted_resources": True,
                    "refresh_token_ttl_seconds": 3600,
                },
            },
        )
        backend = build_backend(discover_apps(config), plugins=[auth_plugin])
        return TestClient(backend, base_url=ORIGIN)

    now, back = int(time.time()), "https://client.example/cb"
    verifier = "v" * 50
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    factory("oauth_clients")["client"] = {
        "client_id": "client",
        "redirect_uris": [back],
        "exp": now + 999,
    }
    factory("oauth_codes")["the-code"] = {
        "client_id": "client",
        "email": ALICE,
        "redirect_uri": back,
        "code_challenge": challenge.rstrip(b"=").decode(),
        "scope": "",
        "resource": f"{ORIGIN}/mcp",
        "iat": now,
        "exp": now + 60,
    }
    answers = []

    def exchange(client):
        form = {
            "grant_type": "authorization_code",
            "client_id": "client",
            "code": "the-code",
            "redirect_uri": back,
            "code_verifier": verifier,
        }
        answers.append(client.post("/auth/oauth/token", data=form))

    one, other = worker(), worker()
    once = at_removal("the-code", lambda: exchange(other))
    exchange(one)
    assert once and sorted(r.status_code for r in answers) == [200, 400]
    assert [r.json() for r in answers if r.status_code == 400] == [
        {"error": "invalid_grant"}
    ]


def _claims(tmp_path):
    """The platform's own claim, as two workers have it."""
    return [_make_file_claim(tmp_path / "claims") for _ in range(2)]


def test_a_claim_can_be_looked_at(tmp_path):
    one, other = _claims(tmp_path)
    assert not one.taken("a") and one("a")
    assert one.taken("a") and other.taken("a") and not other.taken("b")
    one.release("a")
    assert not other.taken("a")
    old = _make_file_claim(tmp_path / "claims", keep_seconds=-1)
    assert one("a") and not old.taken("a")  # as claiming it would find


def test_an_invitation_is_used_once(tmp_path, at_removal):
    backend = make_file_store_factory(str(tmp_path))("invite_tokens")
    one, other = (InviteTokenStore(backend, claim_once=c) for c in _claims(tmp_path))
    token, _ = one.create(["game"], ttl=100)
    used = []
    once = at_removal("", lambda: used.append(other.redeem("game", token)))
    used.append(one.redeem("game", token))
    assert once and used == [False, True]


def test_an_invitation_that_could_not_be_removed_is_not_used(tmp_path):
    claim, _ = _claims(tmp_path)

    class Full(dict):
        def __delitem__(self, key):
            raise OSError("disk full")

    kept = Full()
    token, _ = InviteTokenStore(kept, claim_once=claim).create(["game"], ttl=100)
    with pytest.raises(OSError):
        InviteTokenStore(kept, claim_once=claim).redeem("game", token)
    assert InviteTokenStore(dict(kept), claim_once=claim).redeem("game", token)


def test_a_code_is_used_once_and_the_next_one_too(tmp_path, at_removal):
    backend = make_file_store_factory(str(tmp_path))("signin_codes")
    one, other = (
        PendingCodes(backend, signing_key=KEY, claim_once=c) for c in _claims(tmp_path)
    )
    for _ in range(2):
        code = one.issue(ALICE, nonce="browser", data={"n": 1})
        used = []
        once = at_removal(
            "", lambda: used.append(other.check(ALICE, code, nonce="browser"))
        )
        used.append(one.check(ALICE, code, nonce="browser"))
        assert once and used == [None, {"n": 1}]


def test_the_platform_claims_what_it_uses_once(platform, monkeypatch):  # noqa: F811
    seen = {}
    for kind in (InviteTokenStore, PendingCodes):
        make = kind.__init__

        def init(self, *args, _make=make, _kind=kind, claim_once=None, **kw):
            seen[_kind] = claim_once
            _make(self, *args, claim_once=claim_once, **kw)

        monkeypatch.setattr(kind, "__init__", init)
    platform()
    assert seen[InviteTokenStore] is not None and seen[PendingCodes] is not None


# ----- a share made again -------------------------------------------------------


@pytest.mark.parametrize(
    "said, scope",
    [({}, ["open"]), ({"prefixes": None}, None), ({"prefixes": ["b"]}, ["b"])],
)
def test_a_share_is_not_made_wider_by_leaving_something_out(
    platform,  # noqa: F811
    said,
    scope,
):
    client = platform()
    assert _sign_in(client, ALICE).status_code == 200
    csrf, url = _csrf(client), f"/auth/shares/desk/{OWNER}"
    first = client.put(url, json={"prefixes": ["open"]}, headers=csrf)
    assert first.status_code == 200, first.text
    r = client.put(url, json={"access": "ro", **said}, headers=csrf)
    assert r.status_code == 200
    assert (r.json()["share"]["prefixes"], r.json()["share"]["access"]) == (scope, "ro")
    share = client.put(url, json={"label": "Mine"}, headers=csrf).json()["share"]
    assert (share["prefixes"], share["access"]) == (scope, "ro")


def test_the_command_does_not_either(platform, tmp_path, capsys):  # noqa: F811
    platform()
    toml = tmp_path / "platform.toml"
    toml.write_text(
        f'[auth]\nenabled = true\n[auth.stores]\npath = "{platform.root}"\n'
    )
    for said in ({"access": "ro"}, {"label": "Alice"}):
        cli.share("desk", ALICE, OWNER, toml=str(toml), **said)
        assert "(ro)" in capsys.readouterr().out


def test_a_damaged_share_is_not_guessed_at():
    for damaged in ({}, {"access": None}, {"access": "admin"}):
        store = ShareStore({})
        store.share("desk", ALICE, OWNER, access="ro")
        ((key, record),) = store._store.items()
        del record["access"]
        store._store[key] = {**record, **damaged}
        with pytest.raises(ShareError):
            store.share("desk", ALICE, OWNER, label="Alice")
        assert store.share("desk", ALICE, OWNER, access="ro")["access"] == "ro"


def test_an_admin_does_not_make_a_share_wider_either(platform):  # noqa: F811
    client = platform()
    assert _sign_in(client).status_code == 200
    csrf = _csrf(client)
    pair = {"app_id": "desk", "owner": ALICE, "grantee": OWNER}
    for said in ({"access": "ro"}, {"label": "Alice"}):
        r = client.post("/_admin/api/shares", json={**pair, **said}, headers=csrf)
        assert r.status_code == 200, r.text
        assert r.json()["share"]["access"] == "ro"
