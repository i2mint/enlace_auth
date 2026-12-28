"""Signing in with a stand-in for Microsoft Entra, asked over HTTP as the real one.

It has a discovery document, signing keys, a token endpoint that answers with a signed
ID token, and a userinfo endpoint. Nothing of Authlib is replaced but the wire.

Entra shows an address without saying that it is verified, so by default nobody signs
in. Where the operator vouches for it (``trust_unverified_email``), or a tenant adds the
claim (``email_verified``), somebody does: the two *modes* here.
"""

from __future__ import annotations

import copy
import importlib
import json
import time
from itertools import product
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("authlib")
pytest.importorskip("joserfc")  # comes with authlib

from authlib.integrations.httpx_client import AsyncOAuth2Client  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from joserfc import jwt  # noqa: E402
from joserfc.jwk import KeySet, RSAKey  # noqa: E402

from enlace_auth.auth import oauth  # noqa: E402
from enlace_auth.auth.accounts import AccountRecords  # noqa: E402
from enlace_auth.auth.identities import LinkedIdentities  # noqa: E402
from enlace_auth.config import OAuthProviderConfig  # noqa: E402
from tests.test_oauth_identities import (  # noqa: E402, F401
    ANN,
    BEA,
    KEY,
    NEW,
    World,
    _opened,
    world,
)

TENANT = "11111111-2222-3333-4444-555555555555"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
DISCOVERY = f"{ISSUER}/.well-known/openid-configuration"
SPOKEN = next(  # httpx, or httpx2 where it is: what Authlib speaks HTTP with
    base.__module__.partition(".")[0]
    for base in AsyncOAuth2Client.__mro__
    if base.__name__ == "AsyncClient"
)
httpx = importlib.import_module(SPOKEN)
SIGNING = RSAKey.generate_key(2048, parameters={"kid": "k1"})
OTHER = RSAKey.generate_key(2048, parameters={"kid": "k1"})


def _address(email, verified=None) -> dict:
    said = {} if verified is None else {"email_verified": verified}
    return {"email": email, **said}


class Entra:
    """Answers for whoever *person* is: ``(oid, sub)``."""

    def __init__(self):
        self.nonce, self.key, self.asked = "", SIGNING, []
        self.in_token: dict = {}
        self.in_profile: dict = {}

    def person(
        self, oid, sub, email, *, shown_by="token", profile_sub=None, verified=None
    ):
        address = _address(email, verified)
        self.in_token = {"oid": oid, "tid": TENANT, "sub": sub}
        self.in_profile = {"sub": profile_sub or sub, **address}
        if shown_by == "token":
            self.in_token.update(address)

    def _id_token(self):
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": "id",
            "iat": now,
            "exp": now + 600,
            "nonce": self.nonce,
            **self.in_token,
        }
        return jwt.encode({"alg": "RS256", "kid": "k1"}, claims, self.key)

    def __call__(self, request):
        path = request.url.path.rpartition("/")[2]
        self.asked.append(path)
        if path == "openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "userinfo_endpoint": "https://graph.microsoft.com/oidc/userinfo",
                    "jwks_uri": f"{ISSUER}/keys",
                    "id_token_signing_alg_values_supported": ["RS256"],
                },
            )
        if path == "keys":
            return httpx.Response(200, json=KeySet([SIGNING]).as_dict(private=False))
        if path == "token":
            assert parse_qs(request.content.decode())["code"] == ["c"]
            answer = {"access_token": "at", "token_type": "Bearer", "expires_in": 600}
            return httpx.Response(200, json={**answer, "id_token": self._id_token()})
        assert path == "userinfo" and request.headers["authorization"] == "Bearer at"
        return httpx.Response(200, content=json.dumps(self.in_profile))


@pytest.fixture
def entra(monkeypatch):
    stand_in = Entra()

    async def answer(_transport, request):
        await request.aread()
        return stand_in(request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", answer)
    return stand_in


def _client(world: World, *, trust=False) -> TestClient:  # noqa: F811
    config = OAuthProviderConfig(
        client_id_env="STUB_ID",
        client_secret_env="STUB_SECRET",
        server_metadata_url=DISCOVERY,
        scopes=["openid", "email", "profile"],
        trust_unverified_email=trust,
    )
    app = FastAPI()
    app.include_router(
        oauth.make_oauth_router(
            providers={"microsoft": config},
            session_store=world.sessions,
            user_store=world.users,
            signing_key=KEY,
            secure_cookies=False,
            can_register=lambda _email: world.open,
            identities=world.known,
        )
    )
    return TestClient(app, follow_redirects=False)


def _sign_in(world, entra, *person, trust=False, **how):  # noqa: F811
    entra.person(*person, **how)
    client = _client(world, trust=trust)
    asked = parse_qs(
        urlparse(client.get("/auth/login/microsoft").headers["location"]).query
    )
    entra.nonce = asked["nonce"][0]
    return client.get(f"/auth/callback/microsoft?code=c&state={asked['state'][0]}")


PERSON, COLLEAGUE = ("oid-1", "sub-1"), ("oid-2", "sub-2")
SHOWN_BY = ["token", "profile"]
VERIFIED, TRUSTED = {"verified": True}, {"trust": True}
MODES = pytest.mark.parametrize("mode", [VERIFIED, TRUSTED], ids=["verified", "trust"])


def _link(world, email):  # noqa: F811
    return world.users[email]["oauth_links"]["microsoft"]


@pytest.mark.parametrize("shown_by", SHOWN_BY)
def test_an_address_as_entra_shows_it_signs_nobody_in(world, entra, shown_by):  # noqa: F811
    links = {"microsoft": f"{TENANT}/oid-1"}
    world.users[ANN] = {"password_hash": None, "oauth_links": links}
    for email in (ANN, NEW):
        r = _sign_in(world, entra, *PERSON, email, shown_by=shown_by)
        assert r.status_code == 401 and "has not verified" in r.json()["detail"]
    assert list(world.users) == [ANN] and world.sessions.list_all() == []


@pytest.mark.parametrize("shown_by", SHOWN_BY)
def test_a_person_is_known_by_the_id_token(world, entra, shown_by):  # noqa: F811
    r = _sign_in(world, entra, *PERSON, ANN, shown_by=shown_by, **VERIFIED)
    assert _opened(r) == ANN
    assert _link(world, ANN) == f"{TENANT}/oid-1"
    assert ("userinfo" in entra.asked) == (shown_by == "profile")
    for other_way in SHOWN_BY:
        r = _sign_in(world, entra, *PERSON, NEW, shown_by=other_way, **VERIFIED)
        assert _opened(r) == ANN
    assert list(world.users) == [ANN]


@MODES
@pytest.mark.parametrize("shown_by", SHOWN_BY)
@pytest.mark.parametrize("linked_to", [f"{TENANT}/oid-1", "sub-1"])
def test_an_account_linked_before_still_opens(
    world,  # noqa: F811
    entra,
    linked_to,
    shown_by,
    mode,
):
    links = {"microsoft": linked_to}
    world.users[ANN] = {"password_hash": None, "oauth_links": links}
    for _ in range(2):
        r = _sign_in(world, entra, *PERSON, ANN, shown_by=shown_by, **mode)
        assert _opened(r) == ANN
    # On the operator's word alone nothing is linked anew.
    now = linked_to if mode is TRUSTED else f"{TENANT}/oid-1"
    assert _link(world, ANN) == now
    r = _sign_in(world, entra, *COLLEAGUE, ANN, shown_by=shown_by, **mode)
    assert r.status_code == 403 and _link(world, ANN) == now


@MODES
def test_a_userinfo_about_somebody_else_signs_nobody_in(world, entra, mode):  # noqa: F811
    _sign_in(world, entra, *PERSON, ANN, **mode)
    _sign_in(world, entra, *COLLEAGUE, BEA, **mode)
    assert set(world.users) == {ANN, BEA}
    before = {k: dict(v) for k, v in world.users.items()}
    sessions = len(world.sessions.list_all())
    for email in (ANN, BEA, NEW):
        how = {"shown_by": "profile", "profile_sub": "sub-2", **mode}
        r = _sign_in(world, entra, *PERSON, email, **how)
        assert r.status_code == 401 and "somebody else" in r.json()["detail"]
    assert {k: dict(v) for k, v in world.users.items()} == before
    assert len(world.sessions.list_all()) == sessions


def test_an_id_token_signed_by_another_key_is_refused(world, entra):  # noqa: F811
    entra.key = OTHER
    r = _sign_in(world, entra, *PERSON, ANN, **VERIFIED)
    assert r.status_code == 401 and r.json()["detail"] == "OAuth sign-in failed"
    assert not list(world.users)


class Platform:
    """One platform for many sign-ins, whose stores can be put back as they were."""

    def __init__(self, *, trust=False, verified=None):
        self.world, self.verified = World(), verified
        self.world.records, self.world.disabled = {}, {}
        self.world.users = AccountRecords(self.world.records, self.world.disabled)
        self.world.known = LinkedIdentities(self.world.entries, self.world.users)
        self.token: dict = {}
        self.profile: dict = {}
        build = oauth._build_oauth_registry

        def over_our_wire(providers):
            registry = build(providers)
            client = registry.microsoft
            client.authorize_access_token = self._answered
            client.userinfo = self._profile
            return registry

        with patch.object(oauth, "_build_oauth_registry", over_our_wire):
            self.client = _client(self.world, trust=trust)

    async def _answered(self, _request):
        return {"access_token": "at", "userinfo": self.token}

    async def _profile(self, **_token):
        return self.profile

    def sign_in(self, who, email, shown_by):
        oid, sub = who
        address = _address(email, self.verified)
        self.token = {"iss": ISSUER, "tid": TENANT, "oid": oid, "sub": sub}
        self.profile = {"sub": sub, **address}
        if shown_by == "token":
            self.token.update(address)
        r = self.client.get("/auth/callback/microsoft?code=c&state=s")
        assert r.status_code in (200, 403), r.text
        return r.json()["email"] if r.status_code == 200 else None

    def _stores(self):
        return self.world.records, self.world.disabled, self.world.entries

    def saved(self):
        return copy.deepcopy(self._stores())

    def restore(self, saved):
        for store, was in zip(self._stores(), copy.deepcopy(saved)):
            store.clear()
            store.update(was)


STEPS = list(product([PERSON, COLLEAGUE], [ANN, NEW], SHOWN_BY))


@MODES
@pytest.mark.parametrize("linked_to", [None, f"{TENANT}/oid-1", "sub-1"])
def test_two_people_never_share_an_account(monkeypatch, linked_to, mode):
    """Every order of three sign-ins: two people, two addresses, shown both ways."""
    monkeypatch.setenv("STUB_ID", "id")
    monkeypatch.setenv("STUB_SECRET", "secret")
    platform, orders = Platform(**mode), []
    before = {}
    if linked_to is not None:  # an account of PERSON's, from an earlier version
        record = {"password_hash": None, "oauth_links": {"microsoft": linked_to}}
        platform.world.users[ANN] = record
        before = {ANN: PERSON}

    def walk(done, owner):
        orders.append(done)
        if len(done) == 3:
            return
        saved = platform.saved()
        for step in STEPS:
            platform.restore(saved)
            account, who = platform.sign_in(*step), step[0]
            now = dict(owner)
            if account is not None:
                assert now.setdefault(account, who) == who, (*done, step)
                if linked_to is None and mode is VERIFIED:  # and nobody has two
                    assert list(now.values()).count(who) == 1, (*done, step)
            walk((*done, step), now)

    walk((), before)
    assert sum(len(done) == 3 for done in orders) == len(STEPS) ** 3
