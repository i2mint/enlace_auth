"""``enlace-auth revoke-connector-session``: what it ends stays ended.

The command and a running authorization server share one folder, so these tests use
both on it: the command revokes, and the server is asked for a token afterwards.
"""

from __future__ import annotations

import pytest

pytest.importorskip("joserfc")
pytest.importorskip("multipart")

from enlace_auth.__main__ import (  # noqa: E402
    _load_refresh_store,
    revoke_connector_session,
)
from enlace_auth.config import coerce_auth_config  # noqa: E402
from enlace_auth.stores import make_file_store_factory  # noqa: E402
from tests.test_cli import _make_platform_toml  # noqa: E402
from tests.test_oauth_server import (  # noqa: E402
    EMAIL,
    REDIRECT,
    RESOURCE,
    _approve,
    _build,
    _flow,
    _pkce,
    _refresh,
    _register,
)


@pytest.fixture
def platform(tmp_path):
    """``(client, session cookie, refresh store, toml path)`` over one store folder."""
    from enlace.base import PlatformConfig

    toml = _make_platform_toml(tmp_path)
    path = coerce_auth_config(PlatformConfig.from_toml(toml).auth).stores.path
    refresh = _load_refresh_store(toml)
    client, cookie = _build(
        tmp_path,
        refresh_store=refresh,
        code_store=make_file_store_factory(path)("oauth_codes"),
    )
    return client, cookie, refresh, str(toml)


def _connect(client, cookie):
    """A connector's first tokens: ``(client id, refresh token)``."""
    cid = _register(client)
    r = _flow(client, cookie, cid=cid)
    return cid, r["refresh_token"]


def _records(refresh, *, of: str) -> dict:
    return {k: refresh[k] for k in refresh if refresh[k].get("family") == of}


def _family(refresh) -> str:
    (family,) = {refresh[k]["family"] for k in refresh if refresh[k].get("family")}
    return family


@pytest.mark.parametrize("by", ["family", "email"])
def test_a_session_renewed_meanwhile_ends_too(platform, by):
    """A server that read the session before the command writes its successor after."""
    client, cookie, refresh, toml = platform
    cid, token = _connect(client, cookie)
    family = _family(refresh)
    renewed = _records(refresh, of=family)
    if by == "family":
        revoke_connector_session(family, toml=toml)
    else:
        revoke_connector_session(email=EMAIL.upper(), toml=toml)
    assert _records(refresh, of=family) == {}
    for key, record in renewed.items():
        refresh[key] = record
    r = _refresh(client, token, cid)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_a_sign_in_under_way_opens_no_session(platform):
    client, cookie, refresh, toml = platform
    cid = _register(client)
    verifier, challenge = _pkce()
    approved = _approve(client, cookie, cid=cid, challenge=challenge)
    code = approved.headers["location"].split("code=")[1].split("&")[0]
    revoke_connector_session(email=EMAIL, toml=toml)
    r = client.post(
        "/auth/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": cid,
            "code_verifier": verifier,
        },
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert not [k for k in refresh if refresh[k].get("family")]


def test_another_family_and_another_account_go_on(platform):
    client, cookie, refresh, toml = platform
    cid, token = _connect(client, cookie)
    revoke_connector_session("another-family", toml=toml)
    revoke_connector_session(email="somebody-else@example.com", toml=toml)
    r = _refresh(client, token, cid)
    assert r.status_code == 200, r.text
    assert RESOURCE in {refresh[k].get("resource") for k in refresh}
