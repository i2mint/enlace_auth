"""``enlace-auth revoke-connector-session``: what it ends stays ended.

The command and a running authorization server share one folder, so these tests use
both on it: the command revokes, and the server is asked for a token afterwards.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

pytest.importorskip("joserfc")
pytest.importorskip("multipart")

from enlace.base import PlatformConfig  # noqa: E402

from enlace_auth.__main__ import (  # noqa: E402
    _load_refresh_store,
    revoke_connector_session,
)
from enlace_auth.auth.revocation import (  # noqa: E402
    revoked_family_key,
    subject_marker_key,
)
from enlace_auth.config import OAuthServerConfig, coerce_auth_config  # noqa: E402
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
    """``(client, session cookie, refresh store, code store, toml path)``."""
    toml = _make_platform_toml(tmp_path)
    path = coerce_auth_config(PlatformConfig.from_toml(toml).auth).stores.path
    refresh = _load_refresh_store(toml)
    codes = make_file_store_factory(path)("oauth_codes")
    client, cookie = _build(tmp_path, refresh_store=refresh, code_store=codes)
    return client, cookie, refresh, codes, str(toml)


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
    client, cookie, refresh, _, toml = platform
    cid, token = _connect(client, cookie)
    family = _family(refresh)
    renewed = _records(refresh, of=family)
    if by == "family":
        revoke_connector_session(family, toml=toml)
    else:
        revoke_connector_session(email=EMAIL.upper(), toml=toml)
    assert _records(refresh, of=family) == {}
    ended = refresh[revoked_family_key(family)]
    lifetime = OAuthServerConfig().refresh_token_ttl_seconds
    assert ended["exp"] - ended["revoked_at"] >= lifetime
    for key, record in renewed.items():
        refresh[key] = record
    r = _refresh(client, token, cid)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_a_sign_in_just_approved_opens_no_session(platform):
    """Also when a server that read its code before the command redeems it after."""
    client, cookie, refresh, codes, toml = platform
    cid = _register(client)
    verifier, challenge = _pkce()
    approved = _approve(client, cookie, cid=cid, challenge=challenge)
    code = approved.headers["location"].split("code=")[1].split("&")[0]
    issued = {key: codes[key] for key in codes}
    revoke_connector_session(email=EMAIL, toml=toml)
    assert issued and not list(codes)
    for key, record in issued.items():
        codes[key] = record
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
    marker = refresh[subject_marker_key(EMAIL)]
    lifetime = OAuthServerConfig().refresh_family_max_lifetime_seconds
    assert marker["exp"] - marker["revoked_before"] == lifetime


@pytest.mark.parametrize("typed", ["no-such-family", "{}/", "{}/x", "../{}", "f" * 300])
def test_an_id_that_no_session_has_is_said(platform, capsys, caplog, typed):
    """And it stands in the way of nothing asked with it or after it."""
    client, cookie, refresh, _, toml = platform
    cid, token = _connect(client, cookie)
    family = _family(refresh)
    revoke_connector_session(typed.format(family), email="no@example.com", toml=toml)
    out = capsys.readouterr().out
    assert "Revoked 0" in out and "No session has that id" in out
    assert "for no@example.com" in out and "now dead" not in caplog.text
    revoke_connector_session(family, toml=toml)
    assert "Revoked 1" in capsys.readouterr().out
    assert _refresh(client, token, cid).status_code == 400


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
@pytest.mark.parametrize("who", [{"family": "f1"}, {"email": EMAIL}])
@pytest.mark.parametrize("mode", [0o300, 0o500], ids=["not listed", "not written"])
def test_a_revocation_that_did_not_finish_is_no_success(tmp_path, capsys, who, mode):
    toml = _make_platform_toml(tmp_path)
    _load_refresh_store(toml)["hash"] = {"family": "f1", "email": EMAIL}
    config = coerce_auth_config(PlatformConfig.from_toml(toml).auth)
    folder = Path(config.stores.path) / "oauth_refresh_tokens"
    folder.chmod(mode)
    try:
        with pytest.raises(SystemExit) as stopped:
            revoke_connector_session(**who, toml=str(toml))
    finally:
        folder.chmod(0o700)
    said = capsys.readouterr()
    assert stopped.value.code == 1 and "cannot be listed, read or written" in said.err
    assert "Revoked" not in said.out


def test_another_family_and_another_account_go_on(platform):
    client, cookie, refresh, _, toml = platform
    cid, token = _connect(client, cookie)
    revoke_connector_session("another-family", toml=toml)
    revoke_connector_session(email="somebody-else@example.com", toml=toml)
    r = _refresh(client, token, cid)
    assert r.status_code == 200, r.text
    assert RESOURCE in {refresh[k].get("resource") for k in refresh}


@pytest.mark.parametrize("closed", ["the file", "the folder"])
def test_a_code_that_cannot_be_read_is_not_named(platform, capsys, monkeypatch, closed):
    """Its file is named after it, and it still opens a session."""
    client, cookie, _, codes, toml = platform
    _, challenge = _pkce()
    _approve(client, cookie, cid=_register(client), challenge=challenge)
    (code,) = codes

    def unreadable(path, *args, **kwargs):
        raise PermissionError(13, "Permission denied", str(path))

    for name in ("open", "read_text", "read_bytes"):
        real = getattr(Path, name)
        monkeypatch.setattr(
            Path,
            name,
            lambda path, *a, _real=real, **kw: (
                unreadable if code in path.name else _real
            )(path, *a, **kw),
        )
    if closed == "the folder":  # it can be listed, and nothing in it looked at
        stat = os.stat
        monkeypatch.setattr(
            os,
            "stat",
            lambda path, *a, **kw: (unreadable if code in str(path) else stat)(
                path, *a, **kw
            ),
        )
    with pytest.raises(SystemExit) as stopped:
        revoke_connector_session(email="other@example.com", toml=toml)
    said = capsys.readouterr()
    assert stopped.value.code == 1 and code not in said.err + said.out
    assert "Permission denied" in said.err and "'oauth_codes'" in said.err


_TWO_SPELLINGS = ("ann@b\u00fccher.example", "ann@xn--bcher-kva.example")


@pytest.mark.parametrize("stored", _TWO_SPELLINGS)
@pytest.mark.parametrize("typed", [*_TWO_SPELLINGS, " Ann@XN--Bcher-kva.example\t"])
def test_an_address_ends_its_sessions_in_either_spelling(
    tmp_path, capsys, stored, typed
):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    store["hash"] = {"family": "f1", "email": stored}
    store["other"] = {"family": "f2", "email": "ann@bucher.example"}
    revoke_connector_session(email=typed, toml=str(toml))
    said = capsys.readouterr().out
    assert "Revoked 1 connector session(s)" in said and "list-" not in said
    assert "hash" not in store and "other" in store
    # And a sign-in under way as either is refused.
    assert all(subject_marker_key(spelling) in store for spelling in _TWO_SPELLINGS)


def test_an_old_key_with_a_space_is_one_that_can_be_named(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    store["hash"] = {"family": "f1", "email": " ann@example.com"}
    revoke_connector_session(email=" ann@example.com", toml=str(toml))
    assert "Revoked 1" in capsys.readouterr().out and "hash" not in store


@pytest.mark.parametrize("family", [None, "f1"])
def test_a_blank_address_revokes_nothing(tmp_path, capsys, family):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    store["hash"] = {"family": "f1", "email": "ann@example.com"}
    if family:
        with pytest.raises(SystemExit) as stopped:
            revoke_connector_session(family, email=" ", toml=str(toml))
        assert stopped.value.code == 1
    else:
        revoke_connector_session(email="\t", toml=str(toml))
    said = capsys.readouterr()
    assert "Revoked" not in said.out and "hash" in store


def test_an_address_that_has_no_session_is_said(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    revoke_connector_session(email="no@example.com", toml=str(toml))
    said = capsys.readouterr().out
    assert "Revoked 0" in said and "see list-connector-sessions" in said


def test_a_failure_for_one_spelling_does_not_keep_the_other(
    tmp_path, capsys, monkeypatch
):
    from enlace_auth.auth import revocation

    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    store["hash"] = {"family": "f1", "email": _TWO_SPELLINGS[1]}
    revoke = revocation.revoke_refresh_subject

    def fails_first(refresh_store, email, **kw):
        if email == _TWO_SPELLINGS[0]:
            raise PermissionError(13, "Permission denied")
        return revoke(refresh_store, email, **kw)

    monkeypatch.setattr(revocation, "revoke_refresh_subject", fails_first)
    with pytest.raises(SystemExit) as stopped:
        revoke_connector_session(email=_TWO_SPELLINGS[0], toml=str(toml))
    said = capsys.readouterr()
    assert stopped.value.code == 1 and "some may go on" in said.err
    assert "Revoked" not in said.out and "hash" not in store
