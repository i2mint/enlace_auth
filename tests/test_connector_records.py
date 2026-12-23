"""The authorization server and the records it finds: which session has ended, and what
it does with a record that is not one, or that it may not read."""

from __future__ import annotations

import errno
import os

import pytest

pytest.importorskip("joserfc")
pytest.importorskip("multipart")

from enlace_auth.__main__ import (  # noqa: E402
    _load_refresh_store,
    list_connector_sessions,
)
from enlace_auth.auth import oauth_server  # noqa: E402
from enlace_auth.auth.revocation import (  # noqa: E402
    revoke_refresh_subject,
    revoked_family_key,
)
from enlace_auth.stores import make_file_store_factory  # noqa: E402
from tests.test_cli import _make_platform_toml, _seed_family  # noqa: E402
from tests.test_oauth_server import (  # noqa: E402
    EMAIL,
    REDIRECT,
    _approve,
    _build,
    _flow,
    _pkce,
    _refresh,
    _register,
)


def _exchange(client, *, cid, code, verifier):
    return client.post(
        "/auth/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": cid,
            "code_verifier": verifier,
        },
    )


class _Meanwhile(dict):
    """A refresh store where *first* happens just before the first token is stored."""

    first = None

    def __setitem__(self, key, value):
        if self.first and "client_id" in value:
            first, self.first = self.first, None
            first()
        super().__setitem__(key, value)


@pytest.mark.parametrize("seconds, status", [(0, 400), (-60, 200)])
def test_a_session_is_as_old_as_its_authorization(
    tmp_path, monkeypatch, seconds, status
):
    """A change of credentials is found whenever the code is exchanged after it, also in
    the next second; one from before the authorization ends nothing."""
    began = clock = oauth_server._now()
    monkeypatch.setattr(oauth_server, "_now", lambda: clock)
    store = _Meanwhile()
    client, cookie = _build(tmp_path, refresh_store=store)
    cid = _register(client)
    verifier, challenge = _pkce()
    r = _approve(client, cookie, cid=cid, challenge=challenge)
    code = r.headers["location"].split("code=")[1].split("&")[0]
    store.first = lambda: revoke_refresh_subject(
        store, EMAIL, reason="t", tombstone_ttl=60, marker_ttl=60, now=began + seconds
    )
    clock += 1
    tokens = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert tokens.status_code == 200 and store.first is None
    r = _refresh(client, tokens.json()["refresh_token"], cid)
    assert r.status_code == status, r.text


def test_a_renewed_session_keeps_the_time_of_its_authorization(tmp_path, monkeypatch):
    clock = began = oauth_server._now()
    monkeypatch.setattr(oauth_server, "_now", lambda: clock)
    store: dict = {}
    client, cookie = _build(tmp_path, refresh_store=store)
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    clock += 100
    assert _refresh(client, token, cid).status_code == 200
    assert {r["auth_at"] for r in store.values() if "auth_at" in r} == {began}


@pytest.mark.parametrize("family", [None, ""])
def test_a_record_of_no_family_is_refused_and_ends_nothing(tmp_path, family):
    store: dict = {}
    client, cookie = _build(tmp_path, refresh_store=store)
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    good = next(record for record in store.values() if record.get("client_id"))
    ended = {"family:one": {"revoked_at": 1}, "subject:one": {"revoked_before": 1}}
    store.update(ended)
    for consumed in (None, 1):
        odd = {**good, "family": family, "consumed_at": consumed, "client_id": "other"}
        store[oauth_server._hash_refresh("odd")] = odd
        r = _refresh(client, "odd", cid)
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert ended.items() <= store.items() and len(store) == 4
    assert _refresh(client, token, cid).status_code == 200


@pytest.mark.parametrize("odd", ["text", [1, 2], 7, True])
def test_a_record_that_is_no_record_is_an_unknown_one(tmp_path, odd):
    refresh, codes = {}, {}
    client, cookie = _build(tmp_path, refresh_store=refresh, code_store=codes)
    cid = _register(client)
    refresh[oauth_server._hash_refresh("odd")] = codes["odd"] = odd
    verifier, _ = _pkce()
    for r in (
        _refresh(client, "odd", cid),
        _exchange(client, cid=cid, code="odd", verifier=verifier),
    ):
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    # And the sweep of a grant that succeeds goes past it.
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    assert _refresh(client, token, cid).status_code == 200


class _Closed(dict):
    """A store with some records that may not be read, or not removed."""

    unread, unremoved = frozenset(), frozenset()

    def _refuse(self, key, among):
        if key in among:
            raise PermissionError(errno.EACCES, "Permission denied", f"/store/{key}")

    def __getitem__(self, key):
        self._refuse(key, self.unread)
        return super().__getitem__(key)

    def __delitem__(self, key):
        self._refuse(key, self.unremoved)
        super().__delitem__(key)


def test_a_sweep_goes_past_what_it_may_not_read_or_remove(caplog):
    store = _Closed(a={"exp": 1}, b={"exp": 1}, c={"exp": 1}, d={"exp": 9})
    store.unread, store.unremoved = {"a"}, {"b"}
    cursor = {"pos": 0, "of": "authorization codes"}
    assert oauth_server._sweep_expired(store, now=5, cursor=cursor) == 1
    assert set(store) == {"a", "b", "d"}
    assert oauth_server._sweep_expired(store, now=5, cursor=cursor) == 0
    (said,) = [r.getMessage() for r in caplog.records]
    assert "authorization codes" in said and "Permission denied" in said
    assert "/store/" not in said, "the name of a code is the code"


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_tokens_are_given_beside_a_file_that_may_not_be_read(tmp_path):
    stores = make_file_store_factory(str(tmp_path / "stores"))
    refresh, codes, clients = map(stores, ("refresh", "codes", "clients"))
    client, cookie = _build(
        tmp_path, refresh_store=refresh, code_store=codes, client_store=clients
    )
    closed = []
    for name, store in {"refresh": refresh, "codes": codes, "clients": clients}.items():
        store["closed"] = {"exp": 1}
        closed.append(tmp_path / "stores" / name / "closed")
        closed[-1].chmod(0)
    try:
        cid = _register(client)
        token = _flow(client, cookie, cid=cid)["refresh_token"]
        r = _refresh(client, token, cid)
        assert r.status_code == 200, r.text
        assert _refresh(client, r.json()["refresh_token"], cid).status_code == 200
        assert all(path.exists() for path in closed)
    finally:
        for path in closed:
            path.chmod(0o600)


def test_a_registration_that_cannot_be_extended_costs_no_token(tmp_path, caplog):
    clients, store = _Closed(), {}
    client, cookie = _build(tmp_path, refresh_store=store, client_store=clients)
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    clients.unread, clients.get = {cid}, lambda key: clients[key]
    assert _refresh(client, token, cid).status_code == 200
    assert "could not be extended (Permission denied)" in caplog.text


def _sessions(tmp_path):
    toml = _make_platform_toml(tmp_path)
    return str(toml), _load_refresh_store(toml)


def test_a_session_that_was_ended_is_not_listed(tmp_path, capsys):
    """What a server wrote while another process ended the session stays for a while."""
    toml, store = _sessions(tmp_path)
    _seed_family(store, family="ended", email=EMAIL)
    _seed_family(store, family="goes-on", email=EMAIL)
    store[revoked_family_key("ended")] = {"revoked_at": 1, "exp": 9999999999}
    list_connector_sessions(toml=toml)
    out = capsys.readouterr().out
    assert "family=goes-on" in out and "family=ended" not in out


def test_nor_is_one_from_before_the_credentials_changed(tmp_path, capsys):
    toml, store = _sessions(tmp_path)
    revoke_refresh_subject(store, EMAIL, reason="t", tombstone_ttl=60, now=1000)
    for family, authorized in {"before": 1000, "after": 1001}.items():
        _seed_family(store, family=family, email=EMAIL)
        key = f"hash-{family}-live"
        store[key] = {**store[key], "auth_at": authorized}
    _seed_family(store, family="another", email="somebody@example.com")
    list_connector_sessions(toml=toml)
    out = capsys.readouterr().out
    assert "family=after" in out and "family=another" in out
    assert "family=before" not in out


def test_the_list_goes_past_what_is_no_record(tmp_path, capsys):
    toml, store = _sessions(tmp_path)
    store["odd"], store["odder"] = "text", [1]
    _seed_family(store, family="f1", email=EMAIL)
    list_connector_sessions(toml=toml)
    assert "family=f1" in capsys.readouterr().out
