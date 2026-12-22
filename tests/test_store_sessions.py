"""A write to a store asks for its session again: the account alone would not do."""

from __future__ import annotations

import pytest

from enlace_auth.auth.sessions import SessionStore
from tests.test_shares import KID, MUM, _signed_in, platform  # noqa: F401

URL = "/api/practice/store/a"


@pytest.fixture
def ends_after_the_gate(monkeypatch):
    """The first session read is let in, and is over right after."""
    let_in, get = [], SessionStore.get

    def ends(self, session_id):
        session = get(self, session_id)
        if session and not let_in:
            let_in.append(session_id)
            self.delete(session_id)
        return session

    def start():
        monkeypatch.setattr(SessionStore, "get", ends)
        return let_in

    return start


@pytest.mark.parametrize("method", ["PUT", "DELETE"])
@pytest.mark.parametrize("whose", ["their own", "a share"])
def test_a_write_does_not_outlive_its_session(
    platform,  # noqa: F811
    ends_after_the_gate,
    method,
    whose,
):
    """Its account is there, but may be a new one that got the same address."""
    kid, mum = _signed_in(platform, KID), _signed_in(platform, MUM)
    assert mum.put(f"/auth/shares/practice/{KID}", json={}).status_code == 200
    owner, url = (kid, URL) if whose == "their own" else (mum, f"{URL}?owner={MUM}")
    assert owner.put(URL, json={"value": 1}).status_code == 200

    let_in = ends_after_the_gate()
    r = kid.request(method, url, json={"value": 2})
    assert let_in and r.status_code == 401
    if whose == "their own":
        owner = _signed_in(platform, KID)
    assert owner.get(URL).json()["value"] == 1

    kid = _signed_in(platform, KID)  # and with a session, it goes through
    assert kid.request(method, url, json={"value": 2}).status_code == 200


def test_nobody_signed_in_writes_nothing(platform):  # noqa: F811
    kid = _signed_in(platform, KID)
    kid.cookies.delete("enlace_session")
    for method in ("PUT", "DELETE"):
        assert kid.request(method, URL, json={"value": 1}).status_code == 401


def test_a_session_that_ends_while_the_body_comes_writes_nothing(
    platform,  # noqa: F811
    monkeypatch,
):
    kid = _signed_in(platform, KID)
    asked, get = [], SessionStore.get

    def let_in(self, session_id):
        asked.append((self, session_id))
        return get(self, session_id)

    def body():
        yield b'{"value"'
        assert asked  # the gate has let it in, and the store waits for the rest
        store, session_id = asked[0]
        store.delete(session_id)
        yield b": 2}"

    monkeypatch.setattr(SessionStore, "get", let_in)
    r = kid.put(URL, content=body(), headers={"Content-Type": "application/json"})
    assert r.status_code == 401
    assert _signed_in(platform, KID).get(URL).status_code == 404
