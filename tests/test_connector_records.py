"""The authorization server and the records it finds: which session has ended, and what
it does with a record that is not one, or that it may not read."""

from __future__ import annotations

import errno
import os
import sys

import pytest

pytest.importorskip("joserfc")
pytest.importorskip("multipart")

from enlace_auth.__main__ import (  # noqa: E402
    _load_refresh_store,
    list_connector_sessions,
)
from enlace_auth.auth import oauth_server  # noqa: E402
from enlace_auth.auth.revocation import (  # noqa: E402
    revoke_refresh_family,
    revoke_refresh_subject,
    revoked_family_key,
    subject_marker_key,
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
    there = {*store, oauth_server._hash_refresh("odd")}
    for whose in (cid, "other"):
        for consumed in (None, 1):
            odd = {**good, "family": family, "consumed_at": consumed}
            store[oauth_server._hash_refresh("odd")] = {**odd, "client_id": whose}
            r = _refresh(client, "odd", cid)
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
            assert set(store) == there and ended.items() <= store.items()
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
    # It is over, and comes back.
    store.unread = store.unremoved = frozenset()
    oauth_server._sweep_expired(store, now=5, cursor=cursor)
    store.unread, store["a"] = {"a"}, {"exp": 1}
    oauth_server._sweep_expired(store, now=5, cursor=cursor)
    assert len(caplog.records) == 2


def test_a_sweep_stops_at_a_store_that_fails(caplog):
    asked = []

    class Down(dict):
        def __getitem__(self, key):
            asked.append(key)
            raise TimeoutError(errno.ETIMEDOUT, "Operation timed out")

    store, cursor = Down(a={}, b={}, c={}), {}
    for so_far in ("a", "ab", "abc", "abca"):  # each time behind where it stopped
        assert oauth_server._sweep_expired(store, now=5, cursor=cursor) == 0
        assert asked == list(so_far)
    assert caplog.text.count("Operation timed out") == 1

    class Gone(dict):
        def __iter__(self):
            raise TimeoutError(errno.ETIMEDOUT, "Operation timed out")

    assert oauth_server._sweep_expired(Gone(a={"exp": 1}), now=5) == 0


@pytest.mark.parametrize("damaged", ["mark", "tombstone"])
def test_a_damaged_mark_is_not_none(tmp_path, damaged):
    stores = make_file_store_factory(str(tmp_path / "stores"))
    store = stores("refresh")
    client, cookie = _build(tmp_path, refresh_store=store)
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    (family,) = {store[key]["family"] for key in store}
    key = subject_marker_key(EMAIL) if damaged == "mark" else revoked_family_key(family)
    store[key] = {"revoked_before": 1}
    (file,) = [
        path
        for path in (tmp_path / "stores" / "refresh").iterdir()
        if '"revoked_before"' in path.read_text()
    ]
    file.write_text("")
    r = _refresh(client, token, cid)
    assert r.status_code == (503 if damaged == "mark" else 400), r.text


def _give_code(client, cookie, *, cid):
    verifier, challenge = _pkce()
    r = _approve(client, cookie, cid=cid, challenge=challenge)
    return r.headers["location"].split("code=")[1].split("&")[0], verifier


def test_a_mark_that_cannot_be_read_gives_no_token_to_its_account(tmp_path, caplog):
    """It says that something was ended, and not what."""
    store = _Closed()
    client, cookie = _build(tmp_path, refresh_store=store)
    store.get = lambda key, default=None: store[key] if key in store else default
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    code, verifier = _give_code(client, cookie, cid=cid)
    mark = subject_marker_key(EMAIL)
    store[mark], store.unread = {"revoked_before": 1}, {mark}
    for r in (
        _refresh(client, token, cid),
        _exchange(client, cid=cid, code=code, verifier=verifier),
    ):
        assert r.status_code == 503, r.text
        assert r.json()["error"] == "temporarily_unavailable"
    said = f"{mark} of the refresh tokens' store cannot be read (Permission denied)"
    assert caplog.text.count(said) == 1
    # Nothing was spent: when it can be read, it says that they go on.
    store.unread = frozenset()
    assert _refresh(client, token, cid).status_code == 200
    r = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert r.status_code == 200, r.text


def test_a_mark_that_fails_once_the_code_is_spent_asks_for_a_new_sign_in(
    tmp_path, caplog
):
    """A 503 would have the client send the same code again, which is spent."""
    store = _Closed()
    client, cookie = _build(tmp_path, refresh_store=store)
    mark, reads = subject_marker_key(EMAIL), []

    def get(key, default=None):
        if key == mark:
            reads.append(key)
            if len(reads) == 2:
                raise PermissionError(errno.EACCES, "Permission denied")
        return store[key] if key in store else default

    store.get = get
    cid = _register(client)
    code, verifier = _give_code(client, cookie, cid=cid)
    reads.clear()
    r = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert len(reads) == 2
    assert (r.status_code, r.json()["error"]) == (400, "invalid_grant"), r.text
    assert "sign in again" in r.json()["error_description"]
    assert not store, "no session was opened"
    assert caplog.text.count("cannot be read (Permission denied)") == 1
    # The code stays spent, and a new sign-in goes through.
    r = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert (r.status_code, r.json()) == (400, {"error": "invalid_grant"})
    assert _flow(client, cookie, cid=cid)["refresh_token"]


@pytest.mark.parametrize("fails", ["remove", "is_active", "may_authorize", "write"])
@pytest.mark.parametrize(
    "error", [PermissionError(errno.EACCES, "No /a/b", "/a/b"), KeyError("/a/b")]
)
def test_what_fails_once_the_code_is_spent_asks_for_a_new_sign_in(
    tmp_path, caplog, fails, error
):
    """Each step after it gives the answer of the first, and no token."""
    broken = set()

    class _Fails(dict):
        def __init__(self, step):
            self.step = step

        def __setitem__(self, key, value):
            if self.step == "write" in broken:
                raise error
            super().__setitem__(key, value)

        def __delitem__(self, key):
            if self.step == "remove" in broken:
                raise error
            super().__delitem__(key)

    def allows(step):
        def allowed(*_):
            if step in broken:
                raise error
            return True if step == "is_active" else None

        return allowed

    refresh, codes = _Fails("write"), _Fails("remove")
    client, cookie = _build(
        tmp_path,
        refresh_store=refresh,
        code_store=codes,
        is_active=allows("is_active"),
        # A gateway's check takes the place of the platform's.
        may_authorize=allows(fails) if fails == "may_authorize" else None,
    )
    cid = _register(client)
    code, verifier = _give_code(client, cookie, cid=cid)
    broken.add(fails)
    r = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert (r.status_code, r.json()["error"]) == (400, "invalid_grant"), r.text
    if (fails, type(error)) != ("remove", KeyError):  # there, it was used already
        assert "sign in again" in r.json()["error_description"]
        (said,) = [x for x in caplog.records if "once a code was spent" in x.message]
        assert type(error).__name__ in said.message and "/a/b" not in caplog.text
    assert not refresh, "no session was opened"
    # The code stays spent, and a new sign-in goes through.
    broken.clear()
    r = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert (r.status_code, r.json()) == (400, {"error": "invalid_grant"})
    assert _flow(client, cookie, cid=cid)["refresh_token"]


def test_the_tokens_are_given_whatever_fails_after_them(tmp_path, caplog):
    class _Fails(dict):
        broken = False

        def __iter__(self):
            if self.broken:
                raise RuntimeError(f"the database of {EMAIL} is down")
            return super().__iter__()

    codes = _Fails()
    client, cookie = _build(tmp_path, refresh_store={}, code_store=codes)
    cid = _register(client)
    code, verifier = _give_code(client, cookie, cid=cid)
    codes.broken = True
    r = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert r.status_code == 200 and r.json()["refresh_token"], r.text
    assert _refresh(client, r.json()["refresh_token"], cid).status_code == 200
    assert "not swept" in caplog.text and EMAIL not in caplog.text


@pytest.mark.parametrize("number", [errno.EACCES, 0, -2, 2**40, None, "x", True])
def test_what_is_said_of_an_error_is_never_one_itself(monkeypatch, number):
    error = OSError(number, "the account of ann@example.com")
    assert "ann@" not in oauth_server._kind(error)  # one that was never raised
    monkeypatch.setattr(sys, "tracebacklimit", 0, raising=False)
    try:
        raise error
    except OSError:
        said = oauth_server._kind(error)
    assert "ann@" not in said and "at test_connector_records.py:" in said


def test_a_tombstone_that_may_not_be_read_is_one(tmp_path):
    store = _Closed()
    client, cookie = _build(tmp_path, refresh_store=store)
    store.get = lambda key, default=None: store[key] if key in store else default
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    (family,) = {r["family"] for r in store.values() if "family" in r}
    tombstone = revoked_family_key(family)
    store[tombstone], store.unread = {"revoked_at": 1}, {tombstone}
    r = _refresh(client, token, cid)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_a_replay_is_answered_beside_a_record_that_may_not_be_read(tmp_path, caplog):
    store = _Closed()
    client, cookie = _build(tmp_path, refresh_store=store, refresh_reuse_grace=0)
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    after = _refresh(client, token, cid).json()["refresh_token"]
    store["closed"], store.unread = {"exp": 1}, {"closed"}
    for spent in (token, after):
        r = _refresh(client, spent, cid)
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert "a spent refresh token was replayed" in caplog.text


def test_a_revocation_does_all_it_can_and_then_says_what_it_could_not():
    store, codes = _Closed(), _Closed()
    for name in ("one", "two"):
        _seed_family(store, family=name, email=EMAIL)
        codes[name] = {"email": EMAIL}
    store["closed"], store.unread = {"family": "x"}, {"closed"}
    codes["closed"], codes.unread = {"email": EMAIL}, {"closed"}
    with pytest.raises(PermissionError):
        revoke_refresh_subject(
            store, EMAIL, reason="t", tombstone_ttl=60, code_store=codes
        )
    assert {revoked_family_key("one"), revoked_family_key("two")} <= set(store)
    assert set(codes) == {"closed"}


@pytest.mark.parametrize("seconds, status", [(-1, 200), (0, 400)])
def test_a_session_from_before_its_time_was_kept(
    tmp_path, monkeypatch, seconds, status
):
    """An older version wrote no ``auth_at``: it is told from when the family ends."""
    now = oauth_server._now()  # held: no second turns over between two steps
    monkeypatch.setattr(oauth_server, "_now", lambda: now)
    store: dict = {}
    client, cookie = _build(tmp_path, refresh_store=store)
    cid = _register(client)
    token = _flow(client, cookie, cid=cid)["refresh_token"]
    record = store[oauth_server._hash_refresh(token)]
    authorized = record.pop("auth_at")
    store[subject_marker_key(EMAIL)] = {"revoked_before": authorized + seconds}
    assert _refresh(client, token, cid).status_code == status


def test_a_clock_set_back_makes_no_session_younger_than_its_exchange(
    tmp_path, monkeypatch
):
    clock = began = oauth_server._now()
    monkeypatch.setattr(oauth_server, "_now", lambda: clock)
    store: dict = {}
    client, cookie = _build(tmp_path, refresh_store=store)
    cid = _register(client)
    code, verifier = _give_code(client, cookie, cid=cid)
    clock -= 100
    r = _exchange(client, cid=cid, code=code, verifier=verifier)
    assert r.status_code == 200, r.text
    assert {r["auth_at"] for r in store.values() if "auth_at" in r} == {began - 100}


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
    for _ in range(2):
        r = _refresh(client, token, cid)
        assert r.status_code == 200
        token = r.json()["refresh_token"]
    assert caplog.text.count("could not be extended (Permission denied)") == 1
    clients.unread = frozenset()
    clients[cid] = "no registration"
    assert _refresh(client, token, cid).status_code == 200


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


@pytest.mark.parametrize("end", ["exp", "family_exp"])
def test_nor_one_whose_time_is_over(tmp_path, capsys, end):
    toml, store = _sessions(tmp_path)
    for family in ("over", "goes-on"):
        _seed_family(store, family=family, email=EMAIL)
    store["hash-over-live"] = {**store["hash-over-live"], end: 5}
    list_connector_sessions(toml=toml)
    out = capsys.readouterr().out
    assert "family=goes-on" in out and "family=over" not in out


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_the_list_says_that_it_may_not_read_all(tmp_path, capsys):
    toml, store = _sessions(tmp_path)
    _seed_family(store, family="f1", email=EMAIL)
    _seed_family(store, family="f2", email=EMAIL)
    _seed_family(store, family="f3", email="bea@example.com")
    (closed,) = tmp_path.rglob("hash-f2-live")
    revoke_refresh_subject(store, "bea@example.com", reason="t", tombstone_ttl=60)
    _seed_family(store, family="f4", email="bea@example.com")
    (mark,) = tmp_path.rglob(subject_marker_key("bea@example.com").replace(":", "*"))
    closed.chmod(0), mark.chmod(0)
    try:
        list_connector_sessions(toml=toml)
    finally:
        closed.chmod(0o600), mark.chmod(0o600)
    said = capsys.readouterr()
    assert "family=f1" in said.out and "f4" not in said.out
    assert "2 record(s)" in said.err and "cannot be read: f4." in said.err
    folder = closed.parent
    folder.chmod(0o300)
    try:
        with pytest.raises(SystemExit):
            list_connector_sessions(toml=toml)
    finally:
        folder.chmod(0o700)
    assert "cannot be listed" in capsys.readouterr().err


@pytest.mark.parametrize("odd", [["a", "list"], "text", 7, None])
def test_a_family_is_ended_past_a_value_that_is_not_a_record(odd):
    live = {"family": "f1", "email": EMAIL}
    store = {"a": odd, "b": dict(live), "c": {**live, "family": "f2"}, "d": live}
    assert revoke_refresh_family(store, "f1", reason="a test", tombstone_ttl=60) == 2
    assert set(store) == {"a", "c", revoked_family_key("f1")}


@pytest.mark.parametrize("unread, unremoved", [("a", "b"), ("a", ""), ("", "b")])
def test_a_family_is_ended_past_what_may_not_be_read_or_removed(
    caplog, unread, unremoved
):
    live = {"family": "f1", "email": EMAIL}
    store = _Closed(a=dict(live), b=dict(live), c=dict(live), d=dict(live))
    store.unread, store.unremoved = set(unread), set(unremoved)
    left = unread + unremoved
    with pytest.raises(PermissionError) as refused:  # said, once the rest is done
        revoke_refresh_family(store, "f1", reason="a test", tombstone_ttl=60)
    assert refused.value.filename == f"/store/{left[0]}"
    assert set(store) == {*left, revoked_family_key("f1")}
    assert f"({4 - len(left)} token(s))" in caplog.text
    assert f"{len(left)} record(s) could not be read or removed" in caplog.text


def test_a_family_is_marked_before_its_records_are_looked_for():
    class Unlisted(dict):
        def __iter__(self):
            raise PermissionError(errno.EACCES, "Permission denied", "/store")

        keys = __iter__

    store = Unlisted()
    with pytest.raises(PermissionError):
        revoke_refresh_family(store, "f1", reason="a test", tombstone_ttl=60)
    assert revoked_family_key("f1") in store


@pytest.mark.parametrize("odd", [["f1"], 7, {"f": 1}])
def test_an_account_s_sessions_are_ended_past_a_family_that_is_no_name(odd):
    live = {"family": "f1", "email": EMAIL}
    store = {"a": {**live, "family": odd}, "b": live}
    assert revoke_refresh_subject(store, EMAIL, reason="t", tombstone_ttl=60) == 1
    assert "b" not in store and revoked_family_key("f1") in store
