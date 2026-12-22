"""One prefix more or less in a share, without writing the whole share again."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone

import pytest

import enlace_auth.__main__ as cli
from enlace_auth.auth import ShareError, ShareStore
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.auth.shares import shares_lock
from enlace_auth.stores import make_file_store_factory
from enlace_auth.stores.scope import MAX_PREFIXES
from tests.test_shares import (  # noqa: F401
    DAD,
    KID,
    MUM,
    STRANGER,
    _signed_in,
    platform,
)

URL = f"/auth/shares/practice/{MUM}"


def _shares(store=None, **kwargs):
    return ShareStore(
        {} if store is None else store,
        account_exists={KID, MUM, DAD}.__contains__,
        **kwargs,
    )


def test_a_prefix_more_or_less_leaves_the_rest_as_it_is():
    shares = _shares()
    later = time.time() + 60
    made = shares.share(
        "lib",
        KID,
        MUM,
        access="ro",
        label="Kid",
        prefixes=["lists/a"],
        expires_at=later,
        granted_by=KID,
    )
    more = shares.add_prefix("lib", KID, MUM, "lists/b/", access="rw")
    assert more == {**made, "prefixes": ["lists/a", "lists/b"]}
    assert shares.add_prefix("lib", KID, MUM, "lists/b") == more  # said twice
    assert shares.remove_prefix("lib", KID, MUM, "lists/a") == {
        **made,
        "prefixes": ["lists/b"],
    }
    assert shares.scope("lib", KID, MUM) == ["lists/b"]
    empty = shares.remove_prefix("lib", KID, MUM, "lists/b")
    assert empty == {**made, "prefixes": []}
    assert shares.scope("lib", KID, MUM) == [] and not shares.received("lib", MUM)
    assert shares.add_prefix("lib", KID, MUM, "lists/c")["label"] == "Kid"


def test_a_share_that_lost_its_last_prefix_is_not_opened_by_omission():
    """One device takes the last item out; another changes the label."""
    shares = _shares()
    shares.share("lib", KID, MUM, access="ro", prefixes=["a"])
    shares.remove_prefix("lib", KID, MUM, "a")
    shares.share("lib", KID, MUM, label="Kid")
    assert shares.scope("lib", KID, MUM) == []
    shares.share("lib", KID, MUM, prefixes=[])  # written back as it was read
    assert shares.scope("lib", KID, MUM) == []
    with pytest.raises(ShareError) as refused:
        shares.remove_prefix("lib", KID, MUM, "a")
    assert refused.value.code == "no_share"
    # What it allowed was for nothing: the first prefix says it anew.
    assert shares.add_prefix("lib", KID, MUM, "b", access="rw")["access"] == "rw"


@pytest.mark.parametrize("prefixes", [["a"], None])
def test_less_is_not_answered_with_more(prefixes):
    shares = _shares()
    made = shares.share("lib", KID, MUM, access="rw", prefixes=prefixes)
    for prefix in ("a", "b"):
        with pytest.raises(ShareError) as refused:
            shares.add_prefix("lib", KID, MUM, prefix, access="ro")
        assert refused.value.code == "wider"
    with pytest.raises(ShareError) as refused:
        shares.add_prefix("lib", KID, MUM, "a", access="nonsense")
    assert refused.value.code == "invalid"
    assert shares.get("lib", KID, MUM) == made


def test_nothing_is_added_to_a_share_that_has_expired():
    shares = _shares()
    shares.share("lib", KID, MUM, prefixes=["a"], expires_at=time.time() - 1)
    with pytest.raises(ShareError) as refused:
        shares.add_prefix("lib", KID, MUM, "b", access="rw")
    assert refused.value.code == "expired"
    assert shares.remove_prefix("lib", KID, MUM, "a")["prefixes"] == []


def test_the_first_prefix_makes_the_share_only_with_an_access():
    shares = _shares()
    with pytest.raises(ShareError) as refused:
        shares.add_prefix("lib", KID, MUM, "a")
    assert refused.value.code == "no_share" and not shares.list_all()
    made = shares.add_prefix("lib", KID, MUM, "a", access="ro", now=5)
    assert (made["access"], made["prefixes"], made["granted_by"]) == ("ro", ["a"], KID)
    for args, code in (
        ((KID, STRANGER, "a"), "no_account"),
        ((KID, KID, "a"), "invalid"),
        ((KID, DAD, "../a"), "invalid"),
    ):
        with pytest.raises(ShareError) as refused:
            shares.add_prefix("lib", *args, access="ro")
        assert refused.value.code == code
    with pytest.raises(ShareError):
        shares.add_prefix("lib", KID, DAD, "a", access="all")
    assert len(shares.list_all()) == 1


def test_a_share_of_the_whole_store_is_neither_narrowed_nor_said_to_be():
    shares = _shares()
    whole = shares.share("lib", KID, MUM)
    assert shares.add_prefix("lib", KID, MUM, "a") == whole
    with pytest.raises(ShareError) as refused:
        shares.remove_prefix("lib", KID, MUM, "a")
    assert refused.value.code == "wider"
    assert shares.scope("lib", KID, MUM) is None


def test_what_a_wider_prefix_still_reaches_is_not_said_to_be_taken_out():
    shares = _shares()
    shares.share("lib", KID, MUM, prefixes=["lists", "lists/a", "items/1"])
    for prefix in ("lists/a", "lists/b"):
        with pytest.raises(ShareError) as refused:
            shares.remove_prefix("lib", KID, MUM, prefix)
        assert refused.value.code == "wider"
    with pytest.raises(ShareError) as refused:  # nor is one of them narrowed
        shares.remove_prefix("lib", KID, MUM, "items")
    assert refused.value.code == "no_share"
    shares.remove_prefix("lib", KID, MUM, "lists")
    assert shares.scope("lib", KID, MUM) == ["lists/a", "items/1"]


def test_a_damaged_share_is_not_mended_by_a_guess():
    shares = _shares()
    shares.share("lib", KID, MUM, prefixes=["a"])
    shares._store[f"lib/{KID}/{MUM}"]["prefixes"] = "oops"
    for change in (shares.add_prefix, shares.remove_prefix):
        with pytest.raises(ShareError):
            change("lib", KID, MUM, "b")
    assert shares.scope("lib", KID, MUM) == []


def test_a_share_has_as_many_prefixes_as_when_written_whole():
    shares = _shares()
    for n in range(MAX_PREFIXES):
        shares.add_prefix("lib", KID, MUM, f"p{n}", access="ro")
    with pytest.raises(ShareError):
        shares.add_prefix("lib", KID, MUM, "one-more")
    assert len(shares.scope("lib", KID, MUM)) == MAX_PREFIXES


def test_the_two_spellings_of_an_address_are_two_accounts():
    here, there = "ann@bücher.example", "ann@xn--bcher-kva.example"
    accounts = {KID, here}
    shares = ShareStore({}, account_exists=accounts.__contains__)
    shares.add_prefix("lib", KID, there, "a", access="ro")  # who it names today
    shares.add_prefix("lib", KID, there, "b", access="ro")  # to the same share
    assert shares.scope("lib", KID, here) == ["a", "b"]
    shares.remove_prefix("lib", KID, there, "b")
    accounts.add(there)
    with pytest.raises(ShareError):  # the other account's share is not widened
        shares.add_prefix("lib", KID, there, "b")
    assert shares.scope("lib", KID, here) == ["a"]
    # as DELETE of the share does: it is found under either
    assert shares.remove_prefix("lib", KID, there, "a")["prefixes"] == []


# ----- at once ------------------------------------------------------------------


@pytest.fixture
def two_workers(tmp_path):
    """The shares as two processes hold them: only the files are common."""
    return [
        _shares(
            make_file_store_factory(str(tmp_path))("shares"), lock=shares_lock(tmp_path)
        )
        for _ in range(2)
    ]


def test_two_devices_at_once_lose_nothing(two_workers):
    names = [f"p{n}" for n in range(12)]
    two_workers[0].share("lib", KID, MUM, access="ro", label="Kid", prefixes=["old"])
    with ThreadPoolExecutor(8) as pool:
        jobs = [
            pool.submit(two_workers[n % 2].add_prefix, "lib", KID, MUM, name)
            for n, name in enumerate(names)
        ]
        jobs.append(pool.submit(two_workers[0].remove_prefix, "lib", KID, MUM, "old"))
        [job.result(30) for job in jobs]
    record = two_workers[1].get("lib", KID, MUM)
    assert set(record["prefixes"]) == set(names) and record["label"] == "Kid"


@pytest.mark.parametrize(
    "other",
    [
        lambda shares: shares.revoke("lib", KID, MUM),
        lambda shares: shares.remove_account(MUM),
        lambda shares: shares.share("lib", KID, MUM, prefixes=["b"]),
        lambda shares: shares.remove_prefix("lib", KID, MUM, "a"),
    ],
    ids=["revoked", "account deleted", "written whole", "taken out"],
)
def test_what_ends_a_share_is_not_undone_by_a_prefix_on_its_way(
    two_workers, other, monkeypatch
):
    adding, ending = two_workers
    adding.share("lib", KID, MUM, prefixes=["a"])
    here, go = threading.Event(), threading.Event()
    get = adding.get

    def held(*args):
        record = get(*args)
        here.set()
        assert go.wait(20)
        return record

    monkeypatch.setattr(adding, "get", held)
    with ThreadPoolExecutor() as pool:
        added = pool.submit(adding.add_prefix, "lib", KID, MUM, "c")
        assert here.wait(20)
        ended = pool.submit(other, ending)
        with pytest.raises(FutureTimeout):
            ended.result(0.3)
        go.set()
        added.result(20), ended.result(20)
    assert "a" not in ending.scope("lib", KID, MUM)


# ----- over http ----------------------------------------------------------------


def test_one_prefix_over_http(platform):  # noqa: F811
    kid, mum = _signed_in(platform, KID), _signed_in(platform, MUM)
    for key in ("lists/a/1", "lists/b/1"):
        r = kid.put(f"/api/practice/store/{key}", json={"value": key})
        assert r.status_code == 200, r.text

    def reads(key):
        return mum.get(f"/api/practice/store/{key}?owner={KID}").status_code == 200

    assert kid.post(f"{URL}/prefixes/lists/a").status_code == 404
    r = kid.post(f"{URL}/prefixes/lists/a", json={"access": "ro"})
    assert r.status_code == 200 and r.json()["share"]["access"] == "ro", r.text
    assert reads("lists/a/1") and not reads("lists/b/1")
    r = kid.post(f"{URL}/prefixes/lists%2Fb")  # encoded, as a client may send it
    assert r.json()["share"]["prefixes"] == ["lists/a", "lists/b"]
    assert reads("lists/b/1")

    assert kid.delete(f"{URL}/prefixes/lists/a/1").status_code == 409
    r = kid.delete(f"{URL}/prefixes/lists/a")
    assert r.json()["share"]["prefixes"] == ["lists/b"]
    assert not reads("lists/a/1") and reads("lists/b/1")
    assert kid.delete(f"{URL}/prefixes/lists/a").status_code == 404
    r = kid.delete(f"{URL}/prefixes/lists/b")
    assert r.json()["share"]["prefixes"] == [] and not reads("lists/b/1")
    r = kid.put(URL, json={"access": "ro", "label": "Kid"})  # says no prefixes
    assert r.status_code == 200 and not reads("lists/b/1")
    assert mum.get("/auth/shares/practice").json()["received"] == []
    assert kid.put(URL, json={"access": "rw"}).status_code == 200
    r = kid.post(f"{URL}/prefixes/lists/b", json={"access": "rw"})
    assert r.status_code == 200 and reads("lists/b/1")
    r = kid.post(f"{URL}/prefixes/lists/a", json={"access": "ro"})
    assert r.status_code == 409 and not reads("lists/a/1")


def test_a_prefix_is_the_owners_to_give(platform):  # noqa: F811
    kid, mum = _signed_in(platform, KID), _signed_in(platform, MUM)
    path = f"{URL}/prefixes/lists/a"
    ro = {"access": "ro"}
    assert kid.post(path, json=ro).status_code == 200
    # the grantee's own request is about the grantee's own data
    onward = f"/auth/shares/practice/{DAD}/prefixes/lists"
    assert mum.post(onward, json=ro).json()["share"]["owner"] == MUM
    assert mum.post(path, json=ro).status_code == 422  # with themselves
    bad = {
        f"{URL}/prefixes/": 422,
        f"{URL}/prefixes/%2e%2e/x": 400,  # the platform's own check of a path
        f"{URL}/prefixes/a//b": 422,
        f"/auth/shares/nope/{MUM}/prefixes/a": 404,
        f"/auth/shares/practice/{STRANGER}/prefixes/a": 409,
    }
    for url, status in bad.items():
        assert kid.post(url, json=ro).status_code == status, url
    for method in (kid.post, kid.delete):
        assert method(path, headers={"X-CSRF-Token": ""}).status_code == 403
    kid.cookies.clear()
    assert kid.delete(path).status_code in (401, 403)
    shares = mum.get("/auth/shares/practice").json()["received"]
    assert [s["prefixes"] for s in shares] == [["lists/a"]]


@pytest.mark.parametrize(
    "method, path",
    [("PUT", f"/{MUM}"), ("POST", "/links"), ("POST", f"/{MUM}/prefixes/lists/a")],
)
def test_a_change_whose_session_ended_while_its_body_came_is_refused(
    platform,  # noqa: F811
    tmp_path,
    monkeypatch,
    method,
    path,
):
    """Its account may be deleted by then, and the address somebody else's."""
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    soon = datetime.now(timezone.utc) + timedelta(hours=1)
    body = {"access": "rw"}
    if "/prefixes/" not in path:  # which takes no end date
        body["expires_at"] = soon.isoformat()
    let_in, get = [], SessionStore.get

    def ends_after_the_gate(self, session_id):
        session = get(self, session_id)
        if session and not let_in:
            let_in.append(session_id)
            self.delete(session_id)
        return session

    with monkeypatch.context() as patch:
        patch.setattr(SessionStore, "get", ends_after_the_gate)
        r = kid.request(method, f"/auth/shares/practice{path}", json=body)
    assert let_in and r.status_code == 401
    for kind in ("shares", "share_links"):
        assert not list(make_file_store_factory(str(tmp_path / "platform_store"))(kind))
    kid = _signed_in(platform, KID)  # and with a session, each goes through
    r = kid.request(method, f"/auth/shares/practice{path}", json=body)
    assert r.status_code == 200, r.text


def test_a_prefix_is_not_taken_out_by_a_session_that_ended(platform, monkeypatch):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    path = f"{URL}/prefixes/lists/a"
    assert kid.post(path, json={"access": "ro"}).status_code == 200
    get = SessionStore.get

    def ends_after_the_gate(self, session_id):
        session = get(self, session_id)
        self.delete(session_id)
        return session

    with monkeypatch.context() as patch:
        patch.setattr(SessionStore, "get", ends_after_the_gate)
        assert kid.delete(path).status_code == 401
    shares = _signed_in(platform, KID).get("/auth/shares/practice").json()["granted"]
    assert [s["prefixes"] for s in shares] == [["lists/a"]]


def test_what_one_prefix_cannot_say_is_refused(platform, tmp_path):  # noqa: F811
    """An end date that nobody reads would make a share that never ends."""
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    path = f"{URL}/prefixes/lists/a"
    body = {"access": "ro", "expires_at": "2027-01-01"}
    assert kid.post(path, json=body).status_code == 422
    assert kid.get("/auth/shares/practice").json()["granted"] == []
    assert kid.post(path, json={"access": "ro"}).status_code == 200
    shares = make_file_store_factory(str(tmp_path / "platform_store"))("shares")
    (key,) = shares
    shares[key] = {**shares[key], "expires_at": time.time() - 1}
    r = kid.post(path)
    assert r.status_code == 409 and "expired" in r.json()["detail"]


def test_the_server_and_the_command_take_turns_at_a_share(
    platform,  # noqa: F811
    tmp_path,
    capsys,
):
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    path = f"{URL}/prefixes/lists/a"
    toml = tmp_path / "platform.toml"
    toml.write_text(
        f'[auth]\nenabled = true\n[auth.stores]\nbackend = "file"\n'
        f'path = "{tmp_path / "platform_store"}"\n'
    )
    with ThreadPoolExecutor() as pool:
        for change in (
            lambda: kid.post(path, json={"access": "ro"}),
            lambda: cli.revoke_share("practice", KID, MUM, toml=str(toml)),
        ):
            with shares_lock(tmp_path / "platform_store")():
                waits = pool.submit(change)
                with pytest.raises(FutureTimeout):
                    waits.result(0.5)
            waits.result(20)
    assert "Revoked" in capsys.readouterr().out
    assert kid.get("/auth/shares/practice").json()["granted"] == []
