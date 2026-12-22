"""Writes with an id (``X-Save-Id``): which of them a value has seen, and which of
them can no longer be stored. The browser's half is ``js/tests/keeper.test.ts``."""

from __future__ import annotations

import asyncio
import json
import threading
from contextlib import contextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from enlace_auth.auth.accounts import make_account_deleter
from enlace_auth.locks import striped_file_locks
from enlace_auth.stores import make_file_store_factory, make_store_router
from enlace_auth.stores.saves import MOST_SAVES, SaveLog

ANN, BEN = "ann@example.com", "ben@example.com"
K = "/api/chord/store/k"
ONE, TWO, THREE = "save-one", "save-two", "save-three"


@pytest.fixture(params=["dict", "file"])
def base(request, tmp_path):
    if request.param == "dict":
        return {}
    return make_file_store_factory(str(tmp_path), any_key=True)("user_data")


def _client(base, *, apps=("chord",), **options) -> TestClient:
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = request.headers.get("x-test-user", ANN)
        return await call_next(request)

    app.include_router(
        make_store_router(
            base_store_getter=lambda: base, protected_apps=set(apps), **options
        )
    )
    return TestClient(app, raise_server_exceptions=False)


def _put(client, value, save_id=None, *, after=None, etag=None, url=K, **more):
    headers = {"X-Save-Id": save_id, "X-Save-After": after, "If-Match": etag, **more}
    return client.put(
        url,
        json={"value": value},
        headers={k: v for k, v in headers.items() if v is not None},
    )


def _is_empty(base, tmp_path) -> bool:
    """No key, and no folder either: its name would say whose it was."""
    return not list(base) and not list((tmp_path / "user_data").glob("*"))


def _saves(response) -> list[str]:
    return response.headers["x-saves"].split()


def test_every_answer_about_a_key_says_its_last_saves(base):
    client = _client(base)
    assert _saves(client.get(K)) == ["0"]  # nothing there: complete, and empty
    assert _saves(_put(client, 1, ONE, after="0")) == ["0", ONE]
    assert _saves(_put(client, 2, TWO, after=ONE)) == ["0", ONE, TWO]
    assert _saves(client.get(K)) == ["0", ONE, TWO]
    stale = _put(client, 3, THREE, etag='"x"')
    assert stale.status_code == 412 and _saves(stale) == ["0", ONE, TWO]
    assert "X-Saves" in stale.headers["access-control-expose-headers"]


def test_a_write_that_comes_after_others_is_refused_though_the_value_is_the_same(base):
    client = _client(base)
    etag = _put(client, ["a"], ONE).json()["etag"]
    _put(client, ["a", "b"], TWO)
    assert _put(client, ["a"], THREE).json()["etag"] == etag  # back as it was
    late = _put(client, ["late"], "save-late", after=ONE, etag=etag)
    assert late.status_code == 412
    assert late.json()["detail"] == {"value": ["a"], "etag": etag}
    # As before for a client that says no more than the ETag.
    assert _put(client, ["b"], etag=etag).status_code == 200


def test_a_write_is_stored_once(base):
    client = _client(base)
    _put(client, 1, ONE)
    again = _put(client, 1, ONE)
    assert again.status_code == 412 and _saves(again) == ["0", ONE]
    _put(client, 2, TWO)
    assert _put(client, 1, ONE).status_code == 412
    assert client.get(K).json()["value"] == 2


def test_nothing_is_kept_or_said_of_a_key_never_written_with_an_id(base):
    client = _client(base)
    put = _put(client, 1)
    assert put.status_code == 200 and "x-saves" not in put.headers
    assert list(base) == [f"{ANN}/chord/k"]


def test_a_write_without_an_id_counts_as_one_in_between(base):
    client = _client(base)
    _put(client, 1, ONE)
    saves = _saves(_put(client, 2))
    assert saves[:2] == ["0", ONE] and len(saves) == 3
    assert _put(client, 3, TWO, after=ONE).status_code == 412


def test_a_value_the_backend_wrote_itself_is_not_known(base):
    client = _client(base)
    _put(client, 1, ONE)
    base[f"{ANN}/chord/k"] = "by the backend"
    assert _saves(client.get(K)) == []
    assert _put(client, 2, TWO, after=ONE).status_code == 412
    # The list starts again, and does not say that it goes back to the start.
    assert _saves(_put(client, 2, TWO)) == [TWO]


def test_only_the_last_ones_are_kept(base):
    client = _client(base)
    names = [f"save-{n:04}" for n in range(MOST_SAVES + 5)]
    for name in names:
        assert _put(client, name, name).status_code == 200
    assert _saves(client.get(K)) == names[-MOST_SAVES:]


@pytest.mark.parametrize("bad", ["", "0", "short", "two words", "x" * 41, "a,b,c,d,e"])
def test_what_is_no_id_is_refused(base, bad):
    client = _client(base)
    assert _put(client, 1, bad).status_code == 400
    assert not list(base)


def test_keys_one_inside_the_other_do_not_meet(base):
    """``a`` may go and ``a/b`` come: what is kept of the first is not in the way."""
    client = _client(base)
    assert _put(client, 1, ONE, url="/api/chord/store/a").status_code == 200
    del base[f"{ANN}/chord/a"]  # past the routes, so its record stays
    put = _put(client, 1, TWO, url="/api/chord/store/a/b")
    assert put.status_code == 200 and _saves(put) == ["0", TWO]


def test_a_deleted_key_leaves_a_new_start_and_nothing_else(base):
    client = _client(base)
    _put(client, 1, ONE)
    assert client.delete(K, headers={"X-Save-After": "0"}).status_code == 412
    gone = client.delete(K, headers={"X-Save-After": ONE})
    assert gone.status_code == 200 and "x-saves" not in gone.headers
    assert list(base) == [f"{ANN}/_saves/chord/start"]
    # Neither "0" nor the id: whether it was stored is not known.
    (start,) = _saves(client.get(K))
    assert start not in ("0", ONE)
    assert _saves(_put(client, 2, TWO, after=start)) == [start, TWO]


@pytest.mark.parametrize("save_id", [None, ONE])
def test_a_deleted_document_is_not_brought_back_by_a_late_write(base, save_id):
    client = _client(base)
    (seen,) = _saves(client.get(K))
    _put(client, 1, save_id)  # another device, which knows of ids or not
    client.delete(K)
    late = {"If-None-Match": "*"}
    assert _put(client, 2, TWO, after=seen, **late).status_code == 412
    assert client.get(K).status_code == 404


def test_deleting_what_is_not_there_changes_nothing(base):
    client = _client(base)
    assert client.delete(K).status_code == 404
    assert not list(base)


def test_what_is_kept_of_values_the_backend_took_is_dropped(base):
    """An app whose backend takes values out must not let a user pile up records."""
    client = _client(base, max_keys=3)
    for n in range(20):
        assert _put(client, n, ONE, url=f"/api/chord/store/job-{n}").status_code == 200
        if n:
            del base[f"{ANN}/chord/job-{n}"]
    assert sum("/_saves/" in key for key in base) <= 3 + 2  # the last one, the start
    # What is still there kept its own; of the others nothing is claimed.
    assert _saves(client.get("/api/chord/store/job-0")) == ["0", ONE]
    assert "0" not in _saves(client.get("/api/chord/store/job-7"))


def test_the_ids_are_no_values_of_the_store(base):
    client = _client(base, max_keys=1)
    _put(client, 1, ONE)
    assert _put(client, 2, TWO).status_code == 200
    assert list(client.get("/api/chord/store").json()["items"]) == ["k"]
    assert _put(client, 1, ONE, url="/api/chord/store/other").status_code == 413
    assert client.get("/api/_saves/store/chord").status_code == 404


def test_the_ids_go_with_the_account(base):
    client = _client(base)
    _put(client, 1, ONE)
    users = {ANN: {}}
    delete = make_account_deleter(
        user_store=users, credentials_changed=lambda email: None, user_data=base
    )
    delete(ANN)
    assert not list(base)


def test_a_write_under_a_deleted_account_leaves_no_ids_either(base, tmp_path):
    there = [True, True, False]  # gone by the time the value is written
    client = _client(base, account_exists=lambda owner: there.pop(0))
    there.pop(0)
    put = _put(client, 1, ONE)
    assert put.status_code == 401 and "x-saves" not in put.headers
    assert _is_empty(base, tmp_path)


@pytest.mark.parametrize("stored", [True, False])
def test_nor_does_one_that_failed(base, tmp_path, stored):
    """A store that raises, before or after it took the value, as the account goes."""
    users = {ANN: {}}
    client = _client(base, account_exists=lambda owner: owner in users)
    write = type(base).__setitem__

    class Failing(type(base)):
        def __setitem__(self, key, value):
            if key.endswith("chord/k"):
                users.clear()
                if stored:
                    write(self, key, value)
                raise OSError("no answer")
            write(self, key, value)

    if isinstance(base, dict):
        failing = Failing()
    else:
        failing = Failing(tmp_path / "user_data", any_key=True)
    client = _client(failing, account_exists=lambda owner: owner in users)
    put = _put(client, "diary", ONE)
    assert put.status_code == 401 and "x-saves" not in put.headers
    assert _is_empty(failing, tmp_path)


def test_each_person_and_each_app_has_its_own(base):
    client = _client(base, apps=("chord", "notes"))
    _put(client, 1, ONE)
    ben = {"X-Test-User": BEN}
    assert _saves(client.get(K, headers=ben)) == ["0"]
    assert _saves(client.get("/api/notes/store/k")) == ["0"]
    assert _saves(_put(client, 1, ONE, after="0", **ben)) == ["0", ONE]
    client.delete(K, headers=ben)
    assert _saves(client.get(K)) == ["0", ONE]
    assert _saves(client.get("/api/chord/store/other")) == ["0"]


def test_a_shared_value_has_its_owner_s(base):
    client = _client(
        base,
        share_access=lambda app, owner, caller: "rw",
        share_scope=lambda app, owner, caller: ["k"],
    )
    ben, url = {"X-Test-User": BEN}, f"{K}?owner={ANN}"
    _put(client, 1, ONE)
    assert _saves(client.get(url, headers=ben)) == [ONE]
    assert _saves(_put(client, 2, TWO, after=ONE, url=url, **ben)) == [ONE, TWO]
    assert _saves(client.get(K)) == ["0", ONE, TWO]
    assert not [key for key in base if key.startswith(BEN)]


@pytest.mark.parametrize("by", ["share", "link"])
def test_nothing_is_said_of_a_key_one_may_not_open(base, by):
    client = _client(
        base,
        share_access=lambda app, owner, caller: "rw",
        share_scope=lambda app, owner, caller: ["open"],
        link_access=lambda app, token: {"owner": ANN, "prefixes": ["open"]},
    )
    _put(client, 1, ONE)
    _put(client, 1, ONE, url="/api/chord/store/open/k")
    who = {"X-Test-User": BEN} if by == "share" else {"X-Share-Token": "t"}
    opened = client.get(f"/api/chord/store/open/k?owner={ANN}", headers=who)
    assert opened.json()["value"] == 1
    if by == "share":
        assert _saves(opened) == [ONE]
    else:
        assert "x-saves" not in opened.headers  # it writes nothing, so needs none
    for method in ("GET", "PUT", "DELETE"):
        headers = {**who, "X-Save-Id": TWO, "X-Save-After": "0"}
        refused = client.request(method, f"{K}?owner={ANN}", headers=headers, json=1)
        assert refused.status_code == 404
        assert refused.json()["detail"] == "no_access"
        assert "x-saves" not in refused.headers


def test_nor_by_the_first_id_of_a_key_that_its_owner_wrote(base):
    ben, part = {"X-Test-User": BEN}, "/api/chord/store/open/{}"
    client = _client(
        base,
        share_access=lambda app, owner, caller: "rw",
        share_scope=lambda app, owner, caller: ["open"],
    )
    said = []
    for n in range(2):
        mine = _saves(_put(client, 1, ONE, url=part.format(n)))
        assert len(mine) == 2 and mine[0].startswith("0")
        said.append(_saves(client.get(part.format(n) + f"?owner={ANN}", headers=ben)))
        _put(client, "private", TWO)
        client.delete(K)
    assert said == [[ONE], [ONE]]
    # What they save next is refused or taken as anybody's, and the owner loses nothing.
    url = part.format(1) + f"?owner={ANN}"
    assert _put(client, 2, TWO, after=TWO, url=url, **ben).status_code == 412
    assert _saves(_put(client, 2, TWO, after=ONE, url=url, **ben)) == [ONE, TWO]
    assert _saves(client.get(part.format(1))) == [*mine, TWO]


def test_who_may_open_a_part_is_not_told_of_deletions_elsewhere(base):
    ben, others = {"X-Test-User": BEN}, "/api/chord/store/open/{}?owner=" + ANN
    allowed = ["rw"]
    client = _client(
        base,
        share_access=lambda app, owner, caller: allowed[0],
        share_scope=lambda app, owner, caller: ["open"],
    )
    said = []
    for n in range(2):
        said.append(_saves(client.get(others.format("none"), headers=ben)))
        said.append(_saves(_put(client, 1, ONE, url=others.format(n), **ben)))
        _put(client, "private", ONE)
        client.delete(K)
    assert said == [[], [ONE]] * 2
    # They can still save, and be told what became of it.
    put = _put(client, 2, TWO, after=ONE, url=others.format(1), **ben)
    assert _saves(put) == [ONE, TWO]
    allowed[0] = "ro"
    read = client.get(others.format(1), headers=ben)
    assert read.json()["value"] == 2 and "x-saves" not in read.headers


@pytest.mark.parametrize("written_with", [ONE, None])
def test_deleting_under_a_deleted_account_leaves_nothing(base, written_with, tmp_path):
    users = {ANN: {}}
    erase = make_account_deleter(
        user_store=users, credentials_changed=lambda email: None, user_data=base
    )

    class Erased(SaveLog):  # the account goes while the new start is being written
        def _restart(self):
            erase(ANN)
            super()._restart()

    client = _client(base, account_exists=lambda owner: owner in users)
    _put(client, 1, written_with)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("enlace_auth.stores.middleware.SaveLog", Erased)
        assert client.delete(K).status_code in (200, 404)
    assert _is_empty(base, tmp_path)


def test_a_deletion_that_waited_until_the_account_was_gone_is_refused(base):
    users = {ANN: {}}

    @contextmanager
    def lock(name):
        users.clear()  # the account goes first, its data last
        yield

    there = users.__contains__
    client = _client(base, account_exists=there, account_active=there, lock=lock)
    base[f"{ANN}/chord/k"] = 1
    assert client.delete(K).status_code == 401
    assert list(base) == [f"{ANN}/chord/k"]


def test_nor_does_writing_when_other_records_are_dropped(base, tmp_path):
    users = {ANN: {}}
    client = _client(base, max_keys=1, account_exists=lambda owner: owner in users)
    for n in range(3):
        _put(client, n, ONE, url=f"/api/chord/store/job-{n}")
        del base[f"{ANN}/chord/job-{n}"]

    class Erased(SaveLog):
        def _restart(self):
            users.clear()
            base_keys = [k for k in base if k.startswith(ANN)]
            for key in base_keys:
                del base[key]
            super()._restart()

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("enlace_auth.stores.middleware.SaveLog", Erased)
        assert _put(client, 1, TWO).status_code == 401
    assert _is_empty(base, tmp_path)


@pytest.mark.parametrize("first", ["put", "delete"])
def test_two_processes_take_turns(tmp_path, first):
    """Two routers on one store, as two workers are: the second waits for the first."""
    held, go = threading.Event(), threading.Event()

    class Slow(dict):
        def __setitem__(self, key, value):
            if key.endswith("/chord/k") and value == "slow":
                held.set()
                go.wait(5)
            super().__setitem__(key, value)

        def __delitem__(self, key):
            super().__delitem__(key)
            if key.endswith("/chord/k"):
                held.set()
                go.wait(5)

    base = Slow()
    workers = [
        _client(base, lock=striped_file_locks(tmp_path / "locks")) for _ in range(2)
    ]
    _put(workers[0], 1, ONE)
    answers = {}

    def slow():
        answers["slow"] = (
            _put(workers[0], "slow", TWO, after=ONE)
            if first == "put"
            else workers[0].delete(K)
        )

    def quick():
        answers["quick"] = _put(workers[1], "quick", THREE)

    one, two = threading.Thread(target=slow), threading.Thread(target=quick)
    one.start()
    assert held.wait(5)
    two.start()
    two.join(0.3)
    assert two.is_alive()  # waiting for its turn
    go.set()
    one.join(5), two.join(5)
    assert [answers[k].status_code for k in ("slow", "quick")] == [200, 200]
    read = workers[0].get(K)
    assert read.json()["value"] == "quick" and _saves(read)[-1] == THREE
    if first == "put":
        assert _saves(read) == ["0", ONE, TWO, THREE]
    else:
        assert "0" not in _saves(read)


class _Failing(dict):
    """A store that fails to write one key."""

    def __init__(self, bad: str, error: Exception):
        self.bad, self.error = bad, error

    def __setitem__(self, key, value):
        if self.bad in key:
            raise self.error
        super().__setitem__(key, value)


@pytest.mark.parametrize(
    "bad, error, status",
    [
        ("/chord/k", ValueError("no room for it"), 400),
        ("/chord/k", OSError("disk full"), 500),
        ("/_saves/", OSError("disk full"), 500),
    ],
)
def test_a_write_that_fails_is_never_said_to_be_stored(bad, error, status):
    base = _Failing("nothing yet", error)
    client = _client(base)
    _put(client, 1, ONE)
    base.bad = bad
    assert _put(client, 2, TWO, after=ONE).status_code == status
    read = client.get(K)
    assert read.json()["value"] == 1 and _saves(read) == ["0", ONE]


@pytest.mark.parametrize("save_id, then", [(ONE, []), (None, ["0"])])
def test_a_full_disk_keeps_nobody_from_deleting(save_id, then):
    base = _Failing("nothing yet", OSError("disk full"))
    client = _client(base)
    _put(client, 1, save_id)
    base.bad = "/"
    assert client.delete(K).status_code == 200
    read = client.get(K)
    assert read.status_code == 404 and _saves(read) == then  # never a wrong no
    base.bad = "nothing any more"
    assert _saves(_put(client, 2, TWO)) == [*then, TWO]


@pytest.mark.parametrize("before", [None, 1, 2])
def test_a_store_that_fails_after_it_stored_is_not_said_to_have_nothing(before):
    """A remote store whose answer never came: the value may be there."""

    class Late(dict):
        late = False

        def __setitem__(self, key, value):
            super().__setitem__(key, value)
            if self.late and key.endswith("/chord/k"):
                raise TimeoutError

    base = Late()
    client = _client(base)
    if before is not None:
        _put(client, before, ONE)
    base.late = True
    assert _put(client, 2, TWO).status_code == 500
    read = client.get(K)
    assert read.json()["value"] == 2
    known = _saves(read)
    # Its id is there, or nothing is: never a list that says it was not stored.
    assert known == {None: ["0", TWO], 1: ["0", ONE, TWO], 2: []}[before]


class _StopsAfter(dict):
    """A store whose process is killed at the change after *left* more."""

    left = None

    def _change(self):
        if self.left is not None:
            if self.left == 0:
                raise KeyboardInterrupt
            self.left -= 1

    def __setitem__(self, key, value):
        self._change()
        super().__setitem__(key, value)

    def __delitem__(self, key):
        self._change()
        super().__delitem__(key)


def _changes(work, records) -> list[dict]:
    """The records after each change *work* makes: what a page may read meanwhile, or
    a crash leave."""
    seen = []
    for left in range(10):
        store = _StopsAfter(records)
        store.left = left
        try:
            work(store)
        except KeyboardInterrupt:
            seen.append(dict(store))
        else:
            return [*seen, dict(store)]
    raise AssertionError("it never ends")


def test_a_record_never_goes_before_the_new_start():
    """Read at any moment, a deleted key is "not known", never back at the old start."""
    records: dict = {}
    with SaveLog(records).saving("k", ONE, before=lambda: None, etag="A"):
        pass

    def delete(store):
        value = {"k": "A"}
        with SaveLog(store).deleting("k"):
            store["value is gone"] = value.pop("k")

    def drop(store):
        with SaveLog(store, most=0).saving("n", TWO, before=lambda: None, etag="B"):
            pass

    for work in (delete, drop):
        states = _changes(work, records)
        assert len(states) >= 4
        for state in states:
            assert "0" not in SaveLog(state).ids("k", None)


def test_a_crash_between_the_two_is_not_known_rather_than_no():
    records: dict = {}
    log = SaveLog(records)
    with log.saving("k", ONE, before=lambda: None, etag="A"):
        pass
    record = dict(records)
    with log.saving("k", TWO, before=lambda: "A", etag="B"):
        pass
    assert log.ids("k", "A") == ()  # the record was written, the value was not
    records.update(record)
    assert log.ids("k", "A") == ("0", ONE)


def test_a_store_that_cannot_decode_a_record_does_not_lose_the_key():
    class Decoding(dict):
        damaged = False

        def __getitem__(self, key):
            if self.damaged and "/_saves/" in key:
                raise json.JSONDecodeError("damaged", "{", 1)
            return super().__getitem__(key)

    base = Decoding()
    client = _client(base)
    _put(client, 1, ONE)
    base.damaged = True
    assert _saves(client.get(K)) == []
    assert _put(client, 2, TWO).status_code == 200
    base.damaged = False
    assert _saves(client.get(K)) == [TWO]


def test_the_checks_of_a_deletion_are_made_in_its_turn(base):
    """Another write that ends while a deletion waits is seen by it."""
    late = []

    @contextmanager
    def lock(name):
        for write in late[:]:
            late.clear()
            write()
        yield

    client = _client(base, lock=lock)
    _put(client, 1, ONE)
    late.append(lambda: base.__setitem__(f"{ANN}/chord/k", "newer"))
    assert client.delete(K, headers={"X-Save-After": ONE}).status_code == 412
    assert client.get(K).json()["value"] == "newer"


def test_waiting_for_another_process_does_not_stop_this_one(base):
    where = []

    @contextmanager
    def lock(name):
        with pytest.raises(RuntimeError):
            asyncio.get_running_loop()  # there is none in a thread of the pool
        where.append(name)
        yield

    client = _client(base, lock=lock)
    assert _put(client, 1).status_code == client.delete(K).status_code == 200
    assert len(where) == 2


def test_a_store_has_the_same_lock_in_every_process(tmp_path):
    with striped_file_locks(tmp_path)(f"{ANN}/chord/"):
        pass
    assert [p.name for p in tmp_path.iterdir()] == ["21.lock"]


def test_a_damaged_record_is_not_known_and_is_written_over(tmp_path):
    base = make_file_store_factory(str(tmp_path), any_key=True)("user_data")
    client = _client(base)
    _put(client, 1, ONE)
    (record,) = (
        p
        for p in (tmp_path / "user_data").rglob("*")
        if "_saves" in str(p) and p.is_file()
    )
    etag = client.get(K).json()["etag"]
    odd = [
        json.dumps({"etag": etag, "saves": [x]}) for x in (1, "a\r\nb: c", "\u20ac" * 9)
    ]
    for damaged in ("{", "[]", '{"saves": 1}', "", *odd):
        record.write_text(damaged)
        assert _saves(client.get(K)) == []
        assert _put(client, 1).status_code == 200
        assert len(_saves(client.get(K))) == 1
