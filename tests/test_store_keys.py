"""The file store under a person's keys: none is hidden, and none makes it fail.

Also what is asked again when a write's body has taken its time to arrive, and who may
use the store of an app that is mounted somewhere else.
"""

from __future__ import annotations

import asyncio
import errno
import json
import os
import tempfile
import textwrap
import threading

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from fastapi import FastAPI
from starlette.routing import NoMatchFound
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth.passwords import hash_password
from enlace_auth.auth.shares import ShareStore
from enlace_auth.stores import make_file_store_factory
from enlace_auth.stores.backends import _FileDict
from enlace_auth.stores.middleware import make_store_router
from enlace_auth.stores.validation import sanitize_key
from tests.test_admin import _seed_account

BOSS, ANN, BOB = "boss@example.com", "ann@example.com", "bob@example.com"
PW = "correct horse battery"
APP = textwrap.dedent(
    """
    from fastapi import FastAPI
    app = FastAPI()
    @app.get("/ping")
    def ping():
        return {"ok": True}
    """
)

HUB = textwrap.dedent(
    """
    from fastapi import FastAPI, Response, WebSocket
    app = FastAPI()
    METHODS = ["GET", "POST", "PATCH", "HEAD", "OPTIONS", "BREW"]
    @app.api_route("/{path:path}", methods=METHODS)
    def anything(path: str):
        return Response(path, headers={"x-hub": path})
    @app.websocket("/{path:path}")
    async def socket(ws: WebSocket, path: str):
        await ws.accept()
    """
)


@pytest.fixture
def platform(tmp_path, monkeypatch):
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "store-keys-key-32bytes-minimum!!")
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", BOSS)
    monkeypatch.setenv("PASS_HASH", hash_password(PW))
    only_boss = f'allowed_users = ["{BOSS}"]\n'
    for name, toml in {
        "desk": "",
        "vip": only_boss,
        "far": only_boss + 'route = "/custom/far"\n',
        "open": 'route = "/custom/open"\n',
        "wide": only_boss + 'route = "/"\n',
        "api": 'access = "public"\n',
        "notes": 'access = "public"\nuser_store = true\nroute = "/custom/notes"\n',
        "plain": 'access = "public"\nroute = "/custom/plain"\n',
        "pass": 'access = "protected:shared"\nuser_store = true\n'
        'shared_password_env = "PASS_HASH"\n'
        'route = "/custom/pass"\n',
    }.items():
        folder = tmp_path / "apps" / name
        folder.mkdir(parents=True)
        (folder / "server.py").write_text(APP)
        if "access" not in toml:
            toml = 'access = "protected:user"\n' + toml
        (folder / "app.toml").write_text(toml)
    root = tmp_path / "platform"
    for who in (BOSS, ANN, BOB):
        _seed_account(root, who, PW)

    def make(**auth):
        config = PlatformConfig(
            apps_dir=tmp_path / "apps",
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(root)},
                **auth,
            },
            stores={"user_data": {"backend": "file", "path": str(tmp_path / "data")}},
        )
        return build_backend(discover_apps(config), plugins=[auth_plugin])

    make.data, make.root = tmp_path / "data", root
    return make


def _login(app, email):
    c = TestClient(app, base_url="https://testserver")
    c.headers["X-CSRF-Token"] = c.get("/auth/csrf").json()["csrf"]
    r = c.post("/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200
    return c


# ----- keys that look like the store's own files --------------------------------


def test_a_key_that_ends_in_tmp_is_a_key_like_any_other(platform):
    app = platform(user_store_limits={"max_keys": 3})
    ann, boss = _login(app, ANN), _login(app, BOSS)
    names = ["a.k3x1ab_9.tmp", "k1.tmp", "k2.tmp", "k3.tmp"]
    put = [ann.put(f"/api/desk/store/{n}", json={"value": n}) for n in names]
    assert [r.status_code for r in put] == [200, 200, 200, 413]
    assert list(ann.get("/api/desk/store").json()["items"]) == names[:3]
    r = boss.delete(f"/_admin/api/users/{ANN}")
    assert r.json()["removed"]["user data"] == 3
    assert not list(platform.data.rglob("*ann*"))  # nor a folder with their address


def test_what_an_interrupted_write_left_is_no_key_and_goes_with_the_account(
    tmp_path, monkeypatch
):
    store = make_file_store_factory(str(tmp_path))("s")
    store["ann/app/a"] = 1
    [real] = [p for p in (tmp_path / "s").rglob("*") if p.is_file()]
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(MemoryError))
    monkeypatch.setattr(os, "unlink", lambda *_: None)
    with pytest.raises(MemoryError):  # killed between the write and the rename
        store["ann/app/b"] = 1
    monkeypatch.undo()
    [name] = [p.name for p in real.parent.iterdir() if p != real]
    for key in (name, f"ann/app/{name}"):
        with pytest.raises(ValueError):
            sanitize_key(key)
    assert list(store) == list(store.keys_under("ann/")) == ["ann/app/a"]
    assert store.usage_under("ann/") == (1, 1)
    store["bob/app/a"] = 2
    assert store.clear_under("ann/") == 1
    assert [p.name for p in (tmp_path / "s").iterdir()] == ["bob"]
    assert store.clear_under("ann/") == 0
    with pytest.raises(ValueError):
        store.clear_under("bob")


def test_what_an_interrupted_write_left_does_not_bring_back_a_grant(platform):
    app = platform()
    ann, boss = _login(app, ANN), _login(app, BOSS)
    grant, ping = f"/_admin/api/grants/vip/{ANN}", "/api/vip/ping"
    given = boss.post("/_admin/api/grants", json={"app_id": "vip", "email": ANN})
    assert given.status_code == 200, given.text
    assert ann.get(ping).status_code == 200
    [kept] = [p for p in platform.root.rglob(f"grants/**/{ANN}*") if p.is_file()]
    for left in (f"{kept.name}.k3x1ab_9.tmp", "%00k3x1ab_9"):
        kept.with_name(left).write_bytes(kept.read_bytes())
    assert boss.delete(grant).status_code == 200
    assert ann.get(ping).status_code == 403
    for name in ("users", "sessions", "shares", "invites"):
        folder = platform.root / name
        folder.mkdir(exist_ok=True)
        (folder / "zed@example.com.k3x1ab_9.tmp").write_text("{}")
        store = make_file_store_factory(str(platform.root))(name)
        assert not [k for k in store if "zed" in k]
        assert not list(store.keys_under("zed"))


def test_an_erasure_that_could_not_look_everywhere_says_so(platform, monkeypatch):
    app = platform()
    ann, boss = _login(app, ANN), _login(app, BOSS)
    assert ann.put("/api/desk/store/d/x", json={"value": 1}).status_code == 200
    look = os.scandir

    for key in ("a/x", "e/x"):  # on either side of it
        assert ann.put(f"/api/desk/store/{key}", json={"value": 1}).status_code == 200

    def scandir(path):
        if str(path).endswith("/d"):
            raise OSError(errno.EMFILE, "Too many open files")
        return look(path)

    monkeypatch.setattr(os, "scandir", scandir)
    r = boss.delete(f"/_admin/api/users/{ANN}")
    assert r.json()["removed"]["user data"] is None  # this step failed
    monkeypatch.undo()
    left = [p for p in platform.data.rglob("*") if p.is_file()]
    assert [p.parent.name for p in left] == ["d"]  # and the rest went all the same


def test_a_write_makes_its_folder_again_when_it_was_removed_meanwhile(
    tmp_path, monkeypatch
):
    store = make_file_store_factory(str(tmp_path))("s")
    make, once = tempfile.mkstemp, []

    def mkstemp(*args, **kw):
        if not once:
            once.append(1)
            store.clear_under("ann/")
        return make(*args, **kw)

    monkeypatch.setattr(tempfile, "mkstemp", mkstemp)
    store["ann/app/a"] = 1
    assert once and store["ann/app/a"] == 1


def test_a_listing_does_not_fail_when_others_are_removed_meanwhile(tmp_path):
    store = make_file_store_factory(str(tmp_path), any_key=True)("s")
    done, failed = threading.Event(), []

    def come_and_go():
        while not done.is_set():
            store["bob/app/d/e"] = 1
            store.clear_under("bob/")

    def look():
        for _ in range(300):
            try:
                assert "ann/app/a" in list(store)
                assert list(store.keys_under("ann/")) == ["ann/app/a"]
                store.usage_under("bob/"), list(store.keys_under("bob/"))
            except Exception as e:  # noqa: BLE001
                failed.append(repr(e))

    store["ann/app/a"] = 1
    other = threading.Thread(target=come_and_go)
    other.start()
    look()
    done.set()
    other.join()
    assert not failed


# ----- keys the filesystem cannot hold ------------------------------------------


def test_a_key_the_filesystem_cannot_hold_is_refused_not_an_error(platform):
    ann = _login(platform(), ANN)
    url = "/api/desk/store/"

    def answers(key):
        return [
            ann.request(m, url + key, json={"value": 1}).status_code
            for m in ("GET", "DELETE", "PUT")
        ]

    assert ann.put(url + "a", json={"value": 1}).status_code == 200
    assert answers("a/b") == [404, 404, 400]  # inside a value
    assert ann.put(url + "d/e/f", json={"value": 1}).status_code == 200
    assert answers("d") == answers("d/e") == [404, 404, 400]  # a folder of keys
    assert ann.get(url + "a").json()["value"] == 1
    assert ann.get(url + "d/e/f").json()["value"] == 1
    assert ann.put(url + "n" * 255, json={"value": 1}).status_code == 200
    assert ann.get(url + "n" * 255).json()["value"] == 1
    whole = "/".join(["k" * 200] * 5)  # a key by itself, but not under its owner's name
    assert answers(whole) == [404, 404, 400]
    r = ann.get("/api/desk/store", params={"prefix": "\u4e2d" * 1000})
    assert r.status_code in (200, 400), r.text
    # Once nothing is in it, the folder is in nobody's way.
    assert ann.delete(url + "d/e/f").status_code == 200
    assert ann.put(url + "d", json={"value": 2}).status_code == 200
    assert sorted(ann.get("/api/desk/store").json()["items"]) == ["a", "d", "n" * 255]


def test_a_folder_of_keys_is_not_a_key(tmp_path):
    store = make_file_store_factory(str(tmp_path))("s")
    store["d/e"] = 1
    assert "d" not in store and "d/e" in store
    assert store.stored_size("d") is None and not store.stored("d")
    for read in (lambda: store["d"], lambda: store["d/e/f"]):
        with pytest.raises(KeyError):
            read()
    too_long = "/".join(["\u4e2d" * 80] * 12)  # each part fits; all of it may not
    try:
        store[too_long] = 1
    except ValueError:
        assert too_long not in store
        with pytest.raises(KeyError):
            store[too_long]
    else:
        assert store[too_long] == 1  # a filesystem that holds it


# ----- a body that takes its time -----------------------------------------------


def _slow_put(app, client, path, during, query=""):
    """PUT whose body ends only after ``during()``; the status it gets."""
    body = json.dumps({"value": "late"}).encode()
    cookies = "; ".join(f"{c.name}={c.value}" for c in client.cookies.jar)
    answers = []

    async def main():
        parts = iter([body[:5], body[5:]])

        async def receive():
            part = next(parts, None)
            if part is None:
                await asyncio.sleep(3600)
            last = part == body[5:]
            if last:
                await asyncio.to_thread(during)
            return {"type": "http.request", "body": part, "more_body": not last}

        async def send(message):
            answers.append(message)

        headers = {
            "host": "testserver",
            "cookie": cookies,
            "x-csrf-token": client.headers["X-CSRF-Token"],
            "content-type": "application/json",
        }
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "PUT",
            "scheme": "https",
            "path": path,
            "raw_path": path.encode(),
            "query_string": query.encode(),
            "root_path": "",
            "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
            "client": ("192.0.2.1", 1),
            "server": ("testserver", 443),
            "state": {},
        }
        await app(scope, receive, send)

    asyncio.run(main())
    return answers[0]["status"]


@pytest.mark.parametrize("what", ["revoked", "lowered", "narrowed", "kept"])
def test_a_share_that_ends_under_a_write_ends_the_write(platform, what):
    app = platform()
    ann, bob = _login(app, ANN), _login(app, BOB)
    doc, share = "/api/desk/store/doc", f"/auth/shares/desk/{BOB}"
    ann.put(doc, json={"value": "good"})
    assert ann.put(share, json={"access": "rw"}).status_code == 200

    def during():
        r = {
            "revoked": lambda: ann.delete(share),
            "lowered": lambda: ann.put(share, json={"access": "ro"}),
            "narrowed": lambda: ann.put(
                share, json={"access": "rw", "prefixes": ["other"]}
            ),
            "kept": lambda: ann.get(doc),
        }[what]()
        assert r.status_code == 200

    status = _slow_put(app, bob, doc, during, f"owner={ANN}")
    kept = what == "kept"
    assert status == (200 if kept else 404)
    assert ann.get(doc).json()["value"] == ("late" if kept else "good")


@pytest.mark.parametrize("what", ["deleted", "disabled"])
def test_an_account_that_ends_under_a_write_ends_the_write(platform, what):
    app = platform()
    ann, boss = _login(app, ANN), _login(app, BOSS)

    def during():
        user = f"/_admin/api/users/{ANN}"
        r = boss.delete(user) if what == "deleted" else boss.post(f"{user}/disable")
        assert r.status_code == 200

    assert _slow_put(app, ann, "/api/desk/store/doc", during) == 401
    assert not list(platform.data.rglob("doc"))


@pytest.mark.parametrize("before", [None, "good"])
def test_a_value_written_while_its_owner_is_deleted_does_not_stay(
    platform, monkeypatch, before
):
    app = platform()
    ann, bob, boss = (_login(app, who) for who in (ANN, BOB, BOSS))
    doc = "/api/desk/store/doc"
    if before:
        assert ann.put(doc, json={"value": before}).status_code == 200
    r = ann.put(f"/auth/shares/desk/{BOB}", json={"access": "rw"})
    assert r.status_code == 200
    write, once = _FileDict.__setitem__, []

    def written(self, key, value):
        if key.endswith("/doc") and not once:
            once.append(key)
            assert boss.delete(f"/_admin/api/users/{ANN}").status_code == 200
        write(self, key, value)

    monkeypatch.setattr(_FileDict, "__setitem__", written)
    r = bob.put(doc, params={"owner": ANN}, json={"value": "late"})
    assert once and r.status_code == 404  # Bob is signed in; what he wrote to is gone
    assert not list(platform.data.rglob("doc"))


@pytest.mark.parametrize("who, answer", [(ANN, 401), (BOB, 404)])
def test_nor_one_whose_owner_is_deleted_just_before(platform, monkeypatch, who, answer):
    app = platform()
    ann, writer, boss = (_login(app, one) for one in (ANN, who, BOSS))
    r = ann.put(f"/auth/shares/desk/{BOB}", json={"access": "rw"})
    assert r.status_code == 200
    usage, once = _FileDict.usage_under, []

    def counted(self, *args, **kw):
        """The limits are counted after the last look at the account."""
        if not once:
            once.append(1)
            assert boss.delete(f"/_admin/api/users/{ANN}").status_code == 200
        return usage(self, *args, **kw)

    monkeypatch.setattr(_FileDict, "usage_under", counted)
    doc = "/api/desk/store/doc"
    r = writer.put(doc, params={"owner": ANN}, json={"value": "late"})
    assert once and r.status_code == answer
    assert not list(platform.data.rglob("doc"))


def test_nor_one_begun_while_its_owner_is_being_deleted(platform, monkeypatch):
    """The account is gone, and the share that lets Bob write is not yet."""
    app = platform()
    ann, bob, boss = (_login(app, one) for one in (ANN, BOB, BOSS))
    r = ann.put(f"/auth/shares/desk/{BOB}", json={"access": "rw"})
    assert r.status_code == 200
    doc, answers = "/api/desk/store/doc", []
    forget, usage = ShareStore.remove_account, _FileDict.usage_under
    unshared, deleted = threading.Event(), threading.Event()

    def forgetting(self, email):
        """Bob writes now, and the deletion goes on while his limits are counted."""
        writer.start()
        assert unshared.wait(10)
        return forget(self, email)

    def counted(self, *args, **kw):
        if not unshared.is_set():
            unshared.set()
            assert deleted.wait(10)
        return usage(self, *args, **kw)

    def write():
        answers.append(bob.put(doc, params={"owner": ANN}, json={"value": "late"}))

    writer = threading.Thread(target=write)
    monkeypatch.setattr(ShareStore, "remove_account", forgetting)
    monkeypatch.setattr(_FileDict, "usage_under", counted)
    assert boss.delete(f"/_admin/api/users/{ANN}").status_code == 200
    deleted.set()
    writer.join()
    assert [r.status_code for r in answers] == [404]
    assert not list(platform.data.rglob("doc"))


# ----- an app mounted somewhere else --------------------------------------------


@pytest.mark.parametrize("hub", ["/", "/api"])
def test_beside_the_store_nothing_passes_the_rule_of_whose_path_it_is(
    platform, tmp_path, hub
):
    """``far`` and ``notes`` keep a store under a path that belongs to ``wide``."""
    toml = tmp_path / "apps" / "wide" / "app.toml"
    toml.write_text(toml.read_text().replace('route = "/"', f'route = "{hub}"'))
    (tmp_path / "apps" / "wide" / "server.py").write_text(HUB)
    # An app named "api" has "/api" for its page: here it is not the public one.
    (tmp_path / "apps" / "api" / "app.toml").write_text(
        f'access = "protected:user"\nallowed_users = ["{BOSS}"]\n'
    )
    app = platform()
    ann, nobody = _login(app, ANN), TestClient(app, base_url="https://testserver")
    nobody.headers["X-CSRF-Token"] = nobody.get("/auth/csrf").json()["csrf"]
    for client in (ann, nobody):
        for url in ("/api/notes/store", "/api/notes/store/x", "//api/notes//store/x"):
            for method in ("POST", "PATCH", "HEAD", "OPTIONS", "BREW"):
                r = client.request(method, f"https://testserver{url}")
                assert r.status_code in (403, 405), (method, url, r.text)
                assert "x-hub" not in r.headers
        r = client.get("https://testserver//api/notes//store/x")
        assert r.status_code == 405
        # An app with no store of its own changes nothing about whose path it is.
        assert client.post("/api/plain/store/x").status_code in (401, 403)
    with (
        pytest.raises(WebSocketDisconnect),
        ann.websocket_connect("/api/notes/store/ws"),
    ):
        pass
    assert ann.put("/api/notes/store/x", json={"value": 1}).status_code == 200
    assert ann.get("/api/notes/store/x").json()["value"] == 1


@pytest.mark.parametrize(
    "path",
    [
        "/api/notes/stor%65/x",
        "/api/note%73/store/x",
        "/api/notes%2Fstore/x",
        "/api/notes/store%2Fx",
        "/api//notes/store",
    ],
)
@pytest.mark.parametrize("kind, method", [("http", "GET"), ("websocket", "GET")])
def test_what_the_gate_decodes_once_more_is_the_store_s_path_too(
    platform, tmp_path, path, kind, method
):
    """A raw scope: the test client would decode the path once more itself."""
    (tmp_path / "apps" / "wide" / "server.py").write_text(HUB)
    sent = []

    async def receive():
        kinds = {"http": "http.request", "websocket": "websocket.connect"}
        return {"type": kinds[kind], "body": b""}

    async def send(message):
        sent.append(message)

    scope = {
        "type": kind,
        "method": method,
        "path": path,
        "raw_path": path.replace("%", "%25").encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [(b"host", b"testserver")],
        "scheme": "https" if kind == "http" else "wss",
        "server": ("testserver", 443),
        "client": ("127.0.0.1", 1),
        "subprotocols": [],
        "http_version": "1.1",
    }
    asyncio.run(platform()(scope, receive, send))
    if kind == "websocket":
        assert sent[0]["type"] == "websocket.close"
    else:  # 404: the store itself, which has no app of that name
        assert sent[0]["status"] in (404, 405)
        assert b"x-hub" not in dict(sent[0]["headers"])


def test_a_page_can_still_be_found_by_its_name(platform):
    app = platform()
    assert app.url_path_for("apps_listing")
    with pytest.raises(NoMatchFound):
        app.url_path_for("nowhere")


def test_a_host_whose_accounts_are_spelled_otherwise_loses_nothing():
    kept: dict = {}
    app = FastAPI()
    app.include_router(
        make_store_router(
            base_store_getter=lambda: kept,
            protected_apps={"desk"},
            account_exists=lambda account: account == "Ann@example.com",
        )
    )

    @app.middleware("http")
    async def signed_in(request, call_next):
        request.state.user_id = "Ann@example.com"
        return await call_next(request)

    client = TestClient(app)
    for value in ("good", "better"):
        r = client.put("/api/desk/store/doc", json={"value": value})
        assert r.status_code == 200
    assert client.get("/api/desk/store/doc").json()["value"] == "better"


def test_the_store_of_an_app_is_for_who_may_open_the_app(platform):
    app = platform()
    ann, boss = _login(app, ANN), _login(app, BOSS)
    nobody = TestClient(app, base_url="https://testserver")
    assert ann.get("/custom/far/ping").status_code == 403
    for name in ("vip", "far", "wide"):  # wherever it is mounted
        url = f"/api/{name}/store"
        assert ann.get(url).status_code == 403
        assert ann.get(f"{url}%0A").status_code == 400
        assert ann.put(f"{url}/x", json={"value": 1}).status_code == 403
        assert boss.put(f"{url}/x", json={"value": 1}).status_code == 200
        assert nobody.get(url).status_code == 401
    assert ann.put("/api/open/store/x", json={"value": 1}).status_code == 200
    assert nobody.get("/api/open/store").status_code == 401
    # Whoever has its password is the one user "shared", who has no store of their own:
    # as for such an app at its usual place.
    assert ann.get("/api/pass/store").status_code == 401
    shared = {"app": "pass", "password": PW}
    assert ann.post("/auth/shared-login", json=shared).status_code == 200
    assert ann.get("/custom/pass/ping").status_code == 200
    assert ann.get("/api/pass/store").status_code == 401
    assert ann.get("/api/api/ping").status_code == 200
