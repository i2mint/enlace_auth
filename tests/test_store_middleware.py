"""StoreInjectionMiddleware and store router."""

import asyncio

from fastapi import FastAPI
from fastapi.testclient import TestClient

from enlace_auth.stores import (
    PrefixedStore,
    StoreInjectionMiddleware,
    make_store_router,
)


class _Probe:
    """Terminal ASGI app that records scope state for assertions."""

    def __init__(self):
        self.state = None

    async def __call__(self, scope, receive, send):
        self.state = dict(scope.get("state", {}))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})


def _scope(state):
    return {
        "type": "http",
        "method": "GET",
        "path": "/x",
        "headers": [],
        "state": state,
    }


async def _noop_receive():
    return {"type": "http.request"}


async def _noop_send(_):
    return


def test_injection_with_user_and_app_id():
    base: dict = {}
    probe = _Probe()
    mw = StoreInjectionMiddleware(probe, base_store=base)
    asyncio.run(
        mw(_scope({"user_id": "alice", "app_id": "chord"}), _noop_receive, _noop_send)
    )
    assert isinstance(probe.state["store"], PrefixedStore)
    probe.state["store"]["k"] = 1
    assert base["alice/chord/k"] == 1


def test_injection_none_when_no_user():
    probe = _Probe()
    mw = StoreInjectionMiddleware(probe, base_store={})
    asyncio.run(
        mw(_scope({"user_id": None, "app_id": "chord"}), _noop_receive, _noop_send)
    )
    assert probe.state["store"] is None


def test_injection_none_when_no_base():
    probe = _Probe()
    mw = StoreInjectionMiddleware(probe, base_store=None)
    asyncio.run(
        mw(_scope({"user_id": "alice", "app_id": "chord"}), _noop_receive, _noop_send)
    )
    assert probe.state["store"] is None


def test_injection_none_when_user_id_unsafe():
    probe = _Probe()
    mw = StoreInjectionMiddleware(probe, base_store={})
    asyncio.run(
        mw(
            _scope({"user_id": "../escape", "app_id": "chord"}),
            _noop_receive,
            _noop_send,
        )
    )
    assert probe.state["store"] is None


def test_store_router_roundtrip():
    base: dict = {}
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = "alice"
        return await call_next(request)

    router = make_store_router(
        base_store_getter=lambda: base,
        protected_apps={"chord"},
    )
    app.include_router(router)
    client = TestClient(app)

    # Put
    r = client.put("/api/chord/store/settings", json={"value": {"color": "blue"}})
    assert r.status_code == 200
    # Get
    r = client.get("/api/chord/store/settings")
    assert r.status_code == 200
    assert r.json()["value"] == {"color": "blue"}
    # Missing
    r = client.get("/api/chord/store/nope")
    assert r.status_code == 404
    # Delete
    r = client.delete("/api/chord/store/settings")
    assert r.status_code == 200
    # Unknown app
    r = client.get("/api/unknown/store/x")
    assert r.status_code == 404
    # Unsafe key
    r = client.get("/api/chord/store/..")
    # FastAPI path matching may decode differently — accept either 400 or 404.
    assert r.status_code in (400, 404)


def test_every_store_response_says_no_store_private():
    """Per-user data, refusals included (a 412 carries the stored value)."""
    base: dict = {}
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = "alice"
        return await call_next(request)

    app.include_router(
        make_store_router(base_store_getter=lambda: base, protected_apps={"chord"})
    )
    client = TestClient(app)
    put = client.put("/api/chord/store/k", json={"value": 1})
    stale = client.put(
        "/api/chord/store/k", json={"value": 2}, headers={"If-Match": '"x"'}
    )
    assert stale.status_code == 412 and stale.json()["detail"]["value"] == 1
    responses = [
        put,
        stale,
        client.get("/api/chord/store/k"),
        client.get("/api/chord/store"),
        client.get("/api/chord/store/missing"),
        client.get("/api/unknown/store/k"),
        client.delete("/api/chord/store/k"),
    ]
    assert stale.headers.get("etag") is None  # a refusal adds nothing else
    for r in responses:
        assert r.headers["cache-control"] == "no-store, private", (r.status_code, r.url)


def test_a_write_expecting_another_owner_is_refused():
    """A page loaded as Ann must not write into Bob's store after Bob signs in."""
    base: dict = {}
    who = {"user": "ann@example.com"}
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = who["user"]
        return await call_next(request)

    app.include_router(
        make_store_router(base_store_getter=lambda: base, protected_apps={"chord"})
    )
    client = TestClient(app)
    missing = client.get("/api/chord/store/prefs")
    ann = missing.headers["x-store-owner"]
    assert missing.status_code == 404 and ann
    who["user"] = "bob@example.com"  # another tab signs in as Bob
    r = client.put(
        "/api/chord/store/prefs",
        json={"value": {"n": 1}},
        headers={"If-None-Match": "*", "X-Expect-Owner": ann},
    )
    assert r.status_code == 409 and r.json()["detail"]["code"] == "owner_changed"
    assert r.headers["x-store-owner"] != ann
    assert base == {}  # nothing landed in Bob's store
    ok = client.put(
        "/api/chord/store/prefs",
        json={"value": {"n": 1}},
        headers={"X-Expect-Owner": r.headers["x-store-owner"]},
    )
    assert ok.status_code == 200


def test_the_owner_guard_covers_delete_and_shares():
    from enlace_auth.stores.middleware import owner_tag

    base: dict = {}
    who = {"user": "ann@example.com"}
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = who["user"]
        return await call_next(request)

    app.include_router(
        make_store_router(
            base_store_getter=lambda: base,
            protected_apps={"chord"},
            share_access=lambda app_id, owner, grantee: "rw",
            owner_key="k" * 32,
        )
    )
    client = TestClient(app)
    ann = client.put("/api/chord/store/k", json={"value": 1}).headers["x-store-owner"]
    assert ann == owner_tag("ann@example.com", "ann@example.com", "chord", key="k" * 32)
    assert ann != owner_tag("ann@example.com", "ann@example.com", "chord")  # keyed
    who["user"] = "bob@example.com"
    gone = client.delete("/api/chord/store/k", headers={"X-Expect-Owner": ann})
    assert gone.status_code == 409 and gone.json()["detail"]["code"] == "owner_changed"
    # Bob working on Ann's shared store is not Ann working on it: another tag.
    shared = client.get("/api/chord/store/k", params={"owner": "ann@example.com"})
    assert shared.status_code == 200 and shared.headers["x-store-owner"] != ann
    who["user"] = "ann@example.com"
    assert (
        client.delete("/api/chord/store/k", headers={"X-Expect-Owner": ann}).status_code
        == 200
    )
    assert "X-Store-Owner" in shared.headers["access-control-expose-headers"]


def test_a_listing_prefix_may_end_in_one_slash_only():
    base: dict = {}
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = "ann@example.com"
        return await call_next(request)

    app.include_router(
        make_store_router(base_store_getter=lambda: base, protected_apps={"chord"})
    )
    client = TestClient(app)
    assert client.put("/api/chord/store/notes/1", json={"value": 1}).status_code == 200
    listed = client.get("/api/chord/store", params={"prefix": "notes/"})
    assert listed.status_code == 200 and list(listed.json()["items"]) == ["notes/1"]
    assert (
        client.get("/api/chord/store", params={"prefix": "notes//"}).status_code == 400
    )
    assert client.put("/api/chord/store/notes//1", json={"value": 2}).status_code in (
        400,
        404,
    )
    assert base == {"ann@example.com/chord/notes/1": 1}


def _capped_client(base, **limits):
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = "ann@example.com"
        return await call_next(request)

    app.include_router(
        make_store_router(
            base_store_getter=lambda: base, protected_apps={"chord"}, **limits
        )
    )
    return TestClient(app)


def test_a_value_over_the_size_limit_is_413_naming_it():
    client = _capped_client({}, max_value_bytes=10)
    r = client.put("/api/chord/store/k", json={"value": "x" * 20})
    assert r.status_code == 413
    assert r.json()["detail"]["limit"] == "max_value_bytes"
    assert client.put("/api/chord/store/k", json={"value": "ok"}).status_code == 200


def test_the_key_count_limit_counts_new_keys_only():
    base: dict = {}
    client = _capped_client(base, max_keys=2)
    for k in ("a", "b"):
        assert client.put(f"/api/chord/store/{k}", json={"value": 1}).status_code == 200
    r = client.put("/api/chord/store/c", json={"value": 1})
    assert r.status_code == 413 and r.json()["detail"]["limit"] == "max_keys"
    assert client.put("/api/chord/store/a", json={"value": 2}).status_code == 200


def test_the_total_limit_credits_the_value_replaced():
    client = _capped_client({}, max_total_bytes=30)
    assert client.put("/api/chord/store/a", json={"value": "x" * 20}).status_code == 200
    r = client.put("/api/chord/store/b", json={"value": "y" * 20})
    assert r.status_code == 413 and r.json()["detail"]["limit"] == "max_total_bytes"
    # replacing a's 22 bytes with 24 stays under 30
    assert client.put("/api/chord/store/a", json={"value": "z" * 22}).status_code == 200


def test_limits_count_per_user_and_app_on_the_file_backend(tmp_path):
    from enlace_auth.stores.backends import make_file_store_factory

    base = make_file_store_factory(str(tmp_path))("user_data")
    base["bob@example.com/chord/big"] = "b" * 100  # another user's data
    client = _capped_client(base, max_total_bytes=50)
    assert client.put("/api/chord/store/a", json={"value": "x" * 20}).status_code == 200
    r = client.put("/api/chord/store/b", json={"value": "y" * 40})
    assert r.status_code == 413


def test_none_lifts_a_limit_and_config_zero_means_none():
    from enlace_auth.config import UserStoreLimits

    client = _capped_client(
        {}, max_value_bytes=None, max_keys=None, max_total_bytes=None
    )
    assert (
        client.put("/api/chord/store/k", json={"value": "x" * 2_000_000}).status_code
        == 200
    )
    kw = UserStoreLimits(max_keys=0).as_router_kwargs()
    assert kw["max_keys"] is None and kw["max_value_bytes"] == 1_000_000


def test_non_ascii_is_counted_as_the_file_backend_stores_it(tmp_path):
    """The cap counts what the disk holds, so a value that fit can be rewritten."""
    from enlace_auth.stores.backends import make_file_store_factory

    base = make_file_store_factory(str(tmp_path))("user_data")
    client = _capped_client(base, max_total_bytes=200)
    cjk = "漢" * 20  # 6 bytes each on disk, escaped
    assert client.put("/api/chord/store/a", json={"value": cjk}).status_code == 200
    assert client.put("/api/chord/store/a", json={"value": cjk}).status_code == 200
    on_disk = sum(f.stat().st_size for f in tmp_path.rglob("*") if f.is_file())
    assert on_disk <= 200


def test_a_store_over_its_cap_can_still_shrink():
    base = {f"ann@example.com/chord/k{i}": "x" * 100 for i in range(5)}  # 510 bytes
    client = _capped_client(base, max_total_bytes=300)
    assert client.put("/api/chord/store/k0", json={"value": "y"}).status_code == 200
    r = client.put("/api/chord/store/new", json={"value": "z"})
    assert r.status_code == 413  # still over: no growth allowed


def test_a_body_past_the_value_limit_is_refused_before_it_is_read():
    client = _capped_client({}, max_value_bytes=100)
    big = b'{"value": "' + b"x" * 5000 + b'"}'
    r = client.put(
        "/api/chord/store/k",
        content=big,
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 413 and r.json()["detail"]["limit"] == "max_value_bytes"


def _capped_app(base, **limits):
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = "ann@example.com"
        return await call_next(request)

    app.include_router(
        make_store_router(
            base_store_getter=lambda: base, protected_apps={"chord"}, **limits
        )
    )
    return app


def test_concurrent_writes_respect_the_cap_and_if_match():
    """Checks and the write are one unit: concurrent requests cannot slip
    between them, for the key cap or for If-Match."""
    import asyncio

    import httpx

    async def run():
        base: dict = {}
        transport = httpx.ASGITransport(app=_capped_app(base, max_keys=5))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            puts = [
                c.put(f"/api/chord/store/k{i}", json={"value": i}) for i in range(30)
            ]
            codes = [r.status_code for r in await asyncio.gather(*puts)]
            assert codes.count(200) == 5 and codes.count(413) == 25
            etag = (await c.put("/api/chord/store/k0", json={"value": "v"})).json()[
                "etag"
            ]
            racers = [
                c.put(
                    "/api/chord/store/k0", json={"value": n}, headers={"If-Match": etag}
                )
                for n in range(10)
            ]
            codes = [r.status_code for r in await asyncio.gather(*racers)]
            assert codes.count(200) == 1 and codes.count(412) == 9

    asyncio.run(run())


def test_an_unreadable_stored_value_is_a_key_with_its_size(tmp_path):
    """Rewriting an entry that no longer decodes is not a new key, and its bytes
    on disk are credited."""
    from enlace_auth.stores.backends import make_file_store_factory

    base = make_file_store_factory(str(tmp_path))("user_data")
    base["ann@example.com/chord/a"] = "x" * 40
    base["ann@example.com/chord/b"] = "y" * 40
    broken = tmp_path / "user_data" / "ann@example.com" / "chord" / "b"
    broken.write_text("{" * 42)  # same size, no longer JSON
    client = _capped_client(base, max_keys=2, max_total_bytes=90)
    assert client.put("/api/chord/store/b", json={"value": "z" * 40}).status_code == 200
    assert base["ann@example.com/chord/b"] == "z" * 40
