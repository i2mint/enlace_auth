"""``request.state.server_store``: per-user values the backend alone can write.

The browser (and anyone the user shares the store with) reads and writes
``request.state.store`` through ``/api/{app}/store/...``. ``server_store`` lives
under ``{user}/_server/{app}/``, a prefix no route builds, so a backend can keep
values its user cannot overwrite (quotas, ids it minted, records it witnessed).
"""

from __future__ import annotations

import asyncio
import logging
import textwrap

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from fastapi import FastAPI
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.stores import (
    SERVER_STORE_SEGMENT,
    StoreInjectionMiddleware,
    make_store_router,
    server_store_prefix,
)
from enlace_auth.stores.backends import make_file_store_factory
from enlace_auth.stores.middleware import SAVES_SEGMENT
from tests.test_shares import DAD, KEY, KID, MUM, _signed_in

# --- the middleware and the router, alone -------------------------------------------


def _inject(state, base):
    seen = {}

    async def probe(scope, receive, send):
        seen.update(scope["state"])

    scope = {"type": "http", "path": "/x", "headers": [], "state": state}
    asyncio.run(StoreInjectionMiddleware(probe, base_store=base)(scope, None, None))
    return seen


def test_server_store_is_injected_beside_store_under_its_own_prefix():
    base: dict = {}
    state = _inject({"user_id": "ann@example.com", "app_id": "notes"}, base)
    state["store"]["k"] = "browser"
    state["server_store"]["k"] = "server"
    assert base == {
        "ann@example.com/notes/k": "browser",
        "ann@example.com/_server/notes/k": "server",
    }
    assert server_store_prefix("ann@example.com", "notes") == (
        f"ann@example.com/{SERVER_STORE_SEGMENT}/notes/"
    )


@pytest.mark.parametrize(
    "state",
    [
        {"app_id": "notes"},
        {"user_id": "ann@example.com"},
        {"user_id": "../x", "app_id": "notes"},
        {"user_id": "ann@example.com", "app_id": SERVER_STORE_SEGMENT},
        {"user_id": "ann@example.com", "app_id": "_SERVER"},
        {"user_id": "ann@example.com", "app_id": "_server/notes"},
        {"user_id": "ann@example.com/_server", "app_id": "notes"},
        {"user_id": "ann@example.com/_Server/x", "app_id": "notes"},
    ],
)
def test_no_server_store_without_a_safe_user_and_app(state):
    seen = _inject(dict(state), {})
    assert seen["store"] is None and seen["server_store"] is None


def _router(base, *, user, apps=("notes",)):
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = user
        return await call_next(request)

    app.include_router(
        make_store_router(base_store_getter=lambda: base, protected_apps=set(apps))
    )
    return TestClient(app)


def _every_route(client, app, key):
    return [
        client.get(f"/api/{app}/store/{key}").status_code,
        client.get(f"/api/{app}/store?prefix={key.split('/')[0]}/").status_code,
        client.put(f"/api/{app}/store/{key}", json={"value": 0}).status_code,
        client.delete(f"/api/{app}/store/{key}").status_code,
    ]


def test_the_router_refuses_the_segment_even_when_told_it_is_an_app():
    base = {"ann@example.com/_server/notes/quota": 10}
    client = _router(base, user="ann@example.com", apps={"notes", SERVER_STORE_SEGMENT})
    assert _every_route(client, SERVER_STORE_SEGMENT, "notes/quota") == [400] * 4
    assert base == {"ann@example.com/_server/notes/quota": 10}


def test_a_user_id_with_a_server_segment_reaches_no_server_store():
    """``{u}/_server`` + ``/notes/`` would otherwise be ``u``'s server prefix."""
    base = {"kid@example.com/_server/notes/quota": 10}
    client = _router(base, user="kid@example.com/_server")
    assert _every_route(client, "notes", "quota") == [400] * 4
    assert base == {"kid@example.com/_server/notes/quota": 10}


# --- end to end, through the real plugin --------------------------------------------

_BACKEND = """
from fastapi import FastAPI, Request
app = FastAPI()

@app.post("/quota/{n}")
def set_quota(n: int, request: Request):
    request.state.server_store["quota"] = n
    return {"ok": True}

@app.get("/quota")
def get_quota(request: Request):
    return {
        "server": request.state.server_store.get("quota"),
        "browser": request.state.store.get("quota"),
    }
"""


@pytest.fixture
def platform(tmp_path, monkeypatch):
    apps_dir = tmp_path / "apps"
    (apps_dir / "practice").mkdir(parents=True)
    (apps_dir / "practice" / "server.py").write_text(textwrap.dedent(_BACKEND))
    (apps_dir / "practice" / "app.toml").write_text(
        'access = "public"\nuser_store = true\n'
    )
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", DAD)
    config = PlatformConfig(
        apps_dir=apps_dir,
        auth={
            "enabled": True,
            "secure_cookies": False,
            "registration_open": True,
            "stores": {"backend": "file", "path": str(tmp_path / "platform_store")},
        },
        stores={"user_data": {"backend": "file", "path": str(tmp_path / "user_data")}},
    )
    from tests.test_admin import _seed_account

    _seed_account(tmp_path / "platform_store", DAD, "secretpw123-long-enough")
    app = build_backend(discover_apps(config), plugins=[auth_plugin])
    app.state.test_user_data = make_file_store_factory(str(tmp_path / "user_data"))(
        "user_data"
    )
    return app


def test_no_store_route_reaches_the_server_store(platform):
    kid = _signed_in(platform, KID)
    assert kid.post("/api/practice/quota/10").status_code == 200

    # The browser cannot read it, list it or overwrite it, under any spelling.
    assert kid.get("/api/practice/store/quota").status_code == 404
    assert kid.get("/api/practice/store").json()["items"] == {}
    # A key that spells the segment lands in the browser store, nowhere else.
    put = kid.put("/api/practice/store/_server/practice/quota", json={"value": 1})
    assert put.status_code == 200
    for path in (
        f"/api/{SERVER_STORE_SEGMENT}/store/practice/quota",
        f"/api/{SERVER_STORE_SEGMENT}/store?prefix=practice/",
    ):
        assert kid.get(path).status_code == 404, path  # not a store app
    assert (
        kid.put("/api/practice/store/quota", json={"value": 999_999}).status_code == 200
    )
    assert kid.get("/api/practice/quota").json() == {"server": 10, "browser": 999_999}


def test_a_read_write_share_does_not_reach_it(platform):
    kid, mum = _signed_in(platform, KID), _signed_in(platform, MUM)
    assert kid.put(f"/auth/shares/practice/{MUM}", json={}).status_code == 200
    kid.post("/api/practice/quota/10")
    owner = f"owner={KID}"
    assert (
        mum.put(f"/api/practice/store/quota?{owner}", json={"value": 1}).status_code
        == 200
    )
    items = mum.get(f"/api/practice/store?{owner}").json()["items"]
    assert list(items) == ["quota"]  # the browser store only
    assert kid.get("/api/practice/quota").json() == {"server": 10, "browser": 1}


def test_deleting_the_account_deletes_the_server_store(platform):
    kid, dad = _signed_in(platform, KID), _signed_in(platform, DAD)
    kid.post("/api/practice/quota/10")
    data = platform.state.test_user_data
    assert f"{KID}/_server/practice/quota" in set(data.keys_under(f"{KID}/"))
    assert dad.delete(f"/_admin/api/users/{KID}").status_code == 200
    assert list(data.keys_under(f"{KID}/")) == []


@pytest.mark.parametrize("seg", [SERVER_STORE_SEGMENT, SAVES_SEGMENT])
def test_an_app_named_like_the_segment_gets_no_store(
    tmp_path, monkeypatch, caplog, seg
):
    """Discovery skips ``_``-names; a config built by hand could still carry one."""
    app_dir = tmp_path / "apps" / "practice"
    app_dir.mkdir(parents=True)
    (app_dir / "server.py").write_text(textwrap.dedent(_BACKEND))
    (app_dir / "app.toml").write_text('access = "public"\nuser_store = true\n')
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    config = discover_apps(
        PlatformConfig(
            apps_dir=app_dir.parent,
            auth={
                "enabled": True,
                "secure_cookies": False,
                "registration_open": True,
                "stores": {"backend": "file", "path": str(tmp_path / "platform_store")},
            },
            stores={
                "user_data": {"backend": "file", "path": str(tmp_path / "user_data")}
            },
        )
    )
    config.apps = [
        a.model_copy(update={"name": seg, "route_prefix": f"/api/{seg}"})
        for a in config.apps
    ]
    with caplog.at_level(logging.ERROR, logger="enlace_auth"):
        app = build_backend(config, plugins=[auth_plugin])
    assert any("server-store segment" in r.getMessage() for r in caplog.records)
    kid = _signed_in(app, KID)
    assert kid.get(f"/api/{seg}/store?prefix=").status_code == 404
    assert kid.put(f"/api/{seg}/store/x/quota", json={"value": 1}).status_code == 404
    # Its backend gets neither store rather than one spanning every server store.
    with pytest.raises(AttributeError, match="NoneType"):
        kid.get(f"/api/{seg}/quota")  # the backend reads server_store: it is None
