"""A platform with three apps and conditions, for the tests of ``[auth.conditions]``."""

from __future__ import annotations

import textwrap

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import hash_password
from tests.test_admin import _seed_account

ANN, BOB = "ann@example.com", "bob@example.com"
PASSWORD = "a-long-enough-password"
SHARED = "open-sesame-long-enough"
HTML = {"Accept": "text/html"}
RULES = {
    "notes": {
        "/": ["notes.terms"],
        "/family/": {"require": ["notes.family"], "offer": ["notes.share"]},
    }
}
_SERVER = textwrap.dedent(
    """
    from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket
    from fastapi.responses import JSONResponse
    from enlace_auth.conditions import require_conditions, require_purposes
    class Versions:  # as some apps do: an address with a version is the one without
        def __init__(self, app):
            self.app = app
        async def __call__(self, scope, receive, send):
            if "path" in scope:
                scope["path"] = scope["path"].replace("/v1/", "/")
            await self.app(scope, receive, send)
    app = FastAPI()
    app.add_middleware(Versions)
    FAMILY = [Depends(require_conditions("notes.family"))]
    SHARING = [Depends(require_purposes("notes.share"))]
    @app.get("/album", dependencies=FAMILY)
    def album():
        return "album"
    @app.post("/album", dependencies=FAMILY)
    def add():
        return "added"
    @app.get("/summary", dependencies=SHARING)
    def summary():
        return "summary"
    @app.get("/both", dependencies=[*FAMILY, *SHARING])
    def both():
        return "both"
    @app.get("/wrong", dependencies=[Depends(require_purposes("notes.family"))])
    def wrong():
        return "wrong"
    @app.get("/unknown", dependencies=[Depends(require_conditions("notes.nothing"))])
    def unknown():
        return "unknown"
    @app.get("/mine")
    def mine(request: Request):
        try:
            request.state.conditions.require("notes.family")
        except HTTPException:
            return "without"  # the app goes on in its own way
        return "with"
    @app.get("/own/{status}")
    def own(status: int, request: Request):
        try:
            request.state.conditions.require("notes.family")
        except HTTPException:
            pass
        raise HTTPException(status, "for the app's own reason")
    @app.get("/each", dependencies=[Depends(require_conditions("notes.each"))])
    def each():
        return "each"
    @app.get("/here")
    def here(request: Request):
        return repr(request.state.conditions)
    plain = FastAPI()
    @plain.exception_handler(HTTPException)
    async def said_our_way(request, exc):  # and leaves its headers out
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
    @plain.get("/album", dependencies=FAMILY)
    def plain_album():
        return "album"
    app.mount("/plain", plain)
    @app.websocket("/album/live")
    async def album_live(ws: WebSocket, _=FAMILY[0]):
        await ws.accept()
        await ws.send_text("hello")
    @app.websocket("/live")
    async def live(ws: WebSocket):
        await ws.accept()
        await ws.send_text("hello")
    @app.get("/features")
    def features(request: Request):
        return sorted(getattr(request.state, "features", ()))
    @app.get("/{path:path}")
    def read(path: str):
        return {"read": path}
    """
).strip()
_CONDITION = """id = "notes.{name}"
kind = "{kind}"
title = {{ en = "{name} title", fr = "titre {name}" }}
[[versions]]
version = 1
texts = {{ en = "The {name} <b>words</b>.", fr = "Les mots {name}." }}
"""


@pytest.fixture
def make_platform(tmp_path, monkeypatch):
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "conditions-key-32-bytes-minimum!!")
    monkeypatch.setenv("ENLACE_CONDITIONS_KEY", "s" * 40)
    monkeypatch.setenv("SHARED_PW", hash_password(SHARED))
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", "boss@example.com")
    apps_dir, folder = tmp_path / "apps", tmp_path / "words"
    folder.mkdir()
    for name, kind in {
        "terms": "agreement",
        "family": "agreement",
        "share": "purpose",
    }.items():
        (folder / f"{name}.toml").write_text(_CONDITION.format(name=name, kind=kind))
    for name, toml in {
        "notes": f'access = "protected:user"\nallowed_users = ["{ANN}"]\n',
        "open": 'access = "public"\n',
        "shr": 'access = "protected:shared"\nshared_password_env = "SHARED_PW"\n',
    }.items():
        (apps_dir / name).mkdir(parents=True)
        (apps_dir / name / "server.py").write_text(_SERVER)
        (apps_dir / name / "app.toml").write_text(toml)
    users = tmp_path / "platform"

    def make(conditions=None, **auth) -> TestClient:
        said = {"enabled": True, "sources": {"notes": str(folder)}, "rules": RULES}
        config = PlatformConfig(
            apps_dir=apps_dir,
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(users)},
                **({} if conditions is False else {"conditions": said}),
                **({"conditions": {**said, **conditions}} if conditions else {}),
                **auth,
            },
            stores={"user_data": {"backend": "file", "path": str(tmp_path / "ud")}},
        )
        client = TestClient(
            build_backend(discover_apps(config), plugins=[auth_plugin]),
            follow_redirects=False,
        )
        for email in (ANN, BOB):
            _seed_account(users, email, PASSWORD)
        return client

    make.words, make.root, make.apps = folder, tmp_path, apps_dir
    return make


def token(client) -> dict:
    return {"X-CSRF-Token": client.get("/auth/csrf").json()["csrf"]}


def sign_in(client, email=ANN):
    r = client.post(
        "/auth/login",
        json={"email": email, "password": PASSWORD},
        headers=token(client),
    )
    assert r.status_code == 200, r.text
    return client
