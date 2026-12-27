"""A path that two apps claim, one by its name and one by its route: one rule holds."""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest
from enlace.base import PlatformConfig
from enlace.discover import discover_apps
from enlace.doctor import FAIL, PASS, WARN
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from enlace_auth.auth.middleware import AccessRule, PlatformAuthMiddleware
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.diagnostics import check_paths_claimed_twice, static_checks
from tests.test_app_csrf import _platform, _sign_in

PUBLIC = 'access = "public"\n'
USER = 'access = "protected:user"\n'
AT_TWO = 'mode = "external"\nupstream_url = "http://127.0.0.1:9"\nroute = "/two"\n'


@pytest.fixture(autouse=True)
def _no_admin(monkeypatch):
    monkeypatch.delenv("ENLACE_ADMIN_EMAILS", raising=False)


def _client(tmp_path, monkeypatch, two: str, other: str, *, named: str = "zed"):
    """An app ``two``, and one at ``route = "/two"``, before or after it by name."""
    platform = _platform(tmp_path, monkeypatch, {"two": two}, external={named: other})
    return TestClient(platform, raise_server_exceptions=False)


@pytest.mark.parametrize("named", ["ape", "zed"])
@pytest.mark.parametrize("path", ["/two", "/two/", "/two/x"])
def test_a_visitor_signs_in_where_one_of_the_two_asks_for_it(
    tmp_path, monkeypatch, named, path
):
    client = _client(tmp_path, monkeypatch, PUBLIC, AT_TWO + USER, named=named)
    assert client.get(path).status_code == 401
    page = client.get(path, headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 303 and "/auth/login" in page.headers["location"]
    assert client.get("/api/two/edit").status_code == 200  # its own, as before


@pytest.mark.parametrize("named", ["ape", "zed"])
def test_whichever_of_the_two_asks_for_it(tmp_path, monkeypatch, named):
    client = _client(tmp_path, monkeypatch, USER, AT_TWO + PUBLIC, named=named)
    assert client.get("/two/x").status_code == 401
    _sign_in(client)
    assert client.get("/two/x").status_code in (502, 503, 504)  # it was asked


def test_the_list_of_the_app_that_asks_holds(tmp_path, monkeypatch):
    listed = USER + 'allowed_users = ["ann@example.com"]\n'
    client = _client(tmp_path, monkeypatch, PUBLIC, AT_TWO + listed)
    _sign_in(client, "bob@example.com")
    assert client.get("/two/x").status_code == 403


def test_where_both_ask_nobody_goes_in(tmp_path, monkeypatch, caplog):
    client = _client(tmp_path, monkeypatch, USER, AT_TWO + USER)
    with caplog.at_level(logging.ERROR, "enlace_auth.middleware"):
        signed_out = client.get("/two/x", headers={"accept": "text/html"})
    _sign_in(client)
    signed_in = client.get("/two/x")
    for answer in (signed_out, signed_in):
        assert answer.status_code == 503 and answer.json()["auth"] == "closed"
    assert client.get("/api/two/edit").status_code == 200  # what is its own stays open
    said = " ".join(r.getMessage() for r in caplog.records)
    assert "/two is claimed by 'two' and 'zed', so it is closed" in said


def test_two_public_apps_stay_public(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, PUBLIC, AT_TWO + PUBLIC)
    assert client.get("/two/x").status_code in (502, 503, 504)


def _gate(rules, **given):
    async def served(scope, receive, send):
        if scope["type"] == "websocket":
            await send({"type": "websocket.accept"})
            return
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"served"})

    return TestClient(
        PlatformAuthMiddleware(
            served,
            access_rules=rules,
            session_store=SessionStore({}),
            signing_key="claims-key-32bytes-minimum-length",
            **given,
        )
    )


def _status(rules, path, **given):
    return _gate(rules, **given).get(path).status_code


@pytest.mark.parametrize("turn", [1, -1])
def test_a_slash_at_the_end_makes_no_other_path(turn):
    rules = [
        AccessRule("/two/", "public", "zed"),
        AccessRule("/two", "protected:user", "two"),
        AccessRule("/", "public", "_root"),
    ][::turn]
    assert [_status(rules, p) for p in ("/two", "/two/x", "/twofold")] == [
        401,
        401,
        200,
    ]


@pytest.mark.parametrize("turn", [1, -1])
def test_the_dashboard_is_nobody_elses(turn):
    rules = [
        AccessRule("/_admin", "public", "zed"),
        AccessRule("/_admin", "protected:user", "_admin", allowed_users=("a@x.io",)),
    ][::turn]
    assert _status(rules, "/_admin/api/users") == 401


def test_an_app_at_the_root_keeps_its_rule():
    rules = [
        AccessRule("/", "protected:user", "site"),
        AccessRule("/", "public", "_root"),
    ]
    assert _status(rules, "/page") == 401


def test_an_app_with_conditions_asks_something_too():
    """Its conditions would not be asked for under the rule of the other app."""
    rules = [
        AccessRule("/two", "public", "two"),
        AccessRule("/two", "public", "zed"),
    ]
    asked = []

    def check(app, **_):
        asked.append(app)

    one = SimpleNamespace(apps={"zed"}, check=check)
    assert _status(rules, "/two/x") == 200
    assert _status(rules, "/two/x", conditions=one) == 200
    assert asked == ["zed"]
    both = SimpleNamespace(apps={"two", "zed"}, check=check)
    assert _status(rules, "/two/x", conditions=both) == 503


def test_no_websocket_opens_on_a_closed_path():
    rules = [
        AccessRule("/two", "protected:user", "two"),
        AccessRule("/two", "protected:shared", "zed"),
    ]
    with pytest.raises(WebSocketDisconnect):
        with _gate(rules).websocket_connect("/two/live"):
            pass


# ----- the doctor ---------------------------------------------------------


def _config(tmp_path, **tomls):
    for name, toml in tomls.items():
        (tmp_path / "apps" / name).mkdir(parents=True)
        (tmp_path / "apps" / name / "app.toml").write_text(toml)
        if "external" not in toml:
            (tmp_path / "apps" / name / "server.py").write_text(
                "from fastapi import FastAPI\napp = FastAPI()\n"
            )
    config = PlatformConfig(apps_dir=tmp_path / "apps", auth={"enabled": True})
    return discover_apps(config)


@pytest.mark.parametrize(
    "two, zed, status, says",
    [
        (PUBLIC, 'route = "/other"\n' + PUBLIC, PASS, "one app's"),
        (PUBLIC, AT_TWO + USER, WARN, "the access of 'zed' holds there"),
        (USER, AT_TWO + USER, FAIL, "it is closed"),
    ],
)
def test_the_doctor_names_the_path_and_the_apps(tmp_path, two, zed, status, says):
    (check,) = check_paths_claimed_twice(_config(tmp_path, two=two, zed=zed))
    assert check.status == status and says in check.detail
    if status != PASS:
        assert "/two is claimed by 'two' and 'zed'" in check.detail
    assert any(c.__name__ == "check_paths_claimed_twice" for c in static_checks)
