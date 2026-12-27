"""A path that two apps claim, one by its name and one by its route: one rule holds."""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest
from enlace import build_backend
from enlace.base import PlatformConfig
from enlace.discover import discover_apps
from enlace.doctor import FAIL, PASS, WARN
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth.cookie_policy import SessionCookies
from enlace_auth.auth.middleware import (
    AccessRule,
    PlatformAuthMiddleware,
    paths_claimed_twice,
)
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.diagnostics import check_paths_claimed_twice, static_checks
from tests.test_app_csrf import _platform, _sign_in

KEY = "claims-key-32bytes-minimum-length"
ANN, BOB = "ann@example.com", "bob@example.com"
PUBLIC = 'access = "public"\n'
USER = 'access = "protected:user"\n'
AT_TWO = 'mode = "external"\nupstream_url = "http://127.0.0.1:9"\nroute = "/two"\n'


@pytest.fixture(autouse=True)
def _no_admin(monkeypatch):
    monkeypatch.delenv("ENLACE_ADMIN_EMAILS", raising=False)


def _page(tmp_path) -> str:
    """The line of an ``app.toml`` that gives the app a page, at its name."""
    (tmp_path / "page").mkdir()
    (tmp_path / "page" / "index.html").write_text("a page")
    return f"frontend_dir = {str(tmp_path / 'page')!r}\n"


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
    assert client.get("/api/two/edit").status_code == 200  # its own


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
    client = _client(tmp_path, monkeypatch, USER + _page(tmp_path), AT_TWO + USER)
    with caplog.at_level(logging.ERROR, "enlace_auth.middleware"):
        signed_out = client.get("/two/x", headers={"accept": "text/html"})
    _sign_in(client)
    signed_in = client.get("/two/x")
    for answer in (signed_out, signed_in):
        assert answer.status_code == 403 and answer.json()["auth"] == "closed"
    assert client.get("/api/two/edit").status_code == 200  # what is its own stays open
    client.cookies.clear()
    assert client.get("/api/two/edit").status_code == 401  # for whoever signed in
    said = " ".join(r.getMessage() for r in caplog.records)
    assert "/two is claimed by 'two' and 'zed', so it is closed" in said


def test_an_app_that_serves_nothing_there_closes_nothing(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, USER, AT_TWO + USER)
    assert client.get("/two/x").status_code == 401
    _sign_in(client)
    assert client.get("/two/x").status_code in (502, 503, 504)  # it was asked


def test_an_empty_route_is_the_root(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, PUBLIC, AT_TWO.replace("/two", "") + USER)
    assert client.get("/page").status_code == 401
    assert client.get("/api/two/edit").status_code == 200


def test_two_public_apps_stay_public(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, PUBLIC, AT_TWO + PUBLIC)
    assert client.get("/two/x").status_code in (502, 503, 504)


def _gate(rules, *, person=None, **given):
    async def served(scope, receive, send):
        if scope["type"] == "websocket":
            await send({"type": "websocket.accept"})
            return
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"served"})

    sessions = SessionStore({})
    client = TestClient(
        PlatformAuthMiddleware(
            served,
            access_rules=rules,
            session_store=sessions,
            signing_key=KEY,
            cookie_name="session",
            **given,
        )
    )
    if person is not None:
        value = SessionCookies("session", signing_key=KEY).sign(
            sessions.create(person, person)
        )
        client.cookies.set("session", value)
    return client


def _status(rules, path, **given):
    return _gate(rules, **given).get(path).status_code


@pytest.mark.parametrize("turn", [1, -1])
def test_a_password_is_something_that_is_asked(turn):
    asks = AccessRule("/two", "protected:shared", "two", shared_password_hash="h")
    beside = [asks, AccessRule("/two", "public", "zed")][::turn]
    answer = _gate(beside).get("/two/x")
    assert answer.status_code == 401 and answer.json()["auth"] == "shared"
    both = [asks, AccessRule("/two", "protected:user", "zed")][::turn]
    answer = _gate(both, person=ANN).get("/two/x")
    assert answer.status_code == 403 and answer.json()["auth"] == "closed"


@pytest.mark.parametrize("turn", [1, -1])
def test_where_nobody_asks_the_first_by_name_is_named(turn):
    rules = [AccessRule("/two", "public", n) for n in ("two", "zed")][::turn]
    assert paths_claimed_twice(rules)["/two"][0].app_id == "two"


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
@pytest.mark.parametrize("level", ["public", "protected:user"])
def test_the_dashboard_is_nobody_elses(turn, level):
    rules = [
        AccessRule("/_admin", level, "zed"),
        AccessRule("/_admin", "protected:user", "_admin", allowed_users=(ANN,)),
    ][::turn]
    for person, answer in ((None, 401), (BOB, 403), (ANN, 200)):
        assert _status(rules, "/_admin/api/users", person=person) == answer


def test_an_app_at_the_root_keeps_its_rule(caplog):
    rules = [
        AccessRule("/", "protected:user", "site"),
        AccessRule("/", "public", "_root"),
    ]
    assert _status(rules, "/page") == 401
    assert "claimed" not in caplog.text


def test_an_app_with_conditions_asks_something_too():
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
    assert _status(rules, "/two/x", conditions=both) == 403


def test_no_websocket_opens_on_a_closed_path():
    rules = [
        AccessRule("/two", "protected:user", "two"),
        AccessRule("/two", "protected:shared", "zed"),
    ]
    with pytest.raises(WebSocketDisconnect):
        with _gate(rules, person=ANN).websocket_connect("/two/live"):
            pass
    with _gate(rules[:1], person=ANN).websocket_connect("/two/live"):
        pass


# ----- the doctor ---------------------------------------------------------


def _config(tmp_path, *, auth=None, **tomls):
    for name, toml in tomls.items():
        (tmp_path / "apps" / name).mkdir(parents=True)
        (tmp_path / "apps" / name / "app.toml").write_text(toml)
        if "external" not in toml:
            (tmp_path / "apps" / name / "server.py").write_text(
                "from fastapi import FastAPI\napp = FastAPI()\n"
            )
    config = PlatformConfig(
        apps_dir=tmp_path / "apps", auth={"enabled": True, **(auth or {})}
    )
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
    two += _page(tmp_path)
    (check,) = check_paths_claimed_twice(_config(tmp_path, two=two, zed=zed))
    assert check.status == status and says in check.detail
    if status != PASS:
        assert "/two is claimed by 'two' and 'zed'" in check.detail
    assert any(c.__name__ == "check_paths_claimed_twice" for c in static_checks)


@pytest.mark.parametrize(
    "zed, auth, path, status",
    [
        ('route = "/_admin"', {"admin_emails": [ANN]}, "/_admin", WARN),
        ('route = "/api/two/store"', {}, "/api/two/store", FAIL),
    ],
)
def test_the_doctor_and_the_gate_look_at_the_same_paths(
    tmp_path, monkeypatch, caplog, zed, auth, path, status
):
    zed = AT_TWO.replace('route = "/two"', zed) + USER
    config = _config(tmp_path, auth=auth, two='route = "/2"\n' + USER, zed=zed)
    (check,) = check_paths_claimed_twice(config)
    assert check.status == status and check.detail.startswith(f"{path} is ")
    monkeypatch.setenv(config.auth.get("signing_key_env", "ENLACE_SIGNING_KEY"), KEY)
    config.auth["stores"] = {"path": str(tmp_path / "platform")}
    platform = build_backend(config, plugins=[auth_plugin])
    with TestClient(platform):
        pass
    assert check.detail in caplog.text


def test_the_doctor_passes_over_a_name_without_a_page(tmp_path):
    (check,) = check_paths_claimed_twice(_config(tmp_path, two=USER, zed=AT_TWO + USER))
    assert check.status == WARN and "the access of 'zed' holds" in check.detail


def test_the_doctor_counts_an_app_with_conditions_as_one_that_asks(tmp_path):
    rules = {name: {"requires": []} for name in ("two", "zed")}
    two = PUBLIC + _page(tmp_path)
    config = _config(tmp_path, two=two, zed=AT_TWO + PUBLIC)
    (check,) = check_paths_claimed_twice(config)
    assert check.status == WARN
    config.auth["conditions"] = {"enabled": True, "rules": rules}
    (check,) = check_paths_claimed_twice(config)
    assert check.status == FAIL
