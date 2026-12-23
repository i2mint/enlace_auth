"""A request that is refused for its shape gets a 422 that does not repeat the value.

The value may be a password, and one that is no JSON (``NaN``) made a 500 of the answer.
"""

from __future__ import annotations

import importlib
import pkgutil
import typing

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.routing import APIRoute
from starlette.testclient import TestClient

import enlace_auth
from enlace_auth.refusals import RefusalRoute
from tests.test_shares import DAD, KID, MUM, _signed_in, platform  # noqa: F401

SHARE = f"/auth/shares/practice/{MUM}"
GRANTS = "/_admin/api/grants"
SECRET = "correct horse battery"

NOT_JSON = {"NaN": "NaN", "1e999": "1e999", "-1e999": "-1e999"}


def _send(client, method, url, text):
    """``text`` as the body, exactly: ``json=`` would refuse to write ``NaN``."""
    return client.request(
        method, url, content=text, headers={"Content-Type": "application/json"}
    )


@pytest.mark.parametrize("value", NOT_JSON)
@pytest.mark.parametrize(
    "body", ['{"label": %s}', '{"prefixes": [%s]}', '{"expires_at": [%s]}', "%s"]
)
def test_a_share_with_a_value_that_is_no_json_is_refused(platform, body, value):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = _send(kid, "PUT", SHARE, body % value)
    assert r.status_code == 422, r.text
    for error in r.json()["detail"]:
        assert set(error) == {"type", "loc", "msg"}
        assert "nan" not in error["msg"].lower() and "inf" not in error["msg"].lower()
    assert kid.get("/auth/shares/practice").json()["granted"] == []


def test_so_is_a_grant(platform):  # noqa: F811
    admin = _signed_in(platform, DAD)
    grant = '{"app_id": "practice", "email": "%s", "note": %s}'
    r = _send(admin, "POST", GRANTS, grant % (KID, "NaN"))
    assert r.status_code == 422, r.text
    assert [e["loc"] for e in r.json()["detail"]] == [["body", "note"]]


def test_a_refused_password_is_not_repeated(platform):  # noqa: F811
    r = _signed_in(platform, KID).post(
        "/auth/login", json={"email": KID, "password": [SECRET]}
    )
    assert r.status_code == 422
    assert SECRET not in r.text and KID not in r.text
    assert "password" in r.text  # which field it was is still said


def test_nor_is_a_name_that_is_no_text(platform):  # noqa: F811
    """Half a character in the name of a field, which no answer can hold as it is."""
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = _send(kid, "PUT", SHARE, '{"prefixes": {"\\ud800": 1}}')
    assert r.status_code == 422, r.text


def test_every_route_with_a_body_refuses_what_is_no_json(platform):  # noqa: F811
    admin = _signed_in(platform, DAD)
    asked = 0
    for route in _routes(platform):
        for name in _body_names(route):
            path = route.path_format.format_map(_Anything())
            for value in ("NaN", "[1e999]", '{"\\ud800": NaN}'):
                for method in route.methods:
                    r = _send(admin, method, path, '{"%s": %s}' % (name, value))
                    assert r.status_code < 500, (method, path, name, value, r.text)
                    asked += 1
    assert asked > 50


@pytest.mark.parametrize("name", ["NaN", "[1e999]", '"\\ud800"', "null"])
def test_an_application_with_such_a_name_is_registered_without_it(tmp_path, name):
    """This route reads its body itself: the answer repeats the name it kept."""
    pytest.importorskip("joserfc")
    from tests.test_oauth_server import REDIRECT, _build

    kept = {}
    client, _ = _build(tmp_path, client_store=kept)
    body = '{"redirect_uris": ["%s"], "client_name": %s}'
    r = _send(client, "POST", "/auth/oauth/register", body % (REDIRECT, name))
    assert r.status_code == 201, r.text
    assert r.json()["client_name"] in ("", "?")
    assert [c["client_name"] for c in kept.values()] == [r.json()["client_name"]]


def test_nor_with_an_address_that_no_answer_can_hold(tmp_path):
    pytest.importorskip("joserfc")
    from tests.test_oauth_server import _build

    client, _ = _build(tmp_path)
    body = '{"redirect_uris": ["https://x.example/\\ud800"]}'
    r = _send(client, "POST", "/auth/oauth/register", body)
    assert r.status_code == 400, r.text


def test_every_router_of_the_package_makes_such_routes():
    """A new router says ``route_class=RefusalRoute``, or this names its module."""
    source = "APIRouter("
    without = []
    for found in pkgutil.walk_packages(enlace_auth.__path__, "enlace_auth."):
        spec = importlib.util.find_spec(found.name)
        for line in open(spec.origin, encoding="utf-8"):
            if source in line and "route_class=" not in line:
                without.append(found.name)
    assert without == []


def test_what_an_app_declares_beside_it_keeps_its_own_answer():
    app, ours = FastAPI(), APIRouter(route_class=RefusalRoute)

    @ours.get("/ours")
    def _ours(n: int):
        return n

    @app.get("/theirs")
    def _theirs(n: int):
        return n

    app.include_router(ours)
    client = TestClient(app)
    (theirs,) = client.get("/theirs?n=abc").json()["detail"]
    (ours,) = client.get("/ours?n=abc").json()["detail"]
    assert theirs.pop("input") == "abc"
    assert ours == {k: theirs[k] for k in ("type", "loc", "msg")}


class _Anything(dict):
    def __missing__(self, name):
        return "practice" if "app" in name else "x"


def _routes(app):
    """The routes with a body, whether FastAPI keeps an included router whole or not."""
    for route in app.routes:
        router = getattr(route, "original_router", None)
        for r in router.routes if router else [route]:
            if isinstance(r, APIRoute) and r.body_field:
                yield r


def _body_names(route):
    """The fields of its body, which may be ``Optional``."""
    body = route.body_field.field_info.annotation
    models = [body, *typing.get_args(body)]
    return {n for m in models for n in getattr(m, "model_fields", ())}
