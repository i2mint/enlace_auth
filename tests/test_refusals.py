"""A request that is refused for its shape gets a 422 that does not repeat the value.

The value may be a password, and one that is no JSON (``NaN``) made a 500 of the answer.
Half a character was taken as text, and made a 500 of whatever said it again.
"""

from __future__ import annotations

import ast
import typing
from pathlib import Path

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.routing import APIRoute
from pydantic_core import PydanticUndefined
from starlette.testclient import TestClient

import enlace_auth
from enlace_auth.refusals import RefusalRoute
from tests.test_passkeys import OWNER, _csrf, _sign_in
from tests.test_passkeys import platform as passkey_platform  # noqa: F401
from tests.test_shares import DAD, KID, MUM, _signed_in, platform  # noqa: F401

SHARE = f"/auth/shares/practice/{MUM}"
HALF = '"\\ud800"'  # as JSON writes it


def _send(client, method, url, text, **headers):
    """``text`` as the body, exactly: ``json=`` would refuse to write ``NaN``."""
    headers["Content-Type"] = "application/json"
    return client.request(method, url, content=text, headers=headers)


@pytest.mark.parametrize("value", ["NaN", "-1e999"])
@pytest.mark.parametrize("body", ['{"label": %s}', '{"prefixes": [%s]}', "%s"])
def test_a_share_with_a_value_that_is_no_json_is_refused(platform, body, value):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = _send(kid, "PUT", SHARE, body % value)
    assert r.status_code == 422, r.text
    assert [set(e) for e in r.json()["detail"]] == [{"type", "loc", "msg"}]
    assert kid.get("/auth/shares/practice").json()["granted"] == []


def test_so_is_a_grant(platform):  # noqa: F811
    admin = _signed_in(platform, DAD)
    grant = '{"app_id": "practice", "email": "%s", "note": %s}'
    r = _send(admin, "POST", "/_admin/api/grants", grant % (KID, "NaN"))
    assert r.status_code == 422, r.text
    assert [e["loc"] for e in r.json()["detail"]] == [["body", "note"]]


@pytest.mark.parametrize(
    "body", ['{"label": %s}', '{"prefixes": [%s]}', '{%s: "x"}', "[[%s]]"]
)
def test_half_a_character_is_not_stored_for_others_to_fail_on(platform, body):  # noqa: F811
    kid, mum = _signed_in(platform, KID), _signed_in(platform, MUM)
    r = _send(kid, "PUT", SHARE, body % HALF)
    assert r.status_code == 422 and "not whole" in r.json()["detail"]
    for who in (kid, mum):
        shares = who.get("/auth/shares/practice").json()
        assert shares["granted"] == shares["received"] == []
    whole = '"\\ud83c\\udfb5"'  # two halves that make one
    assert _send(kid, "PUT", SHARE, '{"label": %s}' % whole).status_code == 200


@pytest.mark.parametrize(
    "sent, secret, field",
    [
        ({"email": KID, "password": ["correct horse"]}, "correct horse", "password"),
        ({"email": "me@hunter2\u203dhorse", "password": "x"}, "hunter2", "email"),
    ],
)
def test_what_was_refused_is_not_repeated(platform, sent, secret, field):  # noqa: F811
    r = _signed_in(platform, KID).post("/auth/login", json=sent)
    assert r.status_code == 422
    assert secret not in r.text and KID not in r.text
    assert [e["loc"] for e in r.json()["detail"]] == [["body", field]]


@pytest.mark.parametrize("odd", ["NaN", "[1e999]", HALF, f"[{HALF}]", "{%s: 1}" % HALF])
def test_no_route_with_a_body_fails_on_what_is_no_json(
    platform,  # noqa: F811
    passkey_platform,  # noqa: F811
    odd,
):
    """Each field in turn, and what else its route needs as it should be."""
    owner = passkey_platform()
    assert _sign_in(owner).status_code == 200
    owner.headers.update(_csrf(owner))
    asked = set()
    for client in (_signed_in(platform, DAD), owner):
        for route in _routes(client.app):
            fields = _fields(route)
            path = route.path_format.format_map(_Named())
            for name in fields:
                sent = {n: v for n, v in fields.items() if v is not None}
                body = ", ".join(f'"{n}": {v}' for n, v in {**sent, name: odd}.items())
                (method,) = route.methods
                r = _send(client, method, path, "{%s}" % body)
                assert r.status_code < 500, (method, path, body, r.text)
                asked.add(path)
        assert client.get("/_apps").status_code == 200
    assert {"/auth/shared-login", "/auth/passkeys/step-up/redeem"} <= asked
    assert "/_apps/practice/meta" in asked and len(asked) > 20


@pytest.mark.parametrize(
    "body, status",
    [
        ('{"redirect_uris": ["%s"], "client_name": NaN}', 201),
        ('{"redirect_uris": ["%s"], "client_name": null}', 201),
        ('{"redirect_uris": ["%s"], "client_name": "\\ud800"}', 400),
        ('{"redirect_uris": ["%s\\ud800"]}', 400),
        ('{"redirect_uris": ["%s"], "x": ' + "[" * 100_000, 400),
    ],
)
def test_an_application_is_registered_with_what_can_be_said_again(
    tmp_path, body, status
):
    """This route reads its body itself: the answer repeats what it kept."""
    pytest.importorskip("joserfc")
    from tests.test_oauth_server import REDIRECT, _build

    kept = {}
    client, _ = _build(tmp_path, client_store=kept)
    r = _send(client, "POST", "/auth/oauth/register", body.replace("%s", REDIRECT))
    assert r.status_code == status, r.text
    assert [c["client_name"] for c in kept.values()] == ([""] if status == 201 else [])


def test_what_is_too_deep_to_read_is_no_value(platform):  # noqa: F811
    kid = _signed_in(platform, KID)
    r = _send(kid, "PUT", "/api/practice/store/a", "[" * 100_000)
    assert r.status_code == 400


def test_every_router_of_the_package_makes_such_routes():
    without = []
    for file in Path(enlace_auth.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and "APIRouter" in ast.unparse(node.func):
                made = {k.arg: ast.unparse(k.value) for k in node.keywords}
                if made.get("route_class") not in ("RefusalRoute", "_PrivateRoute"):
                    without.append(f"{file.name}:{node.lineno}")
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


class _Named(dict):
    """What stands in an address: the app there is, and an account."""

    def __missing__(self, name):
        return {"email": KID, "grantee": MUM, "owner": KID}.get(name, "practice")


def _routes(app):
    """The routes with a JSON body, whether FastAPI keeps an included router whole."""
    for route in app.routes:
        router = getattr(route, "original_router", None)
        for r in router.routes if router else [route]:
            if isinstance(r, APIRoute) and r.body_field:
                yield r


def _fields(route) -> dict[str, typing.Optional[str]]:
    """The fields of its body, each with a fair value as JSON if it is required."""
    body = route.body_field.field_info.annotation
    (model,) = [m for m in (body, *typing.get_args(body)) if hasattr(m, "model_fields")]
    fair = {dict: "{}", list: "[]", int: "1", bool: "true"}

    def value(name, field):
        if field.default is not PydanticUndefined or field.default_factory:
            return None
        kind = typing.get_origin(field.annotation) or field.annotation
        words = {"email": OWNER, "owner": KID, "grantee": MUM}.get(name, "practice")
        return fair.get(kind, f'"{words}"')

    return {name: value(name, f) for name, f in model.model_fields.items()}
