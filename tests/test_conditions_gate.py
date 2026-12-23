"""The gate's third answer, without the ``enlace_conditions`` package.

What the gate does with each answer, who is asked at all, and that a platform whose
conditions cannot be read shuts the apps that have rules, and no other. The rest, with
the package, is in ``test_conditions.py``.
"""

from __future__ import annotations

import json
import secrets
import sys

import pytest
from starlette.websockets import WebSocketDisconnect

from enlace_auth.auth.cookies import sign_cookie
from enlace_auth.conditions import service
from enlace_auth.conditions.service import AppConditions, Ask, Refusal
from tests.conditions_helpers import (  # noqa: F401
    ANN,
    BOB,
    HTML,
    SHARED,
    make_platform,
    sign_in,
    token,
)


@pytest.fixture
def answering(make_platform, monkeypatch):  # noqa: F811
    """``answering(refusal)``: a platform whose conditions all answer that."""

    def make(answer):
        asked = []

        class Always(AppConditions):
            def check(self, app, **about):
                asked.append((app, about["email"], tuple(sorted(about["mounts"]))))
                if isinstance(answer, Exception):
                    raise answer
                return answer

        monkeypatch.setattr(
            service,
            "load_conditions",
            lambda *_, signing_key, **__: Always(tables={}, signing_key=signing_key),
        )
        return make_platform(), asked

    return make


PENDING = Refusal(
    "pending",
    pending=({"condition": "notes.terms", "version": 1, "reason": "never"},),
    ask=Ask(who="n.s", app="notes", require=("notes.terms",)),
)


def test_nobody_else_is_told_that_there_are_conditions(answering):
    client, asked = answering(PENDING)
    out = client.get("/notes/x", headers=HTML)
    assert out.status_code == 303 and out.headers["location"].startswith("/auth/login")
    assert client.get("/api/notes/x").json()["auth"] == "user"
    sign_in(client, BOB)
    assert client.get("/api/notes/x").json()["auth"] == "forbidden"
    assert client.get("/api/shr/x").json()["auth"] == "shared"
    assert asked == []


def test_a_question_from_another_version_is_out_of_date():
    """It may say more than this one knows, after a return to an older release."""
    key = "conditions-key-32-bytes-minimum!!"
    asks = AppConditions(tables={}, signing_key=key)
    given = {**vars(PENDING.ask), "since": "a later version"}
    said = sign_cookie(json.dumps(given), key, salt="conditions-ask")
    assert asks.unseal(asks.seal(PENDING.ask)) == PENDING.ask
    assert asks.unseal(said) is None


def test_something_to_accept(answering):
    client, asked = answering(PENDING)
    sign_in(client)
    r = client.get("/api/notes/x?a=1&b=2", headers=HTML)
    where, _, sealed = r.headers["location"].partition("?ask=")
    assert (r.status_code, where) == (303, "/auth/conditions")
    key = "conditions-key-32-bytes-minimum!!"
    asks = AppConditions(tables={}, signing_key=key)
    assert asks.unseal(sealed).next == "/api/notes/x?a=1&b=2"
    r = client.get("/api/notes/x")
    assert r.status_code == 403
    said = r.json()
    assert said["auth"] == "conditions_required"
    assert [p["condition"] for p in said["pending"]] == ["notes.terms"]
    assert asks.unseal(said["accept_url"].partition("?ask=")[2]).next is None
    assert set(asked) == {("notes", ANN, ("/api/notes", "/notes"))}
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/notes/live"):
            pass


@pytest.mark.parametrize(
    "answer, status, said",
    [
        (Refusal("sign_in"), 401, "user"),
        (Refusal("unavailable"), 503, "conditions_unavailable"),
        (Refusal("unclear"), 400, None),
        (Refusal("something new"), 503, "conditions_unavailable"),
        (RuntimeError("the disk is gone"), 503, "conditions_unavailable"),
    ],
)
def test_every_other_answer_keeps_out(answering, answer, status, said):
    client, _ = answering(answer)
    sign_in(client)
    for path in ("/api/notes/x", "/api/open/x"):
        r = client.get(path)
        assert (r.status_code, r.json().get("auth")) == (status, said)
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(path.replace("/x", "/live")):
                pass


def test_an_address_too_long_to_send_on_is_left_out(answering):
    client, _ = answering(PENDING)
    sign_in(client)
    asks = AppConditions(tables={}, signing_key="conditions-key-32-bytes-minimum!!")
    long = secrets.token_hex(9_000)  # random: what is signed is compressed first
    for path, back in (
        ("/api/notes/x?q=" + long, "/api/notes/x"),
        ("/api/notes/" + long, None),
    ):
        where = client.get(path, headers=HTML).headers["location"]
        assert len(where) < 9_000
        assert asks.unseal(where.partition("?ask=")[2]).next == back


def test_the_ask_does_not_name_who_was_asked():
    asks = AppConditions(tables={}, signing_key="k" * 40)
    one, two = (
        Ask(who=asks._mark("the-subject"), app="notes", require=()) for _ in range(2)
    )
    assert one.who != two.who and "the-subject" not in one.who
    assert asks.was_asked(one, "the-subject") and asks.was_asked(two, "the-subject")
    assert not asks.was_asked(one, "another")
    assert not asks.was_asked(Ask(who="", app="notes", require=()), "")


def test_a_shared_app_is_asked_about_the_account(answering):
    client, asked = answering(None)
    r = client.post(
        "/auth/shared-login",
        json={"app": "shr", "password": SHARED},
        headers=token(client),
    )
    assert r.status_code == 200, r.text
    assert client.get("/api/shr/x").status_code == 200
    sign_in(client)
    assert client.get("/api/shr/x").status_code == 200
    assert [email for _, email, _ in asked] == [None, ANN]


def test_off_means_off(make_platform):  # noqa: F811
    for said in (False, {"enabled": False}):
        client = sign_in(make_platform(said))
        assert client.get("/api/notes/x").json() == {"read": "x"}
        assert client.get("/auth/conditions").status_code == 404
        assert "/auth/conditions" not in client.get("/auth/account").text


@pytest.mark.parametrize("missing", ["package", "key", "short key"])
def test_what_cannot_be_read_shuts_the_apps_with_rules(
    make_platform,  # noqa: F811
    monkeypatch,
    missing,
):
    if missing == "package":
        monkeypatch.setitem(sys.modules, "enlace_conditions", None)
    elif missing == "key":
        monkeypatch.delenv("ENLACE_CONDITIONS_KEY")
    else:
        monkeypatch.setenv("ENLACE_CONDITIONS_KEY", "short")
    client = make_platform()
    assert client.get("/api/notes/x").status_code == 401
    assert client.get("/api/open/x").status_code == 200
    assert sign_in(client).get("/api/notes/x").status_code == 503
    client.get("/auth/account").raise_for_status()


@pytest.mark.parametrize("conditions", [False, {"rules": {}}])
def test_a_route_that_requires_something_is_shut_when_it_cannot_be_checked(
    make_platform,  # noqa: F811
    monkeypatch,
    caplog,
    conditions,
):
    """Conditions off, or on without the package: never open by mistake."""
    monkeypatch.setitem(sys.modules, "enlace_conditions", None)
    client = sign_in(make_platform(conditions))
    for path in ("album", "summary"):
        assert client.get(f"/api/notes/{path}").status_code == 503
    assert client.get("/api/notes/x").status_code == 200
    assert "requires" in caplog.text
