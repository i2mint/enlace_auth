"""``require_conditions`` and ``require_purposes``, asked by an app's own code."""

from __future__ import annotations

import pytest
from starlette.testclient import WebSocketDenialResponse
from starlette.websockets import WebSocketDisconnect

from enlace_auth.conditions import require_conditions
from tests.conditions_helpers import (  # noqa: F401
    ANN,
    BOB,
    HTML,
    SHARED,
    make_platform,
    sign_in,
    token,
)

ec = pytest.importorskip("enlace_conditions")
from tests.test_conditions import _accept, _asked  # noqa: E402

NO_RULES = {"rules": {}}
TERMS_ONLY = {"rules": {"notes": {"/terms/": ["notes.terms"]}}}


def _needs(client, path, *conditions, **options):
    """What *path* says to a program that has not accepted them; the page it names."""
    r = client.get(path, **options)
    assert r.status_code == 403, r.text
    said = r.json()
    assert said["auth"] == "conditions_required"
    assert [p["condition"] for p in said["pending"]] == list(conditions)
    return said["accept_url"]


@pytest.mark.parametrize("rules", [NO_RULES, TERMS_ONLY])
def test_a_route_opens_once_its_condition_is_accepted(make_platform, rules):  # noqa: F811
    """The same answer as the gate's, page and all; the app's own words never show."""
    client = sign_in(make_platform(rules))
    assert "/auth/conditions?ask=" in _needs(client, "/api/notes/album", "notes.family")
    assert client.get("/api/notes/x").status_code == 200  # no other route asks
    _, ask, shown = _asked(client, "/api/notes/album?a=1")  # a browser is sent there
    assert {c: needed for c, (_, needed) in shown.items()} == {"notes.family": True}
    _accept(client, ask, shown["notes.family"][0])
    assert client.get("/api/notes/album").json() == "album"
    back = client.get(f"/auth/conditions?ask={ask}")
    assert back.headers["location"] == "/api/notes/album?a=1"
    _needs(client, "/api/notes/both", "notes.share")  # only what is missing


def test_nothing_runs_before_it_is_accepted(make_platform):  # noqa: F811
    client = sign_in(make_platform(NO_RULES))
    r = client.post("/api/notes/album", headers=token(client))
    assert r.status_code == 403 and r.json()["auth"] == "conditions_required"
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/notes/album/live"):
            pass


def test_a_purpose_holds_until_it_is_taken_back(make_platform):  # noqa: F811
    client = sign_in(make_platform(NO_RULES))
    _, ask, shown = _asked(client, "/api/notes/summary")
    _accept(client, ask, shown["notes.share"][0])
    assert client.get("/api/notes/summary").json() == "summary"
    said = {"condition": "notes.share"}
    client.post("/auth/conditions/withdraw", json=said, headers=token(client))
    _needs(client, "/api/notes/summary", "notes.share")


def test_what_one_accepted_opens_nothing_to_another(make_platform):  # noqa: F811
    make_platform.apps.joinpath("notes", "app.toml").write_text(
        'access = "protected:user"\n'
    )
    client = sign_in(make_platform(NO_RULES))
    _, ask, shown = _asked(client, "/api/notes/album")
    _accept(client, ask, shown["notes.family"][0])
    sign_in(client, BOB)
    _needs(client, "/api/notes/album", "notes.family")


@pytest.mark.parametrize(
    "path, said",
    [
        ("/api/notes/wrong", "notes.family as a purpose, but it is declared as agre"),
        ("/api/notes/unknown", "notes.nothing, but no condition with that id"),
        ("/api/open/album", "'open' requires notes.family, which is not its own"),
    ],
)
def test_a_mistake_of_the_app_keeps_everybody_out_and_is_said(
    make_platform,  # noqa: F811
    caplog,
    path,
    said,
):
    client = sign_in(make_platform(NO_RULES))
    r = client.get(path)
    assert (r.status_code, r.json()["auth"]) == (503, "conditions_unavailable")
    assert said in caplog.text


def test_newer_words_are_asked_for_again(make_platform):  # noqa: F811
    client = sign_in(make_platform(NO_RULES))
    _, ask, shown = _asked(client, "/api/notes/album")
    _accept(client, ask, shown["notes.family"][0])
    words = make_platform.words / "family.toml"
    words.write_text(
        words.read_text()
        + '[[versions]]\nversion = 2\nmaterial = true\ntexts = { en = "New." }\n'
    )
    client = sign_in(make_platform(NO_RULES))
    _needs(client, "/api/notes/album", "notes.family")


def test_what_is_asked_each_time_cannot_be_required_yet(make_platform, caplog):  # noqa: F811
    words = (make_platform.words / "family.toml").read_text()
    (make_platform.words / "each.toml").write_text(
        'mode = "per_use"\n' + words.replace("notes.family", "notes.each")
    )
    client = sign_in(make_platform(NO_RULES))
    assert client.get("/api/notes/each").status_code == 503
    assert "notes.each, which is asked each time" in caplog.text


def test_with_conditions_off_nobody_is_let_through(make_platform, caplog):  # noqa: F811
    client = sign_in(make_platform(False))
    assert client.get("/api/notes/here").json() == "None"
    assert client.get("/api/notes/album").status_code == 503
    assert "[auth.conditions] is off, or the app runs" in caplog.text


def test_an_app_may_ask_for_what_its_rules_name(make_platform):  # noqa: F811
    """Somebody else's condition, by a rule that the platform wrote."""
    rules = {"open": {"/family/": ["notes.family"]}}
    client = make_platform({"rules": rules})
    r = client.get("/api/open/album")
    assert (r.status_code, r.json()["auth"]) == (401, "user")  # nobody to accept it
    r = client.get("/api/open/album", headers=HTML)
    assert r.status_code == 303 and r.headers["location"].startswith("/auth/login")
    sign_in(client)
    _needs(client, "/api/open/album", "notes.family")


def test_behind_a_shared_password_the_account_is_asked(make_platform):  # noqa: F811
    client = make_platform({"rules": {"shr": {"/family/": ["notes.family"]}}})
    r = client.post(
        "/auth/shared-login",
        json={"app": "shr", "password": SHARED},
        headers=token(client),
    )
    assert r.status_code == 200, r.text
    assert client.get("/api/shr/album").status_code == 401
    sign_in(client)
    _needs(client, "/api/shr/album", "notes.family")


def test_an_app_can_go_on_without(make_platform):  # noqa: F811
    client = sign_in(make_platform(NO_RULES))
    assert client.get("/api/notes/mine").json() == "without"


@pytest.mark.parametrize("status", [401, 403, 503])
def test_an_app_that_refuses_for_its_own_reason_says_so(make_platform, status):  # noqa: F811
    """Also when it asked first, and went on without."""
    client = sign_in(make_platform(NO_RULES))
    for headers in ({}, HTML):
        r = client.get(f"/api/notes/own/{status}", headers=headers)
        assert r.status_code == status
        assert r.json()["detail"] == "for the app's own reason"
        assert "x-conditions-refusal" not in r.headers


def test_a_handler_that_leaves_the_headers_out_refuses_and_is_said(
    make_platform,  # noqa: F811
    caplog,
):
    client = sign_in(make_platform(NO_RULES))
    r = client.get("/api/notes/plain/album")
    assert r.status_code == 403 and "accept_url" not in r.json()
    assert "must pass exc.headers on" in caplog.text


def test_the_mark_of_a_refusal_stays_inside(make_platform):  # noqa: F811
    client = sign_in(make_platform(NO_RULES))
    with pytest.raises(WebSocketDenialResponse) as denied:
        with client.websocket_connect("/api/notes/album/live"):
            pass
    assert denied.value.status_code == 403
    assert "x-conditions-refusal" not in denied.value.headers


def test_a_person_comes_back_to_the_address_they_asked_for(make_platform):  # noqa: F811
    """Not to the one that the app made of it."""
    client = sign_in(make_platform(NO_RULES))
    _, ask, shown = _asked(client, "/api/notes/v1/album")
    _accept(client, ask, shown["notes.family"][0])
    back = client.get(f"/auth/conditions?ask={ask}")
    assert back.headers["location"] == "/api/notes/v1/album"


def test_a_ledger_that_cannot_be_read_opens_nothing(make_platform, monkeypatch):  # noqa: F811
    client = sign_in(make_platform(NO_RULES))

    def standing(self, subject):
        raise PermissionError("state")

    monkeypatch.setattr(ec.Ledger, "standing", standing)
    assert client.get("/api/notes/album").status_code == 503


def test_it_takes_at_least_one():
    with pytest.raises(TypeError):
        require_conditions("")
