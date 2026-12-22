"""Conditions on a real platform: what is asked, accepted, taken back and forgotten."""

from __future__ import annotations

import html
import json
import re

import pytest

from enlace_auth.conditions.service import AppConditions
from tests.conditions_helpers import (  # noqa: F401
    ANN,
    BOB,
    HTML,
    PASSWORD,
    RULES,
    make_platform,
    sign_in,
    token,
)

ec = pytest.importorskip("enlace_conditions")


def _asked(client, path="/api/notes/x"):
    """The page the gate sends to for *path*, its ask, and what each box holds."""
    r = client.get(path, headers=HTML)
    assert r.status_code == 303, r.text
    url = r.headers["location"]
    page = client.get(url)
    assert page.status_code == 200, page.text
    boxes = re.findall(r'data-shown="([^"]*)"( required)?', page.text)
    shown = {
        box["condition"]: (box, bool(required))
        for box, required in ((json.loads(html.unescape(b)), r) for b, r in boxes)
    }
    return page.text, url.partition("?ask=")[2], shown


def _accept(client, ask, *boxes, declined=()):
    return client.post(
        "/auth/conditions/accept",
        json={"ask": ask, "accepted": list(boxes), "declined": list(declined)},
        headers=token(client),
    )


def _accept_all(client, path="/api/notes/x"):
    _, ask, shown = _asked(client, path)
    r = _accept(client, ask, *(box for box, _ in shown.values()))
    assert r.status_code == 200, r.text
    assert client.get(path).status_code == 200


def test_only_what_is_missing_is_asked(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    page, ask, shown = _asked(client)
    assert list(shown) == ["notes.terms"]
    assert (
        "The terms &lt;b&gt;words&lt;/b&gt;." in page
        and "checked" not in (page.partition("<script>")[0])
    )
    assert _accept(client, ask, shown["notes.terms"][0]).json() == {
        "ok": True,
        "left": [],
    }
    assert client.get("/api/notes/x").json() == {"read": "x"}
    _, ask, shown = _asked(client, "/api/notes/family/1")
    assert {c: needed for c, (_, needed) in shown.items()} == {
        "notes.family": True,
        "notes.share": False,
    }
    r = _accept(client, ask, shown["notes.family"][0], declined=["notes.share"])
    assert r.status_code == 200
    assert client.get("/api/notes/family/1").status_code == 200
    # The page has nothing left to ask: it lets them go on.
    r = client.get(f"/auth/conditions?ask={ask}")
    assert (r.status_code, r.headers["location"]) == (303, "/api/notes/family/1")


def test_a_box_left_empty_opens_nothing(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    _, ask, _ = _asked(client)
    assert _accept(client, ask).json()["left"] == ["notes.terms"]
    assert client.get("/api/notes/x").status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "/api/notes/Family/1",
        "/api/notes//family//1",
        "/api/notes/family%252F1",
        "/api/notes/%2566amily/1",
        "/api/notes/family;v=1/1",
    ],
)
def test_another_spelling_is_no_way_round(make_platform, path):  # noqa: F811
    client = sign_in(make_platform())
    _accept_all(client)
    r = client.get(path)
    assert r.status_code == 403, (path, r.text)
    assert [p["condition"] for p in r.json()["pending"]] == ["notes.family"]


@pytest.mark.parametrize(
    "path", ["/api/notes/%2e/family/1", "/api/notes/a/%2e", "/api/notes/family%5C1"]
)
def test_a_dot_step_is_refused(make_platform, path):  # noqa: F811
    client = sign_in(make_platform())
    _accept_all(client)
    assert client.get(path).status_code in (400, 403)


def test_the_words_must_be_the_ones_in_force(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    _, ask, shown = _asked(client)
    box = shown["notes.terms"][0]
    for wrong in (
        {"content_hash": "0" * 64},
        {"presentation_hash": "0" * 64},
        {"version": 2},
        {"locale": "de"},
    ):
        assert _accept(client, ask, {**box, **wrong}).status_code == 409, wrong
    assert client.get("/api/notes/x").status_code == 403


def test_only_what_was_asked_of_this_account_can_be_answered(
    make_platform,  # noqa: F811
):
    client = sign_in(make_platform(rules_for_all()))
    _, ask, shown = _asked(client)
    box = shown["notes.terms"][0]
    other = {**box, "condition": "notes.family"}
    assert _accept(client, ask, other).status_code == 403
    assert _accept(client, ask, box, declined=["notes.terms"]).status_code == 403
    assert _accept(client, ask, box, box).status_code == 422
    assert _accept(client, ask + "x", box).status_code == 409
    r = client.post("/auth/conditions/accept", json={"ask": ask, "accepted": [box]})
    assert r.status_code == 403  # no CSRF token
    bob = sign_in(make_platform(rules_for_all()), BOB)
    assert _accept(bob, ask, box).status_code == 409
    r = bob.get(f"/auth/conditions?ask={ask}")
    assert (r.status_code, r.headers["location"]) == (303, "/api/notes/x")
    assert bob.get("/api/open/x").status_code == 403


def rules_for_all():
    """The same terms on an app that is open to everybody."""
    return {"rules": {**RULES, "open": {"/": ["notes.terms"]}}}


def test_a_public_app_can_ask_and_then_somebody_must_sign_in(
    make_platform,  # noqa: F811
):
    client = make_platform(rules_for_all())
    r = client.get("/open/x", headers=HTML)
    assert r.status_code == 303 and r.headers["location"].startswith("/auth/login?")
    assert client.get("/auth/conditions?ask=x").headers["location"] == (
        "/auth/login?next=%2Fauth%2Fconditions%3Fask%3Dx"
    )
    sign_in(client)
    _accept_all(client, "/api/open/x")
    assert client.get("/api/notes/x").status_code == 200  # the same terms


def test_what_was_accepted_can_be_seen_and_taken_back(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    _accept_all(client, "/api/notes/family/1")
    mine = client.get("/auth/conditions/mine").json()["conditions"]
    assert {c["condition"]: (c["accepted"], c["revocable"]) for c in mine} == {
        "notes.family": (True, False),
        "notes.share": (True, True),
        "notes.terms": (True, False),
    }
    assert "/auth/conditions" in client.get("/auth/account").text
    page = client.get("/auth/conditions").text
    assert re.findall(r'data-condition="([^"]*)"', page) == ["notes.share"]

    def withdraw(condition):
        return client.post(
            "/auth/conditions/withdraw",
            json={"condition": condition},
            headers=token(client),
        ).status_code

    assert withdraw("notes.share") == 200
    for nothing in ("notes.share", "notes.terms", "notes.none"):
        assert withdraw(nothing) == 409
    mine = client.get("/auth/conditions/mine").json()["conditions"]
    assert [c["condition"] for c in mine if c["accepted"]] == [
        "notes.family",
        "notes.terms",
    ]
    assert client.get("/api/notes/family/1").status_code == 200  # it was only offered


def test_new_words_are_asked_again(make_platform):  # noqa: F811
    _accept_all(sign_in(make_platform()))
    terms = make_platform.words / "terms.toml"
    terms.write_text(
        terms.read_text()
        + '[[versions]]\nversion = 2\nmaterial = true\ntexts = { en = "New words." }\n'
        + 'change_summary = { en = "All of it." }\n'
    )
    client = sign_in(make_platform())
    page, _, shown = _asked(client)
    assert shown["notes.terms"][0]["version"] == 2
    assert "changed since you accepted it" in page and "All of it." in page
    _accept_all(client)


@pytest.mark.parametrize("keep", [False, True])
def test_an_account_that_is_deleted_is_forgotten(make_platform, keep):  # noqa: F811
    said = {"keep_facts": keep}
    client = make_platform(said)
    _accept_all(sign_in(client))
    ledger = make_platform.root / "platform" / "conditions"
    kept = [p for p in ledger.rglob("*") if p.is_file()]
    assert kept and not any("ann" in p.read_text() or "ann" in p.name for p in kept)
    from tests.test_admin import _seed_account

    _seed_account(make_platform.root / "platform", "boss@example.com", PASSWORD)
    boss = sign_in(make_platform(said), "boss@example.com")
    r = boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss))
    assert r.status_code == 200, r.text
    facts = [p for p in (ledger / "ledger").rglob("*") if p.is_file()]
    assert bool(facts) is keep


@pytest.mark.parametrize(
    "said",
    [
        {"rules": {"notes": {"/": ["notes.nowhere"]}}},
        {"rules": {"notes": {"/": "notes.terms"}}},
        {"rules": {"notes": {"/": {"requires": ["notes.terms"]}}}},
        {"rules": {"notes": {"/A/": ["notes.terms"], "/a/": []}}},
        {"rules": {"notes": {"family": ["notes.terms"]}}},
        {"sources": {}},
        {"sources": {"notes": "/nowhere/at/all"}},
    ],
)
def test_a_mistake_shuts_the_app_and_no_other(make_platform, said):  # noqa: F811
    client = sign_in(make_platform(said))
    assert client.get("/api/notes/x").status_code == 503
    assert client.get("/api/open/x").status_code == 200


def test_one_bad_table_leaves_the_others(make_platform):  # noqa: F811
    rules = {"notes": {"/": ["notes.nowhere"]}, "open": {"/": ["notes.terms"]}}
    client = sign_in(make_platform({"rules": rules}))
    assert client.get("/api/notes/x").status_code == 503
    _accept_all(client, "/api/open/x")


def test_an_ask_that_is_too_old_says_so(make_platform, monkeypatch):  # noqa: F811
    client = sign_in(make_platform())
    _, ask, _ = _asked(client)
    monkeypatch.setattr(AppConditions, "unseal", lambda *_: None)
    r = client.get(f"/auth/conditions?ask={ask}")
    assert r.status_code == 400 and "out of date" in r.text


def test_a_french_reader_reads_french(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    client.headers["Accept-Language"] = "fr-CA,fr;q=0.9"
    page, ask, shown = _asked(client)
    assert "Les mots terms." in page and "Avant de continuer" in page
    assert shown["notes.terms"][0]["locale"] == "fr"
    assert _accept(client, ask, shown["notes.terms"][0]).status_code == 200
