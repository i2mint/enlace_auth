"""Conditions on a real platform: what is asked, accepted, taken back and forgotten."""

from __future__ import annotations

import asyncio
import contextlib
import html
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

import pytest
from fastapi.testclient import TestClient

from enlace_auth.auth.sessions import SessionStore
from enlace_auth.conditions.service import AppConditions, Ask
from enlace_auth.ratelimit import SlidingWindowLimiter
from enlace_auth.stores.backends import make_file_store_factory
from tests.conditions_helpers import (  # noqa: F401
    ANN,
    BOB,
    HTML,
    PASSWORD,
    RULES,
    SHARED,
    make_platform,
    sign_in,
    token,
)
from tests.test_admin import _seed_account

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
    # Links, not a redirect: the gate could send them straight back.
    assert r.status_code == 409 and 'href="/api/notes/x"' in r.text
    assert "another account" in r.text and 'href="/auth/account"' in r.text
    assert ANN not in r.text and "out of date" not in r.text
    r = bob.get(f"/auth/conditions?ask={ask}", headers={"Accept-Language": "fr"})
    assert '<html lang="fr">' in r.text and "un autre compte" in r.text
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
        {"rules": {"notes": {"/a/../b/": ["notes.terms"]}}},
        {"rules": {"notes": {"/./": ["notes.terms"]}}},
        {"rules": {"notes": {"/": ["notes.each"]}}},
        {"sources": {}},
        {"sources": {"notes": "/nowhere/at/all"}},
        {"sources": {"notes": "~nobody-of-that-name/x"}},
    ],
)
def test_a_mistake_shuts_the_app_and_no_other(make_platform, said):  # noqa: F811
    each = (make_platform.words / "terms.toml").read_text().replace("terms", "each")
    (make_platform.words / "each.toml").write_text('mode = "per_use"\n' + each)
    client = sign_in(make_platform(said))
    assert client.get("/api/notes/x").status_code == 503
    assert client.get("/api/open/x").status_code == 200


def test_one_bad_table_leaves_the_others(make_platform):  # noqa: F811
    rules = {"notes": {"/": ["notes.nowhere"]}, "open": {"/": ["notes.terms"]}}
    client = sign_in(make_platform({"rules": rules}))
    assert client.get("/api/notes/x").status_code == 503
    _accept_all(client, "/api/open/x")


def test_an_ask_that_is_too_old_says_so(make_platform, monkeypatch):  # noqa: F811
    client = sign_in(make_platform({"ask_ttl_seconds": 1}))
    _, ask, shown = _asked(client)
    later = time.time() + 5
    monkeypatch.setattr("itsdangerous.timed.time.time", lambda: later)
    r = client.get(f"/auth/conditions?ask={ask}")
    assert r.status_code == 400 and "out of date" in r.text
    assert _accept(client, ask, shown["notes.terms"][0]).status_code == 409


def test_an_app_at_the_root_keeps_its_rules_under_its_own_name(
    make_platform,  # noqa: F811
):
    """The gate has a rule for ``/whole`` too, but the app is served from ``/``."""
    folder = make_platform.root / "apps" / "whole"
    folder.mkdir()
    (folder / "app.toml").write_text('route = "/"\naccess = "public"\n')
    server = make_platform.root / "apps" / "open" / "server.py"
    (folder / "server.py").write_text(server.read_text().replace('"/{', '"/whole/{'))
    client = sign_in(
        make_platform({"rules": {"whole": {"/whole/private/": ["notes.terms"]}}})
    )
    assert client.get("/whole/private/1").status_code == 403
    assert client.get("/whole/other/1").status_code != 403


def test_a_very_long_path_holds_nobody_up(make_platform):  # noqa: F811
    client = make_platform(rules_for_all())
    started = time.perf_counter()
    assert client.get("/api/open/" + "a/" * 30_000).status_code == 401
    assert time.perf_counter() - started < 2


def test_two_accounts_whose_addresses_read_the_same(make_platform):  # noqa: F811
    client = make_platform()
    conditions = AppConditions(
        tables={}, signing_key="k", subject_of=ec.subject_of(b"s" * 40)
    )
    one, other = "a@xn--bcher-kva.example", "a@b\u00fccher.example"
    assert conditions.subject(one) != conditions.subject(other)
    assert conditions.subject("root@localhost")  # no address, but an account's key
    # However it is typed at sign-in, it is the one account.
    _accept_all(sign_in(client, ANN.upper()))
    assert sign_in(make_platform()).get("/api/notes/x").status_code == 200


def test_an_answer_is_recorded_once(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    _, ask, shown = _asked(client, "/api/notes/family/1")
    yes = [shown[c][0] for c in ("notes.terms", "notes.family")]
    for _ in range(3):
        assert _accept(client, ask, *yes, declined=["notes.share"]).status_code == 200
    assert len(_facts(make_platform)) == 3
    codes = {_accept(client, ask, *yes).status_code for _ in range(60)}
    assert codes == {200, 429}


def _facts(make_platform):  # noqa: F811
    folder = make_platform.root / "platform" / "conditions" / "ledger"
    return [p for p in folder.rglob("*") if p.is_file()]


def test_a_no_is_not_an_older_yes(make_platform):  # noqa: F811
    """Only somebody who accepted older words is told that they changed."""
    share = {"rules": {"notes": {"/": ["notes.share"]}}}
    client = sign_in(make_platform())
    _, ask, shown = _asked(client, "/api/notes/family/1")
    yes = [shown[c][0] for c in ("notes.terms", "notes.family")]
    assert _accept(client, ask, *yes, declined=["notes.share"]).status_code == 200
    client = sign_in(make_platform(share))
    assert "changed since" not in _asked(client)[0]
    _accept_all(client)
    r = client.post(
        "/auth/conditions/withdraw",
        json={"condition": "notes.share"},
        headers=token(client),
    )
    assert r.status_code == 200
    assert "changed since" not in _asked(client)[0]


@pytest.mark.parametrize("gone", ["removed", "not in force", "asked each time"])
def test_an_ask_that_outlives_its_condition(make_platform, gone):  # noqa: F811
    client = sign_in(make_platform())
    _, ask, shown = _asked(client, "/api/notes/family/1")
    terms, family = shown["notes.terms"][0], shown["notes.family"][0]
    for name, rule in (("family", True), ("share", False)):
        kept = (make_platform.words / f"{name}.toml").read_text()
        if gone == "removed":
            (make_platform.words / f"{name}.toml").unlink()
        elif gone == "asked each time":
            if not rule:  # a purpose is always given once
                continue
            each = kept.replace("[[versions]]", 'mode = "per_use"\n[[versions]]')
            assert each != kept
            (make_platform.words / f"{name}.toml").write_text(each)
        else:
            later = kept.replace(
                "version = 1", 'version = 1\neffective_from = "2999-01-01T00:00:00Z"'
            )
            assert later != kept
            (make_platform.words / f"{name}.toml").write_text(later)
        rules = {"notes": {"/": ["notes.terms"]}}
        again = sign_in(make_platform({"rules": rules}))
        page = again.get(f"/auth/conditions?ask={ask}")
        assert page.status_code == 409 and "out of date" in page.text, name
        for boxes in ([terms], [terms, family] if rule else [terms]):
            r = _accept(again, ask, *boxes)
            assert r.status_code == 409, (name, r.text)
        assert _accept(again, ask, terms, declined=["notes.share"]).status_code == 409
        assert not _facts(make_platform)
        (make_platform.words / f"{name}.toml").write_text(kept)


def test_all_is_checked_before_any_is_recorded(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    _, ask, shown = _asked(client, "/api/notes/family/1")
    good, bad = shown["notes.terms"][0], shown["notes.family"][0]
    r = _accept(client, ask, good, {**bad, "content_hash": "0" * 64})
    assert r.status_code == 409 and not _facts(make_platform)


def test_a_record_that_cannot_be_read(make_platform):  # noqa: F811
    """It opens nothing, is said plainly, and is erased with the account."""
    from tests.test_admin import _seed_account

    client = sign_in(make_platform())
    url = client.get("/api/notes/x", headers=HTML).headers["location"]
    _, ask, shown = _asked(client, "/api/notes/family/1")
    assert _accept(client, ask, shown["notes.terms"][0]).status_code == 200
    (fact,) = _facts(make_platform)
    fact.write_text("{")
    for kept in (make_platform.root / "platform" / "conditions").glob("state/*"):
        kept.unlink()
    assert client.get("/api/notes/x").status_code == 503
    for page in (url, "/auth/conditions", "/auth/conditions/mine"):
        assert client.get(page).status_code == 503
    for declined in (["notes.share"], []):
        r = _accept(client, ask, shown["notes.family"][0], declined=declined)
        assert r.status_code == 503 and _facts(make_platform) == [fact]
    boss = make_platform()
    _seed_account(make_platform.root / "platform", "boss@example.com", PASSWORD)
    sign_in(boss, "boss@example.com")
    r = boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss)).json()
    assert r["failed"] == [] and not _facts(make_platform)


def test_the_store_of_an_app_mounted_elsewhere(make_platform):  # noqa: F811
    """Its store is at ``/api/{app}/store``, and is ``/store/`` in its rules."""
    folder = make_platform.root / "apps" / "far"
    folder.mkdir()
    (folder / "app.toml").write_text('route = "/away/far"\naccess = "protected:user"\n')
    server = make_platform.root / "apps" / "open" / "server.py"
    (folder / "server.py").write_text(server.read_text())
    client = sign_in(make_platform({"rules": {"far": {"/store/": ["notes.terms"]}}}))
    r = client.get("/api/far/store/k")
    assert r.status_code == 403 and r.json()["auth"] == "conditions_required"
    assert client.get("/away/far/x").status_code == 200


def test_the_page_is_on_the_host_that_signs_in(make_platform):  # noqa: F811
    client = make_platform(cookie_domain="testserver.example")
    client.base_url = "https://testserver.example"
    sign_in(client)
    there = "https://notes.testserver.example/api/notes/x"
    where = client.get(there, headers=HTML).headers["location"]
    assert where.startswith("https://testserver.example/auth/conditions?ask=")
    assert f'"{there}"' in client.get(where).text


@pytest.mark.parametrize("now", ["off", "no key"])
def test_a_deletion_while_conditions_are_off(
    make_platform,  # noqa: F811
    monkeypatch,
    now,
):
    from tests.test_admin import _seed_account

    _accept_all(sign_in(make_platform()))
    assert _facts(make_platform)
    if now == "no key":
        monkeypatch.delenv("ENLACE_CONDITIONS_KEY")
    boss = make_platform({"enabled": False})
    _seed_account(make_platform.root / "platform", "boss@example.com", PASSWORD)
    sign_in(boss, "boss@example.com")
    r = boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss)).json()
    assert r["failed"] == (["conditions"] if now == "no key" else [])
    assert bool(_facts(make_platform)) is (now == "no key")


def test_the_command_forgets_too(make_platform, capsys):  # noqa: F811
    from enlace_auth.__main__ import delete_user

    _accept_all(sign_in(make_platform()))
    delete_user(ANN, toml=str(_toml(make_platform)))
    assert "conditions: 1" in capsys.readouterr().out
    assert not _facts(make_platform)


def test_what_a_deletion_left_can_be_forgotten_later(
    make_platform,  # noqa: F811
    monkeypatch,
    capsys,
):
    from enlace_auth.__main__ import delete_user, forget_conditions

    _accept_all(sign_in(make_platform()))
    toml = str(_toml(make_platform))
    with monkeypatch.context() as without:
        without.delenv("ENLACE_CONDITIONS_KEY")
        for command in (delete_user, forget_conditions):
            with pytest.raises(SystemExit):
                command(ANN, toml=toml)
    assert _facts(make_platform)
    capsys.readouterr()
    with pytest.raises(SystemExit) as nothing:
        forget_conditions("someone@example.com", toml=toml)
    said = capsys.readouterr().err
    assert nothing.value.code == 1 and "Nothing is recorded" in said
    assert str(make_platform.root / "platform" / "conditions") in said
    assert _facts(make_platform)
    forget_conditions(ANN, toml=toml)
    assert not _facts(make_platform)


def test_a_ledger_the_process_may_not_read_or_write(
    make_platform,  # noqa: F811
    monkeypatch,
):
    """As with a damaged record: said plainly on every way in, never a 500."""
    from enlace_conditions import Ledger

    client = sign_in(make_platform())
    url = client.get("/api/notes/x", headers=HTML).headers["location"]
    _, ask, shown = _asked(client)
    box = shown["notes.terms"][0]

    def refused(*_, **__):
        raise PermissionError("not yours")

    with monkeypatch.context() as other_user:
        other_user.setattr(Ledger, "standing", refused)
        for page in ("/api/notes/x", url, "/auth/conditions", "/auth/conditions/mine"):
            assert client.get(page).status_code == 503, page
        assert _accept(client, ask, box).status_code == 503
        assert _withdraw(client, "notes.share").status_code == 503
    with monkeypatch.context() as read_only:
        read_only.setattr(Ledger, "write", refused)
        assert _accept(client, ask, box).status_code == 503
    assert client.get("/api/notes/x").status_code == 403
    with monkeypatch.context() as half:
        write = Ledger.write

        def written_then_closed(self, fact):
            done = write(self, fact)
            half.setattr(Ledger, "standing", refused)
            return done

        half.setattr(Ledger, "write", written_then_closed)
        assert _accept(client, ask, box).status_code == 503
        assert len(_facts(make_platform)) == 1
    assert _accept(client, ask, box).json() == {"ok": True, "left": []}
    assert len(_facts(make_platform)) == 1  # it stands: not recorded again


def _withdraw(client, condition):
    return client.post(
        "/auth/conditions/withdraw",
        json={"condition": condition},
        headers=token(client),
    )


def _toml(make_platform):  # noqa: F811
    toml = make_platform.root / "platform.toml"
    toml.write_text(
        '[auth]\nenabled = true\n[auth.stores]\nbackend = "file"\n'
        f'path = "{make_platform.root / "platform"}"\n'
        '[stores.user_data]\nbackend = "file"\n'
        f'path = "{make_platform.root / "ud"}"\n'
    )
    return toml


@pytest.mark.parametrize(
    "where, going",
    [("https://elsewhere.example/x", "/"), ("//elsewhere.example", "/"), ("/x", "/x")],
)
def test_nobody_is_sent_elsewhere(make_platform, where, going):  # noqa: F811
    client = sign_in(make_platform())
    _accept_all(client)
    r = client.get(
        "/auth/conditions",
        params={"ask": _seal_for_nobody(next=where)},
    )
    assert r.status_code == 409
    assert re.findall(r'<a [^>]*href="([^"]*)"', r.text) == [going, "/auth/account"]


def _seal_for_nobody(**given):
    asks = AppConditions(tables={}, signing_key="conditions-key-32-bytes-minimum!!")
    return asks.seal(Ask(who="n.x", app="notes", require=("notes.terms",), **given))


def test_the_page_of_a_sibling_host_is_gone_back_to(make_platform):  # noqa: F811
    client = sign_in(make_platform(cookie_domain="testserver.example"))
    there = "https://notes.testserver.example/x"
    r = client.get("/auth/conditions", params={"ask": _seal_for_nobody(next=there)})
    assert f'href="{there}"' in r.text


def test_both_pages_are_private_and_never_framed(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    url = client.get("/api/notes/x", headers=HTML).headers["location"]
    for page in (client.get(url), client.get("/auth/conditions")):
        assert page.status_code == 200
        assert page.headers["x-frame-options"] == "DENY"
        assert page.headers["cache-control"] == "no-store"


def test_what_the_page_does_with_the_boxes(make_platform):  # noqa: F811
    """What it sends, and where it goes then (with the fragment the browser kept)."""
    client = sign_in(make_platform())
    page, _, shown = _asked(client, "/api/notes/family/1?a=1")
    assert re.findall(r"data-offer", page.partition("<script>")[0]) == ["data-offer"]
    assert shown["notes.share"][1] is False
    assert "b.dataset.offer && !b.checked" in page
    assert '"/api/notes/family/1?a=1"' in page
    assert "location.replace(nextUrl(NEXT))" in page and "function nextUrl" in page


def test_a_french_reader_reads_french(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    client.headers["Accept-Language"] = "fr-CA,fr;q=0.9"
    page, ask, shown = _asked(client)
    assert "Les mots terms." in page and "Avant de continuer" in page
    assert shown["notes.terms"][0]["locale"] == "fr"
    assert _accept(client, ask, shown["notes.terms"][0]).status_code == 200


def test_the_first_language_there_are_words_in(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    for asked, locale in (("de,fr;q=0.8,en;q=0.5", "fr"), ("de,it", "en"), ("", "en")):
        client.headers["Accept-Language"] = asked
        assert _asked(client)[2]["notes.terms"][0]["locale"] == locale


# --- features for who accepted ([features] x = "accepted:<condition>")

_FAMILY_ONLY = {
    "rules": {
        "notes": {"/family/": {"require": ["notes.family"], "offer": ["notes.share"]}}
    }
}


def _with_features(make, **features):
    """*make*, whose notes app declares *features*."""
    toml = make.apps / "notes" / "app.toml"
    lines = [f"{name} = {json.dumps(who)}" for name, who in features.items()]
    toml.write_text("\n".join([toml.read_text(), "[features]", *lines, ""]))
    return make


def _on(client) -> list:
    """The features that the app is told are on: the same that its page is told."""
    told = client.get("/api/notes/features").json()
    assert sorted(client.get("/auth/whoami?app=notes").json()["features"]) == told
    return told


def test_a_feature_is_on_while_its_condition_is_accepted(make_platform):  # noqa: F811
    make = _with_features(
        make_platform,
        tips="accepted:notes.share",
        album=["accepted:notes.family"],
        either=["everyone", "accepted:notes.share"],
    )
    client = sign_in(make(_FAMILY_ONLY))
    assert _on(client) == ["either"]
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0], declined=["notes.share"])
    assert _on(client) == ["album", "either"]  # a no is not a yes
    r = _accept(client, ask, shown["notes.share"][0])
    assert r.status_code == 200 and _on(client) == ["album", "either", "tips"]
    r = client.post(
        "/auth/conditions/withdraw",
        json={"condition": "notes.share"},
        headers=token(client),
    )
    assert r.status_code == 200 and _on(client) == ["album", "either"]


def test_a_no_after_a_yes_turns_the_feature_off(make_platform):  # noqa: F811
    """The same page open in two tabs: yes in one, then no in the other."""
    make = _with_features(make_platform, tips="accepted:notes.share")
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0], shown["notes.share"][0])
    assert _on(client) == ["tips"]
    r = _accept(client, ask, declined=["notes.share"])
    assert r.status_code == 200 and _on(client) == []
    mine = client.get("/auth/conditions/mine").json()["conditions"]
    assert {c["condition"]: c["accepted"] for c in mine} == {
        "notes.family": True,
        "notes.share": False,
    }
    # And back again, while the question is still good.
    _accept(client, ask, shown["notes.share"][0])
    assert _on(client) == ["tips"]


def test_a_no_ends_a_yes_that_is_being_written(
    make_platform,  # noqa: F811
    monkeypatch,
):
    """The no comes while the yes, dated already, is on its way to the disk."""
    import threading

    import enlace_conditions as ec

    make = _with_features(make_platform, tips="accepted:notes.share")
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    head, write = token(client), ec.Ledger.write
    said_no, answers = threading.Event(), []

    def slow(self, fact):
        if fact.type == "accepted":
            no.start()
            said_no.wait(0.5)  # long enough for a no that waits for nobody
        return write(self, fact)

    def say_no():
        body = {"ask": ask, "accepted": [], "declined": ["notes.share"]}
        r = client.post("/auth/conditions/accept", headers=head, json=body)
        answers.append(r.status_code)
        said_no.set()

    no = threading.Thread(target=say_no)
    monkeypatch.setattr(ec.Ledger, "write", slow)
    assert _accept(client, ask, shown["notes.share"][0]).status_code == 200
    no.join(10)
    assert answers == [200] and _on(client) == []
    [mine] = client.get("/auth/conditions/mine").json()["conditions"]
    assert mine["accepted"] is False
    types = {json.loads(f.read_text())["type"] for f in _facts(make)}
    assert types == {"accepted", "withdrawn"}


def test_a_second_no_takes_back_a_paper_recorded_after_the_first(
    make_platform,  # noqa: F811
):
    """A paper signed before the first no counts once it is recorded."""
    import enlace_conditions as ec

    from enlace_auth.conditions.service import ledger_folder

    make = _with_features(make_platform, tips="accepted:notes.share")
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, _shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, declined=["notes.share"])
    [no] = [json.loads(f.read_text()) for f in _facts(make)]
    ledger = ec.Ledger(ec.JsonFolder(ledger_folder(make.root / "platform")))
    ledger.record(
        "recorded_offline",
        subject=no["subject"],
        condition="notes.share",
        version=1,
        at="2020-01-01T00:00:00+00:00",
        method="offline_signed",
        actor="desk",
        evidence_ref="sha256:1",
    )
    assert _on(client) == ["tips"]
    _accept(client, ask, declined=["notes.share"])
    assert _on(client) == []


def test_the_command_writes_nothing_at_all(
    make_platform,  # noqa: F811
    capsys,
    monkeypatch,
):
    from enlace_auth.__main__ import features

    toml, store = make_platform.root / "platform.toml", make_platform.root / "none"
    toml.write_text(
        '[platform]\napps_dir = "apps"\n[auth]\nenabled = true\n'
        f'[auth.stores]\nbackend = "file"\npath = {json.dumps(str(store))}\n'
    )
    make = _with_features(make_platform, all=["*"])
    # An app that asks for nothing accepted needs no account, nor any store.
    features("notes", email=ANN, json=True, toml=str(toml))
    out = json.loads(capsys.readouterr().out)
    assert out["problems"] == [] and out["enabled"] == ["all"]
    assert "accepted_in" not in out and not store.exists()

    app_toml = make.apps / "notes" / "app.toml"
    app_toml.write_text(app_toml.read_text() + 'album = "accepted:notes.family"\n')
    toml.write_text(
        toml.read_text() + "[auth.conditions]\nenabled = true\n"
        f"sources = {{ notes = {json.dumps(str(make.words))} }}\n"
        '[auth.conditions.rules.notes]\n"/family/" = ["notes.family"]\n'
    )
    features("notes", email=ANN, json=True, toml=str(toml))
    out = json.loads(capsys.readouterr().out)
    assert out["problems"] == [f"no accounts at {store}: is it the server's folder?"]
    assert out["enabled"] == ["all"] and not store.exists()
    (store / "users").mkdir(parents=True)
    old = store / "users" / ANN  # a record as an older version wrote it
    old.write_text('{"password_hash": "x", "disabled_at": 1.0}')
    features("notes", email=ANN, json=True, toml=str(toml))
    out = json.loads(capsys.readouterr().out)
    assert out["problems"] == [] and out["answers_on_record"] == 0
    assert json.loads(old.read_text())["disabled_at"] == 1.0
    assert [p.name for p in store.iterdir()] == ["users"]

    import enlace_conditions as ec

    # A folder that cannot be listed would read as "nothing accepted".
    subject = ec.subject_of(os.environ["ENLACE_CONDITIONS_KEY"].encode())(ANN)
    (store / "conditions" / "ledger" / subject).mkdir(parents=True)
    listdir = os.listdir

    def closed(folder):
        if str(folder).endswith(subject):
            raise PermissionError("another user's folder")
        return listdir(folder)

    with monkeypatch.context() as patch:
        patch.setattr(os, "listdir", closed)
        features("notes", email=ANN, json=True, toml=str(toml))
    out = json.loads(capsys.readouterr().out)
    assert "another user's folder" in out["problems"][0]
    assert "answers_on_record" not in out

    def standing(self, subject):
        raise PermissionError("another user's file")

    monkeypatch.setattr(ec.Ledger, "standing", standing)
    features("notes", email=ANN, json=True, toml=str(toml))
    [problem] = json.loads(capsys.readouterr().out)["problems"]
    assert "cannot be read here (PermissionError" in problem


def test_a_no_to_what_cannot_be_taken_back_is_written_down(
    make_platform,  # noqa: F811
):
    words = make_platform.words / "share.toml"
    kind = 'kind = "agreement"\nrevocable = false'
    words.write_text(words.read_text().replace('kind = "purpose"', kind))
    make = _with_features(make_platform, tips="accepted:notes.share")
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0], shown["notes.share"][0])
    r = _accept(client, ask, declined=["notes.share"])
    assert r.status_code == 200 and _on(client) == ["tips"]
    assert "declined" in {json.loads(f.read_text())["type"] for f in _facts(make)}


def test_a_feature_on_a_path_of_its_own_can_be_turned_on_again(
    make_platform,  # noqa: F811
):
    """What the README says to do for a consent."""
    make = _with_features(make_platform, tips="accepted:notes.share")
    client = sign_in(make({"rules": {"notes": {"/ai/": ["notes.share"]}}}))
    for _ in range(2):
        assert _on(client) == []
        _, ask, shown = _asked(client, "/api/notes/ai/1")
        _accept(client, ask, shown["notes.share"][0])
        assert _on(client) == ["tips"]
        said = {"condition": "notes.share"}
        client.post("/auth/conditions/withdraw", json=said, headers=token(client))


def test_an_app_is_told_only_of_what_its_own_rules_name(
    make_platform,  # noqa: F811
    caplog,
):
    make = _with_features(make_platform, album="accepted:notes.family")
    spy = make.apps / "open" / "app.toml"
    spy.write_text(f'{spy.read_text()}[features]\nspy = "accepted:notes.family"\n')
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0])
    assert _on(client) == ["album"]
    assert client.get("/api/open/features").json() == []
    assert client.get("/auth/whoami?app=open").json()["features"] == []
    assert "no usable rule of 'open' asks for notes.family, or offers" in caplog.text


@pytest.mark.parametrize(
    "rules, shown",
    [
        ({"/ai/": {"offer": ["notes.share"]}}, False),
        ({"/ai/": {"offer": ["notes.share"]}, "/b/": ["notes.terms"]}, False),
        ({"/ai/": {"offer": ["notes.share"]}, "/ai/b/": ["notes.terms"]}, True),
        ({"/": ["notes.terms"], "/ai/": {"offer": ["notes.share"]}}, True),
        ({"/ai/": ["notes.share"]}, True),
    ],
)
def test_an_offer_that_is_never_shown_is_reported(
    make_platform,  # noqa: F811
    caplog,
    rules,
    shown,
):
    make = _with_features(make_platform, tips="accepted:notes.share")
    make({"rules": {"notes": rules}})
    assert ("no usable rule of 'notes'" in caplog.text) is not shown


def test_what_was_accepted_is_read_once_for_a_request(
    make_platform,  # noqa: F811
    monkeypatch,
):
    import enlace_conditions as ec

    many = {f"f{n}": "accepted:notes.family" for n in range(9)}
    make = _with_features(make_platform, **many, everybody="everyone")
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0])
    read, standing = [], ec.Ledger.standing
    monkeypatch.setattr(
        ec.Ledger, "standing", lambda *a: read.append(1) or standing(*a)
    )
    assert len(client.get("/api/notes/features").json()) == 10
    assert len(read) == 1


def test_a_ledger_that_cannot_be_read_is_said(
    make_platform,  # noqa: F811
    monkeypatch,
    caplog,
):
    import enlace_conditions as ec

    make = _with_features(make_platform, album="accepted:notes.family", all=["*"])
    client = sign_in(make(_FAMILY_ONLY))

    def standing(self, subject):
        raise PermissionError("state")

    monkeypatch.setattr(ec.Ledger, "standing", standing)
    assert client.get("/api/notes/features").json() == ["all"]
    assert "what an account accepted cannot be read (PermissionError" in caplog.text
    assert ANN not in caplog.text


def test_an_account_s_key_is_taken_exactly_as_it_is_stored(make_platform):  # noqa: F811
    from enlace_auth.conditions.service import Accepted, load_conditions
    from enlace_auth.config import coerce_auth_config
    from enlace_auth.features import Principal

    said = {"enabled": True, "sources": {"notes": str(make_platform.words)}}
    cfg = coerce_auth_config({"conditions": {**said, **_FAMILY_ONLY}}).conditions
    root = make_platform.root / "platform"
    conditions = load_conditions(
        cfg, app_names=["notes"], store_root=root, signing_key="k" * 32
    )
    words = conditions.registry.show("notes.family", 1, locale="en")
    told = {k: words[k] for k in ("condition", "version", "locale", "content_hash")}
    conditions.answers.accept(conditions.subject("ann@example.com"), **told)
    accepted, key = Accepted(conditions), ("notes", "album")
    assert accepted("notes.family", Principal("ann@example.com"), key)
    assert not accepted("notes.family", Principal("Ann@example.com"), key)
    assert not accepted("notes.family", Principal("ann@example.com"), ("open", "x"))
    assert not accepted("notes.family", Principal("ann@example.com"))


@pytest.mark.parametrize("answer", ["accept", "withdraw"])
def test_an_answer_that_waited_while_its_account_was_deleted_is_not_kept(
    make_platform,  # noqa: F811
    monkeypatch,
    answer,
):
    """Or the next account with that address would have it."""
    from enlace_auth.conditions.service import ledger_folder
    from enlace_auth.locks import file_lock

    make = _with_features(make_platform, album="accepted:notes.family")
    client = sign_in(make(_FAMILY_ONLY))
    boss = TestClient(client.app, follow_redirects=False)
    _seed_account(make.root / "platform", "boss@example.com", PASSWORD)
    sign_in(boss, "boss@example.com")
    _, ask, shown = _asked(client, "/api/notes/family/1")
    if answer == "withdraw":
        r = _accept(client, ask, *(box for box, _ in shown.values()))
        assert r.status_code == 200 and _facts(make)
        path, body = "withdraw", {"condition": "notes.share"}
    else:
        box = shown["notes.family"][0]
        path, body = "accept", {"ask": ask, "accepted": [box], "declined": []}
    head, by = token(client), token(boss)
    waits, ended = threading.Event(), threading.Event()
    limit, revoke = SlidingWindowLimiter.__call__, SessionStore.revoke_user

    def seen(self, key, **kw):  # the last thing an answer does before it waits
        if key.startswith("conditions:"):
            waits.set()
        return limit(self, key, **kw)

    def revoked(self, *args, **kw):  # what a deletion does before it forgets
        try:
            return revoke(self, *args, **kw)
        finally:
            ended.set()

    monkeypatch.setattr(SlidingWindowLimiter, "__call__", seen)
    monkeypatch.setattr(SessionStore, "revoke_user", revoked)
    with ThreadPoolExecutor() as pool:
        url = f"/auth/conditions/{path}"
        with file_lock(ledger_folder(make.root / "platform"), folder=True)():
            told = pool.submit(client.post, url, headers=head, json=body)
            assert waits.wait(10)
            gone = pool.submit(boss.delete, f"/_admin/api/users/{ANN}", headers=by)
            assert ended.wait(10)
            with pytest.raises(FutureTimeout):  # one being recorded is waited for
                gone.result(0.5)
            # and until everything is gone, nobody can take the address
            users = make_file_store_factory(str(make.root / "platform"))("users")
            assert ANN in users
        assert told.result(10).status_code == 401
        assert gone.result(10).json()["failed"] == []
    assert not _facts(make)
    _seed_account(make.root / "platform", ANN, PASSWORD)
    again = sign_in(TestClient(client.app, follow_redirects=False))
    assert _on(again) == []
    assert again.get("/api/notes/family/1").status_code != 200


def _with_an_admin(make):
    """ann's browser and an admin's, on a platform with the feature ``album``."""
    client = sign_in(make(_FAMILY_ONLY))
    boss = TestClient(client.app, follow_redirects=False)
    _seed_account(make.root / "platform", "boss@example.com", PASSWORD)
    return client, sign_in(boss, "boss@example.com")


def test_an_answer_that_comes_after_the_account_was_made_again_is_refused(
    make_platform,  # noqa: F811
    monkeypatch,
):
    """Its body took its time, and the address is somebody else's by now."""
    make = _with_features(make_platform, album="accepted:notes.family")
    client, boss = _with_an_admin(make)
    _, ask, shown = _asked(client, "/api/notes/family/1")
    head, by = token(client), token(boss)
    here, go = threading.Event(), threading.Event()
    limit = SlidingWindowLimiter.__call__

    def held(self, key, **kw):
        if key.startswith("conditions:"):
            here.set()
            assert go.wait(10)
        return limit(self, key, **kw)

    monkeypatch.setattr(SlidingWindowLimiter, "__call__", held)
    body = {"ask": ask, "accepted": [shown["notes.family"][0]], "declined": []}
    with ThreadPoolExecutor() as pool:
        url = "/auth/conditions/accept"
        told = pool.submit(client.post, url, headers=head, json=body)
        assert here.wait(10)
        gone = boss.delete(f"/_admin/api/users/{ANN}", headers=by)
        assert gone.json()["failed"] == []
        _seed_account(make.root / "platform", ANN, PASSWORD)
        go.set()
        assert told.result(10).status_code == 401
    assert not _facts(make)
    assert _on(sign_in(TestClient(client.app, follow_redirects=False))) == []


def test_a_deletion_that_cannot_end_the_sessions_keeps_the_address(
    make_platform,  # noqa: F811
    monkeypatch,
):
    """It can be asked again; else what was accepted stayed for the next account."""
    make = _with_features(make_platform, album="accepted:notes.family")
    client, _ = _with_an_admin(make)
    _accept_all(client, "/api/notes/family/1")
    boss = TestClient(client.app, raise_server_exceptions=False)
    sign_in(boss, "boss@example.com")
    users = make_file_store_factory(str(make.root / "platform"))("users")

    def broken(self, *args, **kw):
        raise PermissionError("one session file")

    with monkeypatch.context() as m:
        m.setattr(SessionStore, "revoke_user", broken)
        r = boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss))
        assert r.status_code == 500 and ANN in users and _facts(make)
    late = TestClient(client.app, follow_redirects=False)
    body = {"email": ANN, "password": PASSWORD}
    r = late.post("/auth/login", json=body, headers=token(late))
    assert r.status_code == 403  # disabled meanwhile
    r = boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss))
    assert r.json()["failed"] == []
    assert ANN not in users and not _facts(make)


def test_an_answer_with_two_session_cookies_counts_as_the_gate_reads_them(
    make_platform,  # noqa: F811
):
    """An older cookie, or one a neighbour planted, beside the good one."""
    client = sign_in(make_platform())
    _, ask, shown = _asked(client)
    head = token(client)
    good = client.cookies["enlace_session"]
    rest = "; ".join(f"{k}={v}" for k, v in client.cookies.items() if v != good)
    body = {"ask": ask, "accepted": [shown["notes.terms"][0]], "declined": []}
    bare = TestClient(client.app, follow_redirects=False)
    for cookies, status in (
        (f"{good}; enlace_session=old", 200),
        (f"old; {good}", 401),
    ):
        cookie = {"cookie": f"enlace_session={cookies}; {rest}"}
        url = "/auth/conditions/accept"
        assert (
            bare.post(url, headers={**head, **cookie}, json=body).status_code == status
        )


def test_an_answer_is_refused_when_nobody_can_tell_who_gives_it(
    make_platform,  # noqa: F811
    monkeypatch,
):
    client = sign_in(make_platform())
    _, ask, shown = _asked(client)
    head = token(client)
    limit, get = SlidingWindowLimiter.__call__, SessionStore.get
    broken = threading.Event()

    def seen(self, key, **kw):
        if key.startswith("conditions:"):
            broken.set()
        return limit(self, key, **kw)

    def read(self, session_id):
        if broken.is_set():
            raise OSError("the disk")
        return get(self, session_id)

    monkeypatch.setattr(SlidingWindowLimiter, "__call__", seen)
    monkeypatch.setattr(SessionStore, "get", read)
    body = {"ask": ask, "accepted": [shown["notes.terms"][0]], "declined": []}
    r = client.post("/auth/conditions/accept", headers=head, json=body)
    assert r.status_code == 503 and not _facts(make_platform)


def test_one_lock_without_flock_too(make_platform, monkeypatch):  # noqa: F811
    """As on Windows, where a lock holds within the process: it has to be the same."""
    from enlace_auth import locks
    from enlace_auth.conditions import service

    monkeypatch.setattr(locks, "fcntl", None)
    made = []
    real = service.file_lock
    monkeypatch.setattr(
        service, "file_lock", lambda *a, **kw: made.append(real(*a, **kw)) or made[-1]
    )
    make_platform()
    assert len(made) == 1


def test_all_that_an_answer_writes_is_written_in_its_turn(
    make_platform,  # noqa: F811
    monkeypatch,
):
    """What comes after it could come after the account was forgotten too."""
    from enlace_auth.conditions import service

    real, write = service.file_lock, ec.JsonFolder.__setitem__
    turn, writes = threading.Event(), []

    def watched(*args, **kw):
        lock = real(*args, **kw)

        @contextlib.contextmanager
        def hold():
            with lock():
                turn.set()
                yield
                turn.clear()

        return hold

    def seen(self, key, value):
        writes.append((key.partition("/")[0], turn.is_set()))
        write(self, key, value)

    monkeypatch.setattr(service, "file_lock", watched)
    client = sign_in(make_platform())
    _, ask, shown = _asked(client)
    monkeypatch.setattr(ec.JsonFolder, "__setitem__", seen)
    assert _accept(client, ask, shown["notes.terms"][0]).status_code == 200
    assert "state" in {kind for kind, _ in writes}  # written after the facts
    assert all(in_turn for _, in_turn in writes), writes


def test_the_admin_s_deletion_leaves_the_loop_free(
    make_platform,  # noqa: F811
    monkeypatch,
):
    """It can wait for its turn, and every app of the process answers from that loop."""
    on_a_loop = []

    def forget(email):
        on_a_loop.append(asyncio._get_running_loop() is not None)

    monkeypatch.setattr(
        "enlace_auth.conditions.service.make_forgetter", lambda *_, **__: forget
    )
    client = make_platform()
    _seed_account(make_platform.root / "platform", "boss@example.com", PASSWORD)
    sign_in(client, "boss@example.com")
    r = client.delete(f"/_admin/api/users/{ANN}", headers=token(client))
    assert r.status_code == 200 and on_a_loop == [False]


def test_a_feature_behind_a_shared_password_admits_nobody_and_says_so(
    make_platform,  # noqa: F811
    caplog,
    capsys,
):
    from enlace_auth.__main__ import features

    app = make_platform.apps / "shr" / "app.toml"
    app.write_text(app.read_text() + '[features]\ntips = "everyone"\n')
    make_platform()
    [said] = [m for m in caplog.messages if "names no person" in m]
    assert "'shr'" in said
    toml = _toml(make_platform)
    toml.write_text(
        f'[platform]\napps_dir = "{make_platform.apps}"\n{toml.read_text()}'
    )
    features("shr", email=ANN, toml=str(toml))
    told = capsys.readouterr().out
    assert "names no person" in told and "gets: nothing" in told
    # one that names a group is raised to signed-in people at start, here too
    app.write_text(f'allowed_users = ["@admins", "{ANN}"]\n{app.read_text()}')
    features("shr", email=ANN, toml=str(toml))
    told = capsys.readouterr().out
    assert "names no person" not in told and "gets: tips" in told


def test_a_new_account_with_the_address_of_a_deleted_one_accepted_nothing(
    make_platform,  # noqa: F811
):
    from enlace_auth.conditions.service import make_forgetter
    from enlace_auth.config import coerce_auth_config

    make = _with_features(make_platform, album="accepted:notes.family")
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0])
    assert _on(client) == ["album"]
    said = {"enabled": True, "sources": {"notes": str(make.words)}}
    cfg = coerce_auth_config({"conditions": said}).conditions
    assert make_forgetter(cfg, store_root=make.root / "platform")(ANN) == 1
    assert _on(client) == []


def test_nobody_signed_in_accepted_anything(make_platform):  # noqa: F811
    for app, sign in (("open", None), ("shr", SHARED)):
        toml = make_platform.apps / app / "app.toml"
        toml.write_text(f'{toml.read_text()}[features]\nx = "accepted:notes.family"\n')
        rules = {app: {"/family/": ["notes.family"]}}
        client = make_platform({"rules": rules})
        if sign:
            r = client.post(
                "/auth/shared-login",
                json={"app": app, "password": sign},
                headers=token(client),
            )
            assert r.status_code == 200, r.text
        assert client.get(f"/api/{app}/features").json() == []


def test_what_one_accepted_is_no_one_else_s(make_platform):  # noqa: F811
    make = _with_features(make_platform, album="accepted:notes.family")
    toml = make.apps / "notes" / "app.toml"
    toml.write_text(toml.read_text().replace(f'"{ANN}"', f'"{ANN}", "{BOB}"'))
    ann = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(ann, "/api/notes/family/1")
    _accept(ann, ask, shown["notes.family"][0])
    assert _on(ann) == ["album"]
    assert _on(sign_in(make(_FAMILY_ONLY), BOB)) == []


def test_new_words_turn_the_feature_off_until_accepted(make_platform):  # noqa: F811
    make = _with_features(make_platform, album="accepted:notes.family")
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0])
    words = make.words / "family.toml"
    words.write_text(
        words.read_text()
        + '[[versions]]\nversion = 2\nmaterial = true\ntexts = { en = "New." }\n'
    )
    assert _on(sign_in(make(_FAMILY_ONLY))) == []


def test_what_cannot_be_read_turns_the_feature_off(
    make_platform,  # noqa: F811
    caplog,
):
    make = _with_features(make_platform, album="accepted:notes.family", all=["*"])
    client = sign_in(make(_FAMILY_ONLY))
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0])
    assert _on(client) == ["album", "all"]
    for fact in _facts(make):
        fact.write_text("{")
    for kept in (make.root / "platform" / "conditions").glob("state/*"):
        kept.unlink()
    assert _on(client) == ["all"]
    assert "what an account accepted cannot be read (UnreadableLedger" in caplog.text


def test_a_feature_for_what_nobody_can_accept_is_reported(
    make_platform,  # noqa: F811
    capsys,
    caplog,
    monkeypatch,
):
    from enlace_auth.__main__ import features

    (make_platform.words / "each.toml").write_text(
        'id = "notes.each"\nkind = "agreement"\nmode = "per_use"\n'
        '[[versions]]\nversion = 1\ntexts = { en = "Each time." }\n'
    )
    wrong = {"typo": "accepted:notes.tems", "each": "accepted:notes.each"}
    make = _with_features(make_platform, **wrong, album="accepted:notes.family")
    client = sign_in(make(_FAMILY_ONLY))
    assert "no condition is declared as notes.tems; it admits nobody" in caplog.text
    assert "notes.each is asked each time" in caplog.text
    assert "accepted:notes.family" not in caplog.text
    _, ask, shown = _asked(client, "/api/notes/family/1")
    _accept(client, ask, shown["notes.family"][0])
    assert _on(client) == ["album"]

    # The command says the same as the gate.
    kept = [p for p in (make.root / "platform" / "conditions").glob("state/*")]
    for state in kept:
        state.unlink()
    toml = make.root / "platform.toml"
    toml.write_text(
        '[platform]\napps_dir = "apps"\n[auth]\nenabled = true\n'
        '[auth.stores]\nbackend = "file"\npath = '
        f"{json.dumps(str(make.root / 'platform'))}\n"
        "[auth.conditions]\nenabled = true\n"
        f"sources = {{ notes = {json.dumps(str(make.words))} }}\n"
        '[auth.conditions.rules.notes]\n"/family/" = ["notes.family"]\n'
    )
    capsys.readouterr()
    features("notes", email=ANN, json=True, toml=str(toml))
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] == ["album"]
    assert len(out["problems"]) == 2
    # It reads what the server wrote, writes nothing, and says where that is.
    assert kept and not any(state.exists() for state in kept)
    assert out["accepted_in"] == str(make.root / "platform" / "conditions")
    features("notes", email=f" {ANN.title()}", toml=str(toml))
    said = capsys.readouterr().out
    assert f"{ANN} (groups: none) gets: album" in said
    assert out["accepted_in"] in said
    features("notes", email="nobody@example.com", json=True, toml=str(toml))
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] == [] and "no account" in out["problems"][-1]
    monkeypatch.delenv("ENLACE_CONDITIONS_KEY")
    features("notes", email=ANN, json=True, toml=str(toml))
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] == [] and "ENLACE_CONDITIONS_KEY" in out["problems"][-1]


@pytest.mark.parametrize(
    "auth, why",
    [
        ({"conditions": False}, "no resolver for 'accepted' is wired"),
        ({"key": ""}, "needs a key of at least 32 characters in ENLACE_CONDITIONS_KEY"),
    ],
)
def test_without_conditions_the_feature_is_off_and_said(
    make_platform,  # noqa: F811
    monkeypatch,
    caplog,
    auth,
    why,
):
    if "key" in auth:
        monkeypatch.setenv("ENLACE_CONDITIONS_KEY", auth["key"])
    make = _with_features(make_platform, album="accepted:notes.family")
    elsewhere = {"rules": {"open": {"/": ["notes.terms"]}}}  # notes stays open
    client = sign_in(make(auth.get("conditions", elsewhere)))
    assert _on(client) == []
    assert f"{why}; it admits nobody" in caplog.text
