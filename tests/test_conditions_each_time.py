"""``require_use``: what is asked each time, accepted for one act and used up by it."""

from __future__ import annotations

import html
import json
import re
import textwrap
import threading
from types import SimpleNamespace

import pytest

from tests.conditions_helpers import (  # noqa: F401
    ANN,
    BOB,
    HTML,
    PASSWORD,
    make_platform,
    sign_in,
    token,
)
from tests.test_admin import _seed_account

ec = pytest.importorskip("enlace_conditions")
from tests.test_conditions import _accept  # noqa: E402

_SERVER = textwrap.dedent(
    """
    from fastapi import FastAPI, Request, WebSocket
    from starlette.concurrency import run_in_threadpool
    from enlace_auth.conditions import require_use
    app = FastAPI()
    done = []
    @app.post("/publish/{id}")
    def publish(id: str, request: Request):
        require_use(request, "notes.each", action=f"publish:{id}")
        done.append(id)
        return {"done": done}
    @app.post("/both/{id}")
    async def both(id: str, request: Request):
        names = ("notes.each", "notes.also")
        await run_in_threadpool(require_use, request, *names, action=f"both:{id}")
        return "both"
    @app.get("/publish/{id}")
    def look(id: str, request: Request):
        require_use(request, "notes.each", action=f"publish:{id}")
    @app.post("/odd/{act}")
    def odd(act: str, request: Request):
        require_use(request, "notes.each", action=act)
    @app.post("/once")
    def once(request: Request):
        require_use(request, "notes.family", action="once")
    @app.websocket("/live")
    async def live(ws: WebSocket):
        require_use(ws, "notes.each", action="live")
        await ws.accept()
    @app.get("/{path:path}")
    def read(path: str):
        return {"read": path}
    """
)
_EACH = """id = "notes.{name}"
kind = "{kind}"
mode = "per_use"
title = {{ en = "{name} title", fr = "titre {name}" }}
[[versions]]
version = 1
texts = {{ en = "Publish this one.", fr = "Publier celui-ci." }}
"""


@pytest.fixture
def make(make_platform):  # noqa: F811
    for app in ("notes", "open"):
        (make_platform.apps / app / "server.py").write_text(_SERVER)
    for name, kind in {"each": "purpose", "also": "agreement"}.items():
        words = _EACH.format(name=name, kind=kind)
        (make_platform.words / f"{name}.toml").write_text(words)
    (make_platform.apps / "notes" / "app.toml").write_text(
        'access = "protected:user"\n'
    )

    def make(**auth):
        return make_platform({"rules": {}}, **auth)

    make.words, make.root = make_platform.words, make_platform.root
    return make


def _shown_on(page):
    """What each box of the page holds, by condition."""
    boxes = re.findall(r'data-shown="([^"]*)"', page)
    return {b["condition"]: b for b in (json.loads(html.unescape(x)) for x in boxes)}


def _post(client, path):
    return client.post(f"/api/notes/{path}", headers=token(client))


def _asked(client, path, *conditions):
    """The page that a refused request names, with the way back added as a page does."""
    r = _post(client, path)
    assert r.status_code == 403, r.text
    said = r.json()
    assert said["auth"] == "conditions_required"
    assert [p["condition"] for p in said["pending"]] == list(conditions)
    return said["accept_url"] + "&next=/api/notes/page"


def _open(client, url, accept=True):
    """Open the page that asks and, with *accept*, tick every box of it."""
    page = client.get(url, headers=HTML)
    if page.status_code != 200 or not accept:
        return page
    ask = url.partition("ask=")[2].partition("&")[0]
    return _accept(client, ask, *_shown_on(page.text).values())


def _facts(make):
    folder = make.root / "platform" / "conditions"
    return [json.loads(f.read_text()) for f in folder.glob("ledger/*/*.json")]


def _uses(make):
    folder = make.root / "platform" / "conditions" / "uses"
    return [f for f in folder.glob("*/*.json")]


def test_accepted_for_one_act_and_done_once(make):
    client = sign_in(make())
    url = _asked(client, "publish/4", "notes.each")
    page = _open(client, url, accept=False).text
    assert "Publish this one." in page
    assert "For this one time only: publish:4<" in page  # what is recorded is shown
    page = client.get(url, headers={"Accept-Language": "fr"}).text
    assert "Pour cette fois seulement : publish:4<" in page
    assert _uses(make) == []  # to look at the page writes nothing
    assert _open(client, url).json() == {"ok": True, "left": []}
    back = client.get(url, headers=HTML)
    assert (back.status_code, back.headers["location"]) == (303, "/api/notes/page")
    assert _post(client, "publish/4").json() == {"done": ["4"]}
    _asked(client, "publish/4", "notes.each")  # and again the next time


def test_it_is_for_that_act_and_that_person(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    _asked(client, "publish/5", "notes.each")
    sign_in(client, BOB)
    _asked(client, "publish/4", "notes.each")
    sign_in(client, ANN)
    assert _post(client, "publish/4").status_code == 200


def test_a_right_that_waits_is_in_nobodys_way(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    url = _asked(client, "publish/5", "notes.each")
    assert _open(client, url).json() == {"ok": True, "left": []}
    assert _post(client, "publish/5").status_code == 200
    assert _post(client, "publish/4").status_code == 200


def test_rights_that_are_over_are_removed_when_somebody_accepts(make, monkeypatch):
    from enlace_conditions import Conditions

    cleared = []
    monkeypatch.setattr(Conditions, "clear_uses", lambda self: cleared.append(1))
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    assert cleared == [1]


def test_a_right_that_ends_while_it_is_claimed_does_not_count(make, monkeypatch):
    from enlace_conditions import Conditions

    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    monkeypatch.setattr(Conditions, "claim_use", lambda self, ref, **mine: None)
    assert _post(client, "publish/4").status_code == 503


def test_who_has_nothing_to_use_up_takes_no_turn(make):
    """The lock is one for all accounts: a refused request does without it."""
    from enlace_auth.locks import file_lock

    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    headers, got = token(client), []

    def post(act):
        r = client.post(f"/api/notes/publish/{act}", headers=headers)
        got.append(r.status_code)

    refused, goes = (threading.Thread(target=post, args=(n,)) for n in (5, 4))
    with file_lock(make.root / "platform" / "conditions", folder=True)():
        refused.start()
        refused.join(20)
        assert got == [403]
        goes.start()
        goes.join(0.5)
        assert got == [403]  # it waits for its turn
    goes.join(20)
    assert got == [403, 200]


def test_the_answer_is_recorded_with_its_act(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    [fact] = _facts(make)
    said = {k: fact[k] for k in ("type", "condition", "action", "context", "method")}
    assert said == {
        "type": "accepted",
        "condition": "notes.each",
        "action": "publish:4",
        "context": "notes",
        "method": "per_use_checkbox",
    }


def test_accepting_twice_before_the_act_gives_one_right(make):
    client = sign_in(make())
    url = _asked(client, "publish/4", "notes.each")
    shown = _shown_on(_open(client, url, accept=False).text)["notes.each"]
    ask = url.partition("ask=")[2].partition("&")[0]
    r = _accept(client, ask, shown, shown)  # twice in one answer, and then again
    assert r.status_code in (200, 409, 422)
    assert _accept(client, ask, shown).json() == {"ok": True, "left": []}
    assert len(_facts(make)) == 1
    assert _post(client, "publish/4").status_code == 200
    _asked(client, "publish/4", "notes.each")


def test_no_right_is_used_up_while_another_is_missing(make):
    client = sign_in(make())
    url = _asked(client, "both/1", "notes.each", "notes.also")
    page = _open(client, url, accept=False)
    ask = url.partition("ask=")[2].partition("&")[0]
    shown = _shown_on(page.text)
    assert _accept(client, ask, shown["notes.each"]).json()["left"] == ["notes.also"]
    url = _asked(client, "both/1", "notes.also")  # the first one is still there
    _open(client, url)
    assert _post(client, "both/1").json() == "both"
    _asked(client, "both/1", "notes.each", "notes.also")


def test_taken_back_before_the_act(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    page = client.get("/auth/conditions", headers=HTML).text
    assert "Accepted, and not used yet." in page
    assert 'data-condition="notes.each"' in page
    said = {"condition": "notes.each"}
    r = client.post("/auth/conditions/withdraw", json=said, headers=token(client))
    assert r.status_code == 200
    _asked(client, "publish/4", "notes.each")
    page = client.get("/auth/conditions", headers=HTML).text
    assert "Taken back on " in page and "not used yet" not in page
    assert "data-condition=" not in page


def test_the_person_sees_each_act_they_accepted(make):
    client = sign_in(make())
    for act in ("4", "5"):
        _open(client, _asked(client, f"publish/{act}", "notes.each"))
        assert _post(client, f"publish/{act}").status_code == 200
    [mine] = client.get("/auth/conditions/mine").json()["conditions"]
    assert (mine["accepted"], mine["each_time"]) == (False, True)
    assert [a["action"] for a in mine["acts"]] == ["publish:5", "publish:4"]
    assert mine["taken_back_at"] is None
    page = client.get("/auth/conditions", headers={"Accept-Language": "fr"}).text
    assert "Demandé à chaque fois." in page and "data-condition=" not in page
    assert "version 1 : publish:5" in page and "version 1 : publish:4" in page


def test_acts_are_still_listed_when_it_is_asked_otherwise(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    words = make.words / "each.toml"
    words.write_text(words.read_text().replace('mode = "per_use"\n', ""))
    ann = sign_in(make())
    [mine] = ann.get("/auth/conditions/mine").json()["conditions"]
    assert mine["each_time"] is False and mine["acts"][0]["action"] == "publish:4"
    assert "version 1: publish:4" in ann.get("/auth/conditions").text
    words.unlink()
    ann = sign_in(make())
    page = ann.get("/auth/conditions").text
    assert "<h2>notes.each</h2>" in page and "version 1: publish:4" in page


def test_the_page_lists_the_last_acts_and_leads_to_all():
    from enlace_auth.conditions.pages import render_mine_page

    acts = [
        {"at": "2026-01-05T10:00:00Z", "version": 1, "action": f"publish:{n}"}
        for n in range(30, 0, -1)
    ]
    mine = {
        **dict(condition="notes.each", title=None, version=1, at=None, papers=[]),
        **dict(accepted=False, accepted_here=None, revocable=True, each_time=True),
        **dict(acts=acts, taken_back_at=None),
    }
    page = render_mine_page(lang="en", mine=[mine])
    assert page.count("Accepted on 2026-01-05") == 20 and "publish:30<" in page
    assert '<a href="/auth/conditions/mine">All of them (30)</a>' in page
    page = render_mine_page(lang="en", mine=[{**mine, "acts": None}])
    assert "When and for what cannot be shown now." in page
    paper = {"version": 1, "signed_on": "2026-01-02", "recorded_at": None}
    page = render_mine_page(lang="en", mine=[{**mine, "papers": [paper]}])
    assert "Signed on paper on 2026-01-02" in page and "publish:30<" in page


def test_words_that_changed_since_are_asked_again(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    words = make.words / "each.toml"
    newer = '[[versions]]\nversion = 2\nmaterial = true\ntexts = { en = "New." }\n'
    words.write_text(words.read_text() + newer)
    client = sign_in(make())
    url = _asked(client, "publish/4", "notes.each")
    page = _open(client, url, accept=False)
    assert page.status_code == 200 and "New." in page.text  # not sent round for ever
    _open(client, url)
    assert _post(client, "publish/4").status_code == 200


def test_a_version_that_was_taken_out_is_asked_again(make):
    words = make.words / "each.toml"
    before = words.read_text()
    words.write_text(
        before
        + '[[versions]]\nversion = 2\nmaterial = false\ntexts = { en = "Newer." }\n'
    )
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    words.write_text(before)
    client = sign_in(make())
    page = _open(client, _asked(client, "publish/4", "notes.each"), accept=False)
    assert page.status_code == 200 and "Publish this one." in page.text
    # What they accepted under it is still theirs to see.
    [mine] = client.get("/auth/conditions/mine").json()["conditions"]
    assert [(a["version"], a["action"]) for a in mine["acts"]] == [(2, "publish:4")]
    _open(client, _asked(client, "publish/4", "notes.each"))
    assert _post(client, "publish/4").status_code == 200


@pytest.mark.parametrize("what", ["open_uses", "facts"])
def test_the_page_of_what_was_accepted_opens_when_acts_cannot_be_read(
    make, monkeypatch, what
):
    from enlace_conditions import Conditions, Ledger

    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    assert client.get("/auth/conditions/mine").status_code == 200  # and is kept

    def fails(self, subject, **_):
        raise PermissionError("no")

    monkeypatch.setattr(Conditions if what == "open_uses" else Ledger, what, fails)
    [mine] = client.get("/auth/conditions/mine").json()["conditions"]
    assert mine["acts"] is None
    page = client.get("/auth/conditions", headers=HTML)
    assert page.status_code == 200 and "cannot be shown now" in page.text


def test_a_right_goes_with_its_account(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    assert _uses(make)
    _seed_account(make.root / "platform", "boss@example.com", PASSWORD)
    boss = sign_in(make(), "boss@example.com")
    r = boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss)).json()
    assert r["failed"] == [] and _uses(make) == [] == _facts(make)
    client = sign_in(make())  # an account of the same address, made since
    _asked(client, "publish/4", "notes.each")


def test_with_keep_facts_what_it_was_for_goes_with_the_account(make, make_platform):  # noqa: F811
    from enlace_auth.conditions.service import make_forgetter

    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    kept = SimpleNamespace(keep_facts=True, subject_key_env="ENLACE_CONDITIONS_KEY")
    make_forgetter(kept, store_root=make.root / "platform")(ANN)
    [fact] = _facts(make)
    assert fact["condition"] == "notes.each" and "publish" not in json.dumps(fact)
    assert _uses(make) == []


def test_many_at_once_and_one_goes_through(make):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    headers, start, got = token(client), threading.Barrier(6), []

    def post():
        start.wait()
        r = client.post("/api/notes/publish/4", headers=headers)
        got.append(r.status_code)

    threads = [threading.Thread(target=post) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(got) == [200] + [403] * 5


@pytest.mark.parametrize(
    "method, path, said",
    [
        ("GET", "/api/notes/publish/4", "in answer to a GET"),
        ("POST", "/api/notes/odd/two%20words", "names an act by"),
        ("POST", "/api/notes/odd/share:bob@example.com", "names an act by"),
        ("POST", "/api/notes/once", "it is asked once: use require"),
        ("POST", "/api/open/publish/4", "'open' requires notes.each, which is not its"),
    ],
)
def test_a_mistake_of_the_app_keeps_everybody_out(make, caplog, method, path, said):
    client = sign_in(make())
    _open(client, _asked(client, "publish/4", "notes.each"))
    r = client.request(method, path, headers=token(client))
    assert (r.status_code, r.json()["auth"]) == (503, "conditions_unavailable")
    assert said in caplog.text
    assert _post(client, "publish/4").status_code == 200  # and used nothing up


@pytest.mark.parametrize("method", [None, "GET", "HEAD", "OPTIONS"])
def test_not_where_nothing_changes(method):
    from fastapi import HTTPException

    from enlace_auth.conditions.backend import HereAndNow

    accepted = SimpleNamespace(claim=lambda app, conditions, **_: None)
    here = HereAndNow(accepted, app="notes", email=ANN, method=method)
    with pytest.raises(HTTPException) as refused:
        here.require_use("notes.each", action="publish:4")
    assert refused.value.status_code == 503


def test_not_over_a_websocket(make, caplog):
    client = sign_in(make())
    with pytest.raises(Exception):
        with client.websocket_connect("/api/notes/live"):
            pass
    assert "in answer to a websocket" in caplog.text


def test_nobody_signed_in(make):
    client = make()
    r = client.post("/api/open/publish/4", headers=token(client))
    assert r.status_code in (401, 503)


def test_with_conditions_off_nobody_acts(make_platform, make, caplog):  # noqa: F811
    client = sign_in(make_platform(False))
    assert _post(client, "publish/4").status_code == 503
    assert "[auth.conditions] is off" in caplog.text


def test_it_takes_the_name_of_a_condition():
    from enlace_auth.conditions.backend import HereAndNow

    with pytest.raises(TypeError, match="at least one"):
        HereAndNow(None, app="notes", email=ANN).require_use(action="x")
