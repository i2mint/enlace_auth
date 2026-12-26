"""``GET /auth/conditions/asked``: what the page shows, for an app that asks itself."""

from __future__ import annotations

import html
import json
import re

import pytest

from tests.conditions_helpers import (  # noqa: F401
    ANN,
    BOB,
    HTML,
    make_platform,
    sign_in,
    token,
)

pytest.importorskip("enlace_conditions")
from tests.test_conditions import _accept  # noqa: E402

FAMILY = "/api/notes/family/1"


def _refused(client, path=FAMILY):
    """What the gate asks for *path*, as the token of its address."""
    r = client.get(path)
    assert r.status_code == 403, r.text
    return r.json()["accept_url"].partition("?ask=")[2]


def _asked(client, ask, **headers):
    return client.get(f"/auth/conditions/asked?ask={ask}", headers=headers)


def _boxes(page):
    boxes = re.findall(r'data-shown="([^"]*)"', page)
    return [json.loads(html.unescape(box)) for box in boxes]


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_it_says_what_the_page_shows(make_platform, lang):  # noqa: F811
    client = sign_in(make_platform())
    ask = _refused(client)
    said = _asked(client, ask, **{"Accept-Language": lang})
    assert said.status_code == 200 and "no-store" in said.headers["cache-control"]
    said = said.json()
    assert (said["ask"], said["lang"]) == (ask, lang)
    items = said["required"] + said["offered"]
    assert [i["condition"] for i in said["offered"]] == ["notes.share"]
    page = client.get(f"/auth/conditions?ask={ask}", headers={"Accept-Language": lang})
    boxes = _boxes(page.text)
    assert [{k: item[k] for k in box} for box, item in zip(boxes, items)] == boxes
    assert len(boxes) == len(items) == 3
    for item in items:
        assert html.escape(item["text"]) in page.text
        assert f"<span>{html.escape(item['label'])}</span>" in page.text
        # Two boxes may have the same label: each is told apart by its title.
        assert f'aria-describedby="title-{item["condition"]}"' in page.text
        assert f'<h2 id="title-{item["condition"]}">' in page.text
    assert said["say"]["once"] is None
    shown = html.unescape(page.text)
    for name in ("title", "intro", "offer_title", "offer_intro", "continue", "not_now"):
        assert said["say"][name] in shown


def test_answering_from_it(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    ask = _refused(client)
    said = _asked(client, ask).json()
    first, second = said["required"]
    assert _accept(client, ask, first).json()["left"] == [second["condition"]]
    again = _asked(client, ask).json()
    assert [i["condition"] for i in again["required"]] == [second["condition"]]
    assert _accept(client, ask, second).json()["left"] == []
    done = _asked(client, ask).json()
    assert (done["required"], done["offered"]) == ([], [])
    assert client.get(FAMILY).status_code == 200


def test_it_says_that_words_have_changed(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    ask = _refused(client)
    for item in _asked(client, ask).json()["required"]:
        assert item["again"] is False
        _accept(client, ask, item)
    words = make_platform.words / "family.toml"
    newer = '[[versions]]\nversion = 2\nmaterial = true\ntexts = { en = "New." }\n'
    words.write_text(words.read_text() + newer)
    client = sign_in(make_platform())
    [item] = _asked(client, _refused(client)).json()["required"]
    assert (item["again"], item["text"]) == (True, "New.")


def test_an_offer_refused_meanwhile_is_not_made_again(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    ask = _refused(client)
    said = _asked(client, ask).json()
    family = next(i for i in said["required"] if i["condition"] == "notes.family")
    assert _accept(client, ask, family, declined=["notes.share"]).status_code == 200
    left = _asked(client, ask).json()  # the same question, in another tab
    assert [i["condition"] for i in left["required"]] == ["notes.terms"]
    assert left["offered"] == []
    assert len(_boxes(client.get(f"/auth/conditions?ask={ask}").text)) == 1


def test_it_says_that_the_words_of_an_offer_have_changed(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    ask = _refused(client)
    said = _asked(client, ask).json()
    [offer] = said["offered"]
    assert offer["again"] is False
    _accept(client, ask, *said["required"], offer)
    newer = '[[versions]]\nversion = 2\nmaterial = true\ntexts = { en = "New." }\n'
    for name in ("share", "family"):
        words = make_platform.words / f"{name}.toml"
        words.write_text(words.read_text() + newer)
    client = sign_in(make_platform())
    ask = _refused(client)
    [offer] = _asked(client, ask).json()["offered"]
    assert (offer["again"], offer["text"]) == (True, "New.")
    page = client.get(f"/auth/conditions?ask={ask}").text
    assert page.count("<strong>") == 2  # of both, it says that they have changed


def test_what_can_be_taken_back_says_so(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    said = _asked(client, _refused(client)).json()
    assert said["say"]["take_back"].startswith("You can take this back at any time")
    assert [i["revocable"] for i in said["offered"]] == [True]


@pytest.mark.parametrize("going", ["/x", "/x?" + "a" * 9000], ids=["short", "too-long"])
def test_what_a_connector_needs_is_asked_on_its_page(make_platform, going):  # noqa: F811
    from enlace_auth.conditions.connectors import ConnectorConditions
    from enlace_auth.conditions.service import AppConditions, Refusal

    client = sign_in(make_platform())
    key = "conditions-key-32-bytes-minimum!!"
    conditions = AppConditions(tables={}, signing_key=key)
    given = conditions.unseal(_refused(client))
    page = ConnectorConditions(conditions, {}).page
    url = page(Refusal("pending", ask=given), going, connector="Reader", not_now=going)
    ask = url.partition("?ask=")[2]
    r = _asked(client, ask)
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "own_page")
    assert "Reader" in client.get(f"/auth/conditions?ask={ask}").text


def test_why_it_is_not_taken(make_platform, monkeypatch):  # noqa: F811
    client = sign_in(make_platform())
    ask = _refused(client)
    [family, terms] = _asked(client, ask).json()["required"]
    assert _asked(make_platform(), ask).status_code == 401

    def refused(client, ask, *boxes):
        """The code, from both routes."""
        seen, sent = _asked(client, ask), _accept(client, ask, *boxes)
        assert seen.status_code == sent.status_code == 409
        assert seen.json() == sent.json()
        return seen.json()["detail"]["code"]

    assert refused(client, "no-such-question") == "expired"
    assert refused(sign_in(make_platform(), BOB), ask) == "other_account"
    changed = {**family, "content_hash": "sha256:0"}
    r = _accept(sign_in(client, ANN), ask, changed)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "changed"
    # Taken out of its file since it was asked.
    (make_platform.words / "family.toml").unlink()
    client = sign_in(make_platform({"rules": {"notes": {"/": ["notes.terms"]}}}))
    assert refused(client, ask, terms) == "changed"


def test_what_is_asked_each_time_says_for_which_act(make_platform):  # noqa: F811
    (make_platform.words / "each.toml").write_text(
        'id = "notes.each"\nkind = "agreement"\nmode = "per_use"\n'
        '[[versions]]\nversion = 1\ntexts = { en = "This one." }\n'
    )
    (make_platform.apps / "notes" / "server.py").write_text(
        "from fastapi import FastAPI, Request\n"
        "from enlace_auth.conditions import require_use\n"
        "app = FastAPI()\n"
        "@app.post('/publish/{id}')\n"
        "def publish(id: str, request: Request):\n"
        "    require_use(request, 'notes.each', action=f'publish:{id}')\n"
        "    return id\n"
    )
    client = sign_in(make_platform({"rules": {}}))
    r = client.post("/api/notes/publish/4", headers=token(client))
    ask = r.json()["accept_url"].partition("?ask=")[2]
    said = _asked(client, ask).json()
    assert said["say"]["once"] == "For this one time only: publish:4"
    assert _accept(client, ask, *said["required"]).json() == {"ok": True, "left": []}
    assert _asked(client, ask).json()["required"] == []
    r = client.post("/api/notes/publish/4", headers=token(client))
    assert r.json() == "4"


def test_nothing_is_said_without_a_question(make_platform):  # noqa: F811
    client = sign_in(make_platform())
    r = client.get("/auth/conditions/asked")
    assert r.status_code == 422 and "notes." not in r.text
