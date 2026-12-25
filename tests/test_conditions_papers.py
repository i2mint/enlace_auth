"""An agreement signed on paper, recorded in the dashboard: who, when, never changed."""

from __future__ import annotations

import hashlib
import json
import threading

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

BOSS, CHIEF = "boss@example.com", "chief@example.com"
FILE = hashlib.sha256(b"a signed page").hexdigest()
PAPER = {
    "condition": "notes.family",
    "version": 1,
    "signed_on": "2026-01-05",
    "file_sha256": FILE,
}
PAPERS = "/_admin/api/papers"


def _admin(make, *args, email=BOSS, **auth):
    client = make(*args, **auth)
    _seed_account(make.root / "platform", email, PASSWORD)
    return sign_in(client, email)


def _record(client, email=ANN, **changed):
    return client.post(
        f"{PAPERS}/{email}", json={**PAPER, **changed}, headers=token(client)
    )


def _facts(make):
    return [
        json.loads(f.read_text())
        for f in (make.root / "platform" / "conditions").glob("ledger/*/*.json")
    ]


def test_a_paper_opens_what_it_was_signed_for(make_platform):  # noqa: F811
    boss = _admin(make_platform)
    r = _record(boss, "Ann@Example.com")
    assert r.status_code == 200, r.text
    [paper] = r.json()["papers"]
    recorded_at = paper.pop("recorded_at")
    assert paper == {
        "condition": "notes.family",
        "title": "family title",
        "version": 1,
        "signed_on": "2026-01-05",
        "file": f"sha256:{FILE}",
        "recorded_by": BOSS,
        "counts": True,
    }
    assert boss.get(f"{PAPERS}/{ANN}").json()["papers"][0]["recorded_at"] == recorded_at
    assert boss.get(f"{PAPERS}/{BOB}").json() == {"email": BOB, "papers": []}
    # The other condition of that path is still asked, and this one is not.
    asked = sign_in(make_platform()).get("/api/notes/family/1").json()
    assert [p["condition"] for p in asked["pending"]] == ["notes.terms"]


def test_who_and_when_are_kept_and_no_address(make_platform):  # noqa: F811
    boss = _admin(make_platform)
    assert _record(boss).status_code == 200
    [fact] = _facts(make_platform)
    assert (fact["type"], fact["method"]) == ("recorded_offline", "offline_signed")
    assert fact["at"].startswith("2026-01-05") and fact["recorded_at"] > fact["at"]
    assert fact["actor"] != fact["subject"]
    assert "@" not in json.dumps(fact)


def test_the_same_paper_again_changes_nothing(make_platform):  # noqa: F811
    boss = _admin(make_platform)
    first = _record(boss).json()
    before = _facts(make_platform)
    chief = _admin(make_platform, admin_emails=[CHIEF], email=CHIEF)
    assert _record(chief).json() == first  # who recorded it first stays
    assert _facts(make_platform) == before
    # Nor is there a way to change one, or to take it away.
    for method in ("PUT", "PATCH", "DELETE"):
        r = boss.request(method, f"{PAPERS}/{ANN}", headers=token(boss))
        assert r.status_code == 405
    assert _record(boss, signed_on="2026-01-06").status_code == 200
    assert len(_facts(make_platform)) == 2 and before[0] in _facts(make_platform)


def test_the_paper_of_the_command_line_is_the_same_one(make_platform, tmp_path):  # noqa: F811
    from enlace_conditions.__main__ import main

    boss = _admin(make_platform)
    assert _record(boss).status_code == 200
    [fact] = _facts(make_platform)
    (tmp_path / "signed.pdf").write_bytes(b"a signed page")
    command = ["record-offline", fact["subject"], "notes.family", "1"]
    command += ["--file", str(tmp_path / "signed.pdf"), "--signed-on", "2026-01-05"]
    command += ["--actor", "desk", "--conditions", f"notes={make_platform.words}"]
    command += ["--store", str(make_platform.root / "platform" / "conditions")]
    assert main(command) == 0
    assert _facts(make_platform) == [fact]


def test_a_former_admin_is_not_named(make_platform):  # noqa: F811
    chief = _admin(make_platform, admin_emails=[CHIEF], email=CHIEF)
    assert _record(chief).json()["papers"][0]["recorded_by"] == CHIEF
    boss = _admin(make_platform)
    assert boss.get(f"{PAPERS}/{ANN}").json()["papers"][0]["recorded_by"] is None


def test_only_an_admin_with_a_token(make_platform):  # noqa: F811
    ann = sign_in(make_platform())
    assert _record(ann).status_code == 403
    assert ann.get(PAPERS).status_code == ann.get(f"{PAPERS}/{BOB}").status_code == 403
    nobody = make_platform()
    assert nobody.get(PAPERS).status_code == 401
    boss = _admin(make_platform)
    assert boss.post(f"{PAPERS}/{ANN}", json=PAPER).status_code == 403
    assert _facts(make_platform) == []


@pytest.mark.parametrize(
    "changed, why",
    [
        ({"condition": "notes.share"}, "no such agreement"),  # theirs to consent to
        ({"condition": "notes.each"}, "no such agreement"),  # asked each time
        ({"condition": "notes.none"}, "no such agreement"),
        ({"version": 2}, "no such agreement"),  # not in force yet
        ({"version": 7}, "no such agreement"),
        ({"signed_on": "2026-02-30"}, "no such day"),
        ({"signed_on": "0026-01-05"}, "year"),
        ({"signed_on": "2999-01-05"}, "not come yet"),
        ({"signed_on": "05/01/2026"}, "signed_on"),
        ({"file_sha256": "signed.pdf"}, "file_sha256"),
        ({"note": "for Ann"}, "note"),
    ],
)
def test_what_is_no_such_paper_is_refused(make_platform, changed, why):  # noqa: F811
    words = make_platform.words
    (words / "each.toml").write_text(
        'id = "notes.each"\nkind = "agreement"\nmode = "per_use"\n'
        '[[versions]]\nversion = 1\ntexts = { en = "Each time." }\n'
    )
    (words / "family.toml").write_text(
        (words / "family.toml").read_text()
        + "[[versions]]\nversion = 2\nmaterial = true\n"
        + "effective_from = 2990-01-01T00:00:00Z\n"
        + 'texts = { en = "Later." }\n'
    )
    boss = _admin(make_platform)
    r = _record(boss, **changed)
    assert r.status_code == 422 and why in r.text
    assert _facts(make_platform) == []


def test_only_agreements_are_proposed(make_platform):  # noqa: F811
    r = _admin(make_platform).get(PAPERS).json()
    assert r == {
        "agreements": [
            {
                "condition": f"notes.{name}",
                "versions": [{"version": 1, "title": f"{name} title"}],
            }
            for name in ("family", "terms")
        ]
    }


def test_an_account_that_is_not_there(make_platform):  # noqa: F811
    boss = _admin(make_platform)
    assert _record(boss, "eve@example.com").status_code == 404
    assert boss.get(f"{PAPERS}/eve@example.com").status_code == 404
    assert _facts(make_platform) == []


def test_a_paper_goes_with_its_account(make_platform):  # noqa: F811
    boss = _admin(make_platform)
    assert _record(boss).status_code == 200
    r = boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss)).json()
    assert r["failed"] == [] and r["removed"]["conditions"] == 1
    assert _facts(make_platform) == []


def test_a_paper_that_waited_while_its_account_was_deleted_is_refused(
    make_platform,  # noqa: F811
    monkeypatch,
):
    """The account is looked up once it is the paper's turn, not before."""
    from enlace_auth.conditions.service import AppConditions

    boss = _admin(make_platform)
    waiting, deleted = threading.Event(), threading.Event()
    kept = AppConditions.__init__

    def slowly(self, **given):
        kept(self, **given)
        lock = self.lock

        def in_turn():
            if threading.current_thread() is not threading.main_thread():
                waiting.set()
                assert deleted.wait(20)
            return lock()

        self.lock = in_turn

    monkeypatch.setattr(AppConditions, "__init__", slowly)
    late = _admin(make_platform)
    headers, got = token(late), []
    posting = threading.Thread(
        target=lambda: got.append(
            late.post(f"{PAPERS}/{ANN}", json=PAPER, headers=headers).status_code
        )
    )
    posting.start()
    assert waiting.wait(20)
    assert boss.delete(f"/_admin/api/users/{ANN}", headers=token(boss)).json()["ok"]
    deleted.set()
    posting.join(20)
    assert got == [404] and _facts(make_platform) == []


def test_the_dashboard_is_told_nothing_of_what_was_accepted_on_the_page(
    make_platform,  # noqa: F811
):
    from tests.test_conditions import _accept_all

    _accept_all(sign_in(make_platform()), "/api/notes/family/1")
    boss = _admin(make_platform)
    assert boss.get(f"{PAPERS}/{ANN}").json()["papers"] == []
    [paper] = _record(boss).json()["papers"]
    assert paper["counts"] is True


def test_the_person_sees_that_it_was_a_paper(make_platform):  # noqa: F811
    boss = _admin(make_platform)
    recorded = _record(boss).json()["papers"][0]["recorded_at"]
    ann = sign_in(make_platform())
    [mine] = ann.get("/auth/conditions/mine").json()["conditions"]
    assert (mine["accepted"], mine["recorded_at"]) == (True, recorded)
    day = recorded[:10]
    page = ann.get("/auth/conditions").text
    assert "Signed on paper on 2026-01-05, version 1." in page
    assert f"Recorded here by an administrator on {day}." in page
    page = ann.get("/auth/conditions", headers={"Accept-Language": "fr"}).text
    assert "Signé sur papier le 2026-01-05, version 1." in page
    assert BOSS not in page


def test_what_was_accepted_on_the_page_says_so_as_before(make_platform):  # noqa: F811
    from tests.test_conditions import _accept_all

    ann = sign_in(make_platform())
    _accept_all(ann)
    [mine] = ann.get("/auth/conditions/mine").json()["conditions"]
    assert mine["recorded_at"] is None
    page = ann.get("/auth/conditions").text
    assert "Accepted on " in page and "on paper" not in page


def test_facts_that_cannot_be_read_are_not_added_to(make_platform):  # noqa: F811
    boss = _admin(make_platform)
    assert _record(boss).status_code == 200
    [fact] = (make_platform.root / "platform" / "conditions").glob("ledger/*/*.json")
    fact.write_text("{")
    assert boss.get(f"{PAPERS}/{ANN}").status_code == 503
    r = _record(boss, condition="notes.terms")
    assert r.status_code == 503 and "cannot be read now" in r.json()["detail"]
    assert [f.name for f in fact.parent.iterdir()] == [fact.name]


def test_an_older_enlace_conditions_stops_nothing(make_platform, monkeypatch):  # noqa: F811
    from tests.test_conditions import _accept_all

    monkeypatch.delattr(ec.Conditions, "papers")
    boss = _admin(make_platform)
    assert boss.get(PAPERS).status_code == 404
    ann = sign_in(make_platform())
    _accept_all(ann)
    assert ann.get("/auth/conditions").status_code == 200


@pytest.mark.parametrize("off", [False, {"enabled": False}])
def test_without_conditions_there_is_no_such_route(make_platform, off):  # noqa: F811
    boss = _admin(make_platform, off)
    assert boss.get(PAPERS).status_code == 404
    assert _record(boss).status_code in (404, 405)
    assert boss.get("/_admin/api/users").status_code == 200
    assert 'id="papers-section" hidden' in boss.get("/_admin/", headers=HTML).text
