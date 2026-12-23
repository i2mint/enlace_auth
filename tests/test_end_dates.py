"""A misspelled end date is refused: what it gives would never end."""

from __future__ import annotations

import time

import pytest

from tests.test_shares import (  # noqa: F401
    DAD,
    KID,
    MUM,
    _signed_in,
    platform,
)

URL = "/auth/shares/practice"
MISSPELLED = {"expires": "2099-06-01"}


def test_a_share_is_not_made_with_a_misspelled_end_date(platform):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = kid.put(f"{URL}/{MUM}", json=MISSPELLED)
    assert r.status_code == 422 and "expires" in r.text
    assert kid.get(URL).json()["granted"] == []
    r = kid.put(f"{URL}/{MUM}", json={"expires_at": "2099-06-01"})
    assert r.status_code == 200 and r.json()["share"]["expires_at"]


@pytest.mark.parametrize("ends", [None, "2099-06-01"])
def test_a_share_can_be_sent_back_as_it_was_read(platform, ends):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    made = {"access": "ro", "label": "Kid", "prefixes": ["a"], "expires_at": ends}
    assert kid.put(f"{URL}/{MUM}", json=made).status_code == 200
    (read,) = kid.get(URL).json()["granted"]
    r = kid.put(f"{URL}/{MUM}", json=read)
    assert r.status_code == 200, r.text
    (again,) = kid.get(URL).json()["granted"]
    for changing in (read, again):
        changing.pop("granted_at")
    assert again == read


def test_whose_share_it_is_does_not_come_from_the_body(platform):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = kid.put(f"{URL}/{MUM}", json={"owner": MUM, "grantee": DAD, "granted_by": DAD})
    share = r.json()["share"]
    assert (share["owner"], share["grantee"], share["granted_by"]) == (KID, MUM, KID)


def test_nor_is_a_link(platform):  # noqa: F811
    kid = _signed_in(platform, KID)
    ends = time.time() + 86400
    r = kid.post(f"{URL}/links", json={"expires_at": ends, "prefix": "a"})
    assert r.status_code == 422 and "prefix" in r.text  # it would open the whole store
    assert kid.get(f"{URL}/links").json()["links"] == []
    r = kid.post(f"{URL}/links", json={"expires_at": ends, "prefixes": ["a"]})
    assert r.status_code == 200
    (read,) = kid.get(f"{URL}/links").json()["links"]
    assert kid.post(f"{URL}/links", json=read).json()["link"]["prefixes"] == ["a"]


def test_an_admin_is_told_too(platform):  # noqa: F811
    _signed_in(platform, KID)
    _signed_in(platform, MUM)
    dad = _signed_in(platform, DAD)
    pair = {"app_id": "practice", "owner": KID, "grantee": MUM}
    for more in (MISSPELLED, {"prefix": "a"}):
        assert dad.post("/_admin/api/shares", json={**pair, **more}).status_code == 422
    assert dad.get("/_admin/api/shares").json()["shares"] == []
    assert dad.post("/_admin/api/shares", json=pair).status_code == 200
    grant = {"app_id": "practice", "email": MUM}
    r = dad.post("/_admin/api/grants", json={**grant, **MISSPELLED})
    assert r.status_code == 422 and "expires" in r.json()["detail"]
    # A grant has no access of its own: it would be a full one.
    r = dad.post("/_admin/api/grants", json={**grant, "access": "ro"})
    assert r.status_code == 422 and "access" in r.json()["detail"]


@pytest.mark.parametrize("prefixes", [None, ["a"]])
def test_an_admin_can_send_a_share_back_as_it_was_read(platform, prefixes):  # noqa: F811
    _signed_in(platform, KID)
    _signed_in(platform, MUM)
    dad = _signed_in(platform, DAD)
    url = "/_admin/api/shares"
    made = {"app_id": "practice", "owner": KID, "grantee": MUM, "prefixes": prefixes}
    r = dad.post(url, json={**made, "expires_at": "2099-06-01"})
    assert r.json()["share"]["prefixes"] == prefixes
    (read,) = dad.get(url).json()["shares"]
    for sent in (read, r.json()["share"]):
        assert dad.post(url, json=sent).status_code == 200
    (again,) = dad.get(url).json()["shares"]
    assert {**again, "granted_at": 0} == {**read, "granted_at": 0}


@pytest.mark.parametrize("active", [True, False, None, 0, "false"])
def test_what_is_read_back_does_not_switch_a_share_off(platform, active):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = kid.put(f"{URL}/{MUM}", json={"active": active})
    assert r.status_code == (200 if active is True else 422)
    assert len(kid.get(URL).json()["granted"]) == (active is True)


@pytest.mark.parametrize(
    "body",
    [
        '{"expires": NaN}',
        '{"expires": 1e999}',
        '{"\\ud800": 1}',
        '{"expires": "\\ud800"}',
        "[]",
        "null",
        '"x"',
    ],
)
def test_a_refusal_is_an_answer_whatever_was_sent(platform, body):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    json_type = {"Content-Type": "application/json"}
    r = kid.put(f"{URL}/{MUM}", content=body, headers=json_type)
    assert r.status_code == 422
    assert kid.get(URL).json()["granted"] == []


@pytest.mark.parametrize(
    "never",
    [
        "1e999",
        "1e300",
        "NaN",
        str(int(time.time() + 86400) * 1000),
        "true",
        "12",
        '"not a day"',
        "[]",
    ],
)
def test_what_is_no_date_to_come_is_refused(platform, never):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = kid.put(
        f"{URL}/{MUM}",
        content=f'{{"expires_at": {never}}}',
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 422
    assert kid.get(URL).json()["granted"] == []


@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_a_blank_end_date_is_refused(platform, blank):  # noqa: F811
    """An empty form field is not "never": null, or no name at all, says that."""
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    dad = _signed_in(platform, DAD)
    ends = {"expires_at": blank}
    pair = {"app_id": "practice", "owner": KID, "grantee": MUM}
    for r in (
        kid.put(f"{URL}/{MUM}", json=ends),
        kid.post(f"{URL}/links", json=ends),
        dad.post("/_admin/api/shares", json={**pair, **ends}),
    ):
        assert r.status_code == 422 and "blank" in r.json()["detail"]
    assert kid.get(URL).json()["granted"] == []
    assert kid.get(f"{URL}/links").json()["links"] == []


def test_a_blank_end_date_leaves_a_share_as_it_was(platform):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    kid.put(f"{URL}/{MUM}", json={"expires_at": "2099-06-01"})
    (before,) = kid.get(URL).json()["granted"]
    assert kid.put(f"{URL}/{MUM}", json={"expires_at": ""}).status_code == 422
    assert kid.get(URL).json()["granted"] == [before]


@pytest.mark.parametrize("never", [{}, {"expires_at": None}])
def test_never_is_said_with_null_or_nothing(platform, never):  # noqa: F811
    kid = _signed_in(platform, KID)
    _signed_in(platform, MUM)
    r = kid.put(f"{URL}/{MUM}", json=never)
    assert r.status_code == 200 and r.json()["share"]["expires_at"] is None
