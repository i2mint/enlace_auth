"""A person is known by what the ID token says, whichever answer shows the address.

Entra's ID token names a person by ``tid``/``oid``; its profile has the ``sub`` only.
"""

from __future__ import annotations

import pytest

from enlace_auth.auth.accounts import set_disabled
from tests.test_oauth_identities import (  # noqa: F401
    ANN,
    BEA,
    NEW,
    _opened,
    world,
)

TOKEN = {
    "iss": "https://login.microsoftonline.com/T/v2.0",
    "tid": "T",
    "oid": "O",
    "sub": "pairwise",
}
LASTING, FORMER = "T/O", "pairwise"
PLACE = "https://idp.example/userinfo"


def _shown(email, **more):
    return {"email": email, "email_verified": True, **more}


def _by_token(world, email, **config):  # noqa: F811
    """A sign-in whose ID token shows the address."""
    return world.sign_in_as({}, id_token={**TOKEN, **_shown(email)}, **config)


def _by_profile(world, email, **config):  # noqa: F811
    """A sign-in whose ID token shows none, and whose profile does."""
    profile = _shown(email, sub=FORMER)
    return world.sign_in_as(profile, id_token=TOKEN, **config)


WAYS = [_by_token, _by_profile]


def _account(world, email, subject):  # noqa: F811
    """An account as an earlier version left it, known by its address and its index."""
    world.users[email] = {"password_hash": None, "oauth_links": {"stub": subject}}
    world.known.remember("stub", PLACE, subject, account=email)


def _link(world, email):  # noqa: F811
    return world.users[email]["oauth_links"]


@pytest.mark.parametrize("way", WAYS)
def test_a_new_account_is_linked_to_what_the_id_token_says(world, way):  # noqa: F811
    assert _opened(way(world, ANN)) == ANN
    assert _link(world, ANN) == {"stub": LASTING}


@pytest.mark.parametrize("second", WAYS)
@pytest.mark.parametrize("first", WAYS)
def test_one_person_has_one_account(world, first, second):  # noqa: F811
    first(world, ANN)
    assert _opened(second(world, NEW)) == ANN
    assert _opened(second(world, ANN)) == ANN
    assert list(world.users) == [ANN]


@pytest.mark.parametrize("subject", [LASTING, FORMER])
@pytest.mark.parametrize("way", WAYS)
def test_an_account_from_before_opens_by_its_address(world, way, subject):  # noqa: F811
    _account(world, ANN, subject)
    assert _opened(way(world, ANN)) == ANN
    assert _link(world, ANN) == {"stub": LASTING}
    for other_way in WAYS:  # and goes on opening once its address has changed
        assert _opened(other_way(world, NEW)) == ANN
    assert list(world.users) == [ANN]


@pytest.mark.parametrize("subject", [LASTING, FORMER])
@pytest.mark.parametrize("way", WAYS)
def test_and_by_an_address_that_has_changed(world, way, subject):  # noqa: F811
    _account(world, ANN, subject)
    for _ in range(2):
        assert _opened(way(world, NEW)) == ANN
    assert _link(world, ANN) == {"stub": subject}  # its own address shows the rest
    assert list(world.users) == [ANN]


@pytest.mark.parametrize("way", WAYS)
def test_who_has_two_accounts_keeps_both(world, way):  # noqa: F811
    _account(world, ANN, LASTING)
    _account(world, BEA, FORMER)
    was = {_by_token: ANN, _by_profile: BEA}[way]
    assert _opened(way(world, NEW)) == was  # as before
    for email in (BEA, ANN, BEA):
        assert _opened(way(world, email)) == email
    assert _opened(way(world, NEW)) == was  # neither takes the other's place
    assert (_link(world, ANN), _link(world, BEA)) == (
        {"stub": LASTING},
        {"stub": FORMER},
    )


def test_two_answers_about_two_people_sign_nobody_in(world, caplog):  # noqa: F811
    _account(world, ANN, LASTING)
    _account(world, BEA, "someone-else")
    for email in (ANN, BEA, NEW):
        profile = _shown(email, sub="someone-else")
        r = world.sign_in_as(profile, id_token=TOKEN)
        assert r.status_code == 401 and "somebody else" in r.json()["detail"]
    assert world.sessions.list_all() == [] and NEW not in world.users
    assert "two people" in caplog.text


@pytest.mark.parametrize("sub", ["7", 7])
def test_a_number_and_its_digits_are_one_sub(world, sub):  # noqa: F811
    assert _opened(world.sign_in_as(_shown(ANN, sub=sub), id_token={"sub": "7"})) == ANN


def test_a_profile_without_a_sub_is_not_used(world, caplog):  # noqa: F811
    """Beside an ID token. It may be of anybody, and its ``id`` may have been chosen."""
    _account(world, ANN, "1")
    _account(world, BEA, "2")
    for email in (ANN, BEA, NEW):
        r = world.sign_in_as(_shown(email, id="1"), id_token={"sub": "3"})
        assert r.status_code == 401
    assert "has no sub" in caplog.text
    # Who is known already is known by the ID token.
    assert _opened(world.sign_in_as(_shown(ANN, id="1"), id_token={"sub": "2"})) == BEA
    assert set(world.users) == {ANN, BEA}


@pytest.mark.parametrize("linked_to", ["1", LASTING])
def test_other_names_in_a_profile_say_nothing(world, linked_to):  # noqa: F811
    """Beside an ID token: a person may have chosen them."""
    _account(world, ANN, linked_to)
    named = {"sub": "2", "id": "1", "tid": "T", "oid": "O", "iss": TOKEN["iss"]}
    r = world.sign_in_as(_shown(ANN, **named), id_token={"sub": "2"})
    assert r.status_code == 403 and _link(world, ANN) == {"stub": linked_to}
    assert _opened(world.sign_in_as(_shown(NEW, **named), id_token={"sub": "2"})) == NEW
    assert _link(world, NEW) == {"stub": "2"}


def test_an_issuer_that_is_no_address_is_not_entra(world):  # noqa: F811
    token = {**TOKEN, **_shown(ANN), "iss": "http://["}
    assert _opened(world.sign_in_as({}, id_token=token)) == ANN
    assert _link(world, ANN) == {"stub": FORMER}


@pytest.mark.parametrize(
    "by_then",
    [
        {"password_hash": "h"},
        {"password_hash": None, "oauth_links": {"stub": "somebody-else"}},
    ],
    ids=["reset", "linked to somebody else"],
)
def test_a_link_changed_meanwhile_stays_as_it_is(world, monkeypatch, by_then):  # noqa: F811
    """Between the look at the account and the change to it."""
    _account(world, ANN, FORMER)
    remember = world.known.remember

    def and_it_changes(*args, **kwargs):
        if args[2] == LASTING:
            world.users[ANN] = dict(by_then)
        return remember(*args, **kwargs)

    monkeypatch.setattr(world.known, "remember", and_it_changes)
    assert _by_profile(world, ANN).status_code == 401
    assert world.users[ANN] == by_then
    assert world.sessions.list_all() == []


@pytest.mark.parametrize("subject", [LASTING, FORMER])
@pytest.mark.parametrize("way", WAYS)
def test_a_disabled_account_stays_closed_to_both_names(world, way, subject):  # noqa: F811
    _account(world, ANN, subject)
    set_disabled(world.users, ANN, True)
    world.entries.clear()
    assert way(world, NEW).status_code == 403  # no second account for it
    assert way(world, ANN).status_code == 403
    assert list(world.users) == [ANN] and world.sessions.list_all() == []


@pytest.mark.parametrize("way", WAYS)
def test_somebody_else_with_the_address_is_refused(world, way):  # noqa: F811
    for subject in ("T/other", "other"):
        _account(world, ANN, subject)
        assert way(world, ANN).status_code == 403
        assert _link(world, ANN) == {"stub": subject}


@pytest.mark.parametrize("way", WAYS)
def test_an_address_on_the_operator_s_word_links_nothing_anew(world, way):  # noqa: F811
    """What the account is known by then must go on finding it."""
    _account(world, ANN, FORMER)
    token = {**TOKEN, "email": ANN} if way is _by_token else TOKEN
    profile = {"sub": FORMER, "email": ANN}
    assert _opened(world.sign_in_as(profile, id_token=token, trust=True)) == ANN
    assert _link(world, ANN) == {"stub": FORMER}
    assert _opened(way(world, NEW)) == ANN


def test_an_index_that_cannot_be_written_links_nothing_anew(world):  # noqa: F811
    _account(world, ANN, FORMER)

    class Full(dict):
        def __setitem__(self, name, value):
            raise OSError("no space left")

    world.known._entries = Full(world.entries)
    assert _opened(_by_profile(world, ANN)) == ANN
    assert _link(world, ANN) == {"stub": FORMER}
    assert _opened(_by_profile(world, NEW)) == ANN
