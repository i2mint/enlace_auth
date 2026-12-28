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


def test_a_profile_without_a_sub_shows_the_address_only(world):  # noqa: F811
    profile = _shown(ANN, id="ann-the-login-name")
    assert _opened(world.sign_in_as(profile, id_token={"sub": "1"})) == ANN
    assert _link(world, ANN) == {"stub": "1"}


def test_an_account_linked_to_its_other_name_opens(world):  # noqa: F811
    world.users[ANN] = {"password_hash": None, "oauth_links": {"stub": "7"}}
    assert _opened(world.sign_in_as(_shown(ANN, id=7), id_token={"sub": "1"})) == ANN
    assert _link(world, ANN) == {"stub": "1"}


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
