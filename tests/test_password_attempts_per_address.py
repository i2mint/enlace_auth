"""How many wrong passwords one client may send for all accounts together, and who that
must not disturb (``failures_per_address`` of ``[auth.signin_limits]``)."""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from enlace_auth.config import PEOPLE_BEHIND_ONE_ADDRESS, SigninLimitsConfig
from tests.test_password_attempts import (  # noqa: F401
    ANN,
    BEA,
    CSRF,
    ELSEWHERE,
    HERE,
    _browser,
    _codes,
    _login,
    _shared,
    platform,
)

ROOM = PEOPLE_BEHIND_ONE_ADDRESS


@pytest.fixture(autouse=True)
def quick_checks(monkeypatch):
    """These send hundreds of passwords; what one check costs is tested elsewhere."""
    monkeypatch.setattr(
        "enlace_auth.auth.routes.verify_password",
        lambda hashed, password: password != "wrong",
    )


def _try_many(browser, tries, *, password="wrong"):
    return _codes(
        _login(browser, password, email=f"person{n}@example.com") for n in range(tries)
    )


def test_one_password_tried_on_many_accounts_is_limited(platform):  # noqa: F811
    app = platform(failures_per_account=2)
    here = _browser(app)
    assert _try_many(here, 2 * ROOM) == [401] * 2 * ROOM
    r = _login(here)
    assert r.status_code == 429 and 0 < int(r.headers["retry-after"]) <= 300
    # The right password of another account no more than a wrong one.
    assert _login(here, email=BEA).status_code == 429
    assert _login(_browser(app, ELSEWHERE)).status_code == 200


def test_a_room_that_uses_up_its_tries_does_not_shut_itself_out(platform):  # noqa: F811
    """Everybody but one mistypes the password of their own account until refused."""
    app = platform(failures_per_account=3)
    room = _browser(app)
    for n in range(ROOM - 1):
        email = f"person{n}@example.com"
        codes = _codes(_login(room, "wrong", email=email) for _ in range(5))
        assert codes == [401, 401, 401, 429, 429]
    assert _login(room).status_code == 200


def test_the_number_follows_the_one_per_account():
    assert SigninLimitsConfig().failures_per_address == 300
    assert SigninLimitsConfig(failures_per_account=4).failures_per_address == 4 * ROOM


def test_who_is_signed_in_is_not_concerned(platform):  # noqa: F811
    app = platform(failures_per_account=1)
    known = _browser(app)
    assert _login(known).status_code == 200
    _try_many(_browser(app), ROOM)
    assert _login(known, email=BEA).status_code == 429
    assert _login(known).status_code == 200
    # Nor does confirming one's own password add to it.
    assert _codes(_login(known, "wrong") for _ in range(2)) == [401, 429]


def test_the_password_of_an_app_is_counted_apart(platform):  # noqa: F811
    app = platform(failures_per_account=1)
    here = _browser(app)
    _try_many(here, ROOM)
    assert _login(here).status_code == 429
    assert _shared(here).status_code == 200


def test_it_is_off_while_a_proxy_makes_all_clients_one(platform):  # noqa: F811
    """Else anybody could keep everybody from signing in."""
    app = platform(failures_per_account=1)
    proxied = TestClient(app, client=("10.0.0.1", 1), headers={"x-forwarded-for": HERE})
    assert _try_many(proxied, ROOM + 1) == [401] * (ROOM + 1)
    assert _login(proxied).status_code == 200


def test_an_address_that_a_client_only_claims_does_not_turn_it_off(platform):  # noqa: F811
    app = platform(failures_per_account=1)
    direct = TestClient(app, client=("8.8.8.8", 1), headers={"x-forwarded-for": HERE})
    _try_many(direct, ROOM)
    assert _login(direct).status_code == 429


def test_the_workers_of_one_platform_share_it(platform):  # noqa: F811
    first, second = (_browser(platform(failures_per_account=1)) for _ in range(2))
    _try_many(first, ROOM)
    assert _login(second).status_code == 429
