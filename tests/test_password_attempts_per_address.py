"""How many wrong passwords one client may send for all accounts together, and who that
must not disturb (``failures_per_address`` of ``[auth.signin_limits]``)."""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from starlette.requests import Request
from starlette.testclient import TestClient

from enlace_auth.auth.routes import make_auth_router
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.config import PEOPLE_BEHIND_ONE_ADDRESS, SigninLimitsConfig
from enlace_auth.plugin import _make_client_readers
from tests.test_password_attempts import (  # noqa: F401
    ANN,
    BEA,
    CSRF,
    _browser,
    _codes,
    _login,
    _shared,
    platform,
)

ROOM = PEOPLE_BEHIND_ONE_ADDRESS
#: Of the internet: the limit is for no other address.
HERE, ELSEWHERE = "8.8.8.8", "1.1.1.1"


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
    app = platform(failures_per_address=20)
    here = _browser(app, HERE)
    assert _try_many(here, 20) == [401] * 20
    r = _login(here)
    assert r.status_code == 429 and 0 < int(r.headers["retry-after"]) <= 300
    # The right password of another account no more than a wrong one.
    assert _login(here, email=BEA).status_code == 429
    assert _login(_browser(app, ELSEWHERE)).status_code == 200


def test_a_room_that_uses_up_its_tries_does_not_shut_itself_out(platform):  # noqa: F811
    """Everybody but one mistypes the password of their own account until refused."""
    app = platform(failures_per_account=11)
    room = _browser(app, HERE)
    for n in range(ROOM - 1):
        email = f"person{n}@example.com"
        codes = _codes(_login(room, "wrong", email=email) for _ in range(12))
        assert codes == [401] * 11 + [429]
    assert _login(room).status_code == 200


def test_a_strict_limit_per_account_does_not_shut_a_room_out(platform):  # noqa: F811
    room = _browser(platform(failures_per_account=1), HERE)
    assert _try_many(room, 2 * ROOM) == [401] * 2 * ROOM
    assert _login(room).status_code == 200


def test_the_number_can_be_set_and_is_in_a_dump_when_it_is():
    limits = SigninLimitsConfig(failures_per_address=1000)
    assert SigninLimitsConfig(**limits.model_dump()) == limits
    assert limits.address_limit == 1000


def test_who_is_signed_in_is_not_concerned(platform):  # noqa: F811
    app = platform(failures_per_account=3, failures_per_address=5)
    known = _browser(app, HERE)
    assert _login(known).status_code == 200
    # Confirming one's own password adds nothing to it.
    assert _codes(_login(known, "wrong") for _ in range(3)) == [401] * 3
    assert _try_many(_browser(app, HERE), 5) == [401] * 5
    assert _login(known, email=BEA).status_code == 429


def test_who_is_signed_in_can_still_confirm_their_password(platform):  # noqa: F811
    app = platform(failures_per_address=5)
    known = _browser(app, HERE)
    assert _login(known).status_code == 200
    _try_many(_browser(app, HERE), 5)
    assert _login(known, email=BEA).status_code == 429
    assert _login(known).status_code == 200


def test_the_password_of_an_app_is_counted_apart(platform):  # noqa: F811
    here = _browser(platform(failures_per_address=5), HERE)
    _try_many(here, 5)
    assert _login(here).status_code == 429
    assert _shared(here).status_code == 200


@pytest.mark.parametrize(
    "peer, forwarded",
    [
        ("10.0.0.1", HERE),
        ("10.0.0.1", None),
        ("127.0.0.1", None),
        ("::1", None),
        ("a socket", None),
    ],
)
def test_it_is_off_where_a_proxy_may_make_all_clients_one(
    platform,  # noqa: F811
    peer,
    forwarded,
):
    """Else anybody could keep everybody from signing in."""
    headers = {"x-forwarded-for": forwarded} if forwarded else {}
    app = platform(failures_per_address=5)
    proxied = TestClient(app, client=(peer, 1), headers=headers)
    assert _try_many(proxied, 6) == [401] * 6
    assert _login(proxied).status_code == 200


def _request(peer, *forwarded):
    lines = [(b"x-forwarded-for", line.encode()) for line in forwarded]
    client = (peer, 1) if peer else None
    return Request({"type": "http", "client": client, "headers": lines})


@pytest.mark.parametrize(
    "trusted, unix, request_, everybody",
    [
        ([], False, _request(HERE), False),
        ([], False, _request("::ffff:" + HERE), False),
        ([], False, _request("2606:4700::1"), False),
        ([], False, _request("64:ff9b::808:808"), True),
        ([], False, _request(None), True),
        ([], True, _request(None), True),
        ([], True, _request(None, HERE), False),
        (["127.0.0.1"], False, _request("127.0.0.1", HERE), False),
        (["127.0.0.1"], False, _request("127.0.0.1", f"{HERE}, unknown"), True),
        (["127.0.0.1"], False, _request("127.0.0.1", f"{HERE}, 10.0.0.5"), True),
        (["10.0.0.0/8"], False, _request("10.0.0.1", "10.0.0.9"), True),
        (["1.1.1.0/24"], False, _request("1.1.1.7"), True),
        (["1.1.1.0/24"], False, _request("1.1.1.7", HERE), False),
    ],
)
def test_whose_address_may_be_everybody_s(trusted, unix, request_, everybody):
    config = SimpleNamespace(trusted_proxies=trusted, trust_unix_socket=unix)
    _client_ip, is_everybody = _make_client_readers(config)
    assert is_everybody(request_) is everybody


def test_an_address_that_a_client_only_claims_does_not_turn_it_off(platform):  # noqa: F811
    """A client of the internet, that is: one on a private network is not limited."""
    app = platform(failures_per_address=5)
    claims = {"x-forwarded-for": "10.0.0.1"}
    direct = TestClient(app, client=(HERE, 1), headers=claims)
    _try_many(direct, 5)
    assert _login(direct).status_code == 429


def test_the_workers_of_one_platform_share_it(platform):  # noqa: F811
    first, second = (_browser(platform(failures_per_address=5), HERE) for _ in range(2))
    _try_many(first, 5)
    assert _login(second).status_code == 429


def test_the_log_says_once_that_an_address_is_refused(platform, caplog):  # noqa: F811
    here = _browser(platform(failures_per_account=2, failures_per_address=5), HERE)

    def said():
        return [r for r in caplog.records if "failures_per_address" in r.getMessage()]

    with caplog.at_level(logging.WARNING, logger="enlace_auth"):
        assert _codes(_login(here, "wrong") for _ in range(3)) == [401, 401, 429]
        assert not said()  # one account's own limit, that was
        _try_many(here, 5)
    assert len(said()) == 1 and HERE not in said()[0].getMessage()


def test_a_router_built_by_hand_has_it_only_when_asked():
    app = FastAPI()
    app.include_router(
        make_auth_router(session_store=SessionStore({}), user_store={}, signing_key="k")
    )
    browser = TestClient(app, client=(HERE, 1))
    codes = {
        browser.post(
            "/auth/login", json={"email": f"p{n}@example.com", "password": "wrong"}
        ).status_code
        for n in range(302)
    }
    assert codes == {401}
