"""What ``rate_limits`` holds: names that say nothing without the signing key, nothing
that counts no more, and nothing of an account that was deleted."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pickle
import time

import pytest
from enlace.ratelimit import MappingSlidingWindowLimiter, Rate

from enlace_auth.__main__ import delete_user
from enlace_auth.auth.accounts import AccountRecords, make_account_deleter
from enlace_auth.ratelimit import (
    AccountKey,
    FailureLimit,
    RateLimits,
    SlidingWindowLimiter,
)
from enlace_auth.signup.botcheck import TimedHoneypot
from enlace_auth.stores import make_file_store_factory
from enlace_auth.stores.backends import every_key
from tests import conditions_helpers
from tests.conditions_helpers import make_platform  # noqa: F401
from tests.test_admin import _csrf, admin_client  # noqa: F401
from tests.test_cli import _make_platform_toml
from tests.test_handles import KEY as HANDLES_KEY
from tests.test_handles import _sign_in
from tests.test_handles import platform as market  # noqa: F401
from tests.test_password_attempts import (  # noqa: F401
    ANN,
    BEA,
    CSRF,
    HERE,
    KEY,
    _browser,
    _login,
    _shared,
    platform,
)
from tests.test_session_revocation import _setup_admin_and_user
from tests.test_signup import _challenge

SECRET = "a secret of this platform"


def _limits(store, now=lambda: 1000.0, secret=SECRET) -> RateLimits:
    return RateLimits(store, secret=secret, clock=now, list_keys=every_key)


def _of(account: str, what: str = "sign-in") -> AccountKey:
    return AccountKey(f"{what}:{account}", account=account)


def _reset_mail(browser, email):
    return browser.post(
        "/auth/password-reset/request", json={"email": email}, headers=CSRF
    )


def test_the_names_of_a_platform_say_nothing_without_its_key(platform, tmp_path):  # noqa: F811
    browser = _browser(platform())
    _login(browser, "wrong"), _shared(browser, "wrong"), _reset_mail(browser, ANN)
    names = list(make_file_store_factory(str(tmp_path / "platform"))("rate_limits"))
    assert len(names) == 5  # the sign-in, the app, and the mail: three counts
    known = [
        f"account:{ANN}:{HERE}",
        f"app:one:{HERE}",
        f"mail:reset:addr:{ANN}",
        f"mail:reset:ip:{HERE}",
        "mail:reset:all",
        ANN,
        HERE,
    ]
    for said in known:
        hashed = hashlib.sha256(said.encode()).hexdigest()
        assert not [n for n in names if said in n or hashed[:32] in n]


def test_a_name_depends_on_the_key_and_on_nothing_else():
    mine, same, other = {}, {}, {}
    for store, secret in ((mine, SECRET), (same, SECRET), (other, "another")):
        _limits(store, secret=secret)(_of(ANN), limit=1, window=60)
        _limits(store, secret=secret).failures(limit=1, window=60).failed(_of(ANN))
    assert set(mine) == set(same) and len(mine) == 2
    assert not set(mine) & set(other)


def test_a_limiter_without_a_secret_names_as_before():
    """Whoever counts in a store of their own keeps what it has counted."""
    before, now = {}, {}
    MappingSlidingWindowLimiter(Rate(1, 60), before).allow("k")
    MappingSlidingWindowLimiter(Rate(1, 60), before, namespace="failures").allow("k")
    SlidingWindowLimiter(now)("k", limit=1, window=60)
    FailureLimit(now, limit=1, window=60).failed("k")
    assert set(now) == set(before)


def test_a_start_clears_what_counts_no_more(platform, tmp_path):  # noqa: F811
    store = make_file_store_factory(str(tmp_path / "platform"))("rate_limits")
    now = time.time()
    old = _limits(store, lambda: now - 90, KEY)
    old(_of(ANN), limit=7, window=60)  # a rate that nothing uses any more
    old.failures(limit=7, window=60).failed(_of(ANN))
    old(_of(BEA), limit=7, window=100)
    (counting,) = [n for n in store if "_per_100.0s_" in n]
    MappingSlidingWindowLimiter(Rate(5, 3600), store).allow("named without a secret")
    store["ab" * 32] = [now]
    kept = {counting: store[counting], "not one of these": [1.0], "cd" * 32: {"a": 1}}
    store.update(kept)
    damaged = counting[:-4] + "0000"
    store[damaged] = "no times"
    assert len(store) == 8
    platform()
    assert {name: store[name] for name in store} == kept


def test_a_start_reads_so_many_and_no_more():
    store: dict = {}
    for n in range(5):
        _limits(store, lambda: 0.0)(f"ip:{n}", limit=1, window=60)
        MappingSlidingWindowLimiter(Rate(5, 3600), store).allow(f"no secret:{n}")
    # Of those it must read, and of those whose name is enough.
    assert _limits(store).sweep(at_most=3) == 3 + 3 and len(store) == 4
    assert _limits(store).sweep() == 4 and not store


def test_what_still_counts_does_not_hide_the_rest_from_every_start():
    store: dict = {}
    for n in range(20):
        _limits(store)(f"now:{n}", limit=1, window=60)
    for n in range(5):
        _limits(store, lambda: 0.0)(f"old:{n}", limit=1, window=60)
    gone = sum(_limits(store).sweep(at_most=20) for _ in range(40))
    assert gone == 5 and len(store) == 20


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_a_store_that_cannot_be_listed_does_not_stop_a_start(tmp_path, caplog):
    store = make_file_store_factory(str(tmp_path))("rate_limits")
    _limits(store, lambda: 0.0)("k", limit=1, window=60)
    folder = tmp_path / "rate_limits"
    folder.chmod(0o300)
    try:
        assert _limits(store).sweep() == 0
    finally:
        folder.chmod(0o700)
    assert "cannot be listed" in caplog.text and len(store) == 1


def test_an_entry_that_cannot_be_read_does_not_stop_a_start():
    class Unreadable(dict):
        def __getitem__(self, name):
            raise PermissionError("not yours")

    store = Unreadable()
    _limits(store, lambda: 0.0)("k", limit=1, window=60)
    assert _limits(store).sweep() == 0 and len(store) == 1


def _deleter(store, *accounts, **more):
    users = AccountRecords({a: {} for a in accounts}, {})
    limits = _limits(store)
    delete = make_account_deleter(
        user_store=users,
        credentials_changed=lambda *_, **__: None,
        forget_limits=limits.forget,
        **more,
    )
    return limits, delete, users


def test_what_an_account_counted_goes_with_it():
    store: dict = {}
    limits, delete, _ = _deleter(store, ANN, BEA)
    for account in (ANN, BEA):
        limits(_of(account), limit=1, window=60)
        limits.failures(limit=1, window=60).failed(_of(account, "password"))
    limits("ip:192.0.2.1", limit=1, window=60)
    assert delete(ANN)["rate limits"] == 2 and len(store) == 3
    assert limits(_of(ANN), limit=1, window=60)
    assert not limits(_of(BEA), limit=1, window=60)
    assert not limits("ip:192.0.2.1", limit=1, window=60)


def test_one_that_cannot_be_removed_does_not_keep_the_others():
    class Stuck(dict):
        def __delitem__(self, name):
            if name == next(iter(self)):
                raise PermissionError("not yours")
            super().__delitem__(name)

    store = Stuck()
    limits = _limits(store)
    for what in ("a", "b", "c"):
        limits(_of(ANN, what), limit=1, window=60)
    with pytest.raises(PermissionError):
        limits.forget(ANN)
    assert len(store) == 1


PUNYCODE, UNICODE = "ann@xn--bcher-kva.example", "ann@bücher.example"


def test_it_goes_in_either_spelling_of_the_address():
    store: dict = {}
    limits, delete, _ = _deleter(store, PUNYCODE)
    limits(_of(UNICODE), limit=1, window=60)
    assert delete(PUNYCODE)["rate limits"] == 1 and not store


def test_the_other_spelling_stays_when_it_is_another_account():
    store: dict = {}
    limits, delete, _ = _deleter(store, PUNYCODE, UNICODE)
    limits(_of(UNICODE), limit=1, window=60)
    assert delete(PUNYCODE)["rate limits"] == 0 and len(store) == 1


def test_an_old_key_beside_another_account_leaves_what_is_the_others():
    store: dict = {}
    limits, delete, _ = _deleter(store, "Ann@example.com", ANN)
    limits(_of(ANN), limit=1, window=60)
    assert delete("Ann@example.com")["rate limits"] == 0 and len(store) == 1


def test_an_old_key_alone_takes_what_was_typed_in_lower_case():
    store: dict = {}
    limits, delete, _ = _deleter(store, "Ann@example.com")
    limits(_of(ANN), limit=1, window=60)
    assert delete("Ann@example.com")["rate limits"] == 1 and not store


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes")
def test_a_deletion_that_could_not_clear_the_limits_is_not_finished(tmp_path):
    store = make_file_store_factory(str(tmp_path))("rate_limits")
    limits, delete, users = _deleter(store, ANN)
    limits(_of(ANN), limit=1, window=60)
    folder = tmp_path / "rate_limits"
    folder.chmod(0o300)
    try:
        assert delete(ANN)["rate limits"] is None
    finally:
        folder.chmod(0o700)
    assert users.is_being_deleted(ANN)
    assert delete(ANN)["rate limits"] == 1
    assert not users.is_being_deleted(ANN)


def test_the_admin_page_clears_them(admin_client):  # noqa: F811
    vic = "vic@example.com"
    csrf, holder = _setup_admin_and_user(admin_client, email=vic)
    root = str(admin_client.user_store_root)
    wrong = {"email": vic, "password": "wrong"}
    for client in (holder, admin_client):  # one by its session, one by its address
        r = client.post("/auth/login", json=wrong, headers=_csrf(client))
        assert r.status_code == 401
    store = make_file_store_factory(root)("rate_limits")
    before = set(store)
    r = admin_client.delete(f"/_admin/api/users/{vic}", headers=csrf)
    assert r.status_code == 200 and r.json()["removed"]["rate limits"] >= 2
    assert len(before - set(store)) == r.json()["removed"]["rate limits"]


@pytest.mark.parametrize("key", [KEY, ""], ids=["with the key", "without it"])
def test_the_command_line_clears_them(tmp_path, monkeypatch, capsys, key):
    monkeypatch.setenv("ENLACE_SIGNING_KEY", key)
    toml = _make_platform_toml(tmp_path)
    stores = make_file_store_factory(str(tmp_path / "platform_store"))
    stores("users")[ANN] = {"password_hash": "x"}
    store = stores("rate_limits")
    _limits(store, time.time, KEY)(_of(ANN), limit=1, window=60)
    delete_user(ANN, toml=str(toml))
    out = capsys.readouterr().out
    assert f"Deleted {ANN}." in out and ANN not in stores("users")
    if key:
        assert "rate limits: 1" in out and not list(store)
    else:
        assert "rate limits: not looked at, ENLACE_SIGNING_KEY is not set" in out


@pytest.mark.parametrize("key", ["", "too short"])
@pytest.mark.parametrize("said", [{"left": ["rate limits"]}, {}], ids=["left", "cut"])
def test_the_command_line_does_not_finish_without_the_key_what_waits_for_them(
    tmp_path, monkeypatch, capsys, key, said
):
    toml = _make_platform_toml(tmp_path)
    stores = make_file_store_factory(str(tmp_path / "platform_store"))
    held = {"at": 1.0, "keep_data": False, **said}
    stores("unfinished_deletions")[ANN] = held
    monkeypatch.setenv("ENLACE_SIGNING_KEY", key)
    with pytest.raises(SystemExit):
        delete_user(ANN, toml=str(toml))
    assert "rate limits: FAILED" in capsys.readouterr().out
    assert ANN in stores("unfinished_deletions")
    delete_user(ANN, toml=str(toml), give_up="rate limits")
    assert ANN not in stores("unfinished_deletions")


@pytest.mark.parametrize("path", ["login", "reset", "register", "verify"])
def test_each_count_of_an_account_goes_with_it(  # noqa: F811
    platform,  # noqa: F811
    tmp_path,
    monkeypatch,
    path,
):
    """What a request counted under an address, and nothing else, goes with it."""
    monkeypatch.setattr(TimedHoneypot, "verify", lambda *_: True)  # no waiting
    browser = _browser(platform())
    send = {
        "login": ("login", {"email": ANN, "password": "wrong"}),
        "reset": ("password-reset/request", {"email": ANN}),
        "register": ("email/start", {"email": ANN, "challenge": _challenge(browser)}),
        "verify": ("email/verify", {"email": ANN, "code": "000000"}),
    }
    where, body = send[path]
    r = browser.post(f"/auth/{where}", json=body, headers=CSRF)
    assert r.status_code < 500 and r.status_code != 404, r.text
    store = make_file_store_factory(str(tmp_path / "platform"))("rate_limits")
    limits, before = _limits(store, time.time, KEY), len(store)
    assert limits.forget(BEA) == 0
    assert limits.forget(ANN) == 1 and len(store) == before - 1


def test_the_counts_of_a_username_go_with_the_account(market, tmp_path):  # noqa: F811
    client = market(enabled=True)
    _sign_in(client, "bob@example.com")
    r = client.get("/auth/handles/check", params={"handle": "some_name"})
    assert r.status_code == 200, r.text
    store = make_file_store_factory(str(tmp_path / "platform"))("rate_limits")
    limits = _limits(store, time.time, HANDLES_KEY)
    assert limits.forget("ann@example.com") == 0
    assert limits.forget("bob@example.com") == 1


def test_the_count_of_answers_to_conditions_goes_with_the_account(
    make_platform,  # noqa: F811
):
    pytest.importorskip("enlace_conditions")
    from tests.test_conditions import _accept_all

    _accept_all(conditions_helpers.sign_in(make_platform()))
    root = str(make_platform.root / "platform")
    store = make_file_store_factory(root)("rate_limits")
    key = os.environ["ENLACE_SIGNING_KEY"]
    assert _limits(store, time.time, key).forget(conditions_helpers.ANN) == 1


def test_the_tries_at_the_password_of_an_app_outlast_the_account(platform, tmp_path):  # noqa: F811
    """They guard the app: deleting an account and making it again is no way round."""
    browser = _browser(platform())
    assert _login(browser).status_code == 200
    assert _shared(browser, "wrong").status_code == 401
    store = make_file_store_factory(str(tmp_path / "platform"))("rate_limits")
    before = len(store)
    assert before and _limits(store, time.time, KEY).forget(ANN) == 0
    assert len(store) == before


@pytest.mark.parametrize("again", [copy.copy, lambda k: pickle.loads(pickle.dumps(k))])
def test_a_key_that_is_copied_still_says_whose_it_is(again):
    assert again(_of(ANN)) == _of(ANN) and again(_of(ANN)).account == ANN


def test_an_account_named_in_a_key_changes_no_count_of_another_limiter():
    """A limiter that somebody passes in sees the text it always did."""
    assert json.dumps(_of(ANN)) == json.dumps(f"sign-in:{ANN}")
    assert {_of(ANN): 1}[f"sign-in:{ANN}"] == 1
