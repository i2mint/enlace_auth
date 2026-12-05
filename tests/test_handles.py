"""Handles (usernames): the registry's rules, its races, and the platform surface.

The email is the account's private key; the handle is what others see. So beside
the rules, every route test also checks that no email comes back.
"""

from __future__ import annotations

import textwrap
import threading

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.handles import (
    HandleError,
    HandleRegistry,
    file_lock,
    handle_problem,
    normalize,
    uniqueness_key,
)
from enlace_auth.stores import make_file_store_factory
from tests.test_admin import _seed_account

DAY = 86400.0


class Clock:
    def __init__(self, t: float = 1000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


def _registry(clock=None, **kw) -> HandleRegistry:
    return HandleRegistry(
        {}, {}, account_exists=lambda a: True, clock=clock or Clock(), **kw
    )


# ----------------------------------------------------------------- the rules


@pytest.mark.parametrize(
    "typed, stored",
    [
        ("ThorWhalen", "thorwhalen"),
        ("@ann", "ann"),
        ("ｊｏｅ", "joe"),
        (" a.b ", "a.b"),
    ],
)
def test_input_is_normalised_before_it_is_judged(typed, stored):
    assert normalize(typed) == stored


@pytest.mark.parametrize(
    "handle", ["аdmin", "jоe", "thor whalen", "_ann", "ann.", "a..b", "1234", "ab"]
)
def test_invalid_handles_are_refused(handle):
    # The first two hold a Cyrillic letter: ASCII-only removes confusables outright.
    assert handle_problem(normalize(handle)) is not None


def test_default_is_the_local_part_then_numbered_suffixes():
    reg = _registry()
    got = []
    for i in range(12):  # each one published before the next account arrives
        account = f"sam@example{i}.com"
        assert reg.record_of(account) is None
        default = reg.ensure(account)
        assert default["chosen"] is False
        got.append(reg.claim(account, default["handle"])["handle"])
    assert got == ["sam"] + [f"sam{i}" for i in range(1, 12)]


def test_lookalikes_cannot_pose_as_a_name():
    reg = _registry()
    reg.claim("thor@example.com", "thorwhalen")
    for fake in ("th0rwhalen", "thor.whalen", "Thor-Whalen"):
        assert reg.check(fake)["code"] == "taken"


def test_separators_do_not_make_a_new_name():
    reg = _registry()
    reg.claim("john.smith@example.com", "john.smith")
    assert reg.ensure("johnsmith@example.org")["handle"] == "johnsmith1"
    check = reg.check("john_smith")
    assert check["code"] == "taken" and check["suggestions"]


def test_plus_tag_and_accents_never_reach_the_handle():
    reg = _registry()
    assert reg.ensure("José+shop@example.com")["handle"] == "jose"


def test_reserved_and_group_names_are_refused_unless_forced():
    reg = _registry(policy=_registry().policy.with_reserved(["family"]))
    for name in ("admin", "Family", "no.reply"):
        with pytest.raises(HandleError) as e:
            reg.claim("a@example.com", name)
        assert e.value.code == "reserved"
    assert reg.claim("a@example.com", "family", force=True)["handle"] == "family"


# ------------------------------------------------------- choice and renames


def test_first_choice_is_free_then_renames_wait_for_the_cooldown():
    clock = Clock()
    reg = _registry(clock)
    reg.ensure("ann@example.com")
    assert reg.claim("ann@example.com", "AnnPlays") == {
        "handle": "annplays",
        "chosen": True,
    }
    with pytest.raises(HandleError) as e:
        reg.claim("ann@example.com", "annsings")
    assert e.value.code == "cooldown"
    clock.t += 31 * DAY
    assert reg.claim("ann@example.com", "annsings")["handle"] == "annsings"


def test_confirming_the_default_keeps_it_and_marks_it_chosen():
    reg = _registry()
    reg.ensure("ann@example.com")
    assert reg.claim("ann@example.com", "ANN") == {"handle": "ann", "chosen": True}


def test_a_renamed_name_redirects_and_is_held_for_its_quarantine():
    clock = Clock()
    reg = _registry(clock)
    reg.claim("ann@example.com", "first")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "second")
    assert reg.resolve("first") == {"handle": "second", "renamed_from": "first"}
    assert reg.account_of("first") is None
    with pytest.raises(HandleError) as e:
        reg.claim("bob@example.com", "first")
    assert e.value.code == "taken"
    clock.t += 91 * DAY
    assert reg.resolve("first") is None
    assert reg.claim("bob@example.com", "first")["handle"] == "first"


def test_deleting_an_account_erases_its_email_and_holds_its_name():
    clock = Clock()
    reg = _registry(clock)
    reg.claim("ann@example.com", "annplays")
    assert reg.release_account("ann@example.com") == 1
    assert "ann@example.com" not in reg.owners
    assert all(e.get("account") is None for e in reg.handles.values())
    assert reg.resolve("annplays") is None
    assert not reg.is_free("annplays")
    clock.t += 91 * DAY
    assert reg.is_free("annplays")
    assert reg.sweep() == 1


def test_unknown_accounts_get_no_handle():
    reg = HandleRegistry({}, {}, account_exists=lambda a: a == "real@example.com")
    assert reg.ensure("ghost@example.com", missing_ok=True) is None
    with pytest.raises(HandleError):
        reg.claim("ghost@example.com", "ghost")
    assert reg.ensure("real@example.com")["handle"] == "real"
    assert list(reg.owners) == ["real@example.com"]


def test_an_unconfirmed_default_is_private_and_gives_way():
    reg = _registry()
    reg.ensure("ann@example.com")
    assert reg.handle_of("ann@example.com") is None
    assert reg.account_of("ann") is None and reg.resolve("ann") is None
    assert reg.check("ann")["available"]  # the check does not reveal it either
    assert reg.claim("bob@example.com", "ann")["handle"] == "ann"
    # ann's default moves on when next read, and confirming the old one is refused
    with pytest.raises(HandleError) as e:
        reg.claim("ann@example.com", "ann")
    assert e.value.code == "taken" and e.value.suggestions
    assert reg.ensure("ann@example.com") == {"handle": "ann1", "chosen": False}
    assert reg.account_of("ann") == "bob@example.com"


def test_another_accounts_private_default_tells_nothing():
    # Review finding: avoiding others' private defaults leaked their local parts.
    reg = _registry()
    reg.ensure("jsmith@example.com")  # the victim, never confirmed
    assert reg.ensure("jsm1th@example.org")["handle"] == "jsm1th"  # same key, no hint
    reg2 = _registry()
    assert reg2.ensure("jsm1th@example.org")["handle"] == "jsm1th"


# ------------------------------------------------------------------- races


def test_concurrent_defaults_never_share_a_name(tmp_path):
    factory = make_file_store_factory(str(tmp_path))
    lock = file_lock(tmp_path / "handles.lock")

    def registry():  # one per thread, like one per worker process
        return HandleRegistry(
            factory("handles"),
            factory("handle_owners"),
            lock=lock,
            account_exists=lambda a: True,
        )

    accounts = [f"kim@example{i}.com" for i in range(16)]
    got = {}
    barrier = threading.Barrier(len(accounts))

    def claim(account):
        reg = registry()
        barrier.wait()
        try:
            got[account] = reg.claim(account, "kim")["handle"]
        except HandleError as e:
            got[account] = e.code

    threads = [threading.Thread(target=claim, args=(a,)) for a in accounts]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(got.values()) == ["kim"] + ["taken"] * 15
    reg = registry()
    winner = reg.account_of("kim")
    assert got[winner] == "kim"
    assert [a for a in accounts if reg.handle_of(a)] == [winner]


def test_an_interrupted_rename_leaves_a_stale_entry_that_reads_as_free():
    reg = _registry()
    reg.claim("ann@example.com", "annplays")
    # a write of handles[] that never reached owners[] (a crash in between)
    reg.handles["ghost"] = {"handle": "ghost", "account": "ann@example.com"}
    assert reg.account_of("ghost") is None
    assert reg.claim("bob@example.com", "ghost")["handle"] == "ghost"


class _Crash(Exception):
    pass


class _CrashOn(dict):
    """A mapping that dies on the n-th write: a worker killed mid-claim."""

    def __init__(self, at: int):
        super().__init__()
        self.writes, self.at = 0, at

    def __setitem__(self, key, value):
        self.writes += 1
        if self.writes == self.at:
            raise _Crash(key)
        super().__setitem__(key, value)

    def __delitem__(self, key):
        self.writes += 1
        if self.writes == self.at:
            raise _Crash(key)
        super().__delitem__(key)


@pytest.mark.parametrize("where, at", [("handles", 1), ("handles", 2), ("owners", 1)])
def test_no_crash_point_in_a_rename_makes_two_owners_or_frees_a_name(where, at):
    clock = Clock()
    reg = _registry(clock)
    reg.claim("ann@example.com", "first")
    clock.t += 31 * DAY
    crashing = _CrashOn(at)
    crashing.update(getattr(reg, where))
    crashing.writes = 0
    setattr(reg, where, crashing)
    with pytest.raises(_Crash):
        reg.claim("ann@example.com", "second")
    after = HandleRegistry(
        dict(reg.handles), dict(reg.owners), account_exists=lambda a: True, clock=clock
    )
    with pytest.raises(HandleError):  # "first" is never free for someone else
        after.claim("bob@example.com", "first")
    published = [h for h in ("first", "second") if after.account_of(h)]
    assert len(published) <= 1
    # and the account recovers by confirming again
    after.claim("ann@example.com", after.ensure("ann@example.com")["handle"])
    assert after.handle_of("ann@example.com") in ("first", "second")


def test_an_interrupted_deletion_publishes_nothing_twice():
    clock = Clock()
    reg = _registry(clock)
    reg.claim("carol@example.com", "carol")
    crashing = _CrashOn(1)  # dies deleting the record, after the entry was released
    crashing.update(reg.owners)
    crashing.writes = 0
    reg.owners = crashing
    with pytest.raises(_Crash):
        reg.release_account("carol@example.com")
    assert reg.handle_of("carol@example.com") is None
    clock.t += 91 * DAY
    assert reg.claim("dave@example.com", "carol")["handle"] == "carol"
    assert reg.handle_of("carol@example.com") is None


def test_an_account_deleted_before_the_claim_gets_the_lock_keeps_nothing():
    alive = {"erin@example.com"}
    reg = HandleRegistry({}, {}, account_exists=alive.__contains__)

    class Interleave:
        def __enter__(self):
            alive.discard("erin@example.com")  # the deleter ran first

        def __exit__(self, *exc):
            return False

    reg._lock = Interleave
    with pytest.raises(HandleError) as e:
        reg.claim("erin@example.com", "erin")
    assert e.value.code == "no-account"
    assert reg.owners == {} and reg.handles == {}


def test_lookups_of_malformed_input_never_reach_the_store():
    reg = _registry()
    for bad in ("victim/x", "../etc", "a" * 500, ""):
        assert reg.account_of(bad) is None and reg.resolve(bad) is None


@pytest.mark.parametrize(
    "lengths",
    [{"min_length": 20, "max_length": 12}, {"max_length": 5}, {"min_length": 9}],
)
def test_lengths_the_search_could_not_satisfy_are_refused(lengths):
    from enlace_auth.config import coerce_auth_config

    with pytest.raises(Exception):
        coerce_auth_config({"handles": lengths})


def test_a_crowded_base_ends_the_search():
    from enlace_auth.handles import HandlePolicy

    policy = HandlePolicy(max_sequential=2, random_tries=3)
    reg = HandleRegistry({}, {}, policy=policy, account_exists=lambda a: True)
    for name in ("zed", "zed1", "zed2"):
        reg.claim(f"{name}@example.org", name)
    import enlace_auth.handles.core as core

    real = core.random.randint
    core.random.randint = lambda a, b: 111111
    try:
        reg.claim("other@example.org", "zed111111")
        with pytest.raises(HandleError) as e:
            reg.ensure("zed@example.com")
        assert e.value.code == "exhausted"
    finally:
        core.random.randint = real


# ------------------------------------------------------- the platform surface

KEY = "handles-test-key-32bytes-minimum!!"
_SERVER = textwrap.dedent(
    """
    from fastapi import FastAPI, Request
    app = FastAPI()
    @app.get("/by")
    def by(owner: str, request: Request):
        return {"handle": request.state.handles.handle_of(owner)}
    @app.get("/mine")
    def mine(request: Request):
        return {"handle": request.state.handles.handle_of(request.state.user_id)}
    """
).strip()


@pytest.fixture
def platform(tmp_path, monkeypatch):
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    apps = tmp_path / "apps"
    (apps / "market").mkdir(parents=True)
    (apps / "market" / "server.py").write_text(_SERVER)
    (apps / "market" / "app.toml").write_text('access = "protected:user"\n')
    root = tmp_path / "platform"
    for email in ("ann@example.com", "ann@example.org", "bob@example.com"):
        _seed_account(root, email, "a-long-enough-password")

    def make(**handles) -> TestClient:
        config = PlatformConfig(
            apps_dir=apps,
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(root)},
                "groups": {"family": ["bob@example.com"]},
                "handles": handles,
            },
            stores={"user_data": {"backend": "file", "path": str(tmp_path / "ud")}},
        )
        return TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))

    return make


def _sign_in(client, email):
    csrf = {"X-CSRF-Token": client.get("/auth/csrf").json()["csrf"]}
    r = client.post(
        "/auth/login",
        json={"email": email, "password": "a-long-enough-password"},
        headers=csrf,
    )
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": client.get("/auth/csrf").json()["csrf"]}


def _no_email(response):
    assert "@example." not in response.text, response.text


def test_routes_need_a_signed_in_account(platform):
    client = platform()
    for path in (
        "/auth/handles/me",
        "/auth/handles/check?handle=x",
        "/auth/handles/ann",
    ):
        assert client.get(path).status_code == 401


def test_first_run_flow_over_http(platform):
    client = platform()
    csrf = _sign_in(client, "ann@example.com")
    me = client.get("/auth/handles/me")
    assert me.json() == {"handle": "ann", "chosen": False}
    _no_email(me)

    check = client.get("/auth/handles/check", params={"handle": "Family"})
    assert check.json()["code"] == "reserved"  # an [auth.groups] name
    check = client.get("/auth/handles/check", params={"handle": "Ann.Plays"})
    assert check.json()["available"] and check.json()["handle"] == "ann.plays"

    assert (
        client.post("/auth/handles/me", json={"handle": "annplays"}).status_code == 403
    )
    r = client.post("/auth/handles/me", json={"handle": "annplays"}, headers=csrf)
    assert r.json() == {"handle": "annplays", "chosen": True}
    _no_email(r)

    other = platform()
    csrf2 = _sign_in(other, "ann@example.org")
    r = other.post("/auth/handles/me", json={"handle": "ann_plays"}, headers=csrf2)
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "taken" and r.json()["detail"]["suggestions"]
    _no_email(r)
    found = other.get("/auth/handles/AnnPlays")
    assert found.json() == {"handle": "annplays"}
    _no_email(found)
    assert other.get("/auth/handles/nobody-here").status_code == 404


def test_apps_read_handles_from_request_state(platform):
    client = platform()
    csrf = _sign_in(client, "bob@example.com")
    assert client.get("/api/market/mine").json() == {"handle": None}  # not chosen yet
    client.post("/auth/handles/me", json={"handle": "bob"}, headers=csrf)
    assert client.get("/api/market/mine").json() == {"handle": "bob"}
    by = client.get("/api/market/by", params={"owner": "ann@example.com"})
    assert by.json() == {"handle": None}
    ghost = client.get("/api/market/by", params={"owner": "ghost@example.com"})
    assert ghost.json() == {"handle": None}


def test_the_check_and_the_lookup_are_rate_limited(platform):
    client = platform(check_per_minute=3)
    _sign_in(client, "bob@example.com")
    codes = [
        client.get("/auth/handles/check", params={"handle": f"bob{i}"}).status_code
        for i in range(3)
    ] + [client.get("/auth/handles/someone").status_code]
    assert codes == [200, 200, 200, 429]


def test_disabled_handles_mount_nothing(platform):
    client = platform(enabled=False)
    _sign_in(client, "bob@example.com")
    assert client.get("/auth/handles/me").status_code == 404


def test_deleting_an_account_erases_its_handle_even_with_handles_off(
    platform, monkeypatch
):
    import enlace_auth.auth.accounts as accounts

    seen = {}
    real = accounts.make_account_deleter

    def spy(**kw):
        seen.update(kw)
        return real(**kw)

    monkeypatch.setattr(accounts, "make_account_deleter", spy)
    platform(enabled=False)
    assert seen["handles"] is not None  # turned off, it still erases what it kept


def test_a_long_minimum_with_a_short_local_part_ends_the_search():
    from enlace_auth.handles import HandlePolicy

    policy = HandlePolicy(min_length=7, max_sequential=3, random_tries=5)
    reg = HandleRegistry({}, {}, policy=policy, account_exists=lambda a: True)
    record = reg.ensure("bo@example.com")  # bo1..bo3 too short: the random tail fits
    assert len(record["handle"]) >= 7


def test_names_forgotten_after_many_renames_lose_their_account():
    clock = Clock()
    reg = _registry(clock, rename_cooldown_seconds=0)
    for i in range(25):
        reg.claim("ann@example.com", f"name{chr(97 + i)}x")
    reg.release_account("ann@example.com")
    assert all(e.get("account") is None for e in reg.handles.values())


def test_a_transliterator_makes_a_base_from_a_non_latin_local_part():
    from enlace_auth.handles import base_from_email

    assert base_from_email("иван@example.com", transliterate=lambda t: "ivan") == "ivan"
    # Without one, such a local part still falls back (and a Latin one is unchanged).
    assert base_from_email("jose@example.com", transliterate=str) == "jose"


def test_anyascii_is_used_when_installed():
    pytest.importorskip("anyascii")
    from enlace_auth.handles import base_from_email

    assert base_from_email("Иван.Петров@example.com") == "ivan.petrov"


# --- the two crash-only residuals of #112 (#113) -------------------------------------


def _crash_rename_at(clock, where, at):
    """``ann`` holds ``first``; a rename to ``second`` dies at write *at* of *where*."""
    reg = _registry(clock)
    reg.claim("ann@example.com", "first")
    clock.t += 31 * DAY
    crashing = _CrashOn(at)
    crashing.update(getattr(reg, where))
    crashing.writes = 0
    setattr(reg, where, crashing)
    with pytest.raises(_Crash):
        reg.claim("ann@example.com", "second")
    return HandleRegistry(
        dict(reg.handles), dict(reg.owners), account_exists=lambda a: True, clock=clock
    )


def test_a_rename_that_died_mid_way_still_starts_the_cooldown():
    clock = Clock()
    after = _crash_rename_at(clock, "owners", 1)  # entries written, record not
    with pytest.raises(HandleError) as err:
        after.claim("ann@example.com", "third")
    assert err.value.code == "cooldown"
    assert "keep @first" in err.value.message
    # confirming the name it still holds is not a change, so it is not refused
    assert after.claim("ann@example.com", "first")["handle"] == "first"


def test_retrying_the_rename_that_died_finishes_it():
    clock = Clock()
    after = _crash_rename_at(clock, "owners", 1)
    assert after.claim("ann@example.com", "second")["handle"] == "second"
    assert after.resolve("first") == {"handle": "second", "renamed_from": "first"}


def test_a_crash_before_anything_changed_leaves_the_cooldown_as_it_was():
    clock = Clock()
    after = _crash_rename_at(clock, "handles", 1)  # nothing was written
    assert after.claim("ann@example.com", "third")["handle"] == "third"


def test_the_sweep_removes_a_half_written_claim_and_its_email():
    clock = Clock()
    after = _crash_rename_at(clock, "owners", 1)  # "second" names ann, never public
    stale = uniqueness_key("second")
    assert after.handles[stale]["account"] == "ann@example.com"
    assert after.sweep() == 0  # kept a day, for a retry or a repair
    clock.t += DAY
    assert after.sweep() == 1
    assert stale not in after.handles
    assert uniqueness_key("first") in after.handles  # the quarantined name stays


def test_deleting_the_account_erases_a_half_written_claim_too():
    clock = Clock()
    after = _crash_rename_at(clock, "owners", 1)
    after.release_account("ann@example.com")
    assert all(e.get("account") is None for e in after.handles.values())
    assert uniqueness_key("second") not in after.handles
    with pytest.raises(HandleError):  # the real name is still quarantined
        after.claim("bob@example.com", "first")


def test_the_sweep_leaves_live_names_and_fresh_quarantines_alone():
    clock = Clock()
    reg = _registry(clock)
    reg.claim("ann@example.com", "first")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "second")
    assert reg.sweep() == 0
    assert reg.handle_of("ann@example.com") == "second"
    assert reg.resolve("first") == {"handle": "second", "renamed_from": "first"}


def test_a_take_back_that_died_after_its_first_write_keeps_the_name_held():
    """Ann renamed ``first`` -> ``second``, then took ``first`` back; that claim
    died after writing its entry. ``first`` must stay held for the quarantine."""
    clock = Clock()
    reg = _registry(clock)
    reg.claim("ann@example.com", "first")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "second")
    clock.t += 31 * DAY
    crashing = _CrashOn(2)  # the entry for "first" lands, quarantining "second" dies
    crashing.update(reg.handles)
    crashing.writes = 0
    reg.handles = crashing
    with pytest.raises(_Crash):
        reg.claim("ann@example.com", "first")
    after = HandleRegistry(
        dict(reg.handles), dict(reg.owners), account_exists=lambda a: True, clock=clock
    )
    with pytest.raises(HandleError):
        after.claim("bob@example.com", "first")
    assert after.resolve("first") == {"handle": "second", "renamed_from": "first"}
    clock.t += 2 * DAY
    after.sweep()  # past the stale grace, inside the quarantine: still held
    with pytest.raises(HandleError):
        after.claim("bob@example.com", "first")
    assert after.claim("ann@example.com", "first")["handle"] == "first"  # the retry
    clock.t += 91 * DAY
    after.claim("ann@example.com", "third")
    clock.t += 91 * DAY
    assert after.sweep() >= 1  # "first" released then expired: free at last
    assert after.claim("bob@example.com", "first")["handle"] == "first"


def test_deleting_an_account_whose_record_is_already_gone_erases_its_entries():
    clock = Clock()
    reg = _registry(clock)
    reg.claim("ann@example.com", "first")
    del reg.owners["ann@example.com"]  # a deletion that died after the record
    reg.release_account("ann@example.com")
    assert all(e.get("account") is None for e in reg.handles.values())


def test_a_published_take_back_with_a_damaged_record_gets_the_stale_grace():
    clock = Clock()
    reg = _registry(clock)
    reg.claim("ann@example.com", "first")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "second")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "first")  # the take-back publishes
    clock.t += 100 * DAY
    good = reg.owners["ann@example.com"]
    reg.owners["ann@example.com"] = "garbage"
    assert reg.sweep() >= 0 and uniqueness_key("first") in reg.handles  # marked
    reg.owners["ann@example.com"] = good  # repaired within the grace
    assert reg.handle_of("ann@example.com") == "first"
    reg.sweep()
    assert "stale_since" not in reg.handles[uniqueness_key("first")]
    clock.t += 2 * DAY
    reg.sweep()
    assert reg.handle_of("ann@example.com") == "first"


# ---------------------------------------------------------------- admin changes


def _admin_reg():
    clock = Clock()
    return _registry(clock), clock


def test_an_admin_rename_skips_the_cooldown_and_does_not_start_one():
    reg, clock = _admin_reg()
    reg.claim("ann@example.com", "first")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "second")  # her own change: cooldown starts
    clock.t += DAY
    reg.admin_rename("ann@example.com", "third")  # within her cooldown: fine
    with pytest.raises(HandleError) as err:
        reg.claim("ann@example.com", "fourth")  # her cooldown is the one she started
    assert err.value.code == "cooldown"
    clock.t += 30 * DAY
    assert reg.claim("ann@example.com", "fourth")["handle"] == "fourth"


def test_an_admin_rename_of_a_first_choice_leaves_her_own_choice_free():
    reg, clock = _admin_reg()
    reg.ensure("ann@example.com")
    reg.admin_rename("ann@example.com", "given")
    assert reg.claim("ann@example.com", "mine")["handle"] == "mine"


def test_admin_overrides_are_separate():
    reg, clock = _admin_reg()
    with pytest.raises(HandleError) as err:
        reg.admin_rename("ann@example.com", "admin")
    assert err.value.code == "reserved"
    assert reg.admin_rename("ann@example.com", "admin", skip_reserved=True)
    reg.claim("bob@example.com", "bob")
    clock.t += DAY
    reg.admin_rename("bob@example.com", "robert")  # "bob" is quarantined for bob
    with pytest.raises(HandleError) as err:
        reg.admin_rename("cy@example.com", "bob")
    assert err.value.code == "taken"
    assert reg.admin_rename("cy@example.com", "bob", take_quarantined=True)
    with pytest.raises(HandleError):  # never a public owner's name
        reg.admin_rename("cy@example.com", "robert", take_quarantined=True)


def test_force_still_means_every_override():
    reg, clock = _admin_reg()
    reg.claim("ann@example.com", "first")
    clock.t += DAY
    reg.claim("ann@example.com", "second", force=True)
    assert reg.claim("cy@example.com", "first", force=True)["handle"] == "first"
    assert reg.claim("cy@example.com", "root", force=True)["handle"] == "root"


def test_a_moderation_rename_blocks_the_old_name_until_unblocked():
    reg, clock = _admin_reg()
    reg.claim("ann@example.com", "rude")
    reg.admin_rename("ann@example.com", "polite", block_old=True, reason="Name policy")
    assert reg.resolve("rude") is None  # no redirect to her new name
    assert not reg.is_free("rude")
    assert reg.check("rude")["available"] is False
    clock.t += 1000 * DAY
    reg.sweep()
    assert not reg.is_free("rude")  # never freed by time
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "rude")  # not even for her
    with pytest.raises(HandleError):
        reg.admin_rename("bob@example.com", "rude", take_quarantined=True)
    assert reg.blocked() == [
        {"handle": "rude", "at": clock.t - 1000 * DAY, "reason": "Name policy"}
    ]
    reg.release_account("ann@example.com")
    assert not reg.is_free("rude")  # the block outlives the account
    assert reg.unblock("RUDE") and reg.is_free("rude") and not reg.unblock("rude")


def test_an_admin_change_leaves_a_notice_until_dismissed():
    reg, clock = _admin_reg()
    reg.claim("ann@example.com", "rude")
    assert reg.notice_of("ann@example.com") is None
    reg.admin_rename("ann@example.com", "polite", reason="Name policy")
    notice = reg.notice_of("ann@example.com")
    assert notice == {
        "kind": "renamed",
        "from": "rude",
        "to": "polite",
        "at": clock.t,
        "reason": "Name policy",
    }
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "kind")  # her own change keeps it
    assert reg.notice_of("ann@example.com")["to"] == "polite"
    assert reg.dismiss_notice("ann@example.com")
    assert reg.notice_of("ann@example.com") is None
    assert not reg.dismiss_notice("ann@example.com")


def test_an_admin_release_returns_the_account_to_a_private_default():
    reg, clock = _admin_reg()
    reg.claim("ann@example.com", "annie")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "rude")  # her cooldown starts
    record = reg.admin_release("ann@example.com", reason="Name policy")
    assert record == {"handle": "ann", "chosen": False}
    assert reg.handle_of("ann@example.com") is None
    assert reg.resolve("rude") is None and not reg.is_free("rude")  # quarantined
    assert reg.notice_of("ann@example.com")["kind"] == "released"
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "rude")  # held from her too
    assert reg.claim("ann@example.com", "fresh")["handle"] == "fresh"  # no cooldown
    clock.t += 91 * DAY
    reg.sweep()
    assert reg.is_free("rude")


def test_an_admin_release_can_block_the_name():
    reg, clock = _admin_reg()
    reg.claim("ann@example.com", "rude")
    reg.admin_release("ann@example.com", block=True)
    clock.t += 1000 * DAY
    reg.sweep()
    assert not reg.is_free("rude")
    assert reg.admin_release("nobody@example.com") is None
    reg.ensure("bob@example.com")
    assert reg.admin_release("bob@example.com") is None  # no public name
    assert reg.notice_of("bob@example.com") is None


def _crash_admin(clock, action, where, at):
    """``ann`` holds ``rude``; *action* dies at write *at* of mapping *where*."""
    reg = _registry(clock)
    reg.claim("ann@example.com", "rude")
    crashing = _CrashOn(at)
    crashing.update(getattr(reg, where))
    crashing.writes = 0
    setattr(reg, where, crashing)
    with pytest.raises(_Crash):
        action(reg)
    return HandleRegistry(
        dict(reg.handles), dict(reg.owners), account_exists=lambda a: True, clock=clock
    )


@pytest.mark.parametrize("where, at", [("handles", 2), ("owners", 1)])
def test_a_moderation_rename_that_died_never_leaves_the_old_name_claimable(where, at):
    clock = Clock()
    after = _crash_admin(
        clock,
        lambda r: r.admin_rename("ann@example.com", "polite", block_old=True),
        where,
        at,
    )
    if where == "handles":  # died before the block: nothing changed publicly
        assert after.handle_of("ann@example.com") == "rude"
        after.admin_rename("ann@example.com", "polite", block_old=True)  # retry
    with pytest.raises(HandleError):
        after.claim("ann@example.com", "rude")
    assert not after.is_free("rude")
    if where == "owners":
        after.admin_rename("ann@example.com", "polite", block_old=True)  # retry ends it
    assert after.handle_of("ann@example.com") == "polite"
    assert after.notice_of("ann@example.com")["from"] == "rude"
    assert [b["handle"] for b in after.blocked()] == ["rude"]


@pytest.mark.parametrize("block", [True, False])
def test_a_release_that_died_never_leaves_the_name_to_its_account(block):
    clock = Clock()
    after = _crash_admin(
        clock,
        lambda r: r.admin_release("ann@example.com", block=block),
        "owners",
        1,
    )
    assert after.handle_of("ann@example.com") is None
    with pytest.raises(HandleError):
        after.claim("ann@example.com", "rude")
    # the admin's retry finishes it: a notice, and her next choice is a first one
    assert after.admin_release("ann@example.com", block=block)["chosen"] is False
    assert after.notice_of("ann@example.com")["from"] == "rude"
    assert after.claim("ann@example.com", "fresh")["handle"] == "fresh"


def test_an_admin_can_block_a_name_nobody_holds():
    reg, clock = _admin_reg()
    assert reg.block("@Spam", reason="Reserved") and not reg.block("spam")
    for junk in ("", "!!"):
        with pytest.raises(HandleError):
            reg.block(junk)
    assert not reg.is_free("spam")
    reg.claim("ann@example.com", "first")
    with pytest.raises(HandleError):
        reg.block("first")  # held publicly: rename first
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "second")
    assert reg.block("first")  # her quarantined name: she loses it
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "first")
