"""Screening chosen handles: whole-token matches, held for review, never refused."""

import pytest

from enlace_auth.handles import HandleError, HandleRegistry, default_screen
from enlace_auth.handles.screen import Screen, load_words

DAY = 86400


class Clock:
    def __init__(self, t: float = 1000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


def _reg(clock=None, screen=None):
    return HandleRegistry(
        {},
        {},
        account_exists=lambda a: True,
        clock=clock or Clock(),
        screen=screen or Screen(words={"shit", "badword"}, substrings={"admin"}),
    )


@pytest.mark.parametrize(
    "name", ["sussex", "scunthorpe", "analyst", "assassin", "classic", "shiitake"]
)
def test_substrings_of_words_are_not_flagged(name):
    assert default_screen()(name) is None


@pytest.mark.parametrize("name", ["shit", "sh1t", "big.shit", "shit42", "42shit"])
def test_whole_tokens_are_flagged_after_the_fold(name):
    assert default_screen()(name)


def test_the_allowlist_and_extras():
    s = default_screen(extra_words=["frobnicate"], extra_allow=["pau"])
    assert s("pau.garcia") is None and s("frobnicate")
    assert "pau" not in Screen(words={"pau"}, allow={"pau"}).words


def test_the_shipped_lists_load():
    assert len(load_words()) > 500


def test_a_flagged_name_is_held_not_refused_and_not_published():
    clock = Clock()
    reg = _reg(clock)
    reg.claim("ann@example.com", "ann")
    clock.t += 31 * DAY
    with pytest.raises(HandleError) as err:
        reg.claim("ann@example.com", "badword")
    assert err.value.code == "review"
    assert reg.handle_of("ann@example.com") == "ann"  # keeps her name
    assert reg.pending_of("ann@example.com")["handle"] == "badword"
    assert not reg.is_free("badword")  # nobody else takes it meanwhile
    assert reg.is_free("badword", account="ann@example.com")
    assert reg.resolve("badword") is None
    with pytest.raises(HandleError) as err:
        reg.claim("bob@example.com", "badword")
    assert err.value.code == "taken"
    [row] = reg.pending_reviews()
    assert row["account"] == "ann@example.com" and row["current"] == "ann"


def test_accents_are_removed_not_dropped_and_short_entries_match_whole_names():
    s = Screen(words={"coño", "s&m", "étron", "blow job"})
    assert s("cono") and s("big.cono")  # as people type it
    assert s("tron.fan") is None  # not a leftover of "étron"
    assert s("etron")
    assert s("sm") and s("sm.jones") is None  # two letters: whole name only
    assert s("my.blow.job") and s("blowjob")  # multi-word: adjacent pieces
    assert Screen(words={"badword"})("a.b.c.d.e.f.g.h.i.j.badword")  # no piece cap
    assert Screen(words={"badword"})("a1b2c3d4e5f6g7h8i9j0k1badword")


def test_a_leftover_review_mark_on_her_own_name_does_not_screen_it():
    clock = Clock()
    reg = _reg(clock)
    reg.claim("ann@example.com", "badword", force=True)
    reg.handles["badword"]["review"] = True  # an approve died before clearing it
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "ann")
    clock.t += 31 * DAY
    assert reg.claim("ann@example.com", "badword")["handle"] == "badword"


def test_staff_words_match_as_tokens_or_at_the_ends():
    s = Screen(substrings={"admin", "official"})
    assert s("official.thor") and s("officialthor") and s("thor_admin")
    assert s("badminton") is None


def test_a_name_the_account_already_holds_is_not_screened():
    clock = Clock()
    reg = _reg(clock, screen=Screen(words={"staff"}))
    reg.admin_rename("bob@example.com", "bob.staff")  # public before screening
    assert reg.claim("bob@example.com", "Bob.Staff")["handle"] == "bob.staff"
    clock.t += 31 * DAY
    reg.claim("bob@example.com", "robert")
    clock.t += 31 * DAY  # taking back his quarantined name: not screened either
    assert reg.claim("bob@example.com", "bob.staff")["handle"] == "bob.staff"


def test_rejecting_or_replacing_never_frees_a_live_or_quarantined_name():
    clock = Clock()
    reg = _reg(clock)
    reg.claim("ann@example.com", "annie")
    clock.t += 31 * DAY
    reg.claim("ann@example.com", "ann")  # "annie" quarantined, hers
    clock.t += 31 * DAY
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")
    reg.reject("ann@example.com")
    assert reg.handle_of("ann@example.com") == "ann"
    assert not reg.is_free("annie") and not reg.is_free("ann")
    assert reg.resolve("annie") == {"handle": "ann", "renamed_from": "annie"}


def test_an_approve_that_died_after_its_first_write_keeps_the_name_held():
    reg = _reg()
    reg.ensure("ann@example.com")
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")
    real = reg.owners

    class Dies(dict):
        def __setitem__(self, k, v):
            raise RuntimeError("killed")

    reg.owners = Dies(real)
    with pytest.raises(RuntimeError):
        reg.approve("ann@example.com")
    reg.owners = real
    assert not reg.is_free("badword")  # still held for her
    assert reg.pending_of("ann@example.com")["handle"] == "badword"
    assert reg.approve("ann@example.com")["handle"] == "badword"  # the retry works
    assert "review" not in reg.handles["badword"]


def test_a_blocking_reject_writes_the_block_first():
    reg = _reg()
    reg.ensure("ann@example.com")
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")
    real = reg.owners

    class Dies(dict):
        def __setitem__(self, k, v):
            raise RuntimeError("killed")

    reg.owners = Dies(real)
    with pytest.raises(RuntimeError):
        reg.reject("ann@example.com", block=True)
    reg.owners = real
    assert not reg.is_free("badword")
    assert not reg.is_free("badword", account="ann@example.com")


def test_the_check_says_review_and_suggestions_skip_flagged_names():
    reg = _reg(screen=Screen(words={"badword"}, substrings={"zz"}))
    c = reg.check("badword")
    assert c["available"] and c["code"] == "review"
    assert c["problem"] is None and c["note"]
    assert c["suggestions"] == []  # badword1 ... hold the same token
    c = reg.check("zzz")  # a substring hit: its suggestions are flagged too
    assert c["code"] == "review" and c["suggestions"] == []
    reg.claim("bob@example.com", "taken.name")
    taken = reg.check("taken.name")
    assert taken["code"] == "taken" and taken["suggestions"]


def test_approve_publishes_and_counts_as_her_change():
    clock = Clock()
    reg = _reg(clock)
    reg.claim("ann@example.com", "ann")
    clock.t += 31 * DAY
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")
    clock.t += 40 * DAY  # the review took a while: no cooldown recheck
    assert reg.approve("ann@example.com")["handle"] == "badword"
    assert reg.handle_of("ann@example.com") == "badword"
    assert reg.pending_of("ann@example.com") is None
    assert reg.notice_of("ann@example.com")["kind"] == "approved"
    assert reg.resolve("ann") == {"handle": "badword", "renamed_from": "ann"}
    with pytest.raises(HandleError) as err:
        reg.claim("ann@example.com", "other")
    assert err.value.code == "cooldown"  # the approval was her change
    with pytest.raises(HandleError) as err:
        reg.approve("ann@example.com")
    assert err.value.code == "no-review"


def test_the_cooldown_applies_when_choosing_a_flagged_name():
    clock = Clock()
    reg = _reg(clock)
    reg.claim("ann@example.com", "ann")
    clock.t += DAY
    with pytest.raises(HandleError) as err:
        reg.claim("ann@example.com", "badword")
    assert err.value.code == "cooldown"
    assert reg.pending_of("ann@example.com") is None


def test_reject_frees_or_blocks_and_costs_no_cooldown():
    clock = Clock()
    reg = _reg(clock)
    reg.claim("ann@example.com", "ann")
    clock.t += 31 * DAY
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")
    assert reg.reject("ann@example.com", reason="Not ok")
    assert reg.is_free("badword") and reg.pending_of("ann@example.com") is None
    assert reg.notice_of("ann@example.com")["kind"] == "rejected"
    assert reg.claim("ann@example.com", "fine")["handle"] == "fine"  # no cooldown
    assert not reg.reject("ann@example.com")
    clock.t += 31 * DAY
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")
    reg.reject("ann@example.com", block=True)
    assert not reg.is_free("badword")


def test_choosing_another_name_lets_the_held_one_go():
    clock = Clock()
    reg = _reg(clock)
    reg.ensure("ann@example.com")
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")  # a first choice, held
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "shit")  # a second held name replaces it
    assert reg.is_free("badword")
    assert reg.claim("ann@example.com", "annie")["handle"] == "annie"
    assert reg.is_free("shit") and reg.pending_of("ann@example.com") is None


def test_admins_and_private_defaults_are_not_screened():
    reg = _reg()
    assert reg.ensure("admin.person@example.com")["handle"] == "admin.person"
    assert reg.admin_rename("bob@example.com", "badword")["handle"] == "badword"


def test_a_held_name_survives_sweeps_and_goes_with_the_account():
    clock = Clock()
    reg = _reg(clock)
    with pytest.raises(HandleError):
        reg.claim("ann@example.com", "badword")
    clock.t += 400 * DAY
    reg.sweep()
    reg.sweep()
    assert reg.pending_of("ann@example.com")["handle"] == "badword"
    reg.release_account("ann@example.com")
    assert reg.is_free("badword") and reg.pending_reviews() == []


def test_a_half_written_hold_counts_for_nothing():
    reg = _reg()
    reg.claim("ann@example.com", "ann")
    reg.handles["badword"] = {
        "handle": "badword",
        "account": "ann@example.com",
        "at": 0,
        "released_at": None,
        "review": True,
    }  # step 1 landed, the record never did
    assert reg.pending_of("ann@example.com") is None
    assert reg.pending_reviews() == []
    assert reg.is_free("badword")


#: SHA-256 of each list at the pinned upstream commit (see the NOTICE).
_UPSTREAM_SHA256 = {
    "de": "ebe44d7772897390e27f7bec412fdcdf0efc294e4db157f8487c4cd8d4fabd55",
    "en": "af851ecef1d5f212caba17339b12ac39cc2fef7d78c74876f67237644fcee8bd",
    "es": "073334261cc2e7c08339faefd2f19f9623e8240a0ac18fe2a26c368b897496ce",
    "fr": "79763a705e08256b393952852bb63aa903f4485e0ef02f70735f5e50efff213c",
    "it": "d413f41018d58aa79d2c4809d0161f29ffd5652c4dc34c5b7b9ade680ee5599a",
    "nl": "8298ba0cdc3ca9a1989c349b8ad0148e4504c2804f2f2fb6c2f52bfb39c5ae71",
    "pt": "05ef524b0bb7f83f87257f6ec4dabf70e16b8bb6930f769fb93deaf608ff196d",
}


@pytest.mark.parametrize("lang", sorted(_UPSTREAM_SHA256))
def test_the_lists_are_byte_identical_to_upstream(lang):
    import hashlib
    from importlib.resources import files

    data = (
        files("enlace_auth.handles") / "data" / "offensive" / f"{lang}.txt"
    ).read_bytes()
    assert hashlib.sha256(data).hexdigest() == _UPSTREAM_SHA256[lang]
