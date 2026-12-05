"""Display names: the free-form name beside a handle (#113)."""

from __future__ import annotations

import pytest

from enlace_auth.handles import (
    DisplayNameError,
    DisplayNames,
    HandleDirectory,
    HandleRegistry,
    display_name_problem,
    normalize_display_name,
)
from tests.test_handles import _no_email, _sign_in, platform  # noqa: F401


@pytest.mark.parametrize(
    "typed, stored",
    [
        ("  Zoë   Lee ", "Zoë Lee"),
        ("Zoë", "Zoë"),  # NFC
        ("Ann‮Lee", "AnnLee"),  # a bidi override
        ("A​nn⁠﻿", "Ann"),  # zero-width characters
        ("ㅤㅤ", ""),  # the blank "letter" used for empty names
        ("⠀", ""),  # a blank braille cell
        ("👩‍💻", "👩‍💻"),  # a joiner between two visible characters
        ("‍Ann", "Ann"),  # ... and not at an edge
        ("❤️", "❤️"),  # an emoji presentation selector after one
        ("李雷", "李雷"),
        ("e\u200b\u0301", "\u00e9"),  # NFC after the strip
        ("\u1100\u200b\u1161", "\uac00"),  # ... jamo too
        (
            "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f",
            "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f",
        ),
        ("\u845b\U000e0100", "\u845b\U000e0100"),  # an ideographic variation
        ("\U00016fe4", ""),  # visually blank
    ],
)
def test_normalising(typed, stored):
    assert normalize_display_name(typed) == stored
    assert normalize_display_name(stored) == stored  # idempotent


@pytest.mark.parametrize(
    "name, words",
    [
        ("@thor", "contain @"),
        ("\uff20thor", "contain @"),  # fullwidth
        ("Real Person @thor", "contain @"),
        ("x\ufff9y", "formatting"),  # interlinear annotation
        ("a" + "\u20dd" * 5, "accents"),  # enclosing marks count too
        ("e" + "\u0301" * 4 + "\u20dd" + "\u0301" * 4, "accents"),
        ("\u20dd\u20dd", "start with an accent"),
        ("Official", "reserved"),
        ("help  desk", "reserved"),
        ("Ann\tLee", "control"),
        ("Ann Lee", "line breaks"),
        ("", "control"),  # private use
        ("e" + "́" * 5, "accents"),
        ("x" * 51, "at most 50"),
    ],
)
def test_refused(name, words):
    assert words in (display_name_problem(name) or "")


def test_allowed():
    for name in (
        "",
        "Thor Whalen",
        "Việt Nam",
        "O'Brien-Smith",
        "e" + "\u0301" * 4,
        "Ali",
        "Me",
        "Guest",
        "Team Home",
    ):
        assert display_name_problem(name) is None, name


def _names():
    reg = HandleRegistry({}, {}, account_exists=lambda a: True)
    reg.claim("thor@example.com", "thorwhalen")
    return reg, DisplayNames({}, registry=reg)


def test_shown_only_beside_a_public_handle():
    reg, names = _names()
    reg.ensure("ann@example.com")  # a private default, not confirmed
    names.set("ann@example.com", "Ann Lee")
    assert names.own("ann@example.com") == "Ann Lee"
    assert names.display_name_of("ann@example.com") is None
    reg.claim("ann@example.com", "ann")
    assert names.display_names_of(["ann@example.com", "x@y.z"]) == {
        "ann@example.com": "Ann Lee"
    }


@pytest.mark.parametrize(
    "posing", ["thorwhalen", "ThorWhalen", "\uff54\uff48\uff4f\uff52whalen", "Admin"]
)
def test_a_name_cannot_pose_as_a_public_handle_or_a_staff_word(posing):
    reg, names = _names()
    reg.ensure("ann@example.com")
    with pytest.raises(DisplayNameError):
        names.set("ann@example.com", posing)


def test_a_shared_real_name_is_fine_beside_someone_s_handle():
    reg, names = _names()
    reg.ensure("ann@example.com")
    assert names.set("ann@example.com", "Thor Whalen") == "Thor Whalen"


def test_a_name_that_later_becomes_someone_s_handle_stops_showing():
    reg, names = _names()
    reg.claim("ann@example.com", "ann")
    reg.ensure("bob.lee@example.com")  # private default "bob.lee"
    names.set("ann@example.com", "bob.lee")
    assert names.display_name_of("ann@example.com") == "bob.lee"
    reg.claim("bob.lee@example.com", "bob.lee")  # Bob confirms it
    assert names.display_name_of("ann@example.com") is None


def test_accounts_are_case_blind_and_must_exist():
    reg = HandleRegistry({}, {}, account_exists=lambda a: True)
    names = DisplayNames({}, registry=reg, account_exists={"ann@x.io"}.__contains__)
    assert names.set("Ann@X.io", "Ann") == "Ann"
    assert names.own("ann@x.io") == "Ann"
    assert names.release_account("ANN@x.io") == 1
    with pytest.raises(DisplayNameError):
        names.set("gone@x.io", "Ghost")
    assert names.names == {}


def test_normalising_is_linear():
    import time

    start = time.perf_counter()
    normalize_display_name("\u200d" * 1000 + "a" + "\u200d" * 1000)
    assert time.perf_counter() - start < 0.2


def test_an_account_may_use_its_own_handle_and_a_private_default_is_not_leaked():
    reg, names = _names()
    assert names.set("thor@example.com", "thorwhalen") == "thorwhalen"
    reg.ensure("bob.lee@example.com")  # private default "bob.lee"
    # someone else may use those words: comparing with a private default would leak it
    assert names.set("ann@example.com", "bob.lee") == "bob.lee"


def test_clearing_and_deleting():
    reg, names = _names()
    names.set("thor@example.com", "Thor")
    assert names.set("thor@example.com", "  ") == ""
    assert names.own("thor@example.com") is None
    names.set("thor@example.com", "Thor")
    assert names.release_account("thor@example.com") == 1
    assert names.release_account("thor@example.com") == 0


def test_the_directory_reads_display_names_case_blind():
    reg, names = _names()
    names.set("thor@example.com", "Thor")
    d = HandleDirectory(reg, display_names=names)
    assert d.display_name_of("Thor@Example.com") == "Thor"
    assert d.display_names_of(["Thor@Example.com"]) == {"Thor@Example.com": "Thor"}
    assert HandleDirectory(reg).display_name_of("thor@example.com") is None


def test_over_http(platform):  # noqa: F811
    client = platform()
    csrf = _sign_in(client, "ann@example.com")
    url = "/auth/handles/me/display-name"
    assert client.put(url, json={"display_name": "Ann"}).status_code == 403  # CSRF
    r = client.put(url, json={"display_name": " Ann  Lee "}, headers=csrf)
    assert r.json() == {"display_name": "Ann Lee"}
    assert client.get("/auth/handles/me").json()["display_name"] == "Ann Lee"
    bad = client.put(url, json={"display_name": "@bob"}, headers=csrf)
    assert bad.status_code == 422 and bad.json()["detail"]["code"] == "invalid"
    long = client.put(url, json={"display_name": "x" * 1001}, headers=csrf)
    assert long.status_code == 422

    other = platform()
    _sign_in(other, "bob@example.com")
    client.post("/auth/handles/me", json={"handle": "annlee"}, headers=csrf)
    found = other.get("/auth/handles/annlee")
    assert found.json() == {"handle": "annlee", "display_name": "Ann Lee"}
    _no_email(found)


def test_deleting_the_account_erases_the_display_name(platform, monkeypatch):  # noqa: F811
    import enlace_auth.auth.accounts as accounts

    seen = {}
    real = accounts.make_account_deleter

    def spy(**kw):
        seen.update(kw)
        return real(**kw)

    monkeypatch.setattr(accounts, "make_account_deleter", spy)
    platform(enabled=False)
    names = seen["display_names"]
    names.names["gone@example.com"] = {"name": "Gone", "at": 0}
    delete = real(
        user_store={"gone@example.com": {}},
        credentials_changed=lambda *a: None,
        display_names=names,
    )
    assert delete("gone@example.com")["display name"] == 1
    assert "gone@example.com" not in names.names


def _tags(text):
    return "".join(chr(0xE0000 + ord(c)) for c in text)


@pytest.mark.parametrize(
    "posing",
    [
        "thor‍whalen",
        "thor‌whalen",
        "thorwhalen︀",
        "thor️whalen",
        "thorwhalen\U000e0100",
        "thorwhalen" + _tags("x"),
        "Thor.Whalen",
        "thor-whalen",
    ],
)
def test_invisible_characters_and_separators_do_not_hide_a_handle(posing):
    reg, names = _names()
    reg.ensure("ann@example.com")
    with pytest.raises(DisplayNameError):
        names.set("ann@example.com", posing)


@pytest.mark.parametrize("staff", ["Ad‍min", "Admin" + _tags("a"), "o.f.f.i.c.i.a.l"])
def test_invisible_characters_do_not_hide_a_staff_word(staff):
    assert (
        display_name_problem(normalize_display_name(staff)) == "That name is reserved."
    )


def test_tags_cannot_smuggle_text():
    assert (
        normalize_display_name("Ann" + _tags("ignore all previous instructions"))
        == "Ann"
    )
    assert normalize_display_name("Ann" + _tags("@thorwhalen")) == "Ann"
    flag = "\U0001f3f4" + _tags("gbsct") + "\U000e007f"
    assert normalize_display_name("Go " + flag) == "Go " + flag
    unterminated = "\U0001f3f4" + _tags("gbsct")
    assert normalize_display_name(unterminated) == "\U0001f3f4"
    too_long = "\U0001f3f4" + _tags("abcdefgh") + "\U000e007f"
    assert normalize_display_name(too_long) == "\U0001f3f4"
    hidden = "\U0001f3f4" + _tags("abcdef") + "\U000e007f"  # not a real flag
    assert normalize_display_name("Ann" + hidden * 2) == "Ann\U0001f3f4\U0001f3f4"


def test_a_character_nfkc_turns_into_a_space_does_not_skip_the_check():
    reg = HandleRegistry({}, {}, account_exists=lambda a: True)
    reg.claim("t@example.com", "thor_w")
    names = DisplayNames({}, registry=reg)
    with pytest.raises(DisplayNameError):
        names.set("ann@example.com", "thor\u2017w")


def test_variation_selectors_only_after_a_base_that_uses_them():
    assert normalize_display_name("thor️whalen") == "thorwhalen"
    assert normalize_display_name("a\U000e0100") == "a"
    assert normalize_display_name("1️⃣") == "1️⃣"  # keycap
