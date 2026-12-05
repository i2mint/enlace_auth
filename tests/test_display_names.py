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
    ],
)
def test_normalising(typed, stored):
    assert normalize_display_name(typed) == stored
    assert normalize_display_name(stored) == stored  # idempotent


@pytest.mark.parametrize(
    "name, words",
    [
        ("@thor", "start with @"),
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
    for name in ("", "Thor Whalen", "Việt Nam", "O'Brien-Smith", "e" + "́" * 4):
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
    "posing", ["thorwhalen", "Thor Whalen", "TH0R.WHALEN", "Admin"]
)
def test_a_name_cannot_pose_as_a_public_handle_or_a_reserved_one(posing):
    reg, names = _names()
    reg.ensure("ann@example.com")
    with pytest.raises(DisplayNameError):
        names.set("ann@example.com", posing)


def test_an_account_may_use_its_own_handle_and_a_private_default_is_not_leaked():
    reg, names = _names()
    assert names.set("thor@example.com", "Thor Whalen") == "Thor Whalen"
    reg.ensure("bob.lee@example.com")  # private default "bob.lee"
    # someone else may use those words: comparing with a private default would leak it
    assert names.set("ann@example.com", "Bob Lee") == "Bob Lee"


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
