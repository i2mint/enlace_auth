"""The terms an account was made under, as a condition whose version is looked up."""

from __future__ import annotations

import logging

import pytest

from enlace_auth.conditions.service import AppConditions
from enlace_auth.config import AuthConfig
from enlace_auth.stores import make_file_store_factory
from tests.conditions_helpers import make_platform  # noqa: F401
from tests.test_signup import Outbox, _start, _verify, plugin_module

NEW = "new@example.com"
_SECOND = """[[versions]]
version = 2
material = true
effective_from = "{when}T00:00:00Z"
texts = {{ en = "New words." }}
change_summary = {{ en = "All of it." }}
"""


@pytest.mark.parametrize(
    "said, wrong",
    [
        ({"terms_condition": "notes.terms", "terms_version": "2026-11"}, "not both"),
        ({"terms_condition": " "}, "names no condition"),
        ({"terms_condition": "notes.terms"}, "is off"),
    ],
)
def test_a_setting_that_could_not_work_is_refused(said, wrong):
    on = {} if wrong == "is off" else {"conditions": {"enabled": True}}
    with pytest.raises(ValueError, match=wrong):
        AuthConfig(signup=said, **on)


def test_what_cannot_be_read_is_noted_by_its_name(caplog):
    """Sign-up goes on: the account's date tells the version, once it can be read."""
    shut = AppConditions(tables={}, signing_key="k", problem="has no key")
    with caplog.at_level(logging.ERROR):
        assert shut.in_force("platform.terms") == "platform.terms"
    assert "has no key" in caplog.text


def _sign_up(make, monkeypatch, *, terms="notes.terms", **conditions):
    """The record of an account made on a platform whose terms are a condition."""
    outbox = Outbox()
    monkeypatch.setattr(plugin_module, "_build_email_sender", lambda: outbox)
    signup = {"default": "open", "bot_min_seconds": 0, "terms_condition": terms}
    client = make(conditions, signup=signup)
    _start(client, NEW)
    r = _verify(client, NEW, outbox.code_for(NEW))
    assert r.status_code == 200 and r.json()["created"], r.text
    users = make_file_store_factory(str(make.root / "platform"))("users")
    return client, users[NEW]


def test_an_account_keeps_the_version_in_force_when_it_was_made(
    make_platform,  # noqa: F811
    monkeypatch,
):
    pytest.importorskip("enlace_conditions")
    client, record = _sign_up(make_platform, monkeypatch)
    assert record["terms_version"] == "notes.terms@1"
    assert record["terms_accepted_at"] == record["created_at"]
    # Nothing in the ledger: nobody ticked anything.
    assert client.get("/auth/conditions/mine").json()["conditions"] == []


def test_a_sign_in_with_a_provider_is_told_the_terms_too(
    make_platform,  # noqa: F811
    monkeypatch,
):
    pytest.importorskip("enlace_conditions")
    from enlace_auth.auth import oauth

    given = {}
    monkeypatch.setattr(oauth, "make_oauth_router", lambda **kw: given.update(kw))
    provider = {
        "client_id_env": "CLIENT_ID",
        "client_secret_env": "SECRET",
        "server_metadata_url": "https://idp.example/openid",
    }
    signup = {"terms_condition": "notes.terms"}
    make_platform({}, signup=signup, oauth={"idp": provider})
    assert given["terms_version"]() == "notes.terms@1"


@pytest.mark.parametrize("when, version", [("2026-01-01", 2), ("2999-01-01", 1)])
def test_a_version_counts_from_its_date(
    make_platform,  # noqa: F811
    monkeypatch,
    when,
    version,
):
    pytest.importorskip("enlace_conditions")
    terms = make_platform.words / "terms.toml"
    terms.write_text(terms.read_text() + _SECOND.format(when=when))
    _, record = _sign_up(make_platform, monkeypatch)
    assert record["terms_version"] == f"notes.terms@{version}"


def test_an_unknown_condition_is_said_at_the_start(
    make_platform,  # noqa: F811
    monkeypatch,
    caplog,
):
    pytest.importorskip("enlace_conditions")
    with caplog.at_level(logging.ERROR):
        make_platform(None, signup={"terms_condition": "notes.gone"})
    assert "notes.gone" in caplog.text and "no condition is declared" in caplog.text
    _, record = _sign_up(make_platform, monkeypatch, terms="notes.gone")
    assert record["terms_version"] == "notes.gone"


@pytest.mark.parametrize(
    "terms, url, said",
    [
        ("notes.terms", None, "names no terms"),
        ("notes.share", "/terms", "it is a purpose"),
        ("notes.terms", "/terms", None),
    ],
)
def test_terms_that_nobody_is_shown_or_that_are_none_are_said_at_the_start(
    make_platform,  # noqa: F811
    caplog,
    terms,
    url,
    said,
):
    pytest.importorskip("enlace_conditions")
    with caplog.at_level(logging.ERROR):
        make_platform(None, signup={"terms_condition": terms, "terms_url": url})
    assert said in caplog.text if said else "terms_condition" not in caplog.text
