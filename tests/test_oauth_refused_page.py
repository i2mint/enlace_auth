"""A refused outside sign-in is a page for a browser, in its language, that says what to
do; and the JSON it always was for whoever does not ask for a page."""

from __future__ import annotations

from html import unescape

import pytest

pytest.importorskip("authlib")

from enlace_auth.auth.accounts import (  # noqa: E402
    ADDRESS_HELD_DETAIL,
    DISABLED_DETAIL,
    set_disabled,
)
from enlace_auth.signup import texts  # noqa: E402
from tests.test_oauth_identities import ANN, World, world  # noqa: E402, F401
from tests.test_pages_in_french import _sentences  # noqa: E402

PAGE = "text/html,application/xhtml+xml,*/*;q=0.8"
FRENCH = {"accept": PAGE, "accept-language": "fr-CH, fr;q=0.9"}
ENGLISH = {"accept": PAGE, "accept-language": "en"}


def _refused(world: World, headers, *, email=ANN, wanted="", **claims):  # noqa: F811
    client = world.client(
        {"sub": "1", "email": email, "email_verified": True, **claims}
    )
    ask = {"next": wanted} if wanted else {}
    away = client.get("/auth/login/stub", params=ask).headers["location"]
    state = away.split("state=")[1].split("&")[0]
    return client.get(
        "/auth/callback/stub", params={"code": "c", "state": state}, headers=headers
    )


def test_a_browser_gets_a_page_in_its_language(world):  # noqa: F811
    english = _refused(world, ENGLISH, email=None)
    french = _refused(world, FRENCH, email=None)
    for r, lang in ((english, "en"), (french, "fr")):
        assert r.status_code == 401
        assert r.headers["content-type"].startswith("text/html")
        assert r.headers["cache-control"] == "no-store"
        assert "Accept-Language" in r.headers["vary"]
        assert f'<html lang="{lang}"' in r.text and 'href="/auth/login"' in r.text
        said = texts.outside_refusal(
            lang, "No email from OAuth provider", provider="Stub"
        )
        assert said in unescape(r.text) and "OAuth" not in r.text
        assert "enlace_oauth_state=;" in r.headers["set-cookie"]  # spent all the same
    assert "Verify your main address" in english.text
    assert "Aller à la page de connexion" in french.text


@pytest.mark.parametrize("accept", ["*/*", "application/json", ""])
def test_a_program_gets_what_it_always_did(world, accept):  # noqa: F811
    r = _refused(world, {"accept": accept}, email=None)
    assert r.status_code == 401
    assert r.json() == {"detail": "No email from OAuth provider"}
    assert "enlace_oauth_state=;" in r.headers["set-cookie"]


def test_the_way_back_keeps_where_they_were_going(world):  # noqa: F811
    r = _refused(world, ENGLISH, email=None, wanted="/notes/?a=1&b=2")
    assert 'href="/auth/login?next=%2Fnotes%2F%3Fa%3D1%26b%3D2"' in r.text
    r = _refused(world, ENGLISH, email=None, wanted="https://evil.example/")
    assert 'href="/auth/login"' in r.text and "evil" not in r.text


def test_each_kind_of_refusal_keeps_its_status(world):  # noqa: F811
    world.sign_in(ANN)
    set_disabled(world.users, ANN, True)
    r = _refused(world, FRENCH)
    assert r.status_code == 403 and "désactivé" in r.text
    world.open = False
    r = _refused(world, FRENCH, email="new@example.com", sub="2")
    assert r.status_code == 403 and "inscription" in r.text
    client = world.client({"sub": "1", "email": ANN})
    r = client.get("/auth/callback/stub?code=c&state=forged", headers=FRENCH)
    assert r.status_code == 401 and "Recommencez" in r.text
    assert "enlace_session" not in r.headers.get("set-cookie", "")


def test_a_sign_in_that_works_is_as_before(world):  # noqa: F811
    r = _refused(world, ENGLISH, wanted="/notes/")
    assert r.status_code == 303 and r.headers["location"] == "/notes/"
    assert _refused(world, ENGLISH).json() == {"ok": True, "email": ANN}


def test_whatever_it_refuses_with_has_its_words_in_both_languages():
    said, _ = _sentences("auth/oauth.py", "_login_refusal")
    said -= {"Unknown provider '{}'"}  # no browser is sent there
    passkey = "This account signs in with a passkey."
    said |= {DISABLED_DETAIL, ADDRESS_HELD_DETAIL, passkey, "Invalid credentials"}
    assert len(said) > 12 and said == set(texts._OUTSIDE)
    for english, french in texts._OUTSIDE.values():
        assert english != french
        for sentence in (english, french):
            assert "OAuth" not in sentence and sentence.format(provider="x")
