"""A refused outside sign-in is a page for a browser, in its language, that says what to
do; and the JSON it always was for whoever does not ask for a page."""

from __future__ import annotations

from html import unescape

import pytest

pytest.importorskip("authlib")

from authlib.integrations.starlette_client import StarletteOAuth2App  # noqa: E402

from enlace_auth.auth.accounts import (  # noqa: E402
    ADDRESS_HELD_DETAIL,
    set_disabled,
)
from enlace_auth.auth.pages import PRIVATE_PAGE_HEADERS  # noqa: E402
from enlace_auth.passkeys.core import PasskeyPolicy  # noqa: E402
from enlace_auth.signup import texts  # noqa: E402
from tests.test_oauth_identities import ANN, NEW, World, world  # noqa: E402, F401
from tests.test_pages_in_french import _sentences  # noqa: E402

#: What ``auth/oauth.py`` refuses with and does not say itself.
PASSED_ON = {
    "ADDRESS_HELD_DETAIL",
    "DISABLED_DETAIL",
    "again or DISABLED_DETAIL",
    "refusal",
    "_login_refusal(record, provider, subject)",
}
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
        assert r.headers["vary"] == "Accept, Accept-Language"
        assert f'<html lang="{lang}"' in r.text and 'href="/auth/login"' in r.text
        said = texts.outside_refusal(
            lang, "No email from OAuth provider", provider="Stub"
        )
        assert said in unescape(r.text) and "OAuth" not in r.text
        assert "enlace_oauth_state=;" in r.headers["set-cookie"]  # spent all the same
        for name, value in PRIVATE_PAGE_HEADERS.items():
            assert r.headers[name] == value  # it is about an account; its URL, a code
    assert "your main address is verified" in english.text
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
    assert r.status_code == 401 and "Réessayez" in r.text
    assert "enlace_session" not in r.headers.get("set-cookie", "")


def test_a_provider_that_is_not_there(world):  # noqa: F811
    client = world.client({"sub": "1"})
    for path in ("/auth/login/nobody", "/auth/callback/nobody", "/auth/login/register"):
        r = client.get(path, headers=FRENCH)
        assert r.status_code == 404 and "pas disponible ici" in unescape(r.text)
        assert "nobody" not in r.text and 'href="/auth/login"' in r.text
        r = client.get(path)
        name = path.rpartition("/")[2]
        assert r.status_code == 404
        assert r.json() == {"detail": f"Unknown provider '{name}'"}

    r = client.get("/auth/login/nobody?next=/notes/", headers=ENGLISH)
    assert 'href="/auth/login?next=%2Fnotes%2F"' in r.text


def test_the_log_says_whose_disabled_account_it_was(world, caplog):  # noqa: F811
    # One that no sign-in has shown yet.
    world.users[ANN] = {"password_hash": None, "oauth_links": {"stub": "1"}}
    set_disabled(world.users, ANN, True)
    r = _refused(world, ENGLISH, email=NEW)
    assert r.status_code == 403 and ANN not in r.text
    (line,) = [m for m in caplog.messages if "is disabled" in m and NEW in m]
    assert ANN in line


def test_a_provider_that_cannot_be_reached(world, monkeypatch, caplog):  # noqa: F811
    async def down(*_, **__):
        raise ConnectionError("no route")

    client = world.client({"sub": "1"})
    monkeypatch.setattr(StarletteOAuth2App, "authorize_redirect", down)
    r = client.get("/auth/login/stub?next=/notes/", headers=ENGLISH)
    assert r.status_code == 503 and "is not possible now" in r.text
    assert "next=%2Fnotes%2F" in r.text and "ConnectionError('no route')" in caplog.text
    assert "no route" not in r.text
    assert client.get("/auth/login/stub").json()["detail"].startswith("Sign-in is not")


def test_a_sign_in_that_works_is_as_before(world):  # noqa: F811
    r = _refused(world, ENGLISH, wanted="/notes/")
    assert r.status_code == 303 and r.headers["location"] == "/notes/"
    assert _refused(world, ENGLISH).json() == {"ok": True, "email": ANN}


def test_whatever_it_refuses_with_has_its_words_in_both_languages():
    said, unread = _sentences("auth/oauth.py", "_login_refusal")
    # Words from elsewhere. A new one fails here until its words are looked for.
    assert unread == PASSED_ON
    # What ``open_session`` says, and the policy that it asks.
    then, unread = _sentences("auth/accounts.py")
    assert unread == {"refusal", "refusal or DISABLED_DETAIL"}
    policy = PasskeyPolicy(required={ANN}, count=lambda _email: 2)
    said |= {ADDRESS_HELD_DETAIL, policy.refusal(ANN, "oauth")} | then
    assert len(said) > 12 and said == set(texts._OUTSIDE)
    for english, french in texts._OUTSIDE.values():
        assert english != french
        for sentence in (english, french):
            assert "OAuth" not in sentence and sentence.format(provider="x")
