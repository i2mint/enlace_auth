"""``[auth] former_cookie_domains``: what ``cookie_domain`` was, once it is changed.

A browser keeps the cookies it got on the former domain until they expire, and sends
them first, as the older ones. Signing in and signing out end them.
"""

from __future__ import annotations

import re
from importlib import import_module
from urllib.parse import urlsplit

import pytest

from enlace_auth.auth.cookie_policy import CookiePolicy
from enlace_auth.config import AuthConfig
from tests.test_cookie_domain import (  # noqa: F401
    APP_HOST,
    DOMAIN,
    PARENT,
    PW,
    USER,
    _Browser,
    _csrf,
    _login,
    _session_cookies,
    _set_cookie,
    platform,
)

WIDER = "example.com"
CHILD = f"a.{DOMAIN}"


def _changed(platform, **now):  # noqa: F811
    """The platform once ``cookie_domain`` is no longer DOMAIN."""

    def make(**extra):
        return platform(
            **{"cookie_domain": None, "former_cookie_domains": [DOMAIN], **now, **extra}
        )

    return make


def _keep(browser, response, host):
    for header in response.headers.get_list("set-cookie"):
        browser.keep(header, host)


def _sessions_of(browser) -> list[tuple]:
    return [key[1:] for key in browser.jar if key[0] == "enlace_session"]


@pytest.mark.parametrize("now", [{}, {"cookie_domain": CHILD}])
@pytest.mark.parametrize("start", [PARENT, APP_HOST])
def test_a_new_sign_in_holds_past_a_dead_cookie_of_the_former_domain(
    platform,  # noqa: F811
    now,
    start,
):
    host = urlsplit(start).netloc
    make = _changed(platform, **now)
    browser = _Browser(make)
    browser.keep(f"enlace_session=dead; Path=/; Domain={DOMAIN}", host)
    _keep(browser, _login(make(base_url=start)), host)
    place = CHILD if now and host == CHILD else f"only:{host}"
    assert _sessions_of(browser) == [(place, "/")]
    where, answer = browser.visit(f"{start}/api/priv/page")
    assert (where, answer.status_code) == (f"{start}/api/priv/page", 200)


def test_whoever_is_signed_in_stays_signed_in(platform):  # noqa: F811
    browser = _Browser(_changed(platform))
    _keep(browser, _login(platform()), DOMAIN)
    for host in (PARENT, APP_HOST):
        where, answer = browser.visit(f"{host}/api/priv/page")
        assert (where, answer.status_code) == (f"{host}/api/priv/page", 200)
    assert _sessions_of(browser) == [(DOMAIN, "/")]


def test_signing_out_ends_the_cookie_of_the_former_domain(platform):  # noqa: F811
    browser, client = _Browser(_changed(platform)), _changed(platform)()
    _keep(browser, _login(platform()), DOMAIN)
    r = client.post("/auth/logout", headers=_csrf(client))
    assert r.status_code == 200
    _keep(browser, r, DOMAIN)
    assert _sessions_of(browser) == []


def test_opening_a_page_on_the_new_domain_signs_nobody_out_elsewhere(
    platform,  # noqa: F811
):
    browser = _Browser(_changed(platform, cookie_domain=CHILD))
    _keep(browser, _login(platform()), DOMAIN)
    for host in (APP_HOST, PARENT):
        where, answer = browser.visit(f"{host}/auth/login?next=/api/priv/page")
        assert (where, answer.status_code) == (f"{host}/api/priv/page", 200)
    assert set(_sessions_of(browser)) == {(DOMAIN, "/"), (CHILD, "/")}


def test_a_sign_in_ends_the_cookies_of_every_former_domain(platform):  # noqa: F811
    client = _changed(platform, former_cookie_domains=[DOMAIN, WIDER])()
    *clears, _new = _session_cookies(_login(client))
    assert [c.partition("; Domain=")[2] for c in clears] == [DOMAIN, WIDER]
    assert all("Max-Age=0" in c for c in clears)


def test_deleting_an_account_ends_the_cookie_of_the_former_domain(
    platform,  # noqa: F811
    monkeypatch,
):
    mails = []
    monkeypatch.setattr(
        import_module("enlace_auth.plugin"),  # the name in the package is a function
        "_build_email_sender",
        lambda: lambda **mail: mails.append(mail["body"]),
    )
    client = _changed(platform)(signup={"default": "open"})
    _login(client)
    headers = _csrf(client)
    started = client.post("/auth/account/delete/start", headers=headers)
    assert started.status_code == 202, started.text
    code = re.search(r"\b\d{6}\b", mails[-1])[0]
    r = client.post("/auth/account/delete", json={"code": code}, headers=headers)
    assert r.status_code == 200, r.text
    assert any(c.endswith(f"Domain={DOMAIN}") for c in _session_cookies(r))


def test_a_shared_password_ends_the_former_pass_too(platform):  # noqa: F811
    client = _changed(platform)()
    r = client.post(
        "/auth/shared-login",
        json={"app": "shr", "password": "open-sesame-long-enough"},
        headers=_csrf(client),
    )
    clear, new = _session_cookies(r, "shared_auth_shr")
    assert "Max-Age=0" in clear and clear.endswith(f"Domain={DOMAIN}")
    assert "Domain=" not in new and "Max-Age=0" not in new


def test_every_way_to_sign_in_knows_the_former_domains(
    platform,  # noqa: F811
    monkeypatch,
):
    """Password and shared password, email code, passkey, outside provider."""
    from enlace_auth.auth import oauth, routes
    from enlace_auth.passkeys import routes as passkeys
    from enlace_auth.signup import routes as signup

    made = {}
    for module in (routes, oauth, signup, passkeys):

        def policy(*args, _name=module.__name__, **given):
            made[_name] = CookiePolicy(*args, **given)
            return made[_name]

        monkeypatch.setattr(module, "CookiePolicy", policy)
    monkeypatch.setenv("GH_ID", "id")
    monkeypatch.setenv("GH_SECRET", "secret")
    provider = {"client_id_env": "GH_ID", "client_secret_env": "GH_SECRET"}
    _changed(platform)(
        signup={"default": "open"},
        passkeys={"enabled": True, "origins": [PARENT]},
        oauth={"github": provider},
    )
    assert len(made) == 4, made
    assert {policy.former for policy in made.values()} == {(DOMAIN,)}


def test_a_sign_in_without_the_setting_sends_what_it_did(platform):  # noqa: F811
    assert len(_session_cookies(_login(platform(cookie_domain=None)))) == 1
    assert len(_session_cookies(_login(platform()))) == 2


def test_the_domain_in_use_is_never_a_former_one(platform):  # noqa: F811
    """The setting was taken away, and came back."""
    r = _login(platform(former_cookie_domains=[DOMAIN]))
    assert _session_cookies(r)[-1] == _set_cookie(r)
    assert not any(
        "Max-Age=0" in c and f"Domain={DOMAIN}" in c for c in _session_cookies(r)
    )


def test_each_place_is_cleared_once():
    policy = CookiePolicy(domain=DOMAIN, former=(WIDER, DOMAIN, WIDER))
    ends = [c.partition("; Domain=")[2] for c in policy.clear_headers("s")]
    assert ends == ["", DOMAIN, WIDER]


@pytest.mark.parametrize("bad", ["localhost", ".example.com", "https://x.example.com"])
def test_a_malformed_former_domain_is_refused_at_load(bad):
    with pytest.raises(ValueError, match="former_cookie_domains"):
        AuthConfig(former_cookie_domains=[DOMAIN, bad])


def test_a_former_domain_below_the_one_in_use_is_refused_at_load():
    with pytest.raises(ValueError, match="session_cookie_name"):
        AuthConfig(cookie_domain=WIDER, former_cookie_domains=[DOMAIN])
    for domain in (None, CHILD, DOMAIN, "other.example.org"):
        AuthConfig(cookie_domain=domain, former_cookie_domains=[DOMAIN])
