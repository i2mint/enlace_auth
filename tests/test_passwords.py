"""Password hashing roundtrip and tamper-resistance."""

import pytest

from enlace_auth.auth.passwords import (
    MIN_PASSWORD_LEN,
    configure_breach_check,
    hash_password,
    hibp_breach_check,
    password_problem,
    verify_password,
)


def test_hash_verify_roundtrip():
    h = hash_password("correct horse battery staple")
    assert verify_password(h, "correct horse battery staple") is True


def test_wrong_password_rejected():
    h = hash_password("secret")
    assert verify_password(h, "guess") is False


def test_tampered_hash_rejected():
    h = hash_password("secret")
    # Flip a character in the hash to break it.
    tampered = h[:-1] + ("a" if h[-1] != "a" else "b")
    assert verify_password(tampered, "secret") is False


def test_nonsense_hash_rejected():
    assert verify_password("not-a-real-hash", "secret") is False


def test_hashes_differ_for_same_password():
    """Salting means two hashes of the same password should differ."""
    assert hash_password("x") != hash_password("x")


# --- #86: one floor for every way a password is set, and the breach seam ---


@pytest.fixture(autouse=True)
def _no_global_breach_check():
    configure_breach_check(None)
    yield
    configure_breach_check(None)


def test_the_floor_is_fifteen_everywhere():
    assert MIN_PASSWORD_LEN == 15
    from enlace_auth.signup.routes import SIGNUP_MIN_PASSWORD_LEN

    assert SIGNUP_MIN_PASSWORD_LEN == MIN_PASSWORD_LEN
    assert password_problem("x" * 14) is not None
    assert password_problem("x" * 15) is None


def test_a_breached_password_is_refused_only_when_a_check_is_installed():
    assert password_problem("x" * 20) is None
    configure_breach_check(lambda pw: True)
    assert "breach" in password_problem("x" * 20)
    # Length is reported first, and an unbreached password still passes.
    assert "at least" in password_problem("short")
    configure_breach_check(lambda pw: False)
    assert password_problem("x" * 20) is None


def test_hibp_check_fails_open_and_sends_only_a_prefix():
    seen = []

    def boom(prefix):
        seen.append(prefix)
        raise OSError("offline")

    check = hibp_breach_check(fetch=boom)
    assert check("correct horse battery staple") is False
    assert len(seen[0]) == 5


def test_pages_render_the_floor_not_a_stale_number():
    from enlace_auth.auth.pages import render_reset_page

    html = render_reset_page(token="t")
    assert f'minlength="{MIN_PASSWORD_LEN}"' in html
    assert f"Use at least {MIN_PASSWORD_LEN} characters." in html


def test_the_async_rule_checks_length_before_any_network_call():
    import asyncio

    from enlace_auth.auth.passwords import password_problem_async

    calls = []
    configure_breach_check(lambda pw: calls.append(pw) or True)
    assert "at least" in asyncio.run(password_problem_async("short"))
    assert calls == []
    assert "breach" in asyncio.run(password_problem_async("x" * 20))
    assert calls == ["x" * 20]


def test_a_platform_that_did_not_opt_in_clears_an_inherited_check():
    from types import SimpleNamespace

    from fastapi import FastAPI

    from enlace_auth import plugin
    from enlace_auth.auth import passwords

    configure_breach_check(lambda pw: True)
    plugin(FastAPI(), SimpleNamespace(auth={"enabled": False}))
    assert passwords._breach_check is None
