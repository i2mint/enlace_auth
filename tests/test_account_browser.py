"""Signing out from ``/auth/account`` in a real browser (skipped without Playwright).

The click ends the session on the server, lands on ``next``, and Back does not show
the signed-out account, from this visit or an earlier one; a refused sign-out is said on
the page. The username step comes back with the same ``next``.
"""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.test_choose_page_browser import (  # noqa: E402, F401
    _browser,
    _sign_in,
    gateway,
)

_EMAIL = "ann@example.com"


def test_sign_out_in_the_browser(gateway):  # noqa: F811
    with sync_api.sync_playwright() as p:
        browser = _browser(p)
        page = browser.new_context(viewport={"width": 390, "height": 800}).new_page()
        _sign_in(page, gateway, _EMAIL)
        page.goto(f"{gateway}/auth/account?next=/auth/whoami")
        page.get_by_role("link", name="Your username").click()
        page.locator("#go:not([aria-disabled=true])").click()
        page.wait_for_url("**/auth/account?next=%2Fauth%2Fwhoami")
        session = page.context.cookies()

        page.route("**/auth/logout", lambda r: r.fulfill(status=503, json={}))
        page.get_by_role("button", name="Sign out").click()
        sync_api.expect(page.locator("#signout-msg")).to_have_text(
            "Sign out failed (503)."
        )
        sync_api.expect(page.locator("#signout-msg")).to_be_visible()
        sync_api.expect(page.locator("#signout")).to_be_focused()
        page.unroute("**/auth/logout")

        page.get_by_role("button", name="Sign out").click()
        page.wait_for_url(f"{gateway}/auth/whoami")
        assert '"email":null' in page.content().replace(" ", "")
        for _ in range(3):  # past the username step, to the first visit
            page.go_back()
            assert _EMAIL not in page.content()
            assert urlsplit(page.url).path == "/auth/login"

        # Ended on the server, not only forgotten by this browser.
        page.context.add_cookies(session)
        page.goto(f"{gateway}/auth/whoami")
        assert '"email":null' in page.content().replace(" ", "")
        browser.close()
