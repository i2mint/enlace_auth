"""The grant form of the admin page in a real browser (skipped without Playwright)."""

from __future__ import annotations

from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

import enlace_auth.admin  # noqa: E402
from tests.test_choose_page_browser import _browser  # noqa: E402

_PAGE = Path(enlace_auth.admin.__file__).parent / "static" / "index.html"
_VAULT = {
    "name": "vault",
    "access": "protected:user",
    "route": "/vault",
    "allowed_users": ["boss@example.com"],
    "is_open": False,
    "grants": [],
}


def test_a_date_typed_in_part_makes_no_grant():
    """The browser gives such a date no value, as it does an empty one."""
    sent = []

    def answer(route):
        request = route.request
        if request.url.endswith("/_admin/"):
            route.fulfill(content_type="text/html", body=_PAGE.read_text("utf-8"))
        elif request.method == "POST" and request.url.endswith("/grants"):
            sent.append(request.post_data_json["expires_at"])
            route.fulfill(json={"ok": True})
        elif request.url.endswith("/apps"):
            route.fulfill(json={"apps": [_VAULT], "oauth_policy": {}})
        else:
            route.fulfill(json={})

    with sync_api.sync_playwright() as p:
        browser = _browser(p)
        page = browser.new_page()
        page.route("**/*", answer)
        page.goto("http://admin.test/_admin/")
        page.locator(".grant-email").fill("guest@example.com")
        ends, grant = (
            page.locator(".grant-expiry"),
            page.locator("[data-act=add-grant]"),
        )

        ends.press_sequentially("1231")
        grant.click()
        sync_api.expect(
            page.get_by_text("The end date is not complete.")
        ).to_be_visible()
        assert sent == []

        for value, expected in (("2099-12-31", "2099-12-31"), ("", None)):
            page.locator(".grant-email").fill("guest@example.com")
            page.locator(".grant-expiry").fill(value)
            with page.expect_response("**/_admin/api/grants"):
                page.locator("[data-act=add-grant]").click()
            assert sent.pop() == expected
        browser.close()
