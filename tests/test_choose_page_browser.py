"""The "choose your username" page in a real browser (skipped without Playwright).

Drives the page against a live gateway: the default is prefilled with where it
came from, a taken name is said in words with suggestions that work, a free name
is saved and the page returns to ``next``, and reopening it says "Keep @name".
A slow reply for an older draft never arms the button, and a name held for
review is said in the server's words.
"""

from __future__ import annotations

import socket
import threading
import time

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

_SIGNING_KEY = "browser-test-key-thirtytwobyteslong!"
_PASSWORD = "annpw1!-long-enough"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    import uvicorn
    from enlace.base import PlatformConfig
    from enlace.compose import build_backend
    from enlace.discover import discover_apps

    from enlace_auth import plugin as auth_plugin
    from enlace_auth.auth.passwords import hash_password
    from enlace_auth.stores import make_file_store_factory

    apps = tmp_path / "apps"
    (apps / "ping").mkdir(parents=True)
    (apps / "ping" / "server.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n"
    )
    monkeypatch.setenv("ENLACE_SIGNING_KEY", _SIGNING_KEY)
    store = tmp_path / "platform"
    config = discover_apps(
        PlatformConfig(
            apps_dir=apps,
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(store)},
            },
            stores={"user_data": {"backend": "file", "path": str(tmp_path / "d")}},
        )
    )
    app = build_backend(config, plugins=[auth_plugin])
    users = make_file_store_factory(str(store))("users")
    for email in ("ann@example.com", "taken@example.com"):
        users[email] = {"password_hash": hash_password(_PASSWORD), "created_at": 0}
    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "the test gateway did not start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


def _sign_in(page, base: str, email: str) -> None:
    page.goto(f"{base}/auth/login")
    page.evaluate(
        """async ([email, pw]) => {
            const t = (await (await fetch('/auth/csrf')).json()).csrf;
            const r = await fetch('/auth/login', {method: 'POST',
              headers: {'Content-Type': 'application/json', 'X-CSRF-Token': t},
              body: JSON.stringify({email, password: pw})});
            if (!r.ok) throw new Error('login ' + r.status);
        }""",
        [email, _PASSWORD],
    )


def _claim(page, handle: str) -> None:
    page.evaluate(
        """async (h) => {
            const t = (await (await fetch('/auth/csrf')).json()).csrf;
            await fetch('/auth/handles/me', {method: 'POST',
              headers: {'Content-Type': 'application/json', 'X-CSRF-Token': t},
              body: JSON.stringify({handle: h})});
        }""",
        handle,
    )


def _browser(p):
    try:
        return p.chromium.launch(args=["--mute-audio"])
    except Exception as e:  # no browser installed here
        pytest.skip(f"no browser: {e}")


def test_choosing_a_username_in_the_browser(gateway):
    with sync_api.sync_playwright() as p:
        browser = _browser(p)
        other = browser.new_context().new_page()
        _sign_in(other, gateway, "taken@example.com")
        _claim(other, "bob")

        page = browser.new_context(viewport={"width": 390, "height": 800}).new_page()
        _sign_in(page, gateway, "ann@example.com")
        page.goto(f"{gateway}/auth/handles/choose?next=/auth/account")
        field = page.locator("#h")
        sync_api.expect(field).to_have_value("ann")
        sync_api.expect(page.locator("#verdict")).to_contain_text("from your email")
        sync_api.expect(page.locator("#go")).to_have_text("Continue as @ann")

        field.fill("bob")
        sync_api.expect(page.locator("#verdict")).to_have_text("This name is taken.")
        sync_api.expect(page.locator("#go")).to_have_attribute("aria-disabled", "true")
        page.locator("#sugg button").first.click()
        sync_api.expect(page.locator("#verdict")).to_contain_text("is available")

        field.fill("Ann.Example")
        sync_api.expect(page.locator("#go")).to_have_text("Continue as @ann.example")
        page.locator("#go").click()
        page.wait_for_url(f"{gateway}/auth/account")

        page.goto(f"{gateway}/auth/handles/choose")
        sync_api.expect(page.locator("#title")).to_have_text("Change your username")
        sync_api.expect(page.locator("#go")).to_have_text("Keep @ann.example")
        sync_api.expect(page.locator("#skip")).to_have_text("Cancel")
        sync_api.expect(page.locator("#rename")).to_contain_text("after 30 days")
        browser.close()


def test_a_slow_reply_for_an_older_draft_is_dropped(gateway):
    with sync_api.sync_playwright() as p:
        browser = _browser(p)
        page = browser.new_context().new_page()
        _sign_in(page, gateway, "ann@example.com")

        def slow_check(route):
            if "handle=zed" in route.request.url and "zedx" not in route.request.url:
                time.sleep(1.5)  # the reply for "zed" lands after the next keystroke
            route.continue_()

        page.route("**/auth/handles/check?*", slow_check)
        page.goto(f"{gateway}/auth/handles/choose")
        field = page.locator("#h")
        sync_api.expect(field).to_have_value("ann")
        field.fill("zed")
        page.wait_for_timeout(500)  # the check for "zed" is in flight
        field.fill("zed!!")  # not a valid name
        page.wait_for_timeout(2500)  # the old reply has arrived by now
        sync_api.expect(page.locator("#go")).to_have_attribute("aria-disabled", "true")
        assert "@zed" not in page.locator("#go").inner_text()
        field.fill("ann")
        sync_api.expect(page.locator("#go")).to_have_text("Continue as @ann")
        browser.close()


def test_a_name_held_for_review_says_so(gateway):
    with sync_api.sync_playwright() as p:
        browser = _browser(p)
        page = browser.new_context().new_page()
        _sign_in(page, gateway, "ann@example.com")
        held = {
            "detail": {
                "code": "review",
                "message": "A moderator will look at it.",
                "suggestions": [],
                "pending": {"handle": "zed"},
            }
        }
        page.route(
            "**/auth/handles/me",
            lambda route: (
                route.fulfill(status=409, json=held)
                if route.request.method == "POST"
                else route.continue_()
            ),
        )
        page.goto(f"{gateway}/auth/handles/choose")
        page.locator("#h").fill("zed")
        sync_api.expect(page.locator("#go")).to_have_text("Continue as @zed")
        page.locator("#go").click()
        sync_api.expect(page.locator("#verdict")).to_have_text(
            "A moderator will look at it."
        )
        sync_api.expect(page.locator("#skip")).to_have_text("Continue")
        browser.close()
