"""The papers section of the dashboard in a real browser (skipped without Playwright).

The signed file is chosen on the page, and what the page sends of it is its SHA-256: no
name, no content. What will be recorded is shown before it is, and "no" records nothing.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
import time
from pathlib import Path

import pytest

from tests.conditions_helpers import ANN, PASSWORD, make_platform  # noqa: F401
from tests.test_admin import _seed_account

sync_api = pytest.importorskip("playwright.sync_api")
pytest.importorskip("enlace_conditions")

BOSS = "boss@example.com"
SIGNED = b"%PDF the page that Ann signed"


@pytest.fixture
def base(make_platform):  # noqa: F811
    import uvicorn

    client = make_platform()
    _seed_account(make_platform.root / "platform", BOSS, PASSWORD)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(client.app, host="127.0.0.1", port=port, log_level="warning")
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


def _signed_in(playwright, base, **screen):
    try:
        browser = playwright.chromium.launch()
    except sync_api.Error as e:
        if "Executable doesn't exist" not in str(e):
            raise  # it is there, and does not start
        pytest.skip("no browser is installed")
    page = browser.new_context(**screen).new_page()
    page.goto(f"{base}/auth/login")
    page.evaluate(
        """async ([email, pw]) => {
            const t = (await (await fetch('/auth/csrf')).json()).csrf;
            const r = await fetch('/auth/login', {method: 'POST',
              headers: {'Content-Type': 'application/json', 'X-CSRF-Token': t},
              body: JSON.stringify({email, password: pw})});
            if (!r.ok) throw new Error('login ' + r.status);
        }""",
        [BOSS, PASSWORD],
    )
    page.goto(f"{base}/_admin/")
    return page


@pytest.mark.parametrize("width", [390, 1280])
def test_a_paper_is_recorded_and_its_file_stays_here(base, tmp_path, width):
    expect = sync_api.expect
    file = tmp_path / "ann-signed-secret-name.pdf"
    file.write_bytes(SIGNED)
    with sync_api.sync_playwright() as p:
        page = _signed_in(p, base, viewport={"width": width, "height": 900})
        sent, asked, answers = [], [], [False, True]
        page.on(
            "request",
            lambda r: (
                sent.append(r.post_data)
                if "/papers/" in r.url and r.method == "POST"
                else None
            ),
        )

        def answer(dialog):
            asked.append(dialog.message)
            dialog.accept() if answers.pop(0) else dialog.dismiss()

        page.on("dialog", answer)
        section = page.locator("#papers-section")
        expect(section).to_be_visible()
        options = page.locator("#p-condition option")
        expect(options).to_have_text(
            ["Choose", "family title (notes.family)", "terms title (notes.terms)"]
        )
        page.get_by_label("Account", exact=True).fill(ANN)
        page.get_by_role("button", name="Show its papers").click()
        expect(section).to_contain_text(f"Papers of {ANN}")
        expect(section).to_contain_text("No paper is recorded.")
        # By role: a label's own text has the options of the list it is around, too.
        for name, option in (("Agreement", "notes.terms"), ("Version", "1")):
            page.get_by_role("combobox", name=name, exact=True).select_option(option)
        page.get_by_label("Signed on", exact=True).fill("2026-01-05")
        record = page.get_by_role("button", name="Record", exact=True)
        record.click()  # no file yet
        expect(page.locator("#flash")).to_contain_text("required")
        page.get_by_label("Signed file").set_input_files(file)
        record.click()  # and "no"
        expect(record).to_be_enabled()
        page.wait_for_timeout(200)
        assert sent == [] and "cannot be changed or removed" in asked[0]
        assert all(said in asked[0] for said in (ANN, "notes.terms", "2026-01-05"))
        record.click()  # and "yes"
        rows = page.locator("#papers tbody tr")
        expect(rows).to_have_count(1)
        expect(rows).to_contain_text("terms title, version 1")
        expect(rows).to_contain_text(BOSS)
        [paper] = [json.loads(body) for body in sent]
        assert paper.pop("account_made_at")
        assert [paper] == [
            {
                "condition": "notes.terms",
                "version": 1,
                "signed_on": "2026-01-05",
                "file_sha256": hashlib.sha256(SIGNED).hexdigest(),
            }
        ]
        wide = page.evaluate("document.documentElement.scrollWidth")
        shots = Path(os.environ.get("SHOTS") or tmp_path)  # a folder, to look at them
        section.screenshot(path=str(shots / f"papers-{width}.png"))
        page.screenshot(path=str(shots / f"page-{width}.png"), full_page=True)
        assert wide <= width, "the page scrolls sideways"
        over = section.evaluate("s => s.scrollWidth - s.clientWidth")
        assert over == 0, "the papers do not fit in their card"
        page.locator("#users").hover(position={"x": 5, "y": 5})
        page.mouse.wheel(1000, 0)  # as a person does: a script scrolls a hidden box too
        page.wait_for_function(
            """width => [...document.querySelectorAll("#users .actions button")].every(
                b => b.getBoundingClientRect().left >= 0
                  && b.getBoundingClientRect().right <= width)""",
            arg=width,
            timeout=5_000,
        )
