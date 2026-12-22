"""The sign-in page may say what a gated page is, only for the pages an app lists.

The other half matters more: the pages themselves, and every page not listed, stay
exactly as closed and as silent as they were.
"""

from __future__ import annotations

import json
import re

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.auth import pages
from enlace_auth.auth.link_previews import MAX_IMAGE_BYTES, LinkPreviews

PNG = b"\x89PNG\r\n\x1a\n" + b"one"
SECRET = b"\x89PNG\r\n\x1a\n" + b"not listed"
CRAWLER = {"User-Agent": "WhatsApp/2.23.20.0", "Accept": "text/html"}
ONE = {
    "path": "play/one.html",
    "title": 'One "two" <b>',
    "description": "A game.",
    "image": "previews/one.png",
}


@pytest.fixture
def platform(tmp_path, monkeypatch):
    """``make(pages, ...)``: a platform with one gated app that lists *pages*."""
    monkeypatch.setenv("ENLACE_SIGNING_KEY", "link-preview-key-32bytes-minimum!!")

    def make(entries=(ONE,), *, table=None, listing=None, domain="apps.example.com"):
        app = tmp_path / "apps" / "demo"
        front = app / "frontend"
        (front / "play").mkdir(parents=True, exist_ok=True)
        (front / "previews").mkdir(exist_ok=True)
        (front / "index.html").write_text("<h1>GATED HOME</h1>")
        (front / "play" / "one.html").write_text("<h1>GATED ONE</h1>")
        (front / "play" / "two.html").write_text("<h1>GATED TWO</h1>")
        (front / "previews" / "one.png").write_bytes(PNG)
        (front / "previews" / "other.png").write_bytes(SECRET)
        (front / "notes.png").write_text("a secret that is no picture")
        (tmp_path / "outside.png").write_bytes(SECRET)
        if not (front / "previews" / "link.png").is_symlink():
            (front / "previews" / "link.png").symlink_to(tmp_path / "outside.png")
        (front / "previews" / "big.png").write_bytes(PNG + b"0" * MAX_IMAGE_BYTES)
        text = json.dumps({"site_name": "Demo", "pages": list(entries)})
        (front / "list.json").write_text(text if listing is None else listing)
        for outside in (tmp_path / "list.json", app / "sibling.json"):
            outside.write_text(text)
        table = 'link_previews = "list.json"' if table is None else table
        (app / "app.toml").write_text(
            f'access = "protected:user"\nfrontend_dir = "frontend"\n{table}\n'
        )
        config = PlatformConfig(
            apps_dir=tmp_path / "apps",
            domain=domain,
            auth={
                "enabled": True,
                "secure_cookies": False,
                "stores": {"backend": "file", "path": str(tmp_path / "platform")},
            },
            stores={"user_data": {"backend": "file", "path": str(tmp_path / "ud")}},
        )
        return TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))

    return make


def _tags(html: str) -> dict:
    return dict(
        re.findall(r'<meta (?:property|name)="([^"]+)" content="([^"]*)">', html)
    )


def _asked(client, path):
    """What a crawler that follows the redirect is told about *path*."""
    r = client.get(path, headers=CRAWLER)
    assert r.status_code == 200 and r.url.path == "/auth/login"
    assert "GATED" not in r.text
    return r.text


def test_a_listed_page_has_a_public_card_and_stays_gated(platform):
    client = platform()
    gated = client.get("/demo/play/one.html", headers=CRAWLER, follow_redirects=False)
    assert gated.status_code in (302, 303, 307)
    assert gated.headers["location"].startswith("/auth/login?")
    assert client.get("/demo/play/one.html").status_code == 401

    html = _asked(client, "/demo/play/one.html?set=family&item=private-song")
    tags = _tags(html)
    assert tags["og:title"] == "One &quot;two&quot; &lt;b&gt;"
    assert tags["og:description"] == "A game."
    assert tags["og:site_name"] == "Demo"
    assert "private-song" not in "".join(tags.values())
    assert "og:url" not in tags

    url = tags["og:image"]
    assert url.startswith("https://apps.example.com/auth/link-previews/")
    image = client.get(url.removeprefix("https://apps.example.com"))
    assert image.status_code == 200 and image.content == PNG
    assert image.headers["content-type"] == "image/png"
    assert image.headers["x-content-type-options"] == "nosniff"
    # The same file at its own address is still gated.
    assert client.get("/demo/previews/one.png").status_code == 401


@pytest.mark.parametrize(
    "path",
    ["/demo/", "/demo/play/two.html", "/demo/play/no-such.html", "/demo/play/one.htm"],
)
def test_a_page_not_listed_gets_the_page_it_always_got(platform, path):
    listed = _asked(platform(), path)
    without = _asked(platform(table=""), path)
    assert listed == without
    assert "og:" not in listed


@pytest.mark.parametrize(
    "name",
    [
        "one.png",
        "../../frontend/previews/other.png",
        "%2e%2e%2f%2e%2e%2ffrontend%2fnotes.png",
        "",
    ],
)
def test_the_picture_route_serves_only_what_is_listed(platform, name):
    client = platform()
    r = client.get(f"/auth/link-previews/{name}")
    assert r.status_code in (400, 401, 404)
    assert b"PNG" not in r.content and b"secret" not in r.content


@pytest.mark.parametrize(
    "bad",
    [
        {"path": "../other/x.html", "title": "x"},
        {"path": "/other/x.html", "title": "x"},
        {"path": "a//b", "title": "x"},
        {"path": "x.html"},
        {"path": "x.html", "title": 3},
        {"path": "x.html", "title": "x" * 200},
        {"path": "x.html", "title": "x", "image": "../../../outside.png"},
        {"path": "x.html", "title": "x", "image": "previews/link.png"},
        {"path": "x.html", "title": "x", "image": "notes.png"},
        {"path": "x.html", "title": "x", "image": "previews/big.png"},
        {"path": "x.html", "title": "x", "image": "previews/none.png"},
        {"path": "x.html", "title": "x", "image": ["previews/one.png"]},
        "x.html",
        None,
    ],
)
def test_a_bad_entry_is_left_out_and_takes_nothing_along(platform, bad, caplog):
    client = platform((bad, ONE))
    assert "is left out" in caplog.text
    assert "og:" not in _asked(client, "/demo/x.html")
    assert _tags(_asked(client, "/demo/play/one.html"))["og:title"].startswith("One")


@pytest.mark.parametrize(
    "kw",
    [
        {"table": "[link_previews]"},
        {"table": "link_previews = true"},
        {"table": 'link_previews = "../../../list.json"'},
        {"table": 'link_previews = "../sibling.json"'},
        {"table": 'link_previews = "none.json"'},
        {"table": 'link_previews = "."'},
        {"listing": "{"},
        {"listing": "[]"},
        {"listing": "[" * 100_000},
    ],
)
def test_a_bad_list_leaves_the_app_as_it_was(platform, kw, caplog):
    client = platform(**kw)
    assert "no link previews for" in caplog.text
    assert "og:" not in _asked(client, "/demo/play/one.html")
    assert client.get("/demo/play/one.html").status_code == 401


def test_the_picture_needs_a_known_address_never_the_requests_host(platform):
    client = platform(domain="localhost")
    r = client.get(
        "/auth/login?next=/demo/play/one.html", headers={"Host": "evil.example"}
    )
    tags = _tags(r.text)
    assert "og:image" not in tags and "evil.example" not in "".join(tags.values())
    assert tags["twitter:card"] == "summary"


@pytest.mark.parametrize(
    "next_url",
    ["https://apps.example.com/demo/one", "//demo/one", "demo/one", "", "/demo/one/"],
)
def test_only_the_exact_path_on_this_host_is_looked_up(next_url):
    assert LinkPreviews(pages={"/demo/one": "card"}).for_next(next_url) is None


def test_a_value_that_looks_like_a_mark_stays_text():
    html = pages.render_login_page(
        next_url="/__HEAD____BODY__", head='<meta name="x" content="__BODY__">'
    )
    assert html.count('<meta name="x" content="__BODY__">') == 1
    assert '"/__HEAD____BODY__"' in html
