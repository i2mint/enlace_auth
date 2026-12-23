"""A proxied app served at the site root: its own writes need no CSRF token, and
everything else on the site is checked as it is on any platform.

``mode = "external"`` or ``"process"`` apps are black boxes that cannot take part in the
check, so their paths are exempt; at ``route = "/"`` those are the paths that neither
the platform nor another app has.
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from tests.test_app_csrf import _platform, _sign_in, _token

UPSTREAM = 'mode = "external"\nupstream_url = "http://127.0.0.1:9"\n'
SITE = UPSTREAM + 'access = "public"\nroute = "/"\n'
REFUSED = {"detail": "CSRF check failed"}


@pytest.fixture(autouse=True)
def _no_admin(monkeypatch):
    """The gate then leaves ``/_admin`` to the check, whoever runs the tests."""
    monkeypatch.delenv("ENLACE_ADMIN_EMAILS", raising=False)


@pytest.fixture
def client(tmp_path, monkeypatch):
    app = _platform(
        tmp_path,
        monkeypatch,
        {"ed": 'access = "public"\nuser_store = true\n'},
        external={"site": SITE, "raw": UPSTREAM + 'access = "public"\n'},
    )
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize(
    "method, path",
    [
        ("POST", "/auth/logout"),
        ("POST", "/auth/login"),
        ("POST", "/auth/me/password"),
        ("POST", "/auth/shares/ed"),
        ("POST", "/auth"),
        ("PATCH", "/_apps/ed/meta"),
        ("POST", "/_admin/api/users"),
        ("PUT", "/api/ed/store/notes"),
        ("POST", "/ed/edit"),
    ],
)
def test_what_is_not_the_apps_own_is_checked(client, method, path):
    r = client.request(method, path, json={})
    assert r.status_code == 403 and r.json() == REFUSED, r.text


@pytest.mark.parametrize(
    "path",
    ["/", "/save", "/api", "/api/items", "/authors", "/site/save", "/api/raw/x"],
)
def test_its_own_writes_go_through(client, path):
    """To an upstream that is not there: whatever it answers, it was asked."""
    r = client.post(path, json={})
    assert r.status_code >= 500, (path, r.status_code, r.text)


def test_the_api_of_another_app_stays_exempt(client):
    assert client.post("/api/ed/edit").json() == {"wrote": "POST"}


def test_a_person_signs_in_and_out_with_the_token(client):
    _sign_in(client)
    assert client.post("/auth/logout").status_code == 403
    assert client.get("/auth/whoami").json()["email"]
    r = client.post("/auth/logout", headers={"X-CSRF-Token": _token(client)})
    assert r.status_code == 200
    assert client.get("/auth/whoami").json()["email"] is None


def test_the_calls_that_carry_no_cookie_stay_exempt(client):
    """The sign-in provider's callback: no app and no page of the platform sends it."""
    assert client.post("/auth/callback/github").status_code != 403


@pytest.mark.parametrize(
    "route, method, path",
    [
        ("/auth", "POST", "/auth/logout"),
        ("/auth/shares", "POST", "/auth/shares/ed"),
        ("/_admin/api", "POST", "/_admin/api/users"),
        ("/_apps/ed", "PATCH", "/_apps/ed/meta"),
    ],
)
def test_a_route_among_the_platforms_opens_none_of_it(
    tmp_path, monkeypatch, route, method, path
):
    app = _platform(
        tmp_path,
        monkeypatch,
        {"ed": 'access = "public"\n'},
        external={"other": UPSTREAM + f'access = "public"\nroute = "{route}"\n'},
    )
    client = TestClient(app, raise_server_exceptions=False)
    r = client.request(method, path, json={})
    assert r.status_code == 403 and r.json() == REFUSED, r.text


def test_a_mount_ends_where_another_apps_begins(tmp_path, monkeypatch):
    """Whole segments, and in whatever case the path is written."""
    app = _platform(
        tmp_path,
        monkeypatch,
        {
            "adm": 'access = "public"\nroute = "/shop/Adm"\n',
            "shopping": 'access = "public"\nroute = "/shopping"\n',
        },
        external={"shop": UPSTREAM + 'access = "public"\nroute = "/shop"\n'},
    )
    client = TestClient(app, raise_server_exceptions=False)
    for path in ("/shop/buy", "/shop/admin/buy"):
        assert client.post(path).status_code != 403, path
    for path in (
        "/shop/Adm/edit",
        "/shop/adm/edit",
        "/shop/ADM/edit",
        "/shopping/edit",
    ):
        r = client.post(path)
        assert r.status_code == 403 and r.json() == REFUSED, path


@pytest.mark.parametrize("path", ["/AUTH/logout", "/Ed/edit", "/auth;x/logout"])
def test_no_spelling_of_a_path_goes_round_the_check(client, path):
    r = client.post(path)
    assert r.status_code == 403 and r.json() == REFUSED, r.text
