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


def test_a_route_that_reads_as_the_platforms_opens_none_of_it(tmp_path, monkeypatch):
    app = _platform(
        tmp_path,
        monkeypatch,
        {},
        external={"signin": UPSTREAM + 'access = "public"\nroute = "/auth"\n'},
    )
    client = TestClient(app, raise_server_exceptions=False)
    r = client.post("/auth/logout")
    assert r.status_code == 403 and r.json() == REFUSED
