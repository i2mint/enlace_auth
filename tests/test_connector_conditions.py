"""What must be accepted before a connector gets a token.

The first half drives the authorization server with conditions made of a set, and runs
everywhere. The second half is a real platform, and needs ``enlace_conditions``.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("authlib")

from enlace_auth.conditions.service import Refusal  # noqa: E402
from enlace_auth.config import AuthConfig  # noqa: E402
from enlace_auth.resource_policy import parse_resource_conditions  # noqa: E402
from tests.conditions_helpers import (  # noqa: E402, F401
    make_platform,
    sign_in,
)
from tests.test_oauth_server import (  # noqa: E402
    EMAIL,
    REDIRECT,
    RESOURCE,
    _approve,
    _authorize_params,
    _build,
    _pkce,
    _refresh,
    _register,
    _sign_in,
)


class _Conditions:
    """As ``ConnectorConditions``: refuses for the reason it is given."""

    kind = None

    def refusal(self, email, resource):
        assert (email, resource) == (EMAIL, RESOURCE)
        return Refusal(self.kind) if self.kind else None

    def page(self, refusal, going):
        assert refusal.kind == "pending"
        return f"/ask?going={going}"


def _exchange(client, cid, location, verifier):
    return client.post(
        "/auth/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": parse_qs(urlsplit(location).query)["code"][0],
            "redirect_uri": REDIRECT,
            "client_id": cid,
            "code_verifier": verifier,
        },
    )


@pytest.fixture
def connector(tmp_path):
    conditions = _Conditions()
    client, cookie = _build(tmp_path, refresh_store={}, conditions=conditions)
    return client, cookie, _register(client), conditions


def test_the_browser_goes_to_the_page_that_asks(connector):
    client, cookie, cid, conditions = connector
    _, challenge = _pkce()
    conditions.kind = "pending"
    _sign_in(client, cookie)
    params = _authorize_params(cid, challenge)
    r = client.get("/auth/oauth/authorize", params=params, follow_redirects=False)
    assert r.status_code == 303
    going = r.headers["location"].partition("going=")[2]
    assert going.startswith("/auth/oauth/authorize?") and f"client_id={cid}" in going
    conditions.kind = None
    assert 'name="csrf"' in client.get(going).text  # and then comes back to consent


def test_what_was_taken_back_gives_no_code_and_no_token(connector, monkeypatch):
    client, cookie, cid, conditions = connector
    verifier, challenge = _pkce()
    location = _approve(client, cookie, cid=cid, challenge=challenge).headers[
        "location"
    ]
    conditions.kind = "pending"
    r = _exchange(client, cid, location, verifier)
    assert (r.status_code, r.json()) == (400, {"error": "invalid_grant"})

    asked = []  # once for the page, then for its form

    def then_taken_back(email, resource):
        asked.append(email)
        return Refusal("pending") if len(asked) > 1 else None

    monkeypatch.setattr(conditions, "refusal", then_taken_back)
    _, challenge = _pkce()
    r = _approve(client, cookie, cid=cid, challenge=challenge)
    assert r.status_code == 403 and "location" not in r.headers


@pytest.mark.parametrize(
    "kind, status", [("pending", 400), ("unavailable", 503), ("unclear", 503)]
)
def test_a_session_waits_for_its_person_and_is_not_ended(connector, kind, status):
    client, cookie, cid, conditions = connector
    verifier, challenge = _pkce()
    r = _approve(client, cookie, cid=cid, challenge=challenge)
    first = _exchange(client, cid, r.headers["location"], verifier).json()
    second = _refresh(client, first["refresh_token"], cid).json()
    conditions.kind = kind
    for spent in (first, second):  # a retry of the one before, too
        r = _refresh(client, spent["refresh_token"], cid)
        assert r.status_code == status and "access_token" not in r.json()
    conditions.kind = None
    assert _refresh(client, second["refresh_token"], cid).status_code == 200


def test_what_cannot_be_read_shows_no_consent_page(connector):
    client, cookie, cid, conditions = connector
    conditions.kind = "unavailable"
    _sign_in(client, cookie)
    params = _authorize_params(cid, _pkce()[1])
    r = client.get("/auth/oauth/authorize", params=params, follow_redirects=False)
    assert r.status_code == 503 and "csrf" not in r.text


_ON = {"conditions": {"enabled": True}}


@pytest.mark.parametrize(
    "table, more, wrong",
    [
        ({"https://a.example/x/mcp": ["x.terms"]}, {}, "is off"),
        ({"https://a.example/y/mcp": ["x.terms"]}, _ON, "does not list"),
        ({"https://a.example/x/mcp": []}, _ON, "at least one"),
        ({"a.example/x/mcp": ["x.terms"]}, _ON, "not an absolute"),
    ],
)
def test_a_table_that_would_ask_nothing_is_refused(table, more, wrong):
    server = {
        "resource_allowlist": {"https://a.example/x/mcp/": ["*"]},
        "resource_conditions": table,
    }
    with pytest.raises(ValueError, match=wrong):
        AuthConfig(oauth_server=server, **more)


def test_a_resource_is_named_once_whatever_its_last_slash():
    ids = parse_resource_conditions({"https://a.example/x/mcp/": ["x.a", "x.a"]})
    assert ids == {"https://a.example/x/mcp": ("x.a",)}


# --- On a real platform


def _platform(make, *ids):
    return make(
        oauth_server={
            "enabled": True,
            "issuer": "http://testserver",
            "key_dir": str(make.root / "keys"),
            "resource_allowlist": {RESOURCE: ["*"]},
            "resource_conditions": {RESOURCE: list(ids)},
        }
    )


def _connect(client, cid):
    """Follow a connector's way in; what it was asked, and the tokens it got."""
    from tests.test_conditions import _accept, _asked

    verifier, challenge = _pkce()
    params = _authorize_params(cid, challenge)
    url = str(client.build_request("GET", "/auth/oauth/authorize", params=params).url)
    page, asked = client.get(url), []
    if page.status_code == 303:
        _, ask, shown = _asked(client, url)
        asked = sorted(shown)
        r = _accept(client, ask, *(box for box, _ in shown.values()))
        assert r.status_code == 200, r.text
        back = client.get(page.headers["location"])  # all accepted: sent on
        assert back.status_code == 303
        page = client.get(back.headers["location"])
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    form = {k: v for k, v in params.items() if k != "response_type"}
    form.pop("code_challenge_method")
    r = client.post(
        "/auth/oauth/authorize", data={**form, "csrf": csrf, "decision": "approve"}
    )
    tokens = _exchange(client, cid, r.headers["location"], verifier)
    assert tokens.status_code == 200, tokens.text
    return asked, tokens.json()


def test_a_connector_waits_for_what_is_accepted(make_platform):  # noqa: F811
    pytest.importorskip("enlace_conditions")
    from tests.conditions_helpers import token

    client = sign_in(_platform(make_platform, "notes.terms", "notes.share"))
    cid = _register(client)
    asked, tokens = _connect(client, cid)
    assert asked == ["notes.share", "notes.terms"]
    assert _connect(client, cid)[0] == []  # asked once

    client.post(
        "/auth/conditions/withdraw",
        json={"condition": "notes.share"},
        headers=token(client),
    ).raise_for_status()
    r = _refresh(client, tokens["refresh_token"], cid)
    assert (r.status_code, r.json()) == (400, {"error": "invalid_grant"})
    assert _connect(client, cid)[0] == ["notes.share"]
    assert _refresh(client, tokens["refresh_token"], cid).status_code == 200


def test_a_condition_nobody_declared_shuts_the_connector(
    make_platform,  # noqa: F811
    caplog,
):
    pytest.importorskip("enlace_conditions")
    with caplog.at_level(logging.ERROR):
        client = sign_in(_platform(make_platform, "notes.gone"))
    assert "notes.gone" in caplog.text and "It is shut" in caplog.text
    params = _authorize_params(_register(client), _pkce()[1])
    assert client.get("/auth/oauth/authorize", params=params).status_code == 503
    assert client.get("/api/open/x").status_code == 200  # and nothing else
