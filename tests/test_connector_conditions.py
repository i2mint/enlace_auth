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

from enlace_auth.conditions.connectors import ConnectorConditions  # noqa: E402
from enlace_auth.conditions.service import Ask, Refusal  # noqa: E402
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
    resources = frozenset()

    def refusal(self, email, resource):
        assert (email, resource) == (EMAIL, RESOURCE)
        return Refusal(self.kind) if self.kind else None

    def page(self, refusal, going, **about):
        assert refusal.kind == "pending"
        self.about = about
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
    client, cookie = _build(
        tmp_path,
        refresh_store={},
        conditions=conditions,
        resource_display_names={RESOURCE: "Ann & Co"},
    )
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


def _no(state):
    return {
        "connector": "Ann & Co",
        "not_now": f"{REDIRECT}?error=access_denied&state={state}",
    }


def test_the_page_can_tell_the_application_no(connector):
    client, cookie, cid, conditions = connector
    form = _shown(client, cookie, cid, _pkce()[1])
    conditions.kind = "pending"
    _click(client, form)  # asked for something since the consent page was shown
    assert conditions.about == _no("")
    params = {**_authorize_params(cid, _pkce()[1]), "state": "s&1"}
    client.get("/auth/oauth/authorize", params=params, follow_redirects=False)
    assert conditions.about == _no("s%261")


def test_a_client_that_is_gone_is_sent_no_answer(tmp_path):
    """The address of the no is one that is registered now, not when the page came."""
    conditions, clients = _Conditions(), {}
    client, cookie = _build(tmp_path, client_store=clients, conditions=conditions)
    form = _shown(client, cookie, _register(client), _pkce()[1])
    conditions.kind = "pending"
    clients.clear()
    r = _click(client, form)
    assert r.status_code == 400 and "location" not in r.headers


def test_what_was_taken_back_gives_no_token(connector):
    client, cookie, cid, conditions = connector
    verifier, challenge = _pkce()
    location = _approve(client, cookie, cid=cid, challenge=challenge).headers[
        "location"
    ]
    conditions.kind = "pending"
    r = _exchange(client, cid, location, verifier)
    assert (r.status_code, r.json()) == (400, {"error": "invalid_grant"})


def _shown(client, cookie, cid, challenge):
    """The consent form, as the person sees it before they click."""
    _sign_in(client, cookie)
    params = _authorize_params(cid, challenge)
    page = client.get("/auth/oauth/authorize", params=params).text
    form = {
        k: v
        for k, v in params.items()
        if k not in ("response_type", "code_challenge_method")
    }
    return {**form, "csrf": re.search(r'name="csrf" value="([^"]+)"', page).group(1)}


def _click(client, form, decision="approve"):
    return client.post(
        "/auth/oauth/authorize",
        data={**form, "decision": decision},
        follow_redirects=False,
    )


def test_what_changes_while_the_consent_page_is_open_does_not_spend_the_click(
    connector,
):
    client, cookie, cid, conditions = connector
    verifier, challenge = _pkce()
    form = _shown(client, cookie, cid, challenge)
    conditions.kind = "unavailable"
    r = _click(client, form)
    assert r.status_code == 503 and "location" not in r.headers
    conditions.kind = "pending"
    r = _click(client, form)
    going = r.headers["location"].partition("going=")[2]
    assert r.status_code == 303 and going.startswith("/auth/oauth/authorize?")
    conditions.kind = None
    assert 'name="csrf"' in client.get(going).text  # the same request, asked again
    r = _click(client, form)
    assert _exchange(client, cid, r.headers["location"], verifier).status_code == 200
    assert _click(client, form).status_code == 403  # one click, one code


def test_whoever_refuses_the_connector_is_asked_nothing(connector):
    client, cookie, cid, conditions = connector
    form = _shown(client, cookie, cid, _pkce()[1])
    conditions.kind = "pending"
    r = _click(client, form, "deny")
    assert "error=access_denied" in r.headers["location"]


def test_a_code_is_kept_while_nobody_can_tell_and_no_longer(connector):
    client, cookie, cid, conditions = connector
    verifier, challenge = _pkce()
    location = _approve(client, cookie, cid=cid, challenge=challenge).headers[
        "location"
    ]
    conditions.kind = "unavailable"
    assert _exchange(client, cid, location, verifier).status_code == 503
    conditions.kind = None
    assert _exchange(client, cid, location, verifier).status_code == 200
    assert _exchange(client, cid, location, verifier).status_code == 400

    verifier, challenge = _pkce()  # one click, one code: another request
    location = _approve(client, cookie, cid=cid, challenge=challenge).headers[
        "location"
    ]
    conditions.kind = "unavailable"  # a wrong guess spends it all the same
    assert _exchange(client, cid, location, "x" * 43).status_code == 400
    conditions.kind = None
    assert _exchange(client, cid, location, verifier).status_code == 400


def test_a_code_is_not_lost_to_a_second_read_that_fails(connector):
    client, cookie, cid, conditions = connector
    verifier, challenge = _pkce()
    r = _approve(client, cookie, cid=cid, challenge=challenge)
    reads, first_read = [], conditions.refusal

    def refusal(email, resource):
        reads.append(resource)
        return (
            first_read(email, resource) if len(reads) == 1 else Refusal("unavailable")
        )

    conditions.refusal = refusal
    assert _exchange(client, cid, r.headers["location"], verifier).status_code == 200
    assert len(reads) == 1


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
    assert "cannot be read at the moment" in r.text
    r = client.get(
        "/auth/oauth/authorize",
        params=params,
        headers={"Accept-Language": "fr"},
        follow_redirects=False,
    )
    assert r.status_code == 503 and "Rien n&#x27;a été autorisé" in r.text


class _Asks:
    """As ``AppConditions``, for the names it is asked about."""

    def __init__(self, answer=None):
        self.asked, self.answer = [], answer

    def why_not_asked(self, condition):
        return None

    def missing_of(self, asking, conditions, *, email):
        self.asked.append((asking, conditions))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def seal(self, ask):
        return "x" * (9_000 if ask.next else 10)


def test_a_question_that_is_too_long_keeps_what_it_can():
    asks = _Asks()
    asks.seal = lambda ask: f"{ask.connector}:{ask.next}:{ask.not_now}"
    refusal = Refusal("pending", ask=Ask(who="w", app="a", require=(), offer=()))
    page = ConnectorConditions(asks, {RESOURCE: ["x.terms"]}).page

    def kept(going, no):
        sealed = page(refusal, going, connector="Jobs", not_now=no).partition("ask=")[2]
        return [bool(part) and part != "None" for part in sealed.split(":")]

    assert kept("g" * 10, "n" * 10) == [True, True, True]
    assert kept("g" * 10, "n" * 9_000) == [True, True, False]
    assert kept("g" * 9_000, "n" * 10) == [True, False, False]


def test_a_last_slash_does_not_get_round_the_conditions():
    asks = _Asks(Refusal("pending"))
    conditions = ConnectorConditions(asks, {RESOURCE: ["x.terms"]})
    for spelling in (RESOURCE, f"{RESOURCE}/"):
        assert conditions.refusal(EMAIL, spelling).kind == "pending"
    assert asks.asked == [(RESOURCE, ("x.terms",))] * 2
    assert conditions.refusal(EMAIL, "https://a.example/other") is None


def _of(answer=None):
    return ConnectorConditions(_Asks(answer), {RESOURCE: ["x.terms"]})


@pytest.mark.parametrize("listed", [None, {f"{RESOURCE}-b": ["*"]}])
def test_a_router_built_by_hand_lists_what_has_conditions(tmp_path, listed):
    """Else a client that spells the resource otherwise is asked nothing."""
    with pytest.raises(ValueError, match="does not list"):
        _build(tmp_path, conditions=_of(), resource_allowlist=listed)
    _build(tmp_path, conditions=_of(), resource_allowlist={f"{RESOURCE}/": ["*"]})


def test_conditions_that_do_not_say_what_they_cover_are_refused(tmp_path):
    """Taken for "none", the check of the resources would be off, and nothing said."""

    class Wrapped:
        def __init__(self, conditions):
            self.refusal, self.page = conditions.refusal, conditions.page

    with pytest.raises(AttributeError, match="resources"):
        _build(tmp_path, conditions=Wrapped(_of()))


@pytest.mark.parametrize(
    "spelled", [RESOURCE.replace("https", "HTTPS"), f"{RESOURCE}?", ""]
)
def test_nor_does_a_check_of_its_own_let_another_spelling_in(tmp_path, spelled):
    asked, codes, sessions = [], {}, {}
    client, cookie = _build(
        tmp_path,
        conditions=_of(),
        resource_allowlist={RESOURCE: ["*"]},
        may_authorize=lambda *who: asked.append(who),  # None: everybody, everywhere
        code_store=codes,
        refresh_store=sessions,
    )
    cid = _register(client)
    _sign_in(client, cookie)
    params = _authorize_params(cid, _pkce()[1], resource=spelled)
    r = client.get("/auth/oauth/authorize", params=params, follow_redirects=False)
    assert 'name="csrf"' not in r.text and "code=" not in r.headers.get("location", "")
    assert asked == []

    # Nor what was given before the conditions were: a code, a session.
    def given(store):
        (record,) = store.values()
        return record

    verifier, challenge = _pkce()
    location = _approve(client, cookie, cid=cid, challenge=challenge).headers[
        "location"
    ]
    given(codes)["resource"] = spelled
    assert _exchange(client, cid, location, verifier).status_code == 400
    verifier, challenge = _pkce()
    r = _approve(client, cookie, cid=cid, challenge=challenge)
    tokens = _exchange(client, cid, r.headers["location"], verifier).json()
    given(sessions)["resource"] = spelled
    assert _refresh(client, tokens["refresh_token"], cid).status_code == 400


def test_nor_on_the_retry_of_a_refresh(tmp_path):
    sessions = {}
    client, cookie = _build(
        tmp_path,
        conditions=_of(),
        resource_allowlist={RESOURCE: ["*"]},
        may_authorize=lambda *who: None,
        refresh_store=sessions,
    )
    cid = _register(client)
    verifier, challenge = _pkce()
    r = _approve(client, cookie, cid=cid, challenge=challenge)
    first = _exchange(client, cid, r.headers["location"], verifier).json()
    assert _refresh(client, first["refresh_token"], cid).status_code == 200
    assert _refresh(client, first["refresh_token"], cid).status_code == 200
    for record in sessions.values():
        if "resource" in record:
            record["resource"] = f"{RESOURCE}?"
    assert _refresh(client, first["refresh_token"], cid).status_code == 400


def test_an_error_lets_nobody_in():
    asks = _Asks(OSError("the disk went away"))
    conditions = ConnectorConditions(asks, {RESOURCE: ["x.terms"]})
    assert conditions.refusal(EMAIL, RESOURCE).kind == "unavailable"


def test_a_way_back_too_long_for_an_address_is_left_out():
    ask = Ask(who="w", app="a", require=("x.terms",), offer=())
    conditions = ConnectorConditions(_Asks(), {})
    page = conditions.page(Refusal("pending", ask=ask), "/auth/oauth/authorize?a=b")
    assert page.endswith("ask=" + "x" * 10)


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


def test_conditions_need_an_allowlist():
    """Without one, a client that spells the resource otherwise is asked nothing."""
    server = {
        "enabled": True,
        "allow_unlisted_resources": True,
        "resource_conditions": {"https://a.example/x/mcp": ["x.terms"]},
    }
    with pytest.raises(ValueError, match="does not list"):
        AuthConfig(oauth_server=server, **_ON)


def test_a_resource_is_named_once_whatever_its_last_slash():
    ids = parse_resource_conditions({"https://a.example/x/mcp/": ["x.a", "x.a"]})
    assert ids == {"https://a.example/x/mcp": ("x.a",)}


# --- On a real platform


def _platform(make, *ids, **server):
    return make(
        oauth_server={
            "enabled": True,
            "issuer": "http://testserver",
            "key_dir": str(make.root / "keys"),
            "resource_allowlist": {RESOURCE: ["*"]},
            "resource_conditions": {RESOURCE: list(ids)},
            **server,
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


def test_a_condition_not_in_force_yet_is_said_at_the_start(
    make_platform,  # noqa: F811
    caplog,
):
    pytest.importorskip("enlace_conditions")
    terms = make_platform.words / "terms.toml"
    dated = 'version = 1\neffective_from = "2999-01-01T00:00:00Z"'
    terms.write_text(terms.read_text().replace("version = 1", dated, 1))
    with caplog.at_level(logging.ERROR):
        client = sign_in(_platform(make_platform, "notes.terms"))
    assert "in force yet. It is shut" in caplog.text
    params = _authorize_params(_register(client), _pkce()[1])
    assert client.get("/auth/oauth/authorize", params=params).status_code == 503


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


@pytest.mark.parametrize(
    "language, named, unnamed",
    [
        ("en", " an application to Ann &amp; Co, read", "connect this application,"),
        ("fr", " une application à Ann &amp; Co, li", "connecter cette application,"),
    ],
)
def test_the_page_says_which_connector_and_takes_a_no(
    make_platform,  # noqa: F811
    language,
    named,
    unnamed,
):
    """Each says what a no does; an app's page, which only goes home, does not."""
    pytest.importorskip("enlace_conditions")
    from tests.test_conditions import _asked

    def page_of(**server):
        client = sign_in(_platform(make_platform, "notes.terms", **server))
        client.headers["Accept-Language"] = language
        params = {**_authorize_params(_register(client), _pkce()[1]), "state": "a&b"}
        url = client.build_request("GET", "/auth/oauth/authorize", params=params).url
        return _asked(client, str(url))[0]

    page = page_of(resource_display_names={RESOURCE: "Ann & Co"})
    assert named in page
    (no,) = re.findall(r'<p class="later"><a href="([^"]*)"', page)
    assert no == f"{REDIRECT}?error=access_denied&amp;state=a%26b"
    page = page_of()
    assert unnamed in page and "Ann" not in page
    assert ">Don&#x27;t connect<" in page or ">Ne pas connecter<" in page


def test_only_the_signed_question_says_where_a_no_goes(make_platform):  # noqa: F811
    pytest.importorskip("enlace_conditions")
    client = sign_in(_platform(make_platform, "notes.terms"))
    url = client.get(
        "/api/notes/x", headers={"Accept": "text/html"}, follow_redirects=False
    ).headers["location"]
    more = {"not_now": "https://elsewhere.example", "connector": "Elsewhere"}
    page = client.get(url, params={"ask": url.partition("?ask=")[2], **more})
    assert page.status_code == 200 and "lsewhere" not in page.text
    assert '<p class="later"><a href="/">' in page.text
