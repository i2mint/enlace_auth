"""One request, one session: every router reads the session the gate reads.

A browser may send two cookies of one name (one from before ``cookie_domain`` was set,
or one that a neighbouring host set). The gate reads the first; so does everything
that acts for the person signed in, on a real platform with every router wired.
"""

from __future__ import annotations

import textwrap
import time

import pytest
from itsdangerous import TimestampSigner

pytest.importorskip("joserfc")
pytest.importorskip("multipart")

from enlace.base import PlatformConfig  # noqa: E402
from enlace.compose import build_backend  # noqa: E402
from enlace.discover import discover_apps  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from enlace_auth import plugin as auth_plugin  # noqa: E402
from enlace_auth.auth import hash_password, oauth  # noqa: E402
from enlace_auth.auth.cookies import sign_cookie, verify_cookie  # noqa: E402
from enlace_auth.auth.sessions import SessionStore  # noqa: E402
from enlace_auth.config import OAuthProviderConfig  # noqa: E402
from enlace_auth.passkeys.core import PasskeyService, RelyingParty  # noqa: E402
from enlace_auth.passkeys.routes import make_passkey_router  # noqa: E402
from enlace_auth.stores import make_file_store_factory  # noqa: E402
from tests.test_admin import _seed_account  # noqa: E402
from tests.test_oauth import _make_app  # noqa: E402
from tests.test_oauth_server import _pkce  # noqa: E402

KEY = "one-session-key-32bytes-minimum-len!"
ANN, BEA = "ann@example.com", "bea@example.com"
PW, SHARED = "correct horse battery staple", "open-sesame-long-enough"
RESOURCE = "https://apps.example.com/connector-a-mcp"
REDIRECT = "https://client.example.com/callback"
SERVER = textwrap.dedent(
    """
    from fastapi import FastAPI
    app = FastAPI()
    @app.get("/ping")
    def ping():
        return {"ok": True}
    """
).strip()


@pytest.fixture
def platform(tmp_path, monkeypatch, request):
    """A client of it; ``parametrize("platform", [{...}], indirect=True)`` adds auth."""
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("SHARED_PW", hash_password(SHARED))
    apps_dir, root = tmp_path / "apps", tmp_path / "platform"
    for name, toml in {
        "priv": 'access = "protected:user"\n',
        "shr": 'access = "protected:shared"\nshared_password_env = "SHARED_PW"\n',
    }.items():
        (apps_dir / name).mkdir(parents=True)
        (apps_dir / name / "server.py").write_text(SERVER)
        (apps_dir / name / "app.toml").write_text(toml)
    for email in (ANN, BEA):
        _seed_account(root, email, PW)
    config = PlatformConfig(
        apps_dir=apps_dir,
        auth={
            "enabled": True,
            "secure_cookies": False,
            "stores": {"backend": "file", "path": str(root)},
            "passkeys": {"enabled": True, "origins": ["https://testserver"]},
            **getattr(request, "param", {}),
            "oauth_server": {
                "enabled": True,
                "key_dir": str(tmp_path / "keys"),
                "resource_allowlist": {RESOURCE: [ANN, BEA]},
            },
        },
    )
    app = build_backend(discover_apps(config), plugins=[auth_plugin])
    client = TestClient(app, base_url="https://testserver", follow_redirects=False)
    client.store_of = make_file_store_factory(str(root))
    client.sessions = SessionStore(client.store_of("sessions"))
    return client


def _session(client, email, *, age=0, method="password") -> tuple[str, str]:
    """``(session id, cookie value)`` of a session of *email*, opened *age* s ago."""
    sid = client.sessions.create(user_id=email, email=email)
    store = client.store_of("sessions")
    store[sid] = {**store[sid], "created_at": time.time() - age, "method": method}
    return sid, sign_cookie(sid, KEY, salt="session")


def _headers(*sessions: str, csrf: str = "token") -> dict:
    """A request's cookies, with *sessions* in the order a browser sends them."""
    parts = [f"enlace_session={value}" for value in sessions]
    parts.append(f"enlace_csrf={sign_cookie(csrf, KEY, salt='csrf')}")
    return {"cookie": "; ".join(parts), "x-csrf-token": csrf}


def _passkey_options(client, headers):
    return client.post("/auth/passkeys/register/options", json={}, headers=headers)


def test_a_recent_sign_in_is_that_of_the_account_asking(platform):
    _, old = _session(platform, ANN, age=7200)
    _, new = _session(platform, BEA)
    assert _passkey_options(platform, _headers(new)).status_code == 200
    assert _passkey_options(platform, _headers(old)).status_code == 403
    r = _passkey_options(platform, _headers(old, new))
    assert r.status_code == 403 and r.headers["x-enlace-reauth"] == "1"
    assert _passkey_options(platform, _headers(new, old)).status_code == 200


def test_a_passkey_sign_in_is_that_of_the_account_asking(platform):
    platform.store_of("passkeys")["a-passkey"] = {
        "email": ANN,
        "name": "Mac",
        "created_at": time.time(),
    }
    _, by_password = _session(platform, ANN)
    _, by_passkey = _session(platform, ANN, method="passkey")
    _, other = _session(platform, BEA, method="passkey")
    assert _passkey_options(platform, _headers(by_password)).status_code == 403
    assert _passkey_options(platform, _headers(by_password, other)).status_code == 403
    assert _passkey_options(platform, _headers(by_passkey, other)).status_code == 200


def _consent_request(client) -> dict:
    """What a newly registered connector asks ``/auth/oauth/authorize`` with."""
    registered = client.post(
        "/auth/oauth/register", json={"redirect_uris": [REDIRECT]}
    ).json()
    return {
        "response_type": "code",
        "client_id": registered["client_id"],
        "redirect_uri": REDIRECT,
        "code_challenge": _pkce()[1],
        "code_challenge_method": "S256",
        "state": "s",
        "scope": "mcp:read",
        "resource": RESOURCE,
    }


def test_the_consent_page_names_the_account_the_gate_sees(platform):
    _, ann = _session(platform, ANN)
    _, bea = _session(platform, BEA)
    params = _consent_request(platform)
    headers = _headers(ann, bea)
    assert platform.get("/auth/whoami", headers=headers).json()["email"] == ANN
    page = platform.get("/auth/oauth/authorize", params=params, headers=headers)
    assert page.status_code == 200 and ANN in page.text and BEA not in page.text
    # A first cookie that names no session signs nobody in, whatever follows it.
    r = platform.get("/auth/oauth/authorize", params=params, headers=_headers("x", bea))
    assert r.status_code == 302 and r.headers["location"].startswith("/auth/login")


def test_changing_a_password_keeps_the_session_it_was_changed_in(platform):
    here, ann = _session(platform, ANN)
    elsewhere, second = _session(platform, ANN)
    r = platform.post(
        "/auth/me/password",
        json={"old_password": PW, "new_password": "a new and longer passphrase 7"},
        headers=_headers(ann, second),
    )
    assert r.status_code == 200, r.text
    assert platform.sessions.get(here) is not None
    assert platform.sessions.get(elsewhere) is None


def test_the_csrf_token_given_is_the_one_checked(platform):
    first, last = (sign_cookie(v, KEY, salt="csrf") for v in ("first", "last"))
    cookie = {"cookie": f"enlace_csrf={first}; enlace_csrf={last}"}
    token = platform.get("/auth/csrf", headers=cookie).json()["csrf"]
    r = platform.post("/auth/logout", headers={**cookie, "x-csrf-token": token})
    assert token == "first" and r.status_code == 200
    r = platform.post("/auth/logout", headers={**cookie, "x-csrf-token": "last"})
    assert r.status_code == 403


def test_the_shared_password_page_sees_the_pass_the_gate_sees(platform):
    r = platform.post(
        "/auth/shared-login",
        json={"app": "shr", "password": SHARED},
        headers=_headers(),
    )
    good = r.headers["set-cookie"].split(";")[0]
    assert verify_cookie(good.partition("=")[2], KEY, salt="shared:shr")
    for cookie, opens in (
        (good, True),
        (f"{good}; shared_auth_shr=old", True),
        (f"shared_auth_shr=old; {good}", False),
    ):
        headers = {"cookie": cookie}
        gate = platform.get("/api/shr/ping", headers=headers).status_code
        page = platform.get("/auth/shared-login?app=shr", headers=headers).status_code
        assert (gate, page) == ((200, 303) if opens else (401, 200))


@pytest.mark.parametrize(
    "platform", [{"session_max_age_seconds": 600}], indirect=True, ids=["ten minutes"]
)
def test_a_session_cookie_lives_as_long_as_the_platform_says(platform, monkeypatch):
    params = _consent_request(platform)

    def signed(ago: int) -> dict:
        with monkeypatch.context() as patch:
            then = int(time.time()) - ago
            patch.setattr(TimestampSigner, "get_timestamp", lambda self: then)
            _, value = _session(platform, ANN)
        return _headers(value)

    for ago, email, page in ((500, ANN, 200), (700, None, 302)):
        headers = signed(ago)
        assert platform.get("/auth/whoami", headers=headers).json()["email"] == email
        r = platform.get("/auth/oauth/authorize", params=params, headers=headers)
        assert r.status_code == page, ago
        r = _passkey_options(platform, headers)
        assert r.status_code == (200 if email else 401), ago
    r = platform.post(
        "/auth/login", json={"email": ANN, "password": PW}, headers=_headers()
    )
    assert "Max-Age=600" in r.headers["set-cookie"]


def test_the_session_and_the_gate_must_mean_one_account():
    """For a gate that is not the platform's, which may write an address otherwise."""
    sessions = SessionStore({})
    sid = sessions.create(user_id=ANN, email=ANN)
    service = PasskeyService({}, signing_key=KEY)
    app = FastAPI()
    app.include_router(
        make_passkey_router(
            service=service,
            session_store=sessions,
            user_store={ANN: {}, BEA: {}},
            signing_key=KEY,
            relying_party=lambda _: RelyingParty(
                id="testserver", name="Test", origins=("https://testserver",)
            ),
        )
    )

    @app.middleware("http")
    async def gate(request, call_next):
        request.state.user_email = request.headers["x-user"]
        return await call_next(request)

    client = TestClient(app, base_url="https://testserver")
    cookies = _headers(sign_cookie(sid, KEY, salt="session"))
    for user, status in ((ANN, 200), ("Ann@Example.com", 200), (BEA, 403)):
        r = _passkey_options(client, {**cookies, "x-user": user})
        assert r.status_code == status, (user, r.text)


def test_an_oauth_sign_in_goes_on_the_cookie_domain(monkeypatch):
    make = oauth.make_oauth_router
    monkeypatch.setattr(
        oauth,
        "make_oauth_router",
        lambda **kwargs: make(**kwargs, cookie_domain="apps.example.com"),
    )
    google = OAuthProviderConfig(client_id_env="G_ID", client_secret_env="G_SECRET")
    app, _ = _make_app({"google": google}, {}, SessionStore({}))
    r = TestClient(app, base_url="https://apps.example.com").get(
        "/auth/callback/google"
    )
    cookies = r.headers.get_list("set-cookie")
    (cookie,) = [c for c in cookies if "enlace_session=" in c and "Max-Age=0" not in c]
    assert "Domain=apps.example.com" in cookie
