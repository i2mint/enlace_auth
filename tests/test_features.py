"""Per-user features and release rings: ``[features]`` in app.toml, ``[auth.rings]``.

The owner's rule of 2026-12-08: what is not ready for everyone ships behind a ring
(default ``family``) rather than waiting undeployed. An app declares who gets each
feature; the backend reads ``request.state.features``, the page
``/auth/whoami?app=NAME``. Both answer from the same resolver, both fail closed.
"""

from __future__ import annotations

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.config import AuthConfig
from enlace_auth.features import (
    Principal,
    admits,
    enabled_features,
    parse_features,
    parse_rings,
)
from tests.test_admin import _SIGNING_KEY, _csrf, _register

ADMIN = "boss@x.io"
FAMILY = "ann@x.io"
ALPHA = "al@x.io"
STRANGER = "eve@x.io"
GROUPS = {"family": [FAMILY], "testers": [ALPHA]}
RINGS = {
    "owner": ["@admins"],
    "family": ["@family"],
    "alpha": ["@testers"],
    "everyone": ["*"],
}
FEATURES = (
    "[features]\n"
    'cam = "family"\n'
    'beta_thing = "alpha"\n'
    'open = "everyone"\n'
    "dflt = true\n"
    "off = false\n"
    'mixed = ["owner", "eve@x.io"]\n'
    'typo = "famly"\n'
)
_SERVER = (
    "from fastapi import FastAPI, Request\napp = FastAPI()\n"
    "@app.get('/me')\ndef me(request: Request):\n"
    "    f = request.state.features\n"
    "    assert isinstance(f, frozenset)\n"
    "    return {'features': sorted(f)}\n"
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    apps_dir = tmp_path / "apps"
    for name, toml in {
        "pub": 'access = "public"\n' + FEATURES,
        "priv": 'access = "protected:user"\nallowed_users = ["@admins", "@family"]\n'
        + FEATURES,
        "plain": 'access = "public"\n',
    }.items():
        (apps_dir / name).mkdir(parents=True)
        (apps_dir / name / "server.py").write_text(_SERVER)
        (apps_dir / name / "app.toml").write_text(toml)
    monkeypatch.setenv("ENLACE_SIGNING_KEY", _SIGNING_KEY)
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", ADMIN)
    config = PlatformConfig(
        apps_dir=apps_dir,
        auth={
            "enabled": True,
            "secure_cookies": False,
            "registration_open": True,
            "stores": {"backend": "file", "path": str(tmp_path / "platform")},
            "groups": GROUPS,
            "rings": RINGS,
            "default_ring": "family",
        },
        stores={"user_data": {"backend": "file", "path": str(tmp_path / "data")}},
    )
    c = TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))
    c.user_store_root = tmp_path / "platform"  # read by _register, for the admin
    return c


def _sign_in(client, email):
    r = _register(client, email, "password-123-long-enough", _csrf(client))
    assert r.status_code == 200
    return client


def _feats(client, app="pub"):
    return client.get(f"/api/{app}/me").json()["features"]


# -- the backend: request.state.features ------------------------------------------


@pytest.mark.parametrize(
    "who, expected",
    [
        (ADMIN, ["beta_thing", "cam", "dflt", "mixed", "open"]),
        (FAMILY, ["beta_thing", "cam", "dflt", "open"]),
        (ALPHA, ["beta_thing", "open"]),
        (STRANGER, ["mixed", "open"]),
    ],
)
def test_each_ring_gets_its_features_and_the_inner_rings_too(client, who, expected):
    _sign_in(client, who)
    assert _feats(client) == expected


def test_anonymous_gets_no_feature_not_even_everyone(client):
    assert _feats(client) == []


def test_a_gated_app_sets_features_after_its_gate(client):
    _sign_in(client, FAMILY)
    assert _feats(client, "priv") == ["beta_thing", "cam", "dflt", "open"]


def test_an_app_without_features_gives_none(client):
    _sign_in(client, ADMIN)
    assert _feats(client, "plain") == []


def test_headers_cannot_add_a_feature(client):
    _sign_in(client, STRANGER)
    forged = {"X-Features": "cam", "X-User-Groups": "family"}
    r = client.get("/api/pub/me", headers=forged)
    assert r.json()["features"] == ["mixed", "open"]


# -- the page: /auth/whoami?app= ---------------------------------------------------


def test_whoami_with_app_lists_the_features(client):
    _sign_in(client, FAMILY)
    body = client.get("/auth/whoami", params={"app": "pub"}).json()
    assert body["features"] == ["beta_thing", "cam", "dflt", "open"]


def test_whoami_without_app_is_unchanged(client):
    _sign_in(client, FAMILY)
    assert "features" not in client.get("/auth/whoami").json()


def test_whoami_tells_nothing_about_an_app_the_account_cannot_open(client):
    _sign_in(client, STRANGER)
    assert client.get("/api/priv/me").status_code == 403
    assert client.get("/auth/whoami", params={"app": "priv"}).json()["features"] == []


def test_whoami_for_anonymous_is_empty(client):
    assert client.get("/auth/whoami", params={"app": "pub"}).json()["features"] == []


@pytest.mark.parametrize("app", ["plain", "nope"])
def test_whoami_leaves_features_out_for_an_app_with_no_features_table(client, app):
    """No policy is not nothing-for-you: the page falls back on its own default."""
    _sign_in(client, ADMIN)
    assert "features" not in client.get("/auth/whoami", params={"app": app}).json()


# -- the pure layer ----------------------------------------------------------------


def test_rings_contain_the_inner_rings_in_order():
    rings = parse_rings(RINGS, groups=GROUPS)
    assert rings["owner"] == ("@admins",)
    assert rings["alpha"] == ("@admins", "@family", "@testers")
    assert rings["everyone"][-1] == "*"


def test_rings_default_to_owner_and_everyone():
    assert parse_rings(None) == {"owner": ("@admins",), "everyone": ("*",)}


@pytest.mark.parametrize(
    "rings, needle",
    [
        ({"a": ["@nope"]}, "names no group"),
        ({"A": []}, "ring name"),
        ({"a": "@family"}, "must be a list"),
        ({"a": ["not an email"]}, "a ring lists"),
    ],
)
def test_a_bad_ring_refuses_to_load(rings, needle):
    with pytest.raises(ValueError, match=needle):
        parse_rings(rings, groups=GROUPS)


def test_the_config_refuses_an_unknown_default_ring():
    with pytest.raises(ValueError, match="default_ring"):
        AuthConfig(groups=GROUPS, rings=RINGS, default_ring="gamma")


def test_an_app_typo_admits_nobody_and_is_reported():
    feats, problems = parse_features(
        {"a": "famly", "b": 3, "c": ["family", "@ghosts"]},
        rings=parse_rings(RINGS, groups=GROUPS),
    )
    assert feats["a"] == () and feats["b"] == ()
    assert any("famly" in p for p in problems) and any("3" in p for p in problems)
    # an unknown group stays as written and matches nobody
    assert not admits(("@ghosts",), Principal("x@x.io", frozenset({"family"})))


def test_true_means_the_default_ring_else_the_innermost():
    rings = parse_rings(RINGS, groups=GROUPS)
    assert parse_features({"x": True}, rings=rings)[0]["x"] == ("@admins",)
    assert parse_features({"x": True}, rings=rings, default_ring="family")[0]["x"] == (
        "@admins",
        "@family",
    )


def test_an_empty_audience_admits_nobody():
    assert not admits((), Principal(ADMIN, frozenset({"admins"})))


def test_the_resolver_seam_decides_kind_entries_per_feature():
    """A canary resolver sees (app, feature): each experiment hashes its own slice."""
    seen = []

    def pct(value, principal, key):
        seen.append((value, key))
        return key[1] == "a"

    feats = {"a": ("pct:10",), "b": ("pct:10",)}
    on = enabled_features(feats, Principal(ALPHA), app="x", resolvers={"pct": pct})
    assert on == {"a"}
    assert sorted(seen) == [("10", ("x", "a")), ("10", ("x", "b"))]


def test_a_failing_resolver_admits_nobody():
    def boom(*_):
        raise RuntimeError

    assert not admits(("tier:pro",), Principal(ALPHA), resolvers={"tier": boom})


def test_the_cli_shows_the_ladder_and_what_an_account_gets(
    tmp_path, monkeypatch, capsys
):
    import json

    from enlace_auth.__main__ import features

    (tmp_path / "apps" / "cam" / "frontend").mkdir(parents=True)
    (tmp_path / "apps" / "cam" / "frontend" / "index.html").write_text("<html/>")
    (tmp_path / "apps" / "cam" / "app.toml").write_text(
        'access = "public"\n' + FEATURES
    )
    (tmp_path / "platform.toml").write_text(
        '[platform]\napps_dir = "apps"\n[auth]\nenabled = true\n'
        'default_ring = "family"\n[auth.groups]\nfamily = ["ann@x.io"]\n'
        'testers = ["al@x.io"]\n[auth.rings]\nowner = ["@admins"]\n'
        'family = ["@family"]\nalpha = ["@testers"]\neveryone = ["*"]\n'
    )
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", ADMIN)
    features("cam", email=FAMILY, json=True, toml=str(tmp_path / "platform.toml"))
    out = json.loads(capsys.readouterr().out)
    assert out["rings"]["alpha"] == ["@admins", "@family", "@testers"]
    assert out["enabled"] == ["beta_thing", "cam", "dflt", "open"]
    assert any("famly" in p for p in out["problems"])


def test_a_kind_with_no_resolver_is_reported():
    _, problems = parse_features(
        {"a": ["teir:pro"], "b": ["pct:5"]},
        rings=parse_rings(RINGS, groups=GROUPS),
        kinds={"pct"},
    )
    assert len(problems) == 1 and "teir" in problems[0]


def test_a_resolver_that_fails_at_start_is_reported_and_stops_nothing():
    class Bad:
        def __call__(self, value, principal, key):
            return True

        def problem(self, value, key):
            raise RuntimeError("secret")

    class NoText(Bad):
        problem = 5

    for kind in (Bad(), NoText()):
        table, problems = parse_features(
            {"x": "bad:1", "y": "*"}, rings={}, kinds={"bad": kind}
        )
        assert table == {"x": ("bad:1",), "y": ("*",)}
        assert len(problems) == 1 and "its resolver failed" in problems[0]
        assert "secret" not in problems[0]


def test_a_resolver_without_a_problem_is_never_reported():
    kinds = {"pct": lambda value, principal, key: True}
    assert parse_features({"x": "pct:10"}, rings={}, kinds=kinds)[1] == []
    # Any iterable of kinds will do, for more than one feature.
    two = {"x": "pct:10", "y": "pct:20"}
    assert parse_features(two, rings={}, kinds=iter(["pct"]))[1] == []


def test_a_resolver_may_read_once_for_all_the_features_of_a_request():
    asked = []

    class Tier:
        def __call__(self, value, principal, key):
            raise AssertionError("once() is asked instead")

        def once(self, principal):
            asked.append(principal.email)
            return lambda value, principal, key: value == "pro"

    class Broken(Tier):
        def once(self, principal):
            raise RuntimeError

    feats = {"a": ("tier:pro",), "b": ("tier:free",), "c": ("tier:pro",)}
    on = enabled_features(feats, Principal(ALPHA), app="x", resolvers={"tier": Tier()})
    assert on == {"a", "c"} and asked == [ALPHA]
    enabled_features(feats, Principal(), app="x", resolvers={"tier": Tier()})
    enabled_features({"a": ("*",)}, Principal(ALPHA), resolvers={"tier": Tier()})
    assert asked == [ALPHA]  # nobody, or no feature that asks: nothing is read
    broken = {**feats, "d": ("*",)}
    assert enabled_features(
        broken, Principal(ALPHA), app="x", resolvers={"tier": Broken()}
    ) == {"d"}
