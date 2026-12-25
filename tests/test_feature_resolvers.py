"""``[auth.feature_resolvers]``: who decides an entry ``kind:value`` of ``[features]``.

The platform names the resolver, an app writes its kind. Whatever is wrong with one
admits nobody, is said, and stops nothing else.
"""

from __future__ import annotations

import json
import sys

import pytest
from enlace.base import PlatformConfig
from enlace.compose import build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin
from enlace_auth.config import AuthConfig
from enlace_auth.features import Principal, admits
from enlace_auth.plugin import feature_resolvers
from tests.test_admin import _SIGNING_KEY, _csrf, _register

ANN = "ann@x.io"
BOB = "bob@x.io"
_SERVER = """
from fastapi import FastAPI, Request
app = FastAPI()

@app.get('/me')
def me(request: Request):
    return sorted(request.state.features)
"""
_FEATURES = """
access = "public"
[features]
studio = "tier:pro"
extra = ["bob@x.io", "tier:max"]
all = "everyone"
"""
#: A package of the platform's own, as its operator would install it.
_BILLING = f"""
import sys

asked = []


def has_tier(value, principal, key):
    asked.append((value, principal.email, key))
    return value == "pro" and principal.email == "{ANN}"


def breaks(value, principal, key):
    raise RuntimeError("no tier for " + principal.email)


def count(value, principal, key):
    return 1


async def later(value, principal, key):
    return True


def two(value, principal):
    return True


class Tier:
    def __init__(self, *_):
        pass

    def __call__(self, value, principal, key):
        return key[0] == "notes"

    def problem(self, value, key):
        return None if value == "pro" else f"{{value}} is no tier of {{key[0]}}"


class Later:
    async def __call__(self, value, principal, key):
        return True


tier = Tier()
late = Later()
text = "yes"
"""


@pytest.fixture
def make_platform(tmp_path, monkeypatch):
    """``make(**auth)``: a platform with one app, and ``shop_billing`` installed."""
    packages = tmp_path / "packages"
    packages.mkdir()
    (packages / "shop_billing.py").write_text(_BILLING)
    (packages / "shop_script.py").write_text("raise SystemExit('usage: ...')\n")
    monkeypatch.syspath_prepend(packages)
    monkeypatch.setenv("ENLACE_SIGNING_KEY", _SIGNING_KEY)
    app = tmp_path / "apps" / "notes"
    app.mkdir(parents=True)
    (app / "server.py").write_text(_SERVER)
    (app / "app.toml").write_text(_FEATURES)

    def make(**auth) -> TestClient:
        config = PlatformConfig(
            apps_dir=app.parent,
            auth={
                "enabled": True,
                "secure_cookies": False,
                "registration_open": True,
                "stores": {"backend": "file", "path": str(tmp_path / "platform")},
                **auth,
            },
            stores={"user_data": {"backend": "file", "path": str(tmp_path / "data")}},
        )
        client = TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))
        client.user_store_root = tmp_path / "platform"
        return client

    yield make
    for name in ("shop_billing", "shop_script"):
        sys.modules.pop(name, None)


def _on(client, email):
    r = _register(client, email, "password-123-long-enough", _csrf(client))
    assert r.status_code == 200, r.text
    on = client.get("/api/notes/me").json()
    assert client.get("/auth/whoami?app=notes").json()["features"] == on
    return on


def test_a_resolver_named_in_the_settings_decides_its_kind(make_platform):
    named = {"tier": "shop_billing:has_tier"}
    assert _on(make_platform(feature_resolvers=named), ANN) == ["all", "studio"]
    asked = sys.modules["shop_billing"].asked
    assert ("pro", ANN, ("notes", "studio")) in asked
    assert ("max", ANN, ("notes", "extra")) in asked


def test_who_it_does_not_admit_keeps_the_rest(make_platform):
    named = {"tier": "shop_billing:has_tier"}
    client = make_platform(feature_resolvers=named)
    assert client.get("/api/notes/me").json() == []  # nobody signed in: not asked
    assert sys.modules["shop_billing"].asked == []
    assert _on(client, BOB) == ["all", "extra"]


def test_without_the_table_all_is_as_before(make_platform, caplog):
    assert feature_resolvers() == {}
    assert AuthConfig().feature_resolvers == {}
    assert _on(make_platform(), ANN) == ["all"]
    assert "no resolver for 'tier' is wired" in caplog.text
    assert "shop_billing" not in sys.modules


@pytest.mark.parametrize(
    "name, why",
    [
        ("no_such_package:has_tier", "cannot be imported (ModuleNotFoundError)"),
        ("shop_billing:no_such_name", "cannot be imported (AttributeError)"),
        ("shop_script:main", "cannot be imported (SystemExit)"),
        ("shop_billing:text", "is not callable"),
        ("shop_billing:Tier", "is a class"),
        ("shop_billing:later", "is async"),
        ("shop_billing:late", "is async"),
        ("shop_billing:two", "is not called with (value, principal, key)"),
    ],
)
def test_one_that_cannot_be_used_admits_nobody_and_is_said(
    make_platform, caplog, name, why
):
    assert _on(make_platform(feature_resolvers={"tier": name}), ANN) == ["all"]
    assert f"[auth.feature_resolvers] 'tier': its resolver {name} {why}" in caplog.text
    assert f"[features] 'studio': 'tier:pro': its resolver {name} {why}" in caplog.text


def test_one_that_fails_admits_nobody_and_the_log_names_no_person(
    make_platform, caplog
):
    named = {"tier": "shop_billing:breaks"}
    assert _on(make_platform(feature_resolvers=named), ANN) == ["all"]
    assert "the resolver of 'tier' failed (RuntimeError)" in caplog.text
    said = [r.getMessage() for r in caplog.records if "resolver" in r.getMessage()]
    assert said and not any(ANN in line for line in said)


def test_only_true_is_a_yes(make_platform):
    named = {"tier": "shop_billing:count"}
    assert _on(make_platform(feature_resolvers=named), ANN) == ["all"]
    for answer in (1, "no", object()):
        resolvers = {"tier": lambda value, principal, key, answer=answer: answer}
        assert not admits(("tier:pro",), Principal(ANN), resolvers=resolvers)


def test_an_object_can_say_what_is_wrong_with_an_entry(make_platform, caplog):
    named = {"tier": "shop_billing:tier"}
    assert _on(make_platform(feature_resolvers=named), ANN) == [
        "all",
        "extra",
        "studio",
    ]
    assert "'tier:max': max is no tier of notes" in caplog.text


@pytest.mark.parametrize(
    "table, why",
    [
        ({"accepted": "shop_billing:has_tier"}, "is built in"),
        ({"Tier": "shop_billing:has_tier"}, "a kind is lowercase"),
        ({"tier:x": "shop_billing:has_tier"}, "a kind is lowercase"),
        ({"tier": "shop_billing.has_tier"}, "is not written 'module:object'"),
        ({"tier": "shop_billing:"}, "is not written 'module:object'"),
        ({"tier": ""}, "is not written 'module:object'"),
    ],
)
def test_a_table_that_says_something_else_stops_the_start(table, why):
    with pytest.raises(ValueError, match=why):
        AuthConfig(feature_resolvers=table)


def test_the_command_answers_as_the_server(make_platform, tmp_path, capsys):
    from enlace_auth.__main__ import features

    assert _on(make_platform(feature_resolvers={"tier": "shop_billing:has_tier"}), ANN)
    toml = tmp_path / "platform.toml"

    def ask(resolver):
        toml.write_text(
            '[platform]\napps_dir = "apps"\n[auth]\nenabled = true\n'
            f'[auth.feature_resolvers]\ntier = "{resolver}"\n'
        )
        capsys.readouterr()
        features("notes", email=ANN, json=True, toml=str(toml))
        return json.loads(capsys.readouterr().out)

    out = ask("shop_billing:has_tier")
    assert out["enabled"] == ["all", "studio"] and out["problems"] == []
    out = ask("shop_billing:text")
    assert out["enabled"] == ["all"]
    assert all("is not callable; it admits nobody" in p for p in out["problems"])
    assert len(out["problems"]) == 2
