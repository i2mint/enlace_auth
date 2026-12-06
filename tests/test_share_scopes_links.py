"""Prefix-scoped shares and time-limited share links (ADR 0001, amendment)."""

from __future__ import annotations

import time

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from enlace_auth.auth import ShareError, ShareLinkStore, ShareStore
from enlace_auth.auth.share_links import MAX_LINKS, MAX_TTL, hash_token
from enlace_auth.stores import make_store_router
from enlace_auth.stores.prefixed import PrefixedStore
from enlace_auth.stores.scope import clean_prefixes, in_scope
from tests.test_shares import DAD, KID, MUM, STRANGER, _signed_in, platform  # noqa: F401


def _shares():
    return ShareStore(
        {},
        account_exists={KID, MUM, DAD}.__contains__,
        links=ShareLinkStore({}),
    )


# --- scope ------------------------------------------------------------------------


def test_a_prefix_is_a_path_not_a_string_start():
    scope = ["playlists/a"]
    assert in_scope("playlists/a", scope) and in_scope("playlists/a/x", scope)
    assert not in_scope("playlists/ab", scope)
    assert not in_scope("playlists", scope)
    assert in_scope("anything", None)
    assert not in_scope("anything", [])


def test_prefixes_are_cleaned_and_bad_ones_refused():
    assert clean_prefixes(["a/", "a", "b/c"]) == ["a", "b/c"]
    assert clean_prefixes(None) is None
    with pytest.raises(ValueError, match="empty"):
        clean_prefixes([])  # only null means the whole store
    for bad in (["../x"], ["/abs"], ["a//b"], "playlists", [1], ["x"] * 0 + ["%2e"]):
        with pytest.raises((ValueError, TypeError)):
            clean_prefixes(bad)
    with pytest.raises(ValueError, match="at most"):
        clean_prefixes([f"p{i}" for i in range(50)])


def test_share_scope_fails_closed():
    shares = _shares()
    shares.share("lib", KID, MUM)
    assert shares.scope("lib", KID, MUM) is None, "no prefixes: the whole store"
    shares.share("lib", KID, MUM, prefixes=["playlists/a", "items/1"])
    assert shares.scope("lib", KID, MUM) == ["playlists/a", "items/1"]
    assert shares.scope("lib", KID, DAD) == [], "no share reaches nothing"
    shares.share("lib", KID, MUM, prefixes=["x"], expires_at=time.time() + 5)
    assert shares.scope("lib", KID, MUM, now=time.time() + 60) == []
    shares._store[f"lib/{KID}/{MUM}"]["prefixes"] = "oops"  # a damaged record
    assert shares.scope("lib", KID, MUM, now=0) == []
    with pytest.raises(ShareError):
        shares.share("lib", KID, MUM, prefixes=["../x"])


def test_an_old_record_without_prefixes_is_a_whole_store_share():
    shares = _shares()
    shares.share("lib", KID, MUM)
    del shares._store[f"lib/{KID}/{MUM}"]["prefixes"]
    assert shares.access("lib", KID, MUM) == "rw"
    assert shares.scope("lib", KID, MUM) is None


# --- links ------------------------------------------------------------------------


def test_a_link_stores_only_a_hash_and_always_expires():
    links = ShareLinkStore({})
    now = 1_000.0
    token, rec = links.create("lib", KID, expires_at=now + 60, now=now)
    assert token not in str(links._store) and hash_token(token) in links._store
    assert rec["access"] == "ro" and rec["id"] == hash_token(token)[:16]
    assert links.resolve("lib", token, now=now)["owner"] == KID
    assert links.resolve("lib", token, now=now + 61) is None, "expired"
    assert links.resolve("other", token, now=now) is None, "another app"
    assert links.resolve("lib", token + "x", now=now) is None
    assert links.resolve("lib", "", now=now) is None
    with pytest.raises(ShareError, match="expire"):
        links.create("lib", KID, expires_at=None, now=now)
    with pytest.raises(ShareError, match="past"):
        links.create("lib", KID, expires_at=now - 1, now=now)
    with pytest.raises(ShareError, match="at most"):
        links.create("lib", KID, expires_at=now + MAX_TTL + 10, now=now)


def test_links_are_capped_listed_revoked_and_die_with_their_owner():
    links = ShareLinkStore({})
    now = time.time()
    made = [links.create("lib", KID, expires_at=now + 100)[1] for _ in range(MAX_LINKS)]
    with pytest.raises(ShareError, match="At most"):
        links.create("lib", KID, expires_at=now + 100)
    links.create("lib", MUM, expires_at=now + 100)  # another owner has their own cap
    assert len(links.granted("lib", KID)) == MAX_LINKS
    assert links.revoke("lib", KID, made[0]["id"]) and not links.revoke(
        "lib", KID, made[0]["id"]
    )
    assert not links.revoke("lib", MUM, made[1]["id"]), "not another owner's"
    assert links.remove_account(KID) == MAX_LINKS - 1
    assert [r["owner"] for r in links.granted("lib", MUM)] == [MUM]


def test_deleting_the_owner_removes_the_links_through_the_share_store():
    shares = _shares()
    token, _ = shares.links.create("lib", KID, expires_at=time.time() + 100)
    shares.remove_account(KID)
    assert shares.links.resolve("lib", token) is None


# --- the store router -------------------------------------------------------------


def _router(base, shares, *, user=None):
    app = FastAPI()

    @app.middleware("http")
    async def _fake_auth(request, call_next):
        request.state.user_id = user
        return await call_next(request)

    app.include_router(
        make_store_router(
            base_store_getter=lambda: base,
            protected_apps={"lib"},
            share_access=shares.access,
            share_scope=shares.scope,
            link_access=shares.links.resolve,
        )
    )
    return TestClient(app)


@pytest.fixture
def kid_data():
    base: dict = {}
    mine = PrefixedStore(base, f"{KID}/lib/")
    for key in ("playlists/a/1", "playlists/a/2", "playlists/ab/1", "items/1", "x"):
        mine[key] = {"key": key}
    return base


def _keys(client, *, prefix="", headers=None, owner=KID):
    r = client.get(
        f"/api/lib/store?prefix={prefix}&owner={owner}", headers=headers or {}
    )
    assert r.status_code == 200, r.text
    return sorted(r.json()["items"])


def test_a_scoped_share_reaches_only_its_prefixes(kid_data):
    shares = _shares()
    shares.share("lib", KID, MUM, prefixes=["playlists/a"])
    mum = _router(kid_data, shares, user=MUM)
    assert mum.get(f"/api/lib/store/playlists/a/1?owner={KID}").status_code == 200
    for outside in ("playlists/ab/1", "items/1", "x"):
        r = mum.get(f"/api/lib/store/{outside}?owner={KID}")
        assert (r.status_code, r.json()["detail"]) == (404, "no_access"), outside
    assert _keys(mum) == ["playlists/a/1", "playlists/a/2"], "a listing is filtered"
    assert _keys(mum, prefix="playlists/") == ["playlists/a/1", "playlists/a/2"]
    assert _keys(mum, prefix="items/") == []
    write = mum.put(f"/api/lib/store/items/9?owner={KID}", json={"value": 1})
    assert write.status_code == 404, "a write outside the scope is refused"
    assert (
        mum.put(
            f"/api/lib/store/playlists/a/9?owner={KID}", json={"value": 1}
        ).status_code
        == 200
    )
    assert mum.delete(f"/api/lib/store/items/1?owner={KID}").status_code == 404
    assert kid_data[f"{KID}/lib/items/1"], "untouched"


def test_an_unscoped_share_and_ones_own_store_are_as_before(kid_data):
    shares = _shares()
    shares.share("lib", KID, MUM)
    assert len(_keys(_router(kid_data, shares, user=MUM))) == 5
    kid = _router(kid_data, shares, user=KID)
    assert len(_keys(kid, owner=KID)) == 5


def test_a_router_without_the_new_seams_behaves_as_before(kid_data):
    shares = _shares()
    shares.share("lib", KID, MUM, prefixes=["items"])
    app = FastAPI()

    @app.middleware("http")
    async def _auth(request, call_next):
        request.state.user_id = MUM
        return await call_next(request)

    app.include_router(
        make_store_router(
            base_store_getter=lambda: kid_data,
            protected_apps={"lib"},
            share_access=shares.access,
        )
    )
    assert len(_keys(TestClient(app))) == 5, (
        "a custom policy keeps its whole-store meaning"
    )


def test_a_link_reads_what_it_names_and_nothing_else(kid_data):
    shares = _shares()
    token, _ = shares.links.create(
        "lib", KID, prefixes=["playlists/a"], expires_at=time.time() + 100
    )
    h = {"X-Share-Token": token}
    anonymous = _router(kid_data, shares, user=None)
    assert _keys(anonymous, headers=h) == ["playlists/a/1", "playlists/a/2"]
    assert (
        anonymous.get("/api/lib/store/playlists/a/1", headers=h).status_code == 200
    ), "the owner is the link's: no ?owner= needed"
    assert anonymous.get("/api/lib/store/items/1", headers=h).status_code == 404
    other_owner = anonymous.get(f"/api/lib/store/playlists/a/1?owner={MUM}", headers=h)
    assert other_owner.status_code == 404
    for call in (anonymous.put, anonymous.delete):
        args = {"json": {"value": 1}} if call == anonymous.put else {}
        r = call("/api/lib/store/playlists/a/1", headers=h, **args)
        assert r.status_code == 404, "a link never writes"
    assert kid_data[f"{KID}/lib/playlists/a/1"] == {"key": "playlists/a/1"}
    # no token, no session: still 401
    assert anonymous.get("/api/lib/store/playlists/a/1").status_code == 401


def test_a_bad_expired_or_wrong_app_token_is_no_access(kid_data):
    shares = _shares()
    token, rec = shares.links.create("lib", KID, expires_at=time.time() + 100)
    client = _router(kid_data, shares, user=None)
    for bad in ("nope", token[:-1], "", " "):
        r = client.get("/api/lib/store/x", headers={"X-Share-Token": bad})
        assert (r.status_code, r.json()["detail"]) == (404, "no_access")
    shares.links._store[hash_token(token)]["expires_at"] = time.time() - 1
    assert (
        client.get("/api/lib/store/x", headers={"X-Share-Token": token}).status_code
        == 404
    )
    shares.links.revoke("lib", KID, rec["id"])
    assert (
        client.get("/api/lib/store/x", headers={"X-Share-Token": token}).status_code
        == 404
    )


def test_a_signed_in_user_with_a_token_gets_the_links_view_not_their_own(kid_data):
    shares = _shares()
    token, _ = shares.links.create(
        "lib", KID, prefixes=["items"], expires_at=time.time() + 100
    )
    mum = _router(kid_data, shares, user=MUM)
    assert _keys(mum, headers={"X-Share-Token": token}) == ["items/1"]


# --- end to end on a platform -----------------------------------------------------


def test_scoped_share_and_link_over_http(platform):  # noqa: F811
    kid, mum = _signed_in(platform, KID), _signed_in(platform, MUM)
    for key in ("playlists/a/1", "playlists/b/1"):
        assert (
            kid.put(f"/api/practice/store/{key}", json={"value": key}).status_code
            == 200
        )
    r = kid.put(f"/auth/shares/practice/{MUM}", json={"prefixes": ["playlists/a"]})
    assert r.status_code == 200, r.text
    assert r.json()["share"]["prefixes"] == ["playlists/a"]
    assert mum.get(f"/api/practice/store/playlists/a/1?owner={KID}").status_code == 200
    assert mum.get(f"/api/practice/store/playlists/b/1?owner={KID}").status_code == 404
    assert (
        kid.put(f"/auth/shares/practice/{MUM}", json={"prefixes": ["../x"]}).status_code
        == 422
    )

    soon = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 86400 * 2))
    made = kid.post(
        "/auth/shares/practice/links",
        json={"prefixes": ["playlists/b"], "expires_at": soon, "label": "Gran"},
    )
    assert made.status_code == 200, made.text
    token, link = made.json()["token"], made.json()["link"]
    assert token not in str(kid.get("/auth/shares/practice/links").json())
    from starlette.testclient import TestClient

    visitor = TestClient(platform)
    h = {"X-Share-Token": token}
    got = visitor.get("/api/practice/store?prefix=playlists/", headers=h)
    assert got.status_code == 200 and list(got.json()["items"]) == ["playlists/b/1"]
    assert (
        visitor.get("/api/practice/store/playlists/a/1", headers=h).status_code == 404
    )
    # Mum cannot mint, list or revoke the kid's links; a link needs an expiry.
    assert mum.get("/auth/shares/practice/links").json()["links"] == []
    assert mum.delete(f"/auth/shares/practice/links/{link['id']}").status_code == 404
    assert kid.post("/auth/shares/practice/links", json={}).status_code == 422
    assert kid.delete(f"/auth/shares/practice/links/{link['id']}").status_code == 200
    assert (
        visitor.get("/api/practice/store/playlists/b/1", headers=h).status_code == 404
    )


def test_a_link_does_not_open_the_gate_of_a_protected_app(tmp_path, monkeypatch):
    """The gate runs before the store router: an anonymous visitor with a valid
    token still gets nothing from a ``protected:user`` app. Links are for
    ``user_store = true`` public apps; the platform's boundary is not widened."""
    import textwrap

    from enlace.base import PlatformConfig
    from enlace.compose import build_backend
    from enlace.discover import discover_apps

    from enlace_auth import plugin as auth_plugin
    from tests.test_shares import KEY

    app_dir = tmp_path / "apps" / "vault"
    app_dir.mkdir(parents=True)
    (app_dir / "server.py").write_text(
        textwrap.dedent(
            """
            from fastapi import FastAPI
            app = FastAPI()
            """
        ).strip()
    )
    (app_dir / "app.toml").write_text('access = "protected:user"\n')
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)
    monkeypatch.setenv("ENLACE_ADMIN_EMAILS", DAD)
    config = PlatformConfig(
        apps_dir=tmp_path / "apps",
        auth={
            "enabled": True,
            "secure_cookies": False,
            "stores": {"backend": "file", "path": str(tmp_path / "platform_store")},
        },
        stores={"user_data": {"backend": "file", "path": str(tmp_path / "user_data")}},
    )
    backend = build_backend(discover_apps(config), plugins=[auth_plugin])
    visitor = TestClient(backend)
    r = visitor.get("/api/vault/store?prefix=a/", headers={"X-Share-Token": "anything"})
    assert r.status_code in (401, 403), r.text


def test_resharing_without_prefixes_keeps_the_scope():
    shares = _shares()
    shares.share("lib", KID, MUM, prefixes=["playlists/a"])
    shares.share("lib", KID, MUM, access="ro")  # an older client changing the level
    assert shares.scope("lib", KID, MUM) == ["playlists/a"]
    shares.share("lib", KID, MUM, prefixes=None)  # explicit null widens
    assert shares.scope("lib", KID, MUM) is None


def test_expired_links_are_purged_and_do_not_pile_up():
    links = ShareLinkStore({})
    for i in range(5):
        links.create("lib", KID, expires_at=100.0 + i, now=0.0)
    links.create("lib", KID, expires_at=1000.0, now=500.0)  # purges the five
    assert len(links._store) == 1


def test_a_malformed_link_scope_reaches_nothing(kid_data):
    shares = _shares()
    token, _ = shares.links.create("lib", KID, expires_at=time.time() + 100)
    shares.links._store[hash_token(token)]["prefixes"] = "items"
    client = _router(kid_data, shares, user=None)
    r = client.get("/api/lib/store/items/1", headers={"X-Share-Token": token})
    assert r.status_code == 404


def test_the_cli_share_store_wires_links(tmp_path):
    import inspect

    from enlace_auth import __main__ as cli

    assert "ShareLinkStore" in inspect.getsource(cli)
