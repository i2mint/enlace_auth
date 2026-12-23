"""The *verb functions* behind the enlace-auth CLI, called as Python functions.

Focus is on ``set_password``, ``list_users`` and the grant/connector verbs,
because they mutate or read the stores and are the easiest way to lock yourself
out if they regress.

**Nothing in this file exercises the command line.** These call the functions
with keyword arguments; the parser, the argv spellings and the exit codes are
not in scope here, and every test below would still pass if the dispatch call in
``enlace_auth/__main__.py`` were deleted outright — which was verified, not
assumed. ``tests/test_cli_surface.py`` is where the CLI grammar is pinned.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from enlace_auth.__main__ import (
    _load_grant_store,
    _load_user_store,
    add_user,
    grant,
    list_grants,
    list_users,
    revoke_grant,
    set_password,
    share,
)
from enlace_auth.auth.passwords import hash_password, verify_password
from enlace_auth.auth.revocation import revoked_family_key, subject_marker_key


def _make_platform_toml(tmp_path: Path) -> Path:
    """Write a minimal platform.toml + apps dir that PlatformConfig will accept."""
    apps_dir = tmp_path / "apps"
    apps_dir.mkdir()
    ping = apps_dir / "ping"
    ping.mkdir()
    (ping / "server.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")

    toml = tmp_path / "platform.toml"
    toml.write_text(
        textwrap.dedent(f"""
            [platform]
            apps_dir = "{apps_dir}"

            [auth]
            enabled = true
            signing_key_env = "ENLACE_SIGNING_KEY"

            [auth.stores]
            backend = "file"
            path = "{tmp_path / "platform_store"}"
            """).strip()
    )
    return toml


def test_set_password_updates_hash(tmp_path, monkeypatch, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_user_store(toml)
    store["thor@example.com"] = {
        "password_hash": hash_password("old-secret-long-enough"),
        "created_at": 0,
    }

    inputs = iter(["fresh-secret-long-enough", "fresh-secret-long-enough"])
    monkeypatch.setattr("enlace_auth.__main__.getpass", lambda _: next(inputs))

    set_password("thor@example.com", toml=str(toml))
    out = capsys.readouterr().out
    assert "Password updated" in out

    record = _load_user_store(toml)["thor@example.com"]
    assert verify_password(record["password_hash"], "fresh-secret-long-enough")
    assert not verify_password(record["password_hash"], "old-secret-long-enough")


def test_set_password_rejects_mismatched_confirm(tmp_path, monkeypatch):
    toml = _make_platform_toml(tmp_path)
    store = _load_user_store(toml)
    store["thor@example.com"] = {
        "password_hash": hash_password("old-secret-long-enough"),
        "created_at": 0,
    }

    inputs = iter(["new-one", "different"])
    monkeypatch.setattr("enlace_auth.__main__.getpass", lambda _: next(inputs))

    with pytest.raises(SystemExit) as exc:
        set_password("thor@example.com", toml=str(toml))
    assert exc.value.code == 1
    # Hash must still verify the old password — nothing was written.
    record = _load_user_store(toml)["thor@example.com"]
    assert verify_password(record["password_hash"], "old-secret-long-enough")


def test_set_password_unknown_user_exits_with_error(tmp_path, monkeypatch):
    toml = _make_platform_toml(tmp_path)
    monkeypatch.setattr("enlace_auth.__main__.getpass", lambda _: "any")
    with pytest.raises(SystemExit) as exc:
        set_password("ghost@example.com", toml=str(toml))
    assert exc.value.code == 1


def test_list_users_json_output(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_user_store(toml)
    store["a@example.com"] = {"password_hash": "x", "created_at": 1700000000}
    store["b@example.com"] = {"password_hash": "y", "created_at": 1700000100}

    list_users(json=True, toml=str(toml))
    payload = json.loads(capsys.readouterr().out)
    emails = {r["email"] for r in payload}
    assert emails == {"a@example.com", "b@example.com"}
    assert all(r["has_password"] for r in payload)


# --------------------------------------------------------------------------
# grant / revoke-grant / list-grants
# --------------------------------------------------------------------------


def test_grant_and_list_and_revoke(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)

    grant("vault", "carl@example.com", toml=str(toml))
    assert "Granted carl@example.com" in capsys.readouterr().out

    # Persisted to the grants store and active.
    assert _load_grant_store(toml).active_emails_for_app("vault") == {
        "carl@example.com"
    }

    list_grants(json=True, toml=str(toml))
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["app_id"] == "vault"
    assert payload[0]["email"] == "carl@example.com"
    assert payload[0]["expires_at"] is None
    assert payload[0]["granted_by"] == "cli"

    revoke_grant("vault", "carl@example.com", toml=str(toml))
    assert "Revoked carl@example.com" in capsys.readouterr().out
    assert _load_grant_store(toml).active_emails_for_app("vault") == set()


def test_grant_with_date_expiry(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    grant("vault", "dora@example.com", expires="2099-12-31", toml=str(toml))
    capsys.readouterr()
    rec = _load_grant_store(toml).get("vault", "dora@example.com")
    assert rec["expires_at"] is not None  # end-of-day UTC epoch


def test_grant_past_expiry_exits_error(tmp_path):
    toml = _make_platform_toml(tmp_path)
    with pytest.raises(SystemExit) as exc:
        grant("vault", "e@example.com", expires="2000-01-01", toml=str(toml))
    assert exc.value.code == 1


@pytest.mark.parametrize("blank", ["", "  "])
def test_a_blank_expiry_makes_no_grant_and_says_why(tmp_path, capsys, blank):
    """What ``--expires "$UNTIL"`` sends when the variable is not set."""
    toml = _make_platform_toml(tmp_path)
    with pytest.raises(SystemExit) as exc:
        grant("vault", "e@example.com", expires=blank, toml=str(toml))
    assert exc.value.code == 1
    out = capsys.readouterr()
    assert "blank" in out.err and "Granted" not in out.out
    assert _load_grant_store(toml).get("vault", "e@example.com") is None


@pytest.mark.parametrize("blank", ["", "  "])
def test_a_blank_expiry_makes_no_share_either(tmp_path, capsys, blank):
    toml = _make_platform_toml(tmp_path)
    with pytest.raises(SystemExit) as exc:
        share("vault", "o@example.com", "e@example.com", expires=blank, toml=str(toml))
    said = capsys.readouterr()
    assert exc.value.code == 1 and "blank" in said.err and not said.out


def test_revoke_unknown_grant_exits_error(tmp_path):
    toml = _make_platform_toml(tmp_path)
    with pytest.raises(SystemExit) as exc:
        revoke_grant("vault", "ghost@example.com", toml=str(toml))
    assert exc.value.code == 1


# ---------------------------------------------------------------------- #
# Connector sessions
#
# "Does this connector have a live session, and whose?" — the question that
# went unanswered for a day, because a healthy process answers it wrongly.
# ---------------------------------------------------------------------- #

from enlace_auth.__main__ import (  # noqa: E402
    _load_refresh_store,
    list_connector_sessions,
    revoke_connector_session,
)

RESOURCE = "https://apps.example.com/api/demo_mcp/mcp"


def _seed_family(store, *, family, email, consumed=False, resource=RESOURCE):
    store[f"hash-{family}-{'spent' if consumed else 'live'}"] = {
        "family": family,
        "client_id": "client-1",
        "resource": resource,
        "scope": "mcp:read",
        "email": email,
        "iat": 1,
        "exp": 9999999999,
        "family_exp": 9999999999,
        "consumed_at": 123 if consumed else None,
        "successor": None,
    }


def test_list_connector_sessions_shows_live_families(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    _seed_family(store, family="f1", email="alice@example.com")
    _seed_family(store, family="f2", email="bob@example.com", consumed=True)

    list_connector_sessions(toml=str(toml))
    out = capsys.readouterr().out
    assert "alice@example.com" in out
    assert "bob@example.com" not in out, "a spent token is a tombstone, not a session"


def test_list_connector_sessions_reports_emptiness_plainly(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    _load_refresh_store(toml)
    list_connector_sessions(toml=str(toml))
    assert "No live connector sessions" in capsys.readouterr().out


def test_revoke_by_family(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    _seed_family(store, family="f1", email="alice@example.com")
    _seed_family(store, family="f2", email="bob@example.com")

    revoke_connector_session("f1", toml=str(toml))
    assert "Revoked 1" in capsys.readouterr().out
    # What says that f1 has ended stays in the store.
    assert set(store) == {"hash-f2-live", revoked_family_key("f1")}


def test_revoke_by_email_is_case_insensitive(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    _seed_family(store, family="f1", email="Alice@Example.com")
    _seed_family(store, family="f2", email="bob@example.com", consumed=True)
    _seed_family(store, family="f3", email="alice@example.com", resource="other")

    revoke_connector_session(email="ALICE@example.com", toml=str(toml))
    assert "Revoked 2" in capsys.readouterr().out
    ended = {revoked_family_key("f1"), revoked_family_key("f3")}
    assert set(store) == {
        "hash-f2-spent",
        subject_marker_key("alice@example.com"),
        *ended,
    }


def test_revoke_requires_a_target(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    _seed_family(store, family="f1", email="alice@example.com")
    revoke_connector_session(toml=str(toml))
    assert "Give a family id" in capsys.readouterr().out
    assert len(list(store)) == 1, "a targetless revoke must not delete anything"


def test_list_connector_sessions_json(tmp_path, capsys):
    toml = _make_platform_toml(tmp_path)
    store = _load_refresh_store(toml)
    _seed_family(store, family="f1", email="alice@example.com")
    list_connector_sessions(json=True, toml=str(toml))
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["email"] == "alice@example.com"
    assert rows[0]["resource"] == RESOURCE


def test_add_user_creates_an_account(tmp_path, monkeypatch, capsys):
    """The way admin accounts are made, since they are not self-registrable."""
    toml = _make_platform_toml(tmp_path)
    inputs = iter(["boss-secret-long-enough", "boss-secret-long-enough"])
    monkeypatch.setattr("enlace_auth.__main__.getpass", lambda _: next(inputs))

    add_user("Boss@Example.com", toml=str(toml))
    assert "Created boss@example.com" in capsys.readouterr().out
    record = _load_user_store(toml)["boss@example.com"]
    assert verify_password(record["password_hash"], "boss-secret-long-enough")


def test_add_user_refuses_an_existing_account(tmp_path, monkeypatch):
    toml = _make_platform_toml(tmp_path)
    _load_user_store(toml)["boss@example.com"] = {
        "password_hash": hash_password("theirs-long-enough"),
        "created_at": 0,
    }
    monkeypatch.setattr("enlace_auth.__main__.getpass", lambda _: "mine")
    with pytest.raises(SystemExit):
        add_user("boss@example.com", toml=str(toml))
    record = _load_user_store(toml)["boss@example.com"]
    assert verify_password(record["password_hash"], "theirs-long-enough")


def test_the_admin_handle_verbs(tmp_path, monkeypatch, capsys):
    from enlace_auth.__main__ import (
        _load_handles,
        list_blocked_handles,
        release_handle,
        set_handle,
        unblock_handle,
    )

    toml = _make_platform_toml(tmp_path)
    _load_user_store(toml)["ann@example.com"] = {"password_hash": "x"}
    set_handle("Ann@Example.com", "rude", toml=str(toml))
    set_handle(
        "ann@example.com", "polite", block_old=True, reason="Policy", toml=str(toml)
    )
    reg = _load_handles(toml)
    assert reg.handle_of("ann@example.com") == "polite"
    assert reg.notice_of("ann@example.com")["reason"] == "Policy"
    list_blocked_handles(toml=str(toml))
    assert "@rude  (Policy)" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        set_handle("ann@example.com", "admin", toml=str(toml))
    set_handle("ann@example.com", "admin", skip_reserved=True, toml=str(toml))
    release_handle("ann@example.com", toml=str(toml))
    assert _load_handles(toml).handle_of("ann@example.com") is None
    from enlace_auth.__main__ import block_handle

    block_handle("spam", reason="x", toml=str(toml))
    assert not _load_handles(toml).is_free("spam")
    unblock_handle("@rude", toml=str(toml))
    assert _load_handles(toml).is_free("rude")
    with pytest.raises(SystemExit):
        unblock_handle("rude", toml=str(toml))


def test_the_review_verbs(tmp_path, capsys):
    from enlace_auth.__main__ import (
        _load_handles,
        approve_handle,
        list_pending_handles,
        reject_handle,
    )
    from enlace_auth.handles import HandleError

    toml = _make_platform_toml(tmp_path)
    _load_user_store(toml)["ann@example.com"] = {"password_hash": "x"}
    with pytest.raises(HandleError):
        _load_handles(toml).claim("ann@example.com", "official.ann")
    list_pending_handles(toml=str(toml))
    assert "@official.ann  ann@example.com" in capsys.readouterr().out
    approve_handle("ann@example.com", toml=str(toml))
    assert _load_handles(toml).handle_of("ann@example.com") == "official.ann"
    with pytest.raises(SystemExit):
        reject_handle("ann@example.com", toml=str(toml))
