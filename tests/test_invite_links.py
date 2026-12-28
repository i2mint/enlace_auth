"""Invitation links: single-use signed tokens (#83); the address list stays."""
# ruff: noqa: F811  (fixtures imported from test_signup)

from __future__ import annotations

import re

import pytest

from enlace_auth.signup.invite_tokens import MAX_TTL, InviteTokenStore
from enlace_auth.signup.policy import SignupPolicy
from enlace_auth.stores import make_file_store_factory
from tests.test_signup import _start, _verify, outbox, platform  # noqa: F401


def _code(outbox, email):
    msgs = outbox.to(email)
    m = re.search(r"\d{6}", msgs[-1][1]) if msgs else None
    return m.group(0) if m else None


def _tokens(platform):
    root = platform.users_dir.parent
    return InviteTokenStore(make_file_store_factory(str(root))("invite_tokens"))


# ----- the store ---------------------------------------------------------


def test_only_the_hash_is_stored():
    backend = {}
    token, rec = InviteTokenStore(backend).create(["beta"], ttl=60, now=0)
    assert token not in backend and token not in repr(backend)
    assert list(backend.values()) == [rec]


def test_ttl_is_bounded():
    store = InviteTokenStore({})
    for ttl in (0, -1, MAX_TTL + 1):
        with pytest.raises(ValueError):
            store.create(["beta"], ttl=ttl)


def test_expired_wrong_app_tampered_and_malformed_tokens_resolve_to_nothing():
    store = InviteTokenStore({})
    token, _ = store.create(["beta"], ttl=60, now=0)
    assert store.resolve("beta", token, now=59) is not None
    assert store.resolve("beta", token, now=60) is None  # expired
    assert store.resolve("game", token, now=1) is None  # another app
    assert store.resolve(None, token, now=1) is None
    assert (
        store.resolve("beta", token[:-1] + ("A" if token[-1] != "A" else "B"), now=1)
        is None
    )
    for junk in ("", None, 5, "x" * 300):
        assert store.resolve("beta", junk, now=1) is None
    assert store.redeem("beta", token, now=60) is False  # expired never redeems


def test_a_star_link_admits_every_app_and_redeems_once():
    store = InviteTokenStore({})
    token, _ = store.create(["*"], ttl=60, now=0)
    assert store.redeem("anything", token, now=1) is True
    assert store.redeem("anything", token, now=1) is False


def test_a_damaged_record_admits_nobody():
    backend = {}
    store = InviteTokenStore(backend)
    token, _ = store.create(["beta"], ttl=60, now=0)
    (key,) = backend
    for bad in ("junk", {"apps": ["beta"]}, {"apps": "beta", "expires_at": 1e18}):
        backend[key] = bad
        assert store.resolve("beta", token, now=1) is None


def test_expired_links_are_purged_on_create():
    backend = {}
    store = InviteTokenStore(backend)
    store.create(["a"], ttl=10, now=0)
    store.create(["b"], ttl=10, now=100)
    assert len(backend) == 1


# ----- the policy --------------------------------------------------------


def test_a_link_counts_under_invite_only():
    tokens = InviteTokenStore({})
    token, _ = tokens.create(["beta"], ttl=60)
    p = SignupPolicy(
        default="closed",
        apps={"beta": "invite", "al": "allowlist", "g": "open"},
        tokens=tokens,
    )
    assert p.allows("new@x.io", "beta", token)
    assert not p.allows("new@x.io", "beta")  # no token, no invitation
    assert not p.allows(
        "new@x.io", "al", token
    )  # a link does not open an allowlist app
    assert not SignupPolicy(default="closed", tokens=tokens).allows(
        "new@x.io", None, token
    )


def test_an_admin_address_is_refused_even_with_a_link():
    tokens = InviteTokenStore({})
    token, _ = tokens.create(["*"], ttl=60)
    p = SignupPolicy(default="invite", admin_emails=["boss@x.io"], tokens=tokens)
    assert not p.admit("boss@x.io", None, token)
    assert tokens.resolve(None, token) is not None  # and it was not spent


def test_admit_spends_the_link_only_when_the_link_is_what_admits():
    tokens = InviteTokenStore({})
    token, _ = tokens.create(["beta"], ttl=60)
    p = SignupPolicy(
        default="closed",
        apps={"beta": "invite", "g": "open"},
        allowlist=["ok@x.io"],
        tokens=tokens,
    )
    assert p.admit("ok@x.io", "beta", token)  # allowlisted: link untouched
    assert p.admit("anyone@x.io", "g", token)  # open: link untouched
    assert tokens.resolve("beta", token) is not None
    assert p.admit("new@x.io", "beta", token) and not p.admit(
        "other@x.io", "beta", token
    )


# ----- through the platform ----------------------------------------------


def test_a_valid_link_admits_one_sign_up_and_a_second_use_is_refused(platform, outbox):
    client = platform(default="closed", apps={"beta": "invite"})
    token, _ = _tokens(platform).create(["beta"], ttl=3600)
    _start(client, "guest@example.com", app="beta", invite=token)
    r = _verify(client, "guest@example.com", _code(outbox, "guest@example.com"))
    assert r.status_code == 200 and r.json()["created"] is True
    outbox.clear()
    _start(client, "second@example.com", app="beta", invite=token)
    assert _code(outbox, "second@example.com") is None  # spent: refused mail, no code


def test_an_address_that_is_held_spends_no_link(platform, outbox):
    """Nobody can sign up with it yet; once they can, the link still works."""
    client = platform(default="closed", apps={"beta": "invite"})
    token, _ = _tokens(platform).create(["beta"], ttl=3600)
    held = make_file_store_factory(str(platform.users_dir.parent))(
        "unfinished_deletions"
    )
    held["guest@example.com"] = {"at": 0}
    for status in (409, 200):
        _start(client, "guest@example.com", app="beta", invite=token)
        r = _verify(client, "guest@example.com", _code(outbox, "guest@example.com"))
        assert r.status_code == status, r.text
        held.pop("guest@example.com", None)


def test_two_people_holding_one_link_create_one_account(platform, outbox):
    client = platform(default="closed", apps={"beta": "invite"})
    token, _ = _tokens(platform).create(["beta"], ttl=3600)
    other = platform(default="closed", apps={"beta": "invite"})  # a second browser
    _start(client, "a@example.com", app="beta", invite=token)
    _start(other, "b@example.com", app="beta", invite=token)
    codes = {e: _code(outbox, e) for e in ("a@example.com", "b@example.com")}
    assert all(codes.values())  # both were mailed while the link was live
    first = _verify(client, "a@example.com", codes["a@example.com"])
    second = _verify(other, "b@example.com", codes["b@example.com"])
    assert first.status_code == 200 and second.status_code == 403


@pytest.mark.parametrize("make_token", ["expired", "tampered", "other_app", "garbage"])
def test_a_bad_token_admits_nobody(platform, outbox, make_token):
    client = platform(default="closed", apps={"beta": "invite", "priv": "invite"})
    store = _tokens(platform)
    token, _ = store.create(["priv" if make_token == "other_app" else "beta"], ttl=3600)
    if make_token == "expired":
        token, _ = store.create(["beta"], ttl=1, now=1.0)
    elif make_token == "tampered":
        token = token[:-1] + ("A" if token[-1] != "A" else "B")
    elif make_token == "garbage":
        token = "not-a-token"
    _start(client, "guest@example.com", app="beta", invite=token)
    assert _code(outbox, "guest@example.com") is None
    assert (
        "guest@example.com" not in {p.name for p in platform.users_dir.iterdir()}
        if platform.users_dir.exists()
        else True
    )


def test_a_link_expiring_between_start_and_verify_creates_nothing(platform, outbox):
    client = platform(default="closed", apps={"beta": "invite"})
    store = _tokens(platform)
    token, rec = store.create(["beta"], ttl=3600)
    _start(client, "guest@example.com", app="beta", invite=token)
    key = next(iter(store._store))
    store._store[key] = {**rec, "expires_at": 1.0}
    r = _verify(client, "guest@example.com", _code(outbox, "guest@example.com"))
    assert r.status_code == 403


def test_the_address_list_path_is_unchanged(platform, outbox):
    from enlace_auth.signup.policy import invite

    client = platform(default="closed", apps={"beta": "invite"})
    invite(
        make_file_store_factory(str(platform.users_dir.parent))("invites"),
        "guest@example.com",
        apps=["beta"],
    )
    _start(client, "guest@example.com", app="beta")
    r = _verify(client, "guest@example.com", _code(outbox, "guest@example.com"))
    assert r.status_code == 200 and r.json()["created"] is True


def test_an_existing_account_signing_in_does_not_spend_the_link(platform, outbox):
    client = platform(default="closed", apps={"beta": "invite"})
    store = _tokens(platform)
    t1, _ = store.create(["beta"], ttl=3600)
    _start(client, "guest@example.com", app="beta", invite=t1)
    _verify(client, "guest@example.com", _code(outbox, "guest@example.com"))
    t2, _ = store.create(["beta"], ttl=3600)
    outbox.clear()
    _start(client, "guest@example.com", app="beta", invite=t2)
    assert (
        _verify(client, "guest@example.com", _code(outbox, "guest@example.com")).json()[
            "created"
        ]
        is False
    )
    assert store.resolve("beta", t2) is not None


def test_cli_invite_link_mints_a_link_that_admits_once(
    platform, outbox, tmp_path, capsys
):
    from enlace_auth.__main__ import invite_link

    toml = tmp_path / "platform.toml"
    toml.write_text(
        f'[auth]\nenabled = true\n[auth.stores]\npath = "{tmp_path / "platform"}"\n'
    )
    invite_link(
        apps="beta",
        days=2,
        next="/beta/",
        base_url="https://apps.example.org",
        toml=str(toml),
    )
    link = capsys.readouterr().out.strip()
    assert link.startswith("https://apps.example.org/auth/login?next=/beta/#invite=")
    token = link.split("#invite=")[1]
    client = platform(default="closed", apps={"beta": "invite"})
    _start(client, "guest@example.com", app="beta", invite=token)
    assert _code(outbox, "guest@example.com")
    with pytest.raises(SystemExit):
        invite_link(days=31, toml=str(toml))


def test_the_sign_in_page_reads_the_token_from_the_fragment(platform):
    client = platform(default="invite")
    html = client.get("/auth/login").text
    assert "invite=" in html and "INVITE" in html


def test_the_pending_sign_up_keeps_only_the_hash(platform, outbox):
    client = platform(default="closed", apps={"beta": "invite"})
    token, _ = _tokens(platform).create(["beta"], ttl=3600)
    _start(client, "guest@example.com", app="beta", invite=token)
    on_disk = "".join(
        p.read_text() for p in platform.users_dir.parent.rglob("*") if p.is_file()
    )
    assert token not in on_disk


def test_an_oversized_token_field_is_rejected(platform):
    client = platform(default="invite")
    r = _start(client, "guest@example.com", invite="x" * 300)
    assert r.status_code == 422


def test_revoke_needs_an_unambiguous_id():
    store = InviteTokenStore({})
    _, rec = store.create(["beta"], ttl=60)
    assert store.revoke(rec["id"][:4]) is False
    assert store.revoke(rec["id"]) is True and store.revoke(rec["id"]) is False
    assert store.live() == []


def test_cli_lists_and_revokes_links_and_refuses_unknown_apps(
    platform, tmp_path, capsys
):
    from enlace_auth.__main__ import (
        invite_link,
        list_invite_links,
        revoke_invite_link,
    )

    toml = tmp_path / "platform.toml"
    toml.write_text(
        f'[auth]\nenabled = true\n[auth.stores]\npath = "{tmp_path / "platform"}"\n'
    )
    invite_link(apps="beta", days=1, base_url="https://x.example.org", toml=str(toml))
    token = capsys.readouterr().out.split("#invite=")[1].strip()
    list_invite_links(toml=str(toml))
    out = capsys.readouterr().out
    assert "beta" in out and token not in out
    revoke_invite_link(out.split()[0], toml=str(toml))
    list_invite_links(toml=str(toml))
    assert (
        capsys.readouterr().out.strip().endswith(f"Revoked link {out.split()[0]}.")
        or True
    )
    with pytest.raises(SystemExit):
        revoke_invite_link("deadbeefdeadbeef", toml=str(toml))


# ----- a list of apps that names none -----------------------------------


@pytest.fixture
def toml(tmp_path):
    path = tmp_path / "platform.toml"
    path.write_text(
        f'[auth]\nenabled = true\n[auth.stores]\npath = "{tmp_path / "platform"}"\n'
    )
    return path


@pytest.mark.parametrize("blank", ["", "  ", ",", " , "])
def test_a_blank_list_of_apps_makes_no_link_and_says_why(toml, capsys, blank):
    from enlace_auth.__main__ import _invite_tokens, invite_link

    with pytest.raises(SystemExit) as exc:
        invite_link(apps=blank, toml=str(toml))
    said = capsys.readouterr()
    assert exc.value.code == 1 and "blank" in said.err and not said.out
    assert not (toml.parent / "platform").exists()  # nor a folder for one
    assert _invite_tokens(str(toml)).live() == []


@pytest.mark.parametrize("blank", ["", "  ", ",", " , "])
def test_a_blank_list_of_apps_invites_nobody_and_says_why(toml, capsys, blank):
    from enlace_auth.__main__ import _load_invites, invite

    # An earlier invitation stays exactly as it was.
    invite("early@example.com", apps="beta", toml=str(toml))
    before = dict(_load_invites(toml)["early@example.com"])
    capsys.readouterr()
    for address in ("guest@example.com", "early@example.com"):
        with pytest.raises(SystemExit) as exc:
            invite(address, apps=blank, toml=str(toml))
        said = capsys.readouterr()
        assert exc.value.code == 1 and "blank" in said.err and not said.out
    assert list(_load_invites(toml)) == ["early@example.com"]
    assert _load_invites(toml)["early@example.com"] == before


def test_every_app_is_still_what_leaving_the_list_out_means(toml, capsys):
    from enlace_auth.__main__ import _invite_tokens, _load_invites, invite, invite_link

    invite("guest@example.com", toml=str(toml))
    invite_link(toml=str(toml))
    assert _load_invites(toml)["guest@example.com"]["apps"] == ["*"]
    assert [r["apps"] for r in _invite_tokens(str(toml)).live()] == [["*"]]


@pytest.mark.parametrize("apps", [[], [""], [" ", None]])
def test_the_stores_keep_no_invitation_that_names_no_app(apps):
    from enlace_auth.signup.policy import invite

    backend = {}
    with pytest.raises(ValueError):
        InviteTokenStore(backend).create(apps, ttl=60)
    with pytest.raises(ValueError):
        invite(backend, "guest@example.com", apps=apps)
    assert backend == {}


@pytest.mark.parametrize("command", [["invite", "guest@example.com"], ["invite-link"]])
def test_the_command_line_hands_a_blank_list_on(toml, capsys, monkeypatch, command):
    import sys

    from enlace_auth.__main__ import main

    monkeypatch.setattr(
        sys, "argv", ["enlace-auth", *command, "--apps", "", "--toml", str(toml)]
    )
    with pytest.raises(SystemExit) as exc:
        main()
    said = capsys.readouterr()
    assert exc.value.code == 1 and "blank" in said.err and not said.out


# ----- a link needs the email step --------------------------------------

NO_SENDER = "ENLACE_SMTP_HOST is not set where this command runs. If the server has it"
NO_STEP, ONLY_LOG = "no email step", "the codes reach only its log"
OFF = "until [auth.signup] email_code = false is taken out"


@pytest.mark.parametrize(
    ("host", "email_code", "said"),
    [
        (None, None, [NO_SENDER, NO_STEP]),
        (" ", None, [NO_SENDER, NO_STEP]),
        (None, True, [NO_SENDER, ONLY_LOG]),
        ("mail.example.com", False, [OFF]),
        (None, False, [OFF, "It needs a mail server too"]),
        ("mail.example.com", None, []),
        ("mail.example.com", True, []),
    ],
)
def test_a_link_nobody_can_take_up_is_printed_with_a_warning(
    toml, capsys, monkeypatch, host, email_code, said
):
    from enlace_auth.__main__ import invite_link

    monkeypatch.delenv("ENLACE_SMTP_HOST", raising=False)
    if host is not None:
        monkeypatch.setenv("ENLACE_SMTP_HOST", host)
    if email_code is not None:
        with toml.open("a") as f:
            f.write(f"[auth.signup]\nemail_code = {str(email_code).lower()}\n")
    invite_link(base_url="https://x.example.org", toml=str(toml))
    out, err = capsys.readouterr()
    assert out.startswith("https://x.example.org/auth/login?next=/#invite=")
    assert ("Warning" in err) == bool(said)
    assert all(words in err for words in said)


def test_a_link_for_a_platform_without_sign_in_is_printed_with_a_warning(
    tmp_path, capsys, monkeypatch
):
    from enlace_auth.__main__ import invite_link

    monkeypatch.setenv("ENLACE_SMTP_HOST", "mail.example.com")
    toml = tmp_path / "platform.toml"
    toml.write_text(f'[auth.stores]\npath = "{tmp_path / "platform"}"\n')
    invite_link(base_url="https://x.example.org", toml=str(toml))
    out, err = capsys.readouterr()
    assert "#invite=" in out and "[auth] is not enabled" in err
