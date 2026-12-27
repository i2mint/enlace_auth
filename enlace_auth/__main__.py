"""CLI for enlace_auth.

Operator helpers for the auth subsystem. These were originally part of the
``enlace`` CLI; they moved here when auth was extracted.

Usage::

    enlace-auth init
    enlace-auth generate-signing-key
    enlace-auth hash-password
    enlace-auth list-sessions [--json]
    enlace-auth revoke-session <session_id>
    enlace-auth list-users [--json]
    enlace-auth add-user <email>
    enlace-auth set-password <email>
    enlace-auth delete-user <email> [--keep-data]
    enlace-auth reset-link <email> [--base-url URL] [--hours N]
    enlace-auth grant <app_id> <email> [--expires YYYY-MM-DD] [--note ...]
    enlace-auth revoke-grant <app_id> <email>
    enlace-auth list-grants [--app NAME] [--json]
    enlace-auth list-passkeys <email> [--json]
    enlace-auth remove-passkey <email> [--passkey-id ID | --all]
    enlace-auth step-up-key <audience>
    enlace-auth list-handles [--json]
    enlace-auth set-handle <email> <handle> [--skip-reserved] [--take-quarantined]
                                            [--block-old] [--reason TEXT] [--force]
    enlace-auth release-handle <email> [--block] [--reason TEXT]
    enlace-auth list-pending-handles [--json]
    enlace-auth approve-handle <email>
    enlace-auth reject-handle <email> [--block] [--reason TEXT]
    enlace-auth block-handle <handle> [--reason TEXT]
    enlace-auth unblock-handle <handle>
    enlace-auth list-blocked-handles [--json]
    enlace-auth assign-handles
    enlace-auth sweep-handles
"""

from __future__ import annotations

import contextlib
import json as json_module
import os
import re
import secrets
import shlex
import sys
from getpass import getpass
from pathlib import Path
from typing import Optional

import cw
from enlace.base import PlatformConfig

from enlace_auth.config import coerce_auth_config


def init():
    """Print a starter ``[auth]`` block for platform.toml.

    Copy the output into your ``platform.toml`` and edit the paths and env
    var names as needed.
    """
    print(
        "# Copy into your platform.toml and edit as needed.\n"
        "[auth]\n"
        "enabled = true\n"
        'session_cookie_name = "enlace_session"\n'
        "session_max_age_seconds = 86400\n"
        'signing_key_env = "ENLACE_SIGNING_KEY"\n'
        'admin_emails_env = "ENLACE_ADMIN_EMAILS"\n'
        "secure_cookies = true\n"
        "\n"
        "[auth.stores]\n"
        'backend = "file"\n'
        'path = "~/.enlace/platform_store"\n'
        "\n"
        "[stores.user_data]\n"
        'backend = "file"\n'
        'path = "~/.enlace/user_data"\n'
        "\n"
        "# Then in your launcher:\n"
        "#   from enlace import build_backend\n"
        "#   from enlace_auth import plugin as auth_plugin\n"
        "#   app = build_backend(config, plugins=[auth_plugin])\n"
        "# Or with the bundled factory: ENLACE_PLUGINS=enlace_auth:plugin\n"
    )


def generate_signing_key():
    """Print a URL-safe 32-byte signing key suitable for ENLACE_SIGNING_KEY."""
    print(secrets.token_urlsafe(32))


def hash_password():
    """Prompt for a password and print its argon2id hash.

    Use the output as the value of an app's ``shared_password_env`` variable.
    """
    from enlace_auth.auth.passwords import hash_password as _hash

    pw = getpass("Password: ")
    confirm = getpass("Confirm:  ")
    if pw != confirm:
        print("Passwords did not match.", file=sys.stderr)
        sys.exit(1)
    print(_hash(pw))


def _load_session_store(toml_path: Path = Path("platform.toml")):
    """Build a SessionStore pointing at the configured platform store."""
    from enlace_auth.auth import SessionStore
    from enlace_auth.stores import make_file_store_factory

    config = PlatformConfig.from_toml(toml_path)
    auth = coerce_auth_config(config.auth)
    factory = make_file_store_factory(auth.stores.path)
    return SessionStore(factory("sessions"))


def _connector_tombstone_ttl(toml_path: Path = Path("platform.toml")) -> int:
    """The refresh-family tombstone lifetime the configured OAuth server uses."""
    from enlace_auth.auth.revocation import refresh_tombstone_ttl

    osc = coerce_auth_config(PlatformConfig.from_toml(toml_path).auth).oauth_server
    return refresh_tombstone_ttl(
        refresh_token_ttl=osc.refresh_token_ttl_seconds,
        refresh_reuse_detection=osc.refresh_reuse_detection_seconds,
    )


def _revoke_connector_subject(
    email: str, toml_path: Path, *, exact: bool = False
) -> int:
    """Revoke *email*'s connector refresh families (tombstoned); return count."""
    from enlace_auth.auth.revocation import revoke_refresh_subject
    from enlace_auth.stores import make_file_store_factory

    auth = coerce_auth_config(PlatformConfig.from_toml(toml_path).auth)
    factory = make_file_store_factory(auth.stores.path)
    return revoke_refresh_subject(
        factory("oauth_refresh_tokens"),
        email,
        reason="revoked by the enlace-auth CLI",
        tombstone_ttl=_connector_tombstone_ttl(toml_path),
        marker_ttl=auth.oauth_server.refresh_family_max_lifetime_seconds,
        code_store=factory("oauth_codes"),
        exact=exact,
    )


def _revoke_connector_address(email: str, toml_path: Path) -> int:
    """:func:`_revoke_connector_subject` for each spelling of a typed address, as it was
    typed included: an old account can have a space in its key.

    One that fails does not keep the other: its ``OSError`` is raised at the end.
    """
    from enlace_auth.emails import account_spellings

    revoked, failed = 0, []
    for spelling in dict.fromkeys((email, *account_spellings(email))):
        try:
            revoked += _revoke_connector_subject(spelling, toml_path)
        except OSError as error:
            failed.append(error)
    if failed:
        raise failed[0]
    return revoked


def _revoke_connector_family(family: str, toml_path: Path) -> int:
    """Revoke one connector refresh family (tombstoned); return its token count."""
    from enlace_auth.auth.revocation import revoke_refresh_family

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", family):
        return 0  # Not an id the server makes. As a key it could be a folder's name.
    return revoke_refresh_family(
        _load_refresh_store(toml_path),
        family,
        reason="revoked by the enlace-auth CLI",
        tombstone_ttl=_connector_tombstone_ttl(toml_path),
    )


def _load_user_store(toml_path: Path = Path("platform.toml")):
    """Open the platform's user store (email -> {password_hash, ...})."""
    from enlace_auth.auth.accounts import (
        accounts_lock,
        deletions_lock,
        make_account_records,
    )
    from enlace_auth.stores import make_file_store_factory

    config = PlatformConfig.from_toml(toml_path)
    auth = coerce_auth_config(config.auth)
    factory = make_file_store_factory(auth.stores.path)
    return make_account_records(
        factory,
        lock=accounts_lock(auth.stores.path),
        deletion_lock=deletions_lock(auth.stores.path),
    )


def _load_grant_store(toml_path: Path = Path("platform.toml")):
    """Open the platform's per-app runtime grants store."""
    import os

    from enlace_auth.auth.grants import GrantStore
    from enlace_auth.stores import make_file_store_factory

    config = PlatformConfig.from_toml(toml_path)
    auth = coerce_auth_config(config.auth)
    factory = make_file_store_factory(auth.stores.path)
    root = Path(os.path.expanduser(auth.stores.path)) / "grants"
    return GrantStore(factory("grants"), root=root)


def list_sessions(*, json: bool = False, toml: str = "platform.toml"):
    """List active sessions from the platform store.

    Args:
        json: Output as JSON.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    sessions = _load_session_store(Path(toml)).list_all()
    if json:
        print(
            json_module.dumps(
                [{"session_id": sid, **info} for sid, info in sessions], indent=2
            )
        )
        return
    if not sessions:
        print("No active sessions.")
        return
    for sid, info in sessions:
        user = info.get("user_id") or "?"
        email = info.get("email") or "-"
        created = info.get("created_at") or 0
        print(f"{sid}  user={user}  email={email}  created_at={created:.0f}")


def revoke_session(session_id: str, *, toml: str = "platform.toml"):
    """Delete a session by id.

    Args:
        session_id: The session id to revoke.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    ok = _load_session_store(Path(toml)).delete(session_id)
    if ok:
        print(f"Revoked {session_id}")
    else:
        print(f"No session named {session_id}", file=sys.stderr)
        sys.exit(1)


def list_users(*, json: bool = False, toml: str = "platform.toml"):
    """List registered users from the platform store.

    Args:
        json: Output as JSON.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.auth.accounts import unfinished_deletions

    store = _load_user_store(Path(toml))
    rows = []
    for email in list(store):
        try:
            rec = store[email]
        except KeyError:
            continue
        rows.append(
            {
                "email": email,
                "created_at": rec.get("created_at") if isinstance(rec, dict) else None,
                "has_password": (
                    isinstance(rec, dict) and bool(rec.get("password_hash"))
                ),
            }
        )
    for email, left in unfinished_deletions(store).items():
        print(
            f"{email} is deleted, but not all of it ({', '.join(left) or 'stopped'}): "
            f"run `enlace-auth delete-user {shlex.quote(email)}` again.",
            file=sys.stderr,
        )
    if json:
        print(json_module.dumps(rows, indent=2))
        return
    if not rows:
        print("No users.")
        return
    for r in rows:
        created = r["created_at"] or 0
        flag = "ok" if r["has_password"] else "NO HASH"
        print(f"{r['email']}  created_at={created:.0f}  {flag}")


def _install_breach_check(toml_path: Path) -> None:
    """Apply ``[auth] password_breach_check`` to this CLI process (it never wires)."""
    from enlace_auth.auth.passwords import configure_breach_check, hibp_breach_check

    auth = coerce_auth_config(PlatformConfig.from_toml(toml_path).auth)
    configure_breach_check(hibp_breach_check() if auth.password_breach_check else None)


def _prompt_new_password() -> str:
    """Prompt twice for a password; exit 1 on mismatch or empty input."""
    pw = getpass("New password: ")
    confirm = getpass("Confirm:      ")
    if pw != confirm:
        print("Passwords did not match.", file=sys.stderr)
        sys.exit(1)
    from enlace_auth.auth.passwords import password_problem

    if problem := password_problem(pw):
        print(problem, file=sys.stderr)
        sys.exit(1)
    return pw


def _normalized_email(email: str) -> str:
    """The key ``/auth/login`` will look the address up under; exit 1 if invalid.

    Validated exactly as the HTTP routes validate it (pydantic ``EmailStr``), so
    an account made here is one its owner can actually sign in to.
    """
    from enlace_auth.emails import normalize_email

    try:
        return normalize_email(email)
    except ValueError as e:
        print(f"Not a valid email address: {e}", file=sys.stderr)
        sys.exit(1)


def add_user(email: str, *, toml: str = "platform.toml"):
    """Create an account with a password. Prompts twice for the password.

    This is how admin accounts are made: admin addresses are not
    self-registrable, since ``/auth/register`` cannot prove who owns an address.

    Args:
        email: Email of the new user. Must not already exist in the store.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import time

    from enlace_auth.auth.accounts import AddressHeld, check_address_is_free
    from enlace_auth.auth.passwords import hash_password as _hash

    key = _normalized_email(email)
    store = _load_user_store(Path(toml))
    _install_breach_check(Path(toml))
    if key in store:
        print(
            f"User {key!r} already exists; use `enlace-auth set-password`.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        check_address_is_free(store, key)
        record = {
            "password_hash": _hash(_prompt_new_password()),
            "created_at": time.time(),
            "created_via": "add-user",
        }
        if not store.add(key, record):
            print(f"User {key!r} was created meanwhile.", file=sys.stderr)
            sys.exit(1)
    except AddressHeld as e:
        print(
            f"The last account of {key} is not completely deleted: finish that first, "
            f"with `enlace-auth delete-user {shlex.quote(e.held)}`.",
            file=sys.stderr,
        )
        sys.exit(1)
    print(f"Created {key}.")


def set_password(email: str, *, toml: str = "platform.toml"):
    """Set (or reset) a user's password. Prompts twice for the new value.

    Args:
        email: Email of the user to update. Must already exist in the store.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.auth.accounts import with_new_password
    from enlace_auth.auth.passwords import hash_password as _hash

    store = _load_user_store(Path(toml))
    _install_breach_check(Path(toml))
    key = email.lower()
    try:
        record = store[key]
    except KeyError:
        print(f"No user {key!r} in store.", file=sys.stderr)
        sys.exit(1)
    if not isinstance(record, dict):
        print(f"Corrupt user record for {key!r}.", file=sys.stderr)
        sys.exit(1)

    change = with_new_password(_hash(_prompt_new_password()), recovery=True)
    try:
        store.revise(key, change)
    except KeyError:
        print(f"User {key!r} was deleted meanwhile.", file=sys.stderr)
        sys.exit(1)
    # Same rule as the HTTP reset paths: a new password ends the old sessions.
    revoked = _load_session_store(Path(toml)).revoke_user(key)
    try:
        families = _revoke_connector_subject(key, Path(toml))
    except Exception as e:  # noqa: BLE001 - the password IS changed; say what isn't
        print(
            f"Password updated for {key}; {revoked} existing session(s) revoked, "
            f"but connector sessions were NOT revoked ({e}). Run "
            f"`enlace-auth revoke-connector-session --email {key}`.",
            file=sys.stderr,
        )
        sys.exit(1)
    print(
        f"Password updated for {key}; {revoked} existing session(s) and "
        f"{families} connector session(s) revoked."
    )
    _say_passkeys_left(key, Path(toml))


def _say_passkeys_left(key: str, toml: Path) -> None:
    """Say that an account keeps its passkeys: whoever had it may have added one.

    A new password removes none, or whoever reads an account's mail could replace its
    passkeys with their own. The operator can, knowing whose they are.
    """
    from enlace_auth.passkeys.core import ANY_PURPOSE

    if n := _load_passkeys(toml).count(key, purpose=ANY_PURPOSE):
        print(
            f"It still has {n} passkey(s): see `enlace-auth "
            f"list-passkeys {key}`, and remove what is not theirs with `enlace-auth "
            f"remove-passkey {key} --passkey-id ID`."
        )


def _load_user_data(toml_path: Path = Path("platform.toml")):
    """Open the platform's per-user data store (``[stores.user_data]``), or None."""
    from enlace_auth.config import coerce_stores_map
    from enlace_auth.stores import make_file_store_factory

    config = PlatformConfig.from_toml(toml_path)
    cfg = coerce_stores_map(getattr(config, "stores", None)).get("user_data")
    if cfg is None:
        return None
    return make_file_store_factory(cfg.path, any_key=True)("user_data")


def delete_user(
    email: str,
    *,
    keep_data: bool = False,
    give_up: str = "",
    toml: str = "platform.toml",
):
    """Delete an account and everything that hangs off it, as the admin page does.

    Removes the account record, ends its sessions and connector sessions, then
    removes its shares, runtime grants, per-user data, last sign-in time and
    passkeys, and prints what went from each. The same deleter serves the
    self-service deletion and the admin page, so all three erase the same things.

    When something could not be removed this says so and exits with 1, and nobody can
    sign up with that address: put it right, then run the same command again.

    Args:
        email: The account, spelled as ``list-users`` prints it: the other spelling of
            an internationalized domain may be another account.
        keep_data: Keep the account's per-user data (every key under
            ``{email}/`` in ``[stores.user_data]``); remove everything else. A
            deletion that began so stays so when it is run again.
        give_up: Comma-separated steps, named as this prints them, that can never be
            done (``conditions`` when their key is lost, say). The address is then free
            again, and whoever signs up with it next may get what they left behind. Not
            for what would let the old holder in (sessions, passkeys, shares).
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import os

    from enlace_auth.auth.accounts import (
        account_to_delete,
        is_listed,
        make_account_deleter,
        unfinished_deletions,
    )
    from enlace_auth.auth.identities import LinkedIdentities
    from enlace_auth.conditions.service import make_forgetter
    from enlace_auth.handles import DisplayNames
    from enlace_auth.plugin import _MIN_SIGNING_KEY_LEN
    from enlace_auth.ratelimit import RateLimits
    from enlace_auth.stores import make_file_store_factory
    from enlace_auth.stores.backends import every_key

    toml_path = Path(toml)
    users = _load_user_store(toml_path)
    # Exactly as stored, as the admin page resolves it: normalizing first would
    # fold a look-alike spelling onto someone else's account.
    typed = email if is_listed(users, email) else email.strip()
    key = account_to_delete(users, typed)
    if key not in (typed, typed.lower()):
        # Never by itself: this may be a retry of a deletion that somebody finished.
        print(
            f"No user {typed!r} in store, but there is {key!r}: to delete that one, "
            f"run `enlace-auth delete-user {shlex.quote(key)}`.",
            file=sys.stderr,
        )
        sys.exit(1)
    auth = coerce_auth_config(PlatformConfig.from_toml(toml_path).auth)
    sessions = _load_session_store(toml_path)

    def credentials_changed(account: str, *, exact: bool = False, **_) -> dict:
        ended = {"sessions": sessions.revoke_user(account, exact=exact)}
        try:
            ended["connector sessions"] = _revoke_connector_subject(
                account, toml_path, exact=exact
            )
        except Exception as e:  # noqa: BLE001 - go on removing; report it below
            print(f"Could not revoke connector sessions: {e}", file=sys.stderr)
            ended["connector sessions"] = None
        return ended

    stores = make_file_store_factory(auth.stores.path)
    handles = _load_handles(toml_path)  # also when off: erase what it kept
    signing_key = os.environ.get(auth.signing_key_env, "").strip()
    if len(signing_key) < _MIN_SIGNING_KEY_LEN:  # not the server's: it takes none such
        signing_key = ""
    limits = signing_key and RateLimits(
        stores("rate_limits"), secret=signing_key, list_keys=every_key
    )
    # Held for them by an earlier try: only the key finishes that, or --give-up. One
    # that was cut off says nothing of them, and is finished without: what they counted
    # names nobody, and goes by itself.
    held_for_limits = "rate limits" in unfinished_deletions(users).get(key, [])

    no_key_said = f"{auth.signing_key_env} is not set, or too short to be the server's"

    def no_key(*_accounts: str) -> int:
        raise OSError(f"{no_key_said}: their names need the server's")

    forget_limits = limits.forget if limits else no_key if held_for_limits else None

    user_data = _load_user_data(toml_path)
    delete = make_account_deleter(
        user_store=users,
        credentials_changed=credentials_changed,
        share_store=_load_share_store(toml_path),
        grant_store=_load_grant_store(toml_path),
        user_data=user_data,
        sign_ins=stores("sign_ins"),
        passkeys=_load_passkeys(toml_path),
        identities=LinkedIdentities(
            stores("linked_identities"), users, list_keys=every_key
        ),
        handles=handles,
        display_names=DisplayNames(stores("handle_display_names"), registry=handles),
        forget_conditions=make_forgetter(auth.conditions, store_root=auth.stores.path),
        forget_limits=forget_limits,
    )
    try:
        given_up = [what.strip() for what in give_up.split(",") if what.strip()]
        removed = delete(key, keep_data=keep_data, give_up=given_up)
    except KeyError:
        print(f"No user {key!r} in store.", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"--give-up: {e}.", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        stands = (
            f"Nothing was removed, and {key} still has its account"
            if key in users
            else f"The deletion of {key} is still not finished"
        )
        print(f"{stands}: {e}. Put that right, then run this again.", file=sys.stderr)
        sys.exit(1)
    failed = [what for what, n in removed.items() if n is None]
    print(f"Deleted {key}{', but not all of it' if failed else ''}.")
    for what, n in removed.items():
        print(f"  {what}: {'FAILED (see the log)' if n is None else n}")
    if user_data is not None and "user data" not in removed:
        print("  user data: kept (--keep-data)")
    if forget_limits is None:
        print(
            f"  rate limits: not looked at, {no_key_said} "
            "(what they counted names nobody, and goes by itself)"
        )
    if set(failed) - set(given_up):
        print(
            f"Nobody can sign up with {key} until the rest is removed: put that right, "
            "then run this again (--give-up if it can never be done).",
            file=sys.stderr,
        )
        sys.exit(1)


def forget_conditions(email: str, *, toml: str = "platform.toml"):
    """Remove what an account accepted (``[auth.conditions]``), and nothing else.

    With ``keep_facts``, only what each was for (its ``action``) is taken out of it.

    For an account that was deleted before an unfinished deletion could be finished by
    running ``delete-user`` again. An account that still exists is asked to accept
    everything again. Exits with 1 when nothing is recorded: it never accepted anything,
    was forgotten already, or this is another folder, spelling or key than the server's.

    Args:
        email: The account, spelled exactly as the deletion printed it.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.conditions.service import ledger_folder, make_forgetter

    auth = coerce_auth_config(PlatformConfig.from_toml(Path(toml)).auth)
    forget = make_forgetter(auth.conditions, store_root=auth.stores.path)
    try:
        answered = forget(email.strip())
    except (ValueError, ImportError, OSError) as error:
        print(f"Could not remove what {email} accepted: {error}", file=sys.stderr)
        sys.exit(1)
    if not answered:
        folder = ledger_folder(auth.stores.path)
        print(
            f"Nothing is recorded in {folder} for {email}, spelled so and with this "
            "key. That is right if this account never accepted anything, or was "
            "forgotten already; if not, check the folder, the spelling and the key.",
            file=sys.stderr,
        )
        sys.exit(1)
    elif auth.conditions.keep_facts:
        print(
            f"{email}: {answered} condition(s), kept without a name, or what each "
            "was for (keep_facts)."
        )
    else:
        print(f"Removed what {email} answered to {answered} condition(s).")


def reset_link(
    email: str,
    *,
    base_url: str = None,
    hours: int = None,
    toml: str = "platform.toml",
):
    """Print a one-time link letting a user choose their own password.

    Prefer this to ``set-password``: the operator never invents, learns, or
    transmits someone else's credential — just a link that expires on first
    use. It is also the recovery path that works with no SMTP configured, since
    you deliver the link yourself.

    Args:
        email: Email of the user. Must already exist in the store.
        base_url: Public origin the link should point at (e.g.
            ``https://apps.example.com``). Defaults to the OAuth issuer in
            platform.toml — the origin the platform already declares as its
            public face — and falls back to ``https://{[platform] domain}``.
            Note those can differ (apps often live on a subdomain), so pass
            this explicitly if the printed link looks wrong.
        hours: How long the link stays usable (default: 72).
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import os

    from enlace_auth.auth.reset_tokens import (
        DEFAULT_HANDOFF_TTL,
        mint_reset_token,
        reset_url,
    )

    config = PlatformConfig.from_toml(Path(toml))
    auth = coerce_auth_config(config.auth)
    key = os.environ.get(auth.signing_key_env, "").strip()
    if not key:
        print(
            f"No signing key: env var {auth.signing_key_env} is unset or empty.\n"
            "A link signed with a different key than the running platform uses "
            "would be rejected on arrival, so refusing to mint one.",
            file=sys.stderr,
        )
        sys.exit(1)

    store = _load_user_store(Path(toml))
    target = email.lower()
    try:
        record = store[target]
    except KeyError:
        print(f"No user {target!r} in store.", file=sys.stderr)
        sys.exit(1)
    if not isinstance(record, dict):
        print(f"Corrupt user record for {target!r}.", file=sys.stderr)
        sys.exit(1)

    ttl = DEFAULT_HANDOFF_TTL if hours is None else int(hours) * 3600
    issuer = getattr(getattr(auth, "oauth_server", None), "issuer", None)
    base = base_url or issuer or f"https://{config.domain or 'localhost'}"
    token = mint_reset_token(
        record=record, email=target, signing_key=key, ttl_seconds=ttl
    )
    # The link alone goes to stdout so it stays pipeable; the human note goes
    # to stderr. Flush first, or the two streams interleave out of order.
    print(reset_url(base, token), flush=True)
    print(
        f"\nFor {target}. Valid {ttl // 3600}h, once. Send it over; they pick "
        "their own password.",
        file=sys.stderr,
    )


def grant(
    app_id: str,
    email: str,
    *,
    expires: str = None,
    note: str = None,
    toml: str = "platform.toml",
):
    """Grant a user runtime access to a protected:user app (no redeploy).

    The grant is ADDITIVE on top of the app's app.toml allowed_users.

    Args:
        app_id: The app name (its directory / route name).
        email: Email of the user to grant access to.
        expires: Optional expiry — a date (YYYY-MM-DD, end of day UTC) or full
            ISO-8601 timestamp. Omit for a non-expiring grant.
        note: Optional free-text note stored with the grant.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.auth.grants import GrantError, parse_expires_at

    store = _load_grant_store(Path(toml))
    try:
        expires_at = parse_expires_at(expires)
        record = store.grant(
            app_id, email, expires_at=expires_at, granted_by="cli", note=note
        )
    except GrantError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
    when = "never" if record["expires_at"] is None else f"{record['expires_at']:.0f}"
    print(f"Granted {record['email']} access to {record['app_id']} (expires={when}).")


def revoke_grant(app_id: str, email: str, *, toml: str = "platform.toml"):
    """Revoke a user's runtime grant for an app.

    Args:
        app_id: The app name.
        email: Email of the user whose grant to revoke.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    if removed := _load_grant_store(Path(toml)).revoke(app_id, email):
        print(f"Revoked {', '.join(removed)} from {app_id}.")
    else:
        print(f"No grant for {email.lower()} on {app_id}.", file=sys.stderr)
        sys.exit(1)


def _load_share_store(toml_path: Path = Path("platform.toml")):
    """Open the platform's data shares, checking accounts against the user store."""
    import os

    from enlace_auth.auth.share_links import ShareLinkStore
    from enlace_auth.auth.shares import ShareStore, shares_lock
    from enlace_auth.stores import make_file_store_factory

    config = PlatformConfig.from_toml(toml_path)
    auth = coerce_auth_config(config.auth)
    factory = make_file_store_factory(auth.stores.path)
    users = factory("users")
    root = Path(os.path.expanduser(auth.stores.path)) / "shares"
    return ShareStore(
        factory("shares"),
        root=root,
        lock=shares_lock(auth.stores.path),
        account_exists=users.__contains__,
        links=ShareLinkStore(factory("share_links"), account_exists=users.__contains__),
    )


def share(
    app_id: str,
    owner: str,
    grantee: str,
    *,
    access: str = None,
    label: str = None,
    expires: str = None,
    toml: str = "platform.toml",
):
    """Let GRANTEE act on OWNER's per-user data in an app (a share, made by an admin).

    Both accounts must exist. Re-sharing the same pair replaces the share.

    Args:
        app_id: The app name.
        owner: Email of the account whose data is shared.
        grantee: Email of the account given access.
        access: "rw" (read-write) or "ro" (read-only). Default: what the share has
            already, "rw" for a new one.
        label: How the grantee sees this space (e.g. a first name).
        expires: Optional expiry — a date (YYYY-MM-DD, end of day UTC) or full
            ISO-8601 timestamp. Omit for a non-expiring share.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.auth.grants import GrantError, parse_expires_at
    from enlace_auth.auth.shares import ShareError

    store = _load_share_store(Path(toml))
    try:
        record = store.share(
            app_id,
            owner,
            grantee,
            **({} if access is None else {"access": access}),
            label=label,
            expires_at=parse_expires_at(expires),
            granted_by="cli",
        )
    except (GrantError, ShareError) as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
    print(
        f"Shared {record['owner']}'s {record['app_id']} data with {record['grantee']} "
        f"({record['access']})."
    )


def revoke_share(app_id: str, owner: str, grantee: str, *, toml: str = "platform.toml"):
    """Revoke the share OWNER → GRANTEE in an app.

    Args:
        app_id: The app name.
        owner: Email of the account whose data was shared.
        grantee: Email of the account that had access.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    removed = _load_share_store(Path(toml)).revoke(
        app_id, owner, grantee, widen_owner=True, widen_grantee=True
    )
    for o, g in removed:
        print(f"Revoked {g} from {o}'s {app_id} data.")
    if not removed:
        print(
            f"No share {owner.lower()} -> {grantee.lower()} on {app_id}.",
            file=sys.stderr,
        )
        sys.exit(1)


def list_shares(*, json: bool = False, toml: str = "platform.toml"):
    """List every owner-granted data share.

    Args:
        json: Output as JSON.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    shares = _load_share_store(Path(toml)).list_all()
    if json:
        print(json_module.dumps(shares, indent=2))
        return
    if not shares:
        print("No shares.")
        return
    for r in sorted(shares, key=lambda r: (r["app_id"], r["owner"], r["grantee"])):
        print(f"{r['app_id']:<20} {r['owner']} -> {r['grantee']} ({r.get('access')})")


def list_grants(*, app: str = None, json: bool = False, toml: str = "platform.toml"):
    """List runtime grants, optionally filtered to a single app.

    Args:
        app: If given, only list grants for this app.
        json: Output as JSON.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import time

    store = _load_grant_store(Path(toml))
    grants = store.list_for_app(app) if app else store.list_all()
    if json:
        print(json_module.dumps(grants, indent=2))
        return
    if not grants:
        print(f"No grants for {app}." if app else "No grants.")
        return
    now = time.time()
    for g in sorted(
        grants, key=lambda r: (r.get("app_id") or "", r.get("email") or "")
    ):
        exp = g.get("expires_at")
        if exp is None:
            status = "never"
        elif exp > now:
            status = f"until {exp:.0f}"
        else:
            status = f"EXPIRED ({exp:.0f})"
        print(f"{g.get('app_id')}  {g.get('email')}  {status}")


def _load_refresh_store(toml_path: Path = Path("platform.toml")):
    """Open the OAuth refresh-token store for the configured platform."""
    from enlace_auth.stores import make_file_store_factory

    config = PlatformConfig.from_toml(toml_path)
    auth = coerce_auth_config(config.auth)
    factory = make_file_store_factory(auth.stores.path)
    return factory("oauth_refresh_tokens")


def list_connector_sessions(*, json: bool = False, toml: str = "platform.toml"):
    """List live MCP connector sessions (one row per refresh-token family).

    Answers the question that went unanswered for a day during the outage this
    was written after: *does this connector currently have a working session,
    and whose is it?* A connector's process being healthy says nothing about it.
    A session that was ended is left out, also when a record of it is still there.
    """
    import json as json_module
    import time

    from enlace_auth.auth.revocation import (
        RevocationUnknown,
        authorized_before_revocation,
        read_mark,
        revoked_family_key,
    )
    from enlace_auth.stores.backends import every_key

    store = _load_refresh_store(Path(toml))
    server = coerce_auth_config(PlatformConfig.from_toml(Path(toml)).auth).oauth_server
    lifetime = server.refresh_family_max_lifetime_seconds
    families: dict[str, dict] = {}
    unread, unknown, now = 0, set(), time.time()

    def ended(record: dict) -> bool:
        """Whether the server refuses it, though it has not removed it yet."""
        ends = [record.get(end) for end in ("exp", "family_exp")]
        return (
            any(isinstance(end, (int, float)) and 0 < end <= now for end in ends)
            or read_mark(store, revoked_family_key(record["family"])) is not None
            or authorized_before_revocation(store, record, family_max_lifetime=lifetime)
        )

    try:
        keys = every_key(store)
    except OSError as e:
        print(f"The store of connector sessions cannot be listed: {e}", file=sys.stderr)
        sys.exit(1)
    for key in keys:
        try:
            record = store[key]
            if not isinstance(record, dict) or record.get("consumed_at") is not None:
                continue  # spent tokens are tombstones, not sessions
            if not record.get("family") or not record.get("email"):
                continue  # revocation markers, not sessions
            if ended(record):
                continue
        except KeyError:
            continue
        except OSError:
            unread += 1
            continue
        except RevocationUnknown:
            unknown.add(record["family"])
            continue
        families[record.get("family", key)] = {
            "family": record.get("family"),
            "email": record.get("email"),
            "resource": record.get("resource"),
            "client_id": record.get("client_id"),
            "issued_at": record.get("iat"),
            "expires_at": record.get("exp"),
            "family_expires_at": record.get("family_exp"),
        }
    if unread:
        print(
            f"{unread} record(s) of the store cannot be read by this user: what they "
            "say is not in this list.",
            file=sys.stderr,
        )
    if unknown:
        print(
            f"Not in this list either, for the mark that may have ended them cannot be "
            f"read: {', '.join(sorted(unknown))}.",
            file=sys.stderr,
        )
    rows = sorted(
        families.values(), key=lambda r: (r["resource"] or "", r["email"] or "")
    )
    if json:
        print(json_module.dumps(rows, indent=2, default=str))
        return
    if not rows:
        print("No live connector sessions.")
        return
    for row in rows:
        print(f"{row['resource']}  {row['email']}  family={row['family']}")


def _said_without_the_name(error: OSError) -> str:
    """What *error* says, and in which folder: a record's name can be a credential (an
    authorization code is the name of its file).

    >>> _said_without_the_name(PermissionError(13, "Permission denied", "/codes/c0de"))
    "Permission denied (in the folder 'codes')"
    """
    reason = error.strerror or type(error).__name__
    if not error.filename:
        return reason
    path = Path(os.fsdecode(error.filename))
    folder = path if os.path.isdir(path) else path.parent  # is_dir() can raise
    return f"{reason} (in the folder {folder.name!r})"


def revoke_connector_session(
    family: str = None, *, email: str = None, toml: str = "platform.toml"
):
    """Revoke connector sessions by refresh-token *family* or by *email*.

    What is ended stays ended: a connector that renews while this runs, or one that
    the person of *email* has just approved, gets no new session out of it. They can
    connect again afterwards. An address ends the sessions of both spellings of its
    domain (``bücher.example``, ``xn--bcher-kva.example``). Run it as the user the
    server runs as: a mark of another user's that the server cannot read keeps that
    account's connectors out.

    The access tokens this server issues are self-contained JWTs with no
    denylist, so revoking here stops *renewal*: the session ends within one
    access-token lifetime rather than instantly. That is the only revocation
    path there is, which is the reason to keep access-token TTLs short.
    """
    if email and not email.strip():
        print("The address is blank: nothing was revoked.", file=sys.stderr)
        sys.exit(1)
    if not family and not email:
        print("Give a family id or --email.")
        return
    try:
        if family:
            n = _revoke_connector_family(family, Path(toml))
            print(f"Revoked {n} refresh token(s) for {family}.")
            if not n:
                print("No session has that id: see list-connector-sessions.")
        if email:
            n = _revoke_connector_address(email, Path(toml))
            print(f"Revoked {n} connector session(s) for {email}.")
            if not n:
                print("No session has that address: see list-connector-sessions.")
    except OSError as e:
        print(
            "The connector sessions cannot be listed, read or written; some may go on: "
            f"{_said_without_the_name(e)}. Put that right, then run this again.",
            file=sys.stderr,
        )
        sys.exit(1)


def _load_invites(toml_path: Path = Path("platform.toml")):
    """Open the platform's sign-up invitations (email -> {apps, ...})."""
    from enlace_auth.stores import make_file_store_factory

    config = PlatformConfig.from_toml(toml_path)
    auth = coerce_auth_config(config.auth)
    return make_file_store_factory(auth.stores.path)("invites")


def _apps_named(apps: str) -> list:
    """The apps that ``--apps`` names; a list that names none makes no invitation."""
    names = [a.strip() for a in apps.split(",") if a.strip()]
    if not names:
        print(
            "--apps names no app (is it blank?): no invitation was made. Name the "
            "apps, or leave --apps out for every app.",
            file=sys.stderr,
        )
        sys.exit(1)
    return names


def invite(email: str, *, apps: str = "*", toml: str = "platform.toml"):
    """Invite an address to sign up from apps whose sign-up policy is 'invite'.

    The invitation is used up when the account is created. It decides only
    whether the address may create an account; which apps the account opens is
    still each app's access and allowed_users (grant with ``enlace-auth grant``).

    Args:
        email: The address to invite.
        apps: Comma-separated app names, or ``*`` (default) for every app.
            A list that names none is refused.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.signup.policy import invite as _invite

    names = _apps_named(apps)
    record = _invite(
        _load_invites(Path(toml)),
        _normalized_email(email),
        apps=names,
        invited_by="cli",
    )
    print(
        f"Invited {_normalized_email(email)} to sign up from "
        f"{', '.join(record['apps'])}."
    )


def invite_link(
    *,
    apps: str = "*",
    days: int = 7,
    next: str = "/",
    base_url: str = None,
    toml: str = "platform.toml",
):
    """Print a single-use link that lets whoever opens it sign up, once.

    Unlike ``invite``, it names no address: send it to a person (or hand it to a
    club or class holder to hand out). It works for apps whose sign-up policy is
    'invite', expires, and is used up by the first account it creates.

    It is taken up with "Continue with email" on the sign-in page. Where that seems not
    to work (no mail server, or no such step), the link is printed with a warning.

    Args:
        apps: Comma-separated app names, or ``*`` (default) for every app.
            A list that names none is refused.
        days: How long the link stays usable (default 7; at most 30).
        next: Where the new account lands (a path on the platform, default ``/``).
        base_url: Public origin of the link (default: the OAuth issuer, else
            ``https://{domain}``).
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from urllib.parse import quote

    from enlace_auth.signup.invite_tokens import InviteTokenStore

    names = _apps_named(apps)
    config = PlatformConfig.from_toml(Path(toml))
    auth = coerce_auth_config(config.auth)
    from enlace_auth.stores import make_file_store_factory

    store = InviteTokenStore(make_file_store_factory(auth.stores.path)("invite_tokens"))
    known = {a.name for a in getattr(config, "apps", []) or []}
    unknown = [n for n in names if n != "*" and known and n not in known]
    if unknown:
        print(
            f"Unknown app(s) {', '.join(unknown)}; known: {sorted(known)}",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        token, record = store.create(names, ttl=int(days) * 86400, invited_by="cli")
    except ValueError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
    issuer = getattr(getattr(auth, "oauth_server", None), "issuer", None)
    base = (base_url or issuer or f"https://{config.domain or 'localhost'}").rstrip("/")
    print(f"{base}/auth/login?next={quote(next, safe='/')}#invite={token}", flush=True)
    print(
        f"\nSign-up from {', '.join(record['apps'])}, once, for {int(days)} days.",
        file=sys.stderr,
    )
    lacking = _why_no_code_arrives(auth)
    if lacking:
        warning = f"Warning: a link is taken up with an emailed code. {lacking}"
        print(warning, file=sys.stderr)


def _why_no_code_arrives(auth) -> Optional[str]:
    """Why nobody would get the emailed code that a link needs, and what to do; None
    when they would.

    The server may be given its mail settings in an environment of its own, which this
    command cannot see: then it says what it looked at.
    """
    from enlace_auth.plugin import mail_host, offers_email_step

    signup = auth.signup
    if not auth.enabled:
        return (
            "Nobody can use this one: in the settings this command read, [auth] is not "
            "enabled, so there is no sign-in page. Is it the right file (--toml)?"
        )
    if signup.email_code is False:
        return (
            "Nobody can use this one until [auth.signup] email_code = false is taken "
            "out: with it, the sign-in page has no email step."
            + ("" if mail_host() else " It needs a mail server too: ENLACE_SMTP_HOST.")
        )
    if mail_host():
        return None
    offered = offers_email_step(signup, sends_mail=False)
    return (
        "ENLACE_SMTP_HOST is not set where this command runs. If the server has it, "
        "ignore this warning. If not, nobody can use this link until the server is "
        "given the ENLACE_SMTP_* settings: "
        + (
            "the codes reach only its log."
            if offered
            else "its sign-in page has no email step."
        )
    )


def _invite_tokens(toml: str):
    from enlace_auth.signup.invite_tokens import InviteTokenStore
    from enlace_auth.stores import make_file_store_factory

    auth = coerce_auth_config(PlatformConfig.from_toml(Path(toml)).auth)
    return InviteTokenStore(make_file_store_factory(auth.stores.path)("invite_tokens"))


def list_invite_links(*, toml: str = "platform.toml"):
    """List the live invitation links (id, apps, expiry), never the tokens.

    Args:
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import datetime

    for rec in sorted(_invite_tokens(toml).live(), key=lambda r: r["expires_at"]):
        until = datetime.datetime.fromtimestamp(
            rec["expires_at"], datetime.timezone.utc
        ).strftime("%Y-%m-%d %H:%M UTC")
        print(f"{rec['id']}  {','.join(rec['apps'])}  until {until}")


def revoke_invite_link(link_id: str, *, toml: str = "platform.toml"):
    """Withdraw an invitation link by the id ``list-invite-links`` shows.

    Args:
        link_id: The link's id (at least 8 characters, unambiguous).
        toml: Path to platform.toml (default: ./platform.toml).
    """
    if not _invite_tokens(toml).revoke(link_id):
        print(f"No single link with id {link_id!r}.", file=sys.stderr)
        sys.exit(1)
    print(f"Revoked link {link_id}.")


def uninvite(email: str, *, toml: str = "platform.toml"):
    """Withdraw an address's sign-up invitation.

    Args:
        email: The invited address.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    invites = _load_invites(Path(toml))
    key = _normalized_email(email)
    try:
        del invites[key]
    except KeyError:
        print(f"No invitation for {key}.", file=sys.stderr)
        sys.exit(1)
    print(f"Withdrew the invitation of {key}.")


def list_invites(*, json: bool = False, toml: str = "platform.toml"):
    """List pending sign-up invitations.

    Args:
        json: Print JSON instead of a table.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import json as _json

    invites = _load_invites(Path(toml))
    rows = []
    for email in sorted(invites):
        try:
            record = invites[email]
        except KeyError:
            continue
        if isinstance(record, dict):
            rows.append({"email": email, "apps": record.get("apps") or []})
    if json:
        print(_json.dumps(rows, indent=2))
        return
    if not rows:
        print("(no invitations)")
    for row in rows:
        print(f"{row['email']}\t{', '.join(row['apps'])}")


def signup_policy(*, json: bool = False, toml: str = "platform.toml"):
    """Show who may create an account from each app ([auth.signup]).

    Args:
        json: Print JSON instead of a table.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import json as _json

    from enlace.discover import discover_apps

    config = discover_apps(PlatformConfig.from_toml(Path(toml)))
    auth = coerce_auth_config(config.auth)
    default = auth.signup_default()
    rows = {
        app.name: auth.signup.apps.get(app.name, default)
        for app in sorted(config.apps, key=lambda a: a.name)
    }
    if json:
        print(_json.dumps({"default": default, "apps": rows}, indent=2))
        return
    print(f"default\t{default}")
    for name, mode in rows.items():
        print(f"{name}\t{mode}")


def features(
    app: str, *, email: str = "", json: bool = False, toml: str = "platform.toml"
):
    """Show the platform's rings and an app's [features]: who gets what.

    Each ring is listed with everything it admits (it contains the rings above it),
    each feature with its resolved audience. With ``--email``, the features that
    account gets in this app, by its groups (the app's own gate is not applied: the
    account must also be able to open the app). Check a ring or feature change here
    before deploying it. Problems in the app's table (an unknown ring) are listed;
    such a feature admits nobody.

    For ``accepted:`` features, run it with the server's ``ENLACE_CONDITIONS_KEY``, and
    from its folder when ``[auth.stores] path`` or ``[auth.conditions] sources`` are
    relative: it prints the folder it reads what was accepted from. It writes nothing.

    The resolvers of ``[auth.feature_resolvers]`` are imported here, and asked with
    ``--email``: run it in the environment that the server runs in.

    Args:
        app: The app's name (its directory).
        email: An account to evaluate.
        json: Print JSON instead of a table.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace.discover import discover_apps

    from enlace_auth.conditions.service import ledger_folder
    from enlace_auth.features import Principal, parse_features
    from enlace_auth.plugin import (
        _require_user_gate_for_admins_alias,
        feature_resolvers,
        no_person_problem,
        platform_admin_emails,
        platform_conditions,
        platform_features_of,
        user_groups_resolver,
    )

    config = discover_apps(PlatformConfig.from_toml(Path(toml)))
    auth = coerce_auth_config(config.auth)
    rings = auth.resolved_rings
    by_name = {a.name: a for a in config.apps}
    if app not in by_name:
        raise SystemExit(f"no app named {app!r} (apps: {', '.join(sorted(by_name))})")
    _require_user_gate_for_admins_alias(by_name[app])  # as the server does at start
    # Read as the gate reads them; nothing is signed here, nor written.
    conditions = platform_conditions(config, auth, signing_key="", read_only=True)
    resolvers = feature_resolvers(conditions, named=auth.feature_resolvers)
    table, problems = parse_features(
        getattr(by_name[app], "features", None),
        rings=rings,
        default_ring=auth.resolved_default_ring,
        where=f"app {app!r} [features]",
        kinds=resolvers,
        app=app,
    )
    if table and (problem := no_person_problem(by_name[app])):
        problems.append(problem)
    out = {
        "rings": {name: list(audience) for name, audience in rings.items()},
        "default_ring": auth.resolved_default_ring,
        "features": {name: list(audience) for name, audience in table.items()},
        "problems": problems,
    }
    asks = any(
        e.startswith("accepted:") for audience in table.values() for e in audience
    )
    asks = asks and conditions is not None
    if asks:
        out["accepted_in"] = str(ledger_folder(auth.stores.path))
    if email:
        if any(":" in e for audience in table.values() for e in audience):
            # A resolver is told the account's own name, as the gate tells it.
            email = _account_named(email, auth.stores.path)
        if asks and conditions.ledger is not None:
            email, answered, problem = _who_accepted(
                email, conditions, auth.stores.path
            )
            if problem:
                problems.append(problem)
            else:
                out["answers_on_record"] = answered
        groups_of = user_groups_resolver(auth.groups, platform_admin_emails(auth))
        principal = Principal(email, frozenset(groups_of(email)))
        out["email"] = email
        out["groups"] = sorted(principal.groups)
        # the gate's own resolver
        features_of = platform_features_of(config, auth, resolvers=resolvers)
        out["enabled"] = sorted(features_of(app, principal))
    if json:
        print(json_module.dumps(out, indent=2))
        return
    print("rings (innermost first; each contains those above it):")
    for name, audience in out["rings"].items():
        print(f"  {name}\t{', '.join(audience) or '(nobody)'}")
    print(f"default ring\t{out['default_ring']}")
    print(f"features of {app}:" if table else f"{app} declares no [features]")
    for name, audience in out["features"].items():
        print(f"  {name}\t{', '.join(audience) or '(nobody)'}")
    for problem in problems:
        print(f"  problem: {problem}")
    if "accepted_in" in out:
        print(f"what was accepted\t{out['accepted_in']}")
    if "answers_on_record" in out:  # none may also mean another key than the server's
        print(f"answers of {email}, by this key\t{out['answers_on_record']}")
    if email:
        print(
            f"{email} (groups: {', '.join(out['groups']) or 'none'}) gets: "
            f"{', '.join(out['enabled']) or 'nothing'}"
        )


def _account_named(email: str, stores_path) -> str:
    """The account that *email* names, exactly as stored; without one, or where the
    accounts cannot be read, the name that one would get."""
    from enlace_auth.emails import normalize_email, resolve_account
    from enlace_auth.stores import make_file_store_factory

    typed, root = email.strip(), Path(stores_path).expanduser()
    with contextlib.suppress(Exception):  # it only reads, and another name is no error
        if (root / "users").is_dir():
            users = make_file_store_factory(str(root))("users")
            if account := resolve_account(typed, users.__contains__):
                return account
    try:
        return normalize_email(typed)
    except ValueError:
        return typed


def _who_accepted(
    email: str, conditions, stores_path
) -> tuple[str, int, Optional[str]]:
    """The account that *email* names, exactly as stored: what was accepted goes by that
    name. How many conditions it answered, by this key. And what keeps its answers from
    being read here, if anything does.

    The names of the accounts are enough. Opening their store as the server does would
    write there.
    """
    import os

    from enlace_auth.conditions.service import ledger_folder
    from enlace_auth.emails import resolve_account
    from enlace_auth.stores import make_file_store_factory

    typed, root = email.strip(), Path(stores_path).expanduser()
    try:
        if not (root / "users").is_dir():
            return typed, 0, f"no accounts at {root}: is it the server's folder?"
        users = make_file_store_factory(str(root))("users")
        account = resolve_account(typed, users.__contains__) or typed
        if account not in users:
            return typed, 0, f"no account {typed!r} at {root}: it accepted nothing"
        folder, subject = ledger_folder(root), conditions.subject(account)
        for folder in (folder, folder / "ledger", folder / "ledger" / subject):
            if folder.exists():
                os.listdir(folder)  # a folder that cannot be listed would read as empty
        answered = len(conditions.ledger.standing(subject))
    except Exception as e:  # noqa: BLE001 - whatever it is, the answer is not known
        why = f"{type(e).__name__}: {e}"
        return typed, 0, f"what {typed!r} accepted cannot be read here ({why})"
    return account, answered, None


def _load_passkeys(toml_path: Path = Path("platform.toml")):
    """Open the platform's passkey records (as the plugin does, without a router)."""
    import os

    from enlace_auth.passkeys.core import PasskeyService
    from enlace_auth.stores import make_file_store_factory

    auth = coerce_auth_config(PlatformConfig.from_toml(toml_path).auth)
    factory = make_file_store_factory(auth.stores.path)
    return PasskeyService(
        factory("passkeys"),
        signing_key=os.environ.get(auth.signing_key_env, "") or "cli-lists-only",
        usage=factory("passkey_usage"),
    )


def list_passkeys(email: str, *, json: bool = False, toml: str = "platform.toml"):
    """List an account's passkeys (id, name, added, last used).

    Args:
        email: The account.
        json: Print JSON instead of a table.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.emails import account_spellings

    service = _load_passkeys(Path(toml))
    rows = [
        row
        for key in account_spellings(_normalized_email(email))
        for row in service.list(key)
    ]
    if json:
        print(json_module.dumps(rows, indent=2))
        return
    for row in rows:
        print(
            f"{row['id']}\t{row['name']}\tadded {_when(row['created_at'])}"
            f"\tlast used {_when(row['last_used_at'])}"
        )


def _when(ts) -> str:
    import datetime

    if not isinstance(ts, (int, float)):
        return "never"
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def remove_passkey(
    email: str,
    passkey_id: str = None,
    *,
    all: bool = False,
    toml: str = "platform.toml",
):
    """Remove one passkey of an account (or all of them), as for a lost device.

    The account's sessions and connector sessions end too, as on the account page.
    The passkey-required policy then lets the account sign in by its other methods
    until it has enough passkeys again.

    Args:
        email: The account.
        passkey_id: The id from ``list-passkeys``.
        all: Remove every passkey of the account.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.emails import account_spellings

    service = _load_passkeys(Path(toml))
    # The account may be keyed under either spelling of its address (an OAuth
    # sign-up keeps the punycode one): try both.
    spellings = account_spellings(_normalized_email(email))
    from enlace_auth.passkeys.core import ANY_PURPOSE

    key = next(
        (k for k in spellings if service.count(k, purpose=ANY_PURPOSE)), spellings[0]
    )
    if all:
        removed = service.remove_account(key)
    elif passkey_id:
        removed = 1 if service.remove(key, passkey_id) else 0
    else:
        print("Name a passkey id (see list-passkeys) or pass --all.", file=sys.stderr)
        sys.exit(2)
    if not removed:
        print(f"No such passkey for {key!r}.", file=sys.stderr)
        sys.exit(1)
    revoked = _load_session_store(Path(toml)).revoke_user(key)
    families = _revoke_connector_subject(key, Path(toml))
    print(
        f"Removed {removed} passkey(s) of {key}; {revoked} session(s) and "
        f"{families} connector session(s) revoked."
    )


def step_up_key(audience: str, *, toml: str = "platform.toml"):
    """Print the key a backend uses to request step-ups for *audience*.

    The backend sends it as ``Authorization: Bearer <key>`` to
    ``POST /auth/passkeys/step-up/request``; the confirmation the account holder
    then gives on the platform's page yields a proof that only a redeem naming
    *audience* accepts. The key is derived from the platform's signing key (read
    from the environment variable ``[auth] signing_key_env`` names), so rotating
    that key rotates every audience key. Keep it with the backend's other secrets.

    Args:
        audience: The audience name (letters, digits, ``._-``), usually the app's.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    import os

    from enlace_auth.auth.step_up import StepUpError, audience_key

    auth = coerce_auth_config(PlatformConfig.from_toml(Path(toml)).auth)
    signing_key = os.environ.get(auth.signing_key_env, "")
    if not signing_key:
        print(f"{auth.signing_key_env} is not set.", file=sys.stderr)
        sys.exit(1)
    try:
        print(audience_key(signing_key, audience))
    except StepUpError as e:
        print(str(e), file=sys.stderr)
        sys.exit(2)


def _load_handles(toml_path: Path = Path("platform.toml")):
    """The platform's handle registry, as the running server builds it."""
    from enlace_auth.handles import make_handle_registry
    from enlace_auth.stores import make_file_store_factory

    auth = coerce_auth_config(PlatformConfig.from_toml(toml_path).auth)
    users = _load_user_store(toml_path)
    return make_handle_registry(
        auth.handles,
        store_factory=make_file_store_factory(auth.stores.path),
        store_root=auth.stores.path,
        account_exists=lambda account: account in users,
        groups=[*auth.groups, "admins"],
    )


def list_handles(*, json: bool = False, toml: str = "platform.toml"):
    """List every account's handle (username), and whether the account chose it.

    Args:
        json: Output as JSON.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    rows = [
        {"account": account, "handle": handle, "chosen": chosen}
        for account, handle, chosen in _load_handles(Path(toml))
    ]
    if json:
        print(json_module.dumps(rows, indent=2))
        return
    if not rows:
        print("No handles.")
        return
    for r in rows:
        mark = "" if r["chosen"] else "  (default, not confirmed)"
        print(f"@{r['handle']}  {r['account']}{mark}")


def _handle_failure(e) -> None:
    hint = f" Try: {', '.join(e.suggestions)}" if e.suggestions else ""
    print(f"{e.message}{hint}", file=sys.stderr)
    sys.exit(1)


def set_handle(
    email: str,
    handle: str,
    *,
    skip_reserved: bool = False,
    take_quarantined: bool = False,
    block_old: bool = False,
    reason: str = "",
    force: bool = False,
    toml: str = "platform.toml",
):
    """Give the account *email* the handle *handle*, as an admin (marks it chosen).

    An admin's rename skips the account's rename cooldown and does not start one,
    and the account sees a notice naming the old and new names (and *reason*).
    A name another account holds publicly is never taken.

    Args:
        email: The account.
        handle: The new handle (``@`` optional; any case).
        skip_reserved: Allow a reserved name (a route, a role, a group's name).
        take_quarantined: Allow a name another account renamed away from, or a
            deleted account's, while it is still in quarantine.
        block_old: A moderation rename: block the old name for everyone (no
            redirect, never freed) until ``unblock-handle``.
        reason: Shown to the account in the notice.
        force: Shorthand for --skip-reserved --take-quarantined.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.handles import HandleError

    account = email.strip().lower()
    try:
        record = _load_handles(Path(toml)).admin_rename(
            account,
            handle,
            skip_reserved=skip_reserved or force,
            take_quarantined=take_quarantined or force,
            block_old=block_old,
            reason=reason,
        )
    except HandleError as e:
        _handle_failure(e)
    print(f"{account} is now @{record['handle']}.")


def release_handle(
    email: str, *, block: bool = False, reason: str = "", toml: str = "platform.toml"
):
    """Take the account *email*'s public handle away (back to a private default).

    The account chooses again on its next visit, without a cooldown. The old
    name is held from everyone (the account too) for the quarantine, or with
    *block* until ``unblock-handle``.

    Args:
        email: The account.
        block: Block the old name for everyone until ``unblock-handle``.
        reason: Shown to the account in the notice.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.handles import HandleError

    account = email.strip().lower()
    try:
        record = _load_handles(Path(toml)).admin_release(
            account, block=block, reason=reason
        )
    except HandleError as e:
        _handle_failure(e)
    if record is None:
        print(f"{account} has no public handle.", file=sys.stderr)
        sys.exit(1)
    print(f"{account} is back to a private default (@{record['handle']}).")


def list_pending_handles(*, json: bool = False, toml: str = "platform.toml"):
    """List the chosen names held for review (offensive-words or staff-like).

    Args:
        json: Print JSON instead of one line per name.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    rows = _load_handles(Path(toml)).pending_reviews()
    if json:
        print(json_module.dumps(rows, indent=2))
        return
    if not rows:
        print("Nothing waits for review.")
    for r in rows:
        print(f"@{r['handle']}  {r['account']}  ({r['reason']})")


def approve_handle(email: str, *, toml: str = "platform.toml"):
    """Publish the name *email* chose that waits for review.

    Args:
        email: The account.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.handles import HandleError

    account = email.strip().lower()
    try:
        record = _load_handles(Path(toml)).approve(account)
    except HandleError as e:
        _handle_failure(e)
    print(f"{account} is now @{record['handle']}.")


def reject_handle(
    email: str, *, block: bool = False, reason: str = "", toml: str = "platform.toml"
):
    """Refuse the name *email* chose that waits for review (no cooldown cost).

    Args:
        email: The account.
        block: Also block the name for everyone until ``unblock-handle``.
        reason: Shown to the account in the notice.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    account = email.strip().lower()
    if not _load_handles(Path(toml)).reject(account, reason=reason, block=block):
        print(f"Nothing of {account} waits for review.", file=sys.stderr)
        sys.exit(1)
    print(f"Refused; {account} keeps its current name.")


def block_handle(handle: str, *, reason: str = "", toml: str = "platform.toml"):
    """Block *handle* for everyone until ``unblock-handle``.

    For a name nobody holds publicly (free, in quarantine, or left unblocked by
    an interrupted moderation rename). For a public name, use
    ``set-handle --block-old`` on its account instead.

    Args:
        handle: The handle (``@`` optional; any case).
        reason: Kept with the block (shown in the list).
        toml: Path to platform.toml (default: ./platform.toml).
    """
    from enlace_auth.handles import HandleError

    try:
        new = _load_handles(Path(toml)).block(handle, reason=reason)
    except HandleError as e:
        _handle_failure(e)
    name = handle.strip().lstrip("@")
    print(f"@{name} is blocked." if new else f"@{name} was already blocked.")


def unblock_handle(handle: str, *, toml: str = "platform.toml"):
    """Lift an admin's block on *handle*: it becomes free for anyone.

    Args:
        handle: The blocked handle (``@`` optional; any case).
        toml: Path to platform.toml (default: ./platform.toml).
    """
    if not _load_handles(Path(toml)).unblock(handle):
        print(f"@{handle.lstrip('@')} is not blocked.", file=sys.stderr)
        sys.exit(1)
    print(f"@{handle.lstrip('@')} is free again.")


def list_blocked_handles(*, json: bool = False, toml: str = "platform.toml"):
    """List the handles an admin blocked (moderation renames and releases).

    Args:
        json: Print JSON instead of one line per name.
        toml: Path to platform.toml (default: ./platform.toml).
    """
    rows = _load_handles(Path(toml)).blocked()
    if json:
        print(json_module.dumps(rows, indent=2))
        return
    if not rows:
        print("No blocked handles.")
    for r in rows:
        reason = f"  ({r['reason']})" if r.get("reason") else ""
        print(f"@{r['handle']}{reason}")


def sweep_handles(*, toml: str = "platform.toml"):
    """Free the released handles whose quarantine is over (erasing their account).

    Run it now and then (a daily timer is plenty).

    Args:
        toml: Path to platform.toml (default: ./platform.toml).
    """
    gone = _load_handles(Path(toml)).sweep()
    print(f"Freed {gone} handle{'s' * (gone != 1)}.")


def assign_handles(*, toml: str = "platform.toml"):
    """Give every account without a handle its default (email local part + suffix).

    Accounts get one anyway on first use; this fills them in at once, so an app
    listing older accounts' work shows names straight away.

    Args:
        toml: Path to platform.toml (default: ./platform.toml).
    """
    registry = _load_handles(Path(toml))
    users = _load_user_store(Path(toml))
    new = 0
    for account in list(users):
        if registry.record_of(account) is None:
            record = registry.ensure(account, missing_ok=True)
            if record:
                new += 1
                print(f"@{record['handle']}  {account}")
    print(f"Assigned {new} handle{'s' * (new != 1)}.")


#: The SSOT for the CLI surface: a verb that is not in this list does not exist.
COMMANDS = [
    init,
    generate_signing_key,
    hash_password,
    list_sessions,
    revoke_session,
    list_users,
    add_user,
    set_password,
    delete_user,
    forget_conditions,
    reset_link,
    grant,
    revoke_grant,
    list_grants,
    share,
    revoke_share,
    list_shares,
    list_connector_sessions,
    revoke_connector_session,
    invite,
    invite_link,
    list_invite_links,
    revoke_invite_link,
    uninvite,
    list_invites,
    signup_policy,
    features,
    list_passkeys,
    remove_passkey,
    step_up_key,
    list_handles,
    set_handle,
    release_handle,
    list_pending_handles,
    approve_handle,
    reject_handle,
    block_handle,
    unblock_handle,
    list_blocked_handles,
    assign_handles,
    sweep_handles,
]


def main():
    """Dispatch the ``enlace-auth`` command.

    ``cw.dispatch`` *returns* the exit code where ``argh`` exited by itself, so the
    ``SystemExit`` is load-bearing: without it every usage error would exit 0.

    The convention is cw's default (:data:`cw.ARGH`) on purpose.
    ``revoke_connector_session(family=None, *, ...)`` is a *defaulted positional*, which
    the default renders as the option ``--family``; ``cw.MODERN`` would turn it into the
    positional ``enlace-auth revoke-connector-session <family>``. That reinterpretation
    parses, runs, and revokes something else. See ``tests/test_cli_surface.py``.
    """
    import warnings

    with warnings.catch_warnings():
        # This module's annotations are strings (``from __future__ import
        # annotations``); newer cw warns that the default convention leaves them
        # unresolved. That is the intended behaviour (resolving would type the options
        # and change how today's values parse), and a CLI must not print it.
        warnings.filterwarnings("ignore", message=r"cw: .*annotation of .* is a string")
        raise SystemExit(cw.dispatch(COMMANDS))


if __name__ == "__main__":
    main()
