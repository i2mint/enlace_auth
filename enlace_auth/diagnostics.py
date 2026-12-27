"""Auth-specific doctor checks that plug into ``enlace.doctor.run_doctor``.

Usage::

    from enlace.doctor import run_doctor
    from enlace_auth.diagnostics import static_checks, http_checks

    report = run_doctor(
        config,
        base_url="http://localhost:8000",
        extra_static_checks=static_checks,
        extra_http_checks=http_checks,
    )

These checks were previously hard-wired into ``enlace.doctor`` itself; they
moved here when auth was extracted from enlace.
"""

from __future__ import annotations

import functools
import json
import os
from typing import Iterable, Optional

from enlace import doctor as _doctor
from enlace.base import PlatformConfig
from enlace.doctor import FAIL, PASS, SKIP, WARN, Check

from enlace_auth.config import coerce_auth_config


def _auth_config_error(config: PlatformConfig) -> str | None:
    """Why ``[auth]`` does not load, or ``None`` if it does."""
    try:
        coerce_auth_config(getattr(config, "auth", None))
    except ValueError as e:  # pydantic's ValidationError is a ValueError
        return str(e)
    return None


def check_auth_config(config: PlatformConfig) -> Iterable[Check]:
    """Report an ``[auth]`` table the plugin would refuse at startup.

    Unknown keys and a malformed or missing OAuth resource allowlist are errors
    (see :mod:`enlace_auth.resource_policy`), so this is the one check that says
    why; every other check skips a config that does not load.
    """
    if err := _auth_config_error(config):
        return [Check("auth_config", FAIL, f"[auth] does not load: {err}")]
    return [Check("auth_config", PASS, "[auth] loads")]


def _skip_if_auth_config_invalid(check):
    """Make *check* return nothing for a config ``check_auth_config`` reports."""

    @functools.wraps(check)
    def guarded(config, *args, **kwargs):
        if _auth_config_error(config):
            return []
        return check(config, *args, **kwargs)

    return guarded


def check_signing_key(config: PlatformConfig) -> Iterable[Check]:
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return [Check("signing_key", SKIP, "auth.enabled=false")]
    raw = os.environ.get(auth.signing_key_env) or ""
    stripped = raw.strip()
    if not stripped:
        return [
            Check(
                "signing_key",
                FAIL,
                f"env var {auth.signing_key_env} is unset or empty",
            )
        ]
    if len(stripped) < 32:
        return [
            Check(
                "signing_key",
                FAIL,
                f"env var {auth.signing_key_env} too short ({len(stripped)} chars)",
            )
        ]
    return [
        Check(
            "signing_key",
            PASS,
            f"{auth.signing_key_env} set ({len(stripped)} chars)",
        )
    ]


def check_shared_passwords(config: PlatformConfig) -> Iterable[Check]:
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return []
    out: list[Check] = []
    for app in config.apps:
        if app.access != "protected:shared":
            continue
        if not app.shared_password_env:
            out.append(
                Check(
                    f"shared_pw:{app.name}",
                    FAIL,
                    "access=protected:shared but no shared_password_env set",
                )
            )
            continue
        if not os.environ.get(app.shared_password_env):
            out.append(
                Check(
                    f"shared_pw:{app.name}",
                    FAIL,
                    f"env var {app.shared_password_env} is unset",
                )
            )
        else:
            out.append(
                Check(
                    f"shared_pw:{app.name}",
                    PASS,
                    f"{app.shared_password_env} set",
                )
            )
    return out


def check_oauth_importable(config: PlatformConfig) -> Iterable[Check]:
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled or not auth.oauth:
        return []
    from enlace_auth.auth.oauth import unset_keys

    providers = ", ".join(sorted(auth.oauth))
    try:
        import authlib  # noqa: F401
    except ImportError:
        return [
            Check(
                "oauth_import",
                FAIL,
                f"oauth providers ({providers}) configured but authlib not "
                "installed. Install with `pip install enlace_auth[oauth]`.",
            )
        ]
    lacking = {name: unset_keys(cfg) for name, cfg in sorted(auth.oauth.items())}
    if said := [
        f"[auth.oauth.{name}] lacks the variable of its {' and '.join(keys)}"
        for name, keys in lacking.items()
        if keys
    ]:
        return [
            Check(
                "oauth_import",
                WARN,
                f"authlib importable, but in this environment {'; '.join(said)}. "
                "A provider is offered only with both.",
            )
        ]
    return [Check("oauth_import", PASS, f"authlib importable; providers: {providers}")]


def check_admin_accounts(config: PlatformConfig) -> Iterable[Check]:
    """Every configured admin address should already have an account.

    Self-registration cannot prove who owns an address, so an admin address
    with no account is one anyone could claim the moment registration admits it
    (open registration, or an allowlist that lists it), and that account would
    pass every ``@admins`` gate (i2mint/enlace_auth#35).
    """
    from enlace_auth.emails import lowercase_changes_letter, normalize_email
    from enlace_auth.plugin import platform_admin_emails
    from enlace_auth.stores import make_file_store_factory

    name = "admin_accounts"
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return [Check(name, SKIP, "auth.enabled=false")]
    admins = platform_admin_emails(auth, keep_unsafe=True)
    if not admins:
        return [
            Check(
                name,
                SKIP,
                f"{auth.admin_emails_env} lists no admins "
                "(nor does [auth] admin_emails)",
            )
        ]
    users = make_file_store_factory(auth.stores.path)("users")
    missing = [email for email in admins if email not in users]

    # Registration refuses admin addresses (#38), so an admin account recorded
    # as self-registered predates that fix and may belong to whoever got there
    # first. So may one an OAuth sign-in created while the address was not yet an
    # admin's, unless the provider itself vouched for the address. Accounts with
    # no ``created_via`` predate provenance: listed as unknown, not warned about,
    # since nothing short of recreating them would ever clear the warning.
    def _provenance(email) -> tuple[str, Optional[bool]]:
        """(how the account was made, whether that proves who owns the address).

        ``None`` means not recorded either way.
        """
        try:
            record = users[email]
        except KeyError:  # a corrupt record reads as missing
            record = None
        record = record if isinstance(record, dict) else {}
        via = record.get("created_via")
        if via is None:
            return "unknown (accounts this old predate created_via)", None
        if via == "register":
            return "self-registration", False
        if str(via).startswith("oauth:"):
            vouched = record.get("email_verified_by_provider")
            if vouched is True:
                return f"{via}, address verified by the provider", True
            if vouched is False:
                return f"{via}, address NOT verified by the provider", False
            return f"{via}, provider verification not recorded", False
        return str(via), True  # add-user: the operator made it

    def _spelling_hint(entry) -> str:
        """Why an admin entry may never match: written in a form no key takes."""
        if lowercase_changes_letter(entry.rpartition("@")[0] or entry):
            return (
                f" {entry!r} changes letters when lowercased, so no path can make "
                "its account and the platform ignores the entry: retype it."
            )
        try:
            key = normalize_email(entry)
        except ValueError:
            return (
                f" {entry!r} is not an address add-user or registration accepts, "
                "so only an OAuth sign-in could make its account."
            )
        if key != entry and key in users:
            return (
                f" {entry!r} has an account keyed {key!r} (add-user stores the "
                f"normalized form): write the admin entry as {key!r}."
            )
        return ""

    present = [e for e in admins if e not in missing]
    provenance = {e: _provenance(e) for e in present}
    doubtful = [e for e, (_, proven) in provenance.items() if proven is False]
    summary = "; ".join(f"{e}: {how}" for e, (how, _) in provenance.items())
    checks = []
    if doubtful:
        checks.append(
            Check(
                name,
                WARN,
                f"admin account(s) whose owner is not established: "
                f"{', '.join(doubtful)}. Confirm each is really the admin's "
                "(compare created_at with when the address became an admin), or "
                "delete it and recreate with `enlace-auth add-user`. "
                f"Provenance: {summary}",
            )
        )
    if missing:
        checks.append(
            Check(
                name,
                WARN,
                f"admin address(es) with no account: {', '.join(missing)}; the "
                "admin cannot sign in yet (registration refuses admin "
                "addresses). Create each with `enlace-auth add-user <email>`, "
                "or sign in once through an OAuth provider that verifies it."
                + "".join(_spelling_hint(e) for e in missing),
            )
        )
    if not checks:
        checks.append(
            Check(
                name,
                PASS,
                f"all {len(admins)} admin(s) have accounts. Provenance: {summary}",
            )
        )
    return checks


def check_widened_spellings(config: PlatformConfig) -> Iterable[Check]:
    """Warn about accounts a written list admits only through the other spelling.

    Written lists (an app's ``allowed_users``, grants, explicit ``app_meta``
    editors, a connector's ``resource_allowlist``) admit both canonical spellings
    of an entry (#45), but ``/auth/register`` proves nothing about who owns an
    address. Two cases follow (#52):

    - an entry whose other spelling has an account that was self-registered (or
      whose origin is not recorded), whether or not the written spelling has one
      too: possibly a squatter, registered before registration refused the other
      spelling of an existing account;
    - with ``registration_open``, an entry written in punycode with no account in
      either spelling: anyone can register its Unicode spelling (which is how
      registration keys it) and be admitted.

    The admin list compares as written, and the registration allowlist admits
    an entry's mailbox only through a verified sign-up, so neither is read here.
    """
    from pathlib import Path

    from enlace_auth.auth.grants import GrantStore
    from enlace_auth.emails import account_spellings, normalize_email
    from enlace_auth.groups import is_group_ref
    from enlace_auth.plugin import ADMINS_ALIAS
    from enlace_auth.resource_policy import ANY_ACCOUNT
    from enlace_auth.stores import make_file_store_factory

    name = "widened_spellings"
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return [Check(name, SKIP, "auth.enabled=false")]
    store_root = Path(os.path.expanduser(auth.stores.path))
    if not store_root.is_dir():  # opening a store would create it
        return [Check(name, SKIP, f"no account store at {auth.stores.path} yet")]
    factory = make_file_store_factory(auth.stores.path)
    users = factory("users")
    grants_root = store_root / "grants"

    written_in: dict[str, list[str]] = {}

    def note(entry, where: str) -> None:
        if is_group_ref(entry):  # a group: check its members instead
            for member in auth.groups.get(entry[1:], ()):
                note(member, f"{where} (via {entry})")
            return
        if isinstance(entry, str) and entry.strip() not in ("", ADMINS_ALIAS):
            if entry.strip() != ANY_ACCOUNT:
                written_in.setdefault(entry.strip(), []).append(where)

    for app in getattr(config, "apps", None) or ():
        for entry in getattr(app, "allowed_users", None) or ():
            note(entry, f"{getattr(app, 'name', '?')} allowed_users")
    for record in GrantStore(factory("grants"), root=grants_root).list_all():
        note(record.get("email"), f"grant on {record.get('app_id')}")
    app_meta = getattr(config, "app_meta", None)
    for entry in getattr(app_meta, "editors", None) or ():
        note(entry, "app_meta editors")
    for resource, entries in (auth.oauth_server.resource_allowlist or {}).items():
        for entry in entries or ():
            note(entry, f"connector {resource}")

    def doubtful_origin(key: str) -> Optional[str]:
        """Why *key*'s owner is unproven ("self-registered", "unknown"), or None."""
        try:
            record = users[key]
        except KeyError:  # a corrupt record reads as missing
            return "unreadable"
        via = record.get("created_via") if isinstance(record, dict) else None
        if via == "register":
            return "self-registered"
        return "of unknown origin" if via is None else None

    squatted, claimable = [], []
    for entry, where in written_in.items():
        written, *others = account_spellings(entry)
        if not others:
            continue
        place = ", ".join(dict.fromkeys(where))
        # Checked even when the written spelling has an account: the entry
        # admits the other spelling's account all the same.
        held = [o for o in others if o in users]
        for other in held:
            if why := doubtful_origin(other):
                squatted.append(f"{entry!r} ({place}) admits {other!r}, {why}")
        unclaimed = not held and written not in users
        if unclaimed and auth.registration_open and normalize_email(written) != written:
            claimable.append(f"{entry!r} ({place})")

    checks = []
    if squatted:
        checks.append(
            Check(
                name,
                WARN,
                "account(s) a list entry admits through its other spelling, "
                f"whose owner is not established: {'; '.join(squatted)}. "
                "Registration does not prove who owns an address: confirm each "
                "account is the intended person's, or delete it.",
            )
        )
    if claimable:
        checks.append(
            Check(
                name,
                WARN,
                "registration is open and these punycode entries have no account "
                f"in either spelling: {', '.join(claimable)}. Anyone can register "
                "the Unicode spelling and be admitted. Create the account with "
                "`enlace-auth add-user`, or close registration.",
            )
        )
    return checks or [
        Check(name, PASS, "no list entry admits a doubtful other-spelling account")
    ]


def check_csrf(
    config: PlatformConfig, base_url: str, timeout: float
) -> Iterable[Check]:
    """GET /auth/csrf must return JSON with a 'csrf' key.

    This is THE check that catches the i2mint/enlace#11 regression: when auth
    is silently disabled, the SPA catch-all returns ``<!doctype html>``
    instead of JSON.
    """
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return [Check("http:/auth/csrf", SKIP, "auth.enabled=false")]
    url = f"{base_url.rstrip('/')}/auth/csrf"
    # Late-bind so monkeypatch on enlace.doctor._http_get is honored.
    status, headers, body, err = _doctor._http_get(url, timeout=timeout)
    if err:
        return [Check("http:/auth/csrf", FAIL, err)]
    ct = headers.get("content-type", "")
    if status != 200:
        snippet = (body or b"").decode("utf-8", errors="replace")[:120]
        return [
            Check(
                "http:/auth/csrf",
                FAIL,
                f"status={status} content-type={ct!r} body[:120]={snippet!r}",
                extra={"status": status, "content_type": ct},
            )
        ]
    if "application/json" not in ct.lower():
        snippet = (body or b"").decode("utf-8", errors="replace")[:120]
        return [
            Check(
                "http:/auth/csrf",
                FAIL,
                f"expected JSON, got content-type={ct!r}; "
                f"body[:120]={snippet!r} (auth silently disabled?)",
                extra={"status": status, "content_type": ct},
            )
        ]
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception as e:
        return [Check("http:/auth/csrf", FAIL, f"body is not valid JSON: {e}")]
    if not isinstance(data, dict) or "csrf" not in data:
        keys = list(data) if isinstance(data, dict) else type(data).__name__
        return [
            Check(
                "http:/auth/csrf",
                FAIL,
                f"JSON response missing 'csrf' key: keys={keys}",
            )
        ]
    return [
        Check(
            "http:/auth/csrf",
            PASS,
            f"JSON with csrf token ({len(data['csrf'])} chars)",
        )
    ]


def check_connector_session_longevity(config: PlatformConfig) -> Iterable[Check]:
    """Can a connector survive its own access-token expiry unattended?

    THE check for the failure this exists to prevent: an authorization server
    that issues short access tokens and no refresh token strands every MCP
    connector the moment the first token expires. Nothing errors — the connector
    process stays healthy and the endpoint keeps answering — it just returns 401
    forever until a human re-runs the browser authorization. In production that
    read as "the connector has been down all day" and took a user complaint to
    surface, because expiry is logged at INFO on the connector, not here.
    """
    auth = coerce_auth_config(getattr(config, "auth", None))
    osc = getattr(auth, "oauth_server", None)
    if not auth.enabled or not getattr(osc, "enabled", False):
        return [Check("oauth_refresh", SKIP, "oauth_server not enabled")]

    access_ttl = getattr(osc, "access_token_ttl_seconds", 3600)
    refresh_ttl = getattr(osc, "refresh_token_ttl_seconds", 0)
    if refresh_ttl > 0:
        return [
            Check(
                "oauth_refresh",
                PASS,
                f"refresh grant enabled (access {access_ttl}s, "
                f"refresh {refresh_ttl}s) — connectors renew unattended",
            )
        ]
    hours = access_ttl / 3600.0
    return [
        Check(
            "oauth_refresh",
            FAIL,
            f"refresh_token_ttl_seconds=0 disables the refresh grant, so every "
            f"connector session dies {access_ttl}s (~{hours:.1f}h) after "
            f"authorization and only a human at a browser can restore it. "
            f"Set [auth.oauth_server] refresh_token_ttl_seconds > 0.",
        )
    ]


def check_oauth_server_advertises_refresh(
    config: PlatformConfig, base_url: str, timeout: float
) -> Iterable[Check]:
    """The live server must offer refresh_token in its discovery metadata.

    Static config can be right while the deployed build is an older release that
    has no refresh support at all — exactly the drift that caused the outage
    (config and code were fine locally; the installed wheel was what served
    requests). This asks the running server what it actually advertises.
    """
    auth = coerce_auth_config(getattr(config, "auth", None))
    osc = getattr(auth, "oauth_server", None)
    name = "http:/.well-known/oauth-authorization-server"
    if not auth.enabled or not getattr(osc, "enabled", False):
        return [Check(name, SKIP, "oauth_server not enabled")]
    url = f"{base_url.rstrip('/')}/.well-known/oauth-authorization-server"
    status, _headers, body, err = _doctor._http_get(url, timeout=timeout)
    if err:
        return [Check(name, FAIL, err)]
    if status != 200:
        return [Check(name, FAIL, f"expected 200, got {status}")]
    try:
        grants = json.loads(body or b"{}").get("grant_types_supported", [])
    except ValueError:
        return [Check(name, FAIL, "metadata is not valid JSON")]
    if "refresh_token" in grants:
        return [Check(name, PASS, f"grant_types_supported={grants}")]
    return [
        Check(
            name,
            FAIL,
            f"the RUNNING server advertises {grants} — no refresh_token grant, so "
            "connector sessions cannot renew and will strand on expiry. If config "
            "sets refresh_token_ttl_seconds > 0, the deployed enlace_auth build is "
            "older than the config: upgrade it and restart the backend.",
        )
    ]


def open_to_every_account(config) -> list[str]:
    """The ``protected:user`` apps with no ``allowed_users``: any account opens them.

    ``enlace.access.is_user_allowed`` treats an empty allowlist as "every signed-in
    user", so once anyone can create an account, anyone can open these.
    """
    return sorted(
        app.name
        for app in getattr(config, "apps", [])
        if app.access == "protected:user" and not list(app.allowed_users or [])
    )


def check_open_to_every_account(config: PlatformConfig) -> Iterable[Check]:
    """Warn about every ``protected:user`` app whose ``allowed_users`` is empty.

    The empty list means "every signed-in account" (documented, and relied on by
    existing deployments, so it is not changed), but it is also what a half-filled
    private-app scaffold looks like (i2mint/enlace_auth#88). ``check_signup`` only
    speaks up when sign-up is open; this one does not depend on the sign-up policy.
    """
    name = "open_to_every_account"
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return [Check(name, SKIP, "auth.enabled=false")]
    exposed = open_to_every_account(config)
    if not exposed:
        return [Check(name, PASS, "every protected:user app lists allowed_users")]
    return [
        Check(
            name,
            WARN,
            f"protected:user apps {exposed} have an empty allowed_users, which "
            "opens them to every account on the platform. For an owner-only app "
            'write allowed_users = ["@admins"] (or name the address).',
        )
    ]


def check_paths_claimed_twice(config: PlatformConfig) -> Iterable[Check]:
    """Report every path that several apps claim, by a name or a route.

    ``FAIL`` where the gate closes the path, ``WARN`` where one app's access holds for
    all (:func:`enlace_auth.auth.middleware.paths_claimed_twice`).
    """
    from enlace_auth.auth.middleware import (
        ADMIN_RULE,
        CLOSED,
        AccessRule,
        paths_claimed_twice,
        said_twice,
    )
    from enlace_auth.plugin import platform_admin_emails, prefixes_of

    name = "paths_claimed_twice"
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return [Check(name, SKIP, "auth.enabled=false")]
    rules = [
        AccessRule(prefix=prefix, level=app.access, app_id=app.name, serves=serves)
        for app in getattr(config, "apps", [])
        for prefix, serves in prefixes_of(app).items()
    ]
    if platform_admin_emails(auth, keep_unsafe=True):
        rules.append(AccessRule("/_admin", "protected:user", ADMIN_RULE))
    twice = paths_claimed_twice(
        rules,
        with_conditions=auth.conditions.rules if auth.conditions.enabled else (),
    )
    if not twice:
        return [Check(name, PASS, "each path is one app's")]
    return [
        Check(
            name,
            FAIL if rule.level == CLOSED else WARN,
            said_twice(path, rule, apps),
        )
        for path, (rule, apps) in twice.items()
    ]


def check_signup(config: PlatformConfig) -> Iterable[Check]:
    """Report a sign-up policy that is unsafe or cannot work.

    - an ``[auth.signup] apps`` entry naming no app (a typo leaves that app on
      the default): FAIL;
    - an ``open`` policy anywhere while a ``protected:user`` app has no
      ``allowed_users`` (anyone could sign up and open it): FAIL; under an
      ``invite`` or a non-empty ``allowlist`` policy the same app opens to
      every invited address: WARN;
    - an ``open`` policy with no SMTP sender (codes would reach only the log):
      FAIL; and with no ``privacy_url``: WARN.
    """
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled:
        return [Check("signup", SKIP, "auth.enabled=false")]
    cfg = auth.signup
    names = {app.name for app in getattr(config, "apps", [])}
    out: list[Check] = []
    unknown = sorted(set(cfg.apps) - names)
    if unknown:
        out.append(
            Check(
                "signup_apps",
                FAIL,
                f"[auth.signup] apps names {unknown}, which are not apps; "
                "those entries apply to nothing",
            )
        )
    default = auth.signup_default()
    modes = {default} | {m for a, m in cfg.apps.items() if a in names}
    from enlace_auth.plugin import read_email_list

    has_list = bool(cfg.allowlist) or bool(
        read_email_list(auth.registration_allowlist_env)
    )
    admits_some = "invite" in modes or ("allowlist" in modes and has_list)
    exposed = open_to_every_account(config)
    if exposed and "open" in modes:
        out.append(
            Check(
                "signup_exposes_apps",
                FAIL,
                f"sign-up is open, and protected:user apps {exposed} have no "
                "allowed_users, so anyone who signs up can open them. Give each "
                'an allowed_users list (["@admins"] at least)',
            )
        )
    elif exposed and admits_some:
        out.append(
            Check(
                "signup_exposes_apps",
                WARN,
                f"every invited or allowlisted address that signs up can open "
                f"protected:user apps {exposed}, which have no allowed_users",
            )
        )
    # The exposure check above holds even with email_code off: an OAuth first
    # sign-in still follows the default policy.
    if "open" in modes and cfg.email_code is not False:
        if not os.environ.get("ENLACE_SMTP_HOST", "").strip():
            out.append(
                Check(
                    "signup_sender",
                    FAIL,
                    "sign-up is open but ENLACE_SMTP_HOST is unset: sign-in codes "
                    "would only reach the server log",
                )
            )
        if not cfg.privacy_url:
            out.append(
                Check(
                    "signup_privacy",
                    WARN,
                    "sign-up is open but [auth.signup] privacy_url is unset: the "
                    "sign-up step links no privacy notice",
                )
            )
    if not out:
        out.append(Check("signup", PASS, f"sign-up policy: default {default!r}"))
    return out


def check_cookie_domain_covers_public_host(config: PlatformConfig) -> Iterable[Check]:
    """Does ``cookie_domain`` contain the host the platform is served from?

    A mismatch makes the sign-in cookie (``Domain=<cookie_domain>``) one the
    browser will not send back to the platform host, and a host-only cookie left
    over from before the setting can shadow it: users are locked out with no
    error on either side (#102).
    """
    from urllib.parse import urlsplit

    from enlace_auth.auth.cookie_policy import host_within
    from enlace_auth.plugin import _public_base_url

    name = "cookie_domain"
    auth = coerce_auth_config(getattr(config, "auth", None))
    if not auth.enabled or not auth.cookie_domain:
        return [Check(name, SKIP, "no [auth] cookie_domain")]
    base = _public_base_url(config, auth)
    host = urlsplit(base).hostname if base else None
    if not host:
        return [Check(name, SKIP, "no public host configured to compare against")]
    if host_within(host, auth.cookie_domain):
        return [
            Check(name, PASS, f"{host} is within cookie_domain {auth.cookie_domain}")
        ]
    return [
        Check(
            name,
            WARN,
            f"public host {host!r} is not within [auth] cookie_domain "
            f"{auth.cookie_domain!r}: sign-in cookies are not sent back to it, "
            "and a stale host-only cookie can lock users out. Use a cookie_domain "
            "that is the host or a parent of it.",
        )
    ]


# Convenience tuples for `extra_static_checks=` / `extra_http_checks=`.
static_checks = (
    check_auth_config,
    *map(
        _skip_if_auth_config_invalid,
        (
            check_signing_key,
            check_shared_passwords,
            check_oauth_importable,
            check_connector_session_longevity,
            check_admin_accounts,
            check_widened_spellings,
            check_open_to_every_account,
            check_paths_claimed_twice,
            check_signup,
            check_cookie_domain_covers_public_host,
        ),
    ),
)
http_checks = tuple(
    map(
        _skip_if_auth_config_invalid,
        (check_csrf, check_oauth_server_advertises_refresh),
    )
)
