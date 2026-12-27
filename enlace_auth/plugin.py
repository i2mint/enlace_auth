"""Compose-time plugin: wires auth + stores onto an enlace FastAPI app.

Usage from the host (e.g. tw_platform):

    from enlace import build_backend, PlatformConfig
    from enlace_auth import plugin as auth_plugin

    config = PlatformConfig.from_toml()
    app = build_backend(config, plugins=[auth_plugin])

The plugin is a callable ``(parent: FastAPI, config: PlatformConfig) -> None``.
It is a no-op when ``config.auth.enabled`` is False, so platforms that don't
opt in pay nothing for installing this package.

Reads (best-effort, via getattr so the plugin doesn't require enlace to know
about AuthConfig):
- ``config.auth``  — AuthConfig (or dict / None)
- ``config.stores`` — dict[name, StoreBackendConfig (or dict)]
- ``config.apps``  — list[AppConfig]; uses ``access``, ``allowed_users``,
  ``shared_password_env``, ``route_prefix``, ``name``.
"""

from __future__ import annotations

import logging
import os
import secrets
import time

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable, Mapping, Optional, Union

from enlace.access import GRANTS_STATE_ATTR

from enlace_auth.config import coerce_auth_config, coerce_stores_map
from enlace_auth.emails import account_spellings, lowercase_changes_letter
from enlace_auth.features import (
    Principal,
    Resolver,
    enabled_features,
    load_resolvers,
    parse_features,
)
from enlace_auth.groups import expand_groups, is_group_ref

if TYPE_CHECKING:
    from fastapi import FastAPI

    from enlace_auth.auth.middleware import AccessRule


_logger = logging.getLogger("enlace_auth")


def _make_signed_in(session_store, *, cookie_name, signing_key, max_age):
    """Return ``signed_in(request)``: whether the session that the gate let this request
    in with is there now. A store that cannot be read raises: it is no yes."""
    from enlace_auth.auth.cookie_policy import SessionCookies

    cookies = SessionCookies(cookie_name, signing_key=signing_key, max_age=max_age)

    def signed_in(request) -> bool:
        session_id = cookies.session_id(request.headers)
        session = session_store.get(session_id) if session_id else None
        email = getattr(request.state, "user_email", None)
        return bool(email) and (session or {}).get("email") == email

    return signed_in


def _make_is_active(user_backend):
    """Return ``is_active(email)`` that fails OPEN on a store error.

    A False answer revokes the caller's whole connector session, so a transient
    unreadable user store would silently kill every connector at once -- the
    outage this refresh grant exists to prevent, triggered by a disk hiccup.
    Only a store that answers successfully and says "absent" (or "disabled")
    is grounds for revocation; the resource allowlist still gates everything
    either way.
    """
    from enlace_auth.auth.accounts import is_disabled, reads_as_another

    def is_active(email: str) -> bool:
        try:
            if email not in user_backend or reads_as_another(user_backend, email):
                return False
            return not is_disabled(user_backend.get(email))
        except Exception:  # noqa: BLE001 - availability beats eager revocation
            _logger.warning(
                "enlace_auth: user store unreadable while checking %r; "
                "treating the account as active rather than revoking sessions",
                email,
            )
            return True

    return is_active


# The nonce each file claim wrote, keyed by claimant and key, so a release can only
# delete its own file (#62). A ContextVar, not a dict: a uvicorn worker serves
# many requests at once, and a request that took a stale claim over in this same
# process must not have its file deleted by the slow request it replaced. Each
# request runs in its own context, so each sees only the nonces it wrote.
_held_claims: ContextVar[Mapping[tuple[str, str], bytes]] = ContextVar(
    "enlace_auth_held_claims", default={}
)


def _make_file_claim(claim_dir, *, keep_seconds: int = 600):
    """Return ``claim(key) -> bool``: True for the first caller, False after.

    The OAuth refresh grant rotates tokens, and rotation is only meaningful if
    consuming a token happens exactly once. A ``MutableMapping`` cannot express
    that — a read-then-write is not atomic — and the platform runs several
    gunicorn worker *processes* over one shared store, so an in-process lock is
    not enough either. ``O_CREAT | O_EXCL`` is: the kernel guarantees exactly one
    creator, on every POSIX filesystem, with no extra dependency.

    A claim only has to outlive the request that takes it, so *keep_seconds* is
    minutes, not days: once the tombstone is written, a second attempt is routed
    by ``consumed_at`` and never reaches the claim at all. Sweeping aggressively
    bounds how long a worker killed mid-rotation can strand a connector.
    """
    from pathlib import Path as _Path

    claim_dir = _Path(claim_dir)
    claim_dir.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _unlinking():
        """Hold the directory's exclusive lock while a claim file may be unlinked.

        Creation needs no lock: ``O_EXCL`` only succeeds on an absent path. Every
        *unlink* does, because "stat says stale, so unlink" is two steps: between
        them another process can take the stale claim over and write a fresh one,
        and the unlink then deletes that live claim, letting a third process
        create it again -- two winners (#60). Renaming the stale file aside first
        does not help: the rename can just as well move the fresh claim. With
        every unlink serialized here and creation impossible while the file
        exists, nothing can replace a file between the stat and the unlink.

        ``flock`` on the directory itself, so there is no lock file to sweep.
        Where ``fcntl`` is missing (Windows) this degrades to no lock.
        """
        if fcntl is None:
            yield
            return
        fd = os.open(str(claim_dir), os.O_RDONLY)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError:
                # E.g. ENOLCK on a network filesystem without a lock daemon.
                # Every takeover and sweep then refuses, so stale claims stay
                # stuck: the outage this exists to prevent. Say so loudly.
                _logger.error(
                    "cannot lock claim dir %s; stale claims will not be taken "
                    "over or swept",
                    claim_dir,
                    exc_info=True,
                )
                raise
            yield
        finally:
            os.close(fd)  # closing the last descriptor releases the flock

    def _unlink_if_stale(path, now: float) -> bool:
        """Unlink *path* if it is older than the window; True if it is now gone.

        Call under the lock. A file that is already gone counts as gone: a sweep
        may have removed the stale claim while we queued for the lock, and the
        key is then free, not taken (review of #61).
        """
        try:
            if now - path.stat().st_mtime <= keep_seconds:
                return False
            path.unlink()
        except FileNotFoundError:
            return True
        except (OSError, ValueError):
            return False
        return True

    def _sweep(now: float, limit: int = 200) -> None:
        from itertools import islice

        # Housekeeping only: it must never turn a granted claim into an error.
        with suppress(OSError), _unlinking():
            for entry in islice(claim_dir.iterdir(), limit):
                _unlink_if_stale(entry, now)

    # Two claimants on one directory are two owners, even in one context.
    owner = secrets.token_hex(8)

    def _create(path) -> None:
        """Create *path* exclusively and stamp it with a nonce this claim keeps.

        Raises ``FileExistsError`` if it already exists, like ``O_EXCL`` itself.
        """
        fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        nonce = secrets.token_hex(16).encode()
        try:
            if os.write(fd, nonce) != len(nonce):
                # A short write would make the claim one its owner can never
                # release, stranding the token for a whole window.
                raise OSError(f"short write to claim file {path}")
        except BaseException:
            # A claim nobody can release would strand the token for a whole
            # window. The file is ours alone: fresh, so no takeover touches it.
            with suppress(OSError):
                path.unlink()
            raise
        finally:
            os.close(fd)
        _held_claims.set({**_held_claims.get(), (owner, path.name): nonce})

    def release(key: str) -> None:
        """Hand a claim back after a failed rotation -- only if it is still ours.

        A rotation that outlived *keep_seconds* has had its claim taken over as
        stale; unlinking by name would then delete the new claimant's live file
        and let a third one in: two rotations of one token (#62). So unlink only
        if the file still holds the nonce this claim wrote, checked under the
        lock so nothing can replace the file in between.
        """
        mine = _held_claims.get()
        nonce = mine.get((owner, key))
        if nonce is None:
            return
        _held_claims.set({k: v for k, v in mine.items() if k != (owner, key)})
        path = claim_dir / key
        with suppress(OSError), _unlinking():
            if path.read_bytes() == nonce:
                path.unlink()

    def taken(key: str) -> bool:
        """Whether *key* is claimed now, without claiming it."""
        try:
            return time.time() - (claim_dir / key).stat().st_mtime <= keep_seconds
        except OSError:  # not there, or not to be known: claiming it will tell
            return False

    def claim(key: str) -> bool:
        # `key` is a sha256 hex digest, so it is already a safe filename.
        path = claim_dir / key
        try:
            _create(path)
        except FileExistsError:
            # A claim older than the window belonged to a worker that died before
            # it could consume the token. Without taking it over, that token is
            # unredeemable forever while its record still reads unconsumed -- and
            # the client's own retries can never heal it, because they never
            # reach the sweep below. Take it over exactly once.
            # The unlink and the re-create both happen under the lock, so of all
            # the processes that saw the same stale file, only the first through
            # the lock finds it still stale; the rest find the fresh claim.
            try:
                with _unlinking():
                    if not _unlink_if_stale(path, time.time()):
                        return False
                    _create(path)
            except (OSError, ValueError):
                # Someone else created it between our unlink and our create (a
                # plain O_EXCL claimant needs no lock), or the dir is unusable.
                # Either way we do not hold the claim.
                return False
        except OSError:
            # Fail CLOSED: if we cannot prove we are the only claimant, do not
            # pretend we are. The caller treats this as "already consumed",
            # which costs one re-authorization rather than risking a double mint.
            # Logged: an unwritable claim dir would otherwise refuse every grant
            # or consent with nothing in the journal (review of #59).
            _logger.error(
                "claim dir %s is not writable; refusing", claim_dir, exc_info=True
            )
            return False
        _sweep(time.time())
        return True

    claim.release = release  # type: ignore[attr-defined]
    claim.taken = taken  # type: ignore[attr-defined]
    return claim


# Minimum accepted signing-key length. ``secrets.token_urlsafe(32)`` yields 43
# chars; anything shorter is a stub and should be rejected.
_MIN_SIGNING_KEY_LEN = 32

_UNSAFE_OPT_OUT_ENV = "ENLACE_ALLOW_UNSIGNED"


class EnlaceAuthConfigError(RuntimeError):
    """Raised when auth configuration is unusable at startup."""


def _require_signing_key(env_var: str) -> Optional[str]:
    """Resolve the auth signing key, enforcing fail-fast by default.

    Returns the key when usable. Returns ``None`` when the key is missing or
    malformed AND ``ENLACE_ALLOW_UNSIGNED=1`` is set — the caller should then
    skip auth wiring (a loud warning is already logged here).
    """
    raw = os.environ.get(env_var) or ""
    stripped = raw.strip()
    problem: Optional[str] = None
    if not stripped:
        problem = f"env var {env_var} is unset or empty"
    elif len(stripped) < _MIN_SIGNING_KEY_LEN:
        problem = (
            f"env var {env_var} is too short "
            f"({len(stripped)} chars; need >= {_MIN_SIGNING_KEY_LEN})"
        )

    if problem is None:
        return stripped

    if os.environ.get(_UNSAFE_OPT_OUT_ENV) == "1":
        _logger.error(
            "enlace auth is ENABLED but %s — booting with /auth/* DISABLED "
            "because %s=1. This gateway cannot authenticate users. Unset the "
            "opt-out and set %s to restore auth.",
            problem,
            _UNSAFE_OPT_OUT_ENV,
            env_var,
        )
        return None

    raise EnlaceAuthConfigError(
        f"enlace auth is enabled but {problem}. Generate one with "
        f"`enlace auth-generate-signing-key` and export it as {env_var}. "
        f"To boot without auth (diagnostics only), set "
        f"{_UNSAFE_OPT_OUT_ENV}=1."
    )


def read_email_list(env_var: str, *, keep_unsafe: bool = False) -> tuple[str, ...]:
    """Read a comma-separated, case-folded email list from env var *env_var*.

    Entries are compared as written (lowercased), not normalized: mapping an
    operator's entry onto another spelling would also change which existing
    account it names. ``enlace doctor`` reports an admin entry whose account is
    keyed in another form (a punycode domain ``add-user`` stored in Unicode).

    An entry whose local part lowercasing changes by more than case (``İ``,
    ``ẞ``) is dropped with a warning, unless *keep_unsafe*: lowercased, it names
    another mailbox, one no path may now create an account for except a provider
    vouching for that other mailbox, so honouring it would hand the slot (an
    admin's, say) to whoever holds the twin (#57). The doctor reads the list
    with *keep_unsafe* to say why the entry never matches.
    """
    raw = os.environ.get(env_var or "", "")
    return parse_email_list(raw.split(","), source=env_var, keep_unsafe=keep_unsafe)


def parse_email_list(
    entries: Iterable[str], *, source: str, keep_unsafe: bool = False
) -> tuple[str, ...]:
    """Case-fold *entries* as :func:`read_email_list` does; *source* names them in logs.

    >>> parse_email_list([" A@x.io", "", "b@x.io"], source="test")
    ('a@x.io', 'b@x.io')
    """
    out = []
    for entry in (str(e).strip() for e in entries):
        if not entry:
            continue
        culprit = lowercase_changes_letter(entry.rpartition("@")[0] or entry)
        if culprit and not keep_unsafe:
            _logger.warning(
                "%s: ignoring an entry whose part before @ changes letters when "
                "lowercased (U+%04X); retype it (see `enlace doctor`).",
                source,
                ord(culprit),
            )
            continue
        out.append(entry.lower())
    return tuple(out)


def platform_admin_emails(auth_cfg, *, keep_unsafe: bool = False) -> tuple[str, ...]:
    """The platform admins: ``[auth] admin_emails`` plus the ``admin_emails_env`` list.

    The config list is declared and reviewable (a committed change); the env
    var is the older, secrets-file way and still works. Order kept, duplicates
    dropped.
    """
    declared = parse_email_list(
        getattr(auth_cfg, "admin_emails", ()) or (),
        source="[auth] admin_emails",
        keep_unsafe=keep_unsafe,
    )
    from_env = read_email_list(auth_cfg.admin_emails_env, keep_unsafe=keep_unsafe)
    return tuple(dict.fromkeys(declared + from_env))


# ``allowed_users = ["@admins"]`` in an app.toml means "the platform admins"
# (``admin_emails_env``). It lets an owner-only app say so without committing
# anyone's email address, and keeps one source of truth for who the owner is.
ADMINS_ALIAS = "@admins"


def _expand_allowed_users(
    allowed: Iterable[str],
    admin_emails: tuple[str, ...],
    *,
    app_name: str = "",
    groups: Mapping[str, Iterable[str]] | None = None,
) -> list[str]:
    """Replace each ``@name`` of *groups* (``[auth.groups]``, see
    :mod:`enlace_auth.groups`) by its emails, then :data:`ADMINS_ALIAS` in *allowed*
    by the admin emails, and widen every other entry to both canonical spellings of
    its address (:func:`~enlace_auth.emails.account_spellings`), so an entry with a
    punycode domain admits the account ``add-user`` keyed in Unicode, and vice versa.

    The admin emails are NOT widened: ``@admins`` means exactly the accounts the
    admin check admits (that check compares as written), so it cannot hand an
    owner-only app to an account in another spelling that is not an admin.
    ``enlace doctor`` reports an admin entry spelled unlike its account.

    Fails CLOSED: with no admins configured the alias is kept verbatim. It can
    never equal a real (validated) email, so the list stays non-empty and the
    app admits nobody -- dropping it would empty the list, and an empty
    ``allowed_users`` means "any signed-in user". An unknown ``@name`` is kept the same
    way, so it admits nobody.
    """
    allowed = list(allowed)
    unknown = [
        e
        for e in allowed
        if is_group_ref(e) and e != ADMINS_ALIAS and e[1:] not in (groups or {})
    ]
    if unknown:
        _logger.error(
            "enlace_auth: app %r allows %s, which [auth.groups] does not define; "
            "those entries admit nobody.",
            app_name,
            ", ".join(map(repr, unknown)),
        )
    allowed = expand_groups(
        allowed, {k: v for k, v in (groups or {}).items() if list(v)}, unknown="keep"
    )  # an empty group (refused by the config, but not by a hand-built call) stays put
    if ADMINS_ALIAS not in allowed:
        return _with_all_spellings(allowed)
    if not admin_emails:
        _logger.warning(
            "enlace_auth: app %r allows %r but no admin emails are configured; "
            "the app will admit nobody until they are.",
            app_name,
            ADMINS_ALIAS,
        )
        return allowed
    out: list[str] = []
    for entry in allowed:
        widened = (
            admin_emails if entry == ADMINS_ALIAS else _with_all_spellings([entry])
        )
        out.extend(email for email in widened if email not in out)
    return out


def _with_all_spellings(entries: Iterable[str]) -> list[str]:
    """*entries*, each followed by its other canonical spelling, deduplicated.

    Only non-string entries are passed through untouched; the gate compares the
    account key exactly, so widening a written entry never folds a look-alike.
    """
    out: list[str] = []
    for entry in entries:
        forms = account_spellings(entry) if isinstance(entry, str) else (entry,)
        out.extend(f for f in forms if f not in out)
    return out


def user_groups_resolver(
    groups: Mapping[str, Iterable[str]] | None,
    admin_emails: tuple[str, ...],
) -> Callable[[Optional[str]], frozenset[str]]:
    """``email -> frozenset`` of the group names that email belongs to, for
    ``request.state.user_groups`` (i2mint/enlace_auth#108).

    The names are those of ``[auth.groups]``, plus ``"admins"`` for a platform admin.
    Membership is decided exactly as the gate decides ``@name`` in an app's
    ``allowed_users`` (the same expansion, compared case-insensitively), so
    ``"x" in request.state.user_groups`` holds exactly when ``allowed_users = ["@x"]``
    would admit the account. No email (anonymous, shared-password) is in no group.

    >>> of = user_groups_resolver({"editors": ["ann@x.io"]}, ("boss@x.io",))
    >>> sorted(of("Ann@x.io")), sorted(of("boss@x.io")), of("eve@x.io"), of(None)
    (['editors'], ['admins'], frozenset(), frozenset())
    """
    members: dict[str, frozenset[str]] = {
        name: frozenset(
            e.lower()
            # no admins passed: parse_groups refuses "@admins" inside a group, and
            # "admins" is added below from admin_emails, as the gate does
            for e in _expand_allowed_users([f"@{name}"], (), groups=groups)
            if not is_group_ref(e)  # an empty group is kept verbatim: no members
        )
        for name in (groups or {})
    }
    if admin_emails:
        members[ADMINS_ALIAS[1:]] = frozenset(e.lower() for e in admin_emails)

    def groups_of(email: Optional[str]) -> frozenset[str]:
        if not email:
            return frozenset()
        key = email.lower()
        return frozenset(name for name, emails in members.items() if key in emails)

    return groups_of


def features_resolver(
    apps: Iterable,
    *,
    rings: Mapping[str, tuple[str, ...]],
    default_ring: Optional[str] = None,
    rules: Iterable["AccessRule"] = (),
    grants: Optional[Callable[[str], set[str]]] = None,
    resolvers: Mapping[str, Resolver] = {},
) -> Callable[..., frozenset]:
    """``features_of(app_id, principal, *, gate=False) -> frozenset`` of the app's
    ``[features]`` (its ``app.toml`` table) that admit *principal*.

    Each app's table is parsed once, here; its problems (an unknown ring, a bad
    value) are logged, and the feature admits nobody. With ``gate=True`` the app's
    own gate is checked first, by the same predicate the middleware uses, so an
    account that cannot open the app learns none of its features (``/auth/whoami
    ?app=``). ``resolvers`` is the seam for later audiences (canary, paid tier):
    see :mod:`enlace_auth.features`. ``features_of.declared`` is the set of apps
    with a ``[features]`` table: for the others, ``/auth/whoami?app=`` leaves
    ``features`` out, so a page can tell "no feature policy" from "none for you".

    >>> class App:
    ...     name, features = "cam", {"describe": "family", "daw": "owner"}
    >>> of = features_resolver([App()], rings={"owner": ("@admins",),
    ...                         "family": ("@admins", "@family")})
    >>> sorted(of("cam", Principal("a@x.io", frozenset({"family"}))))
    ['describe']
    >>> of("other", Principal("a@x.io", frozenset({"admins"})))
    frozenset()
    """
    from enlace.access import can_open_app, granted_users

    tables: dict[str, dict[str, tuple[str, ...]]] = {}
    for app in apps:
        raw = getattr(app, "features", None)
        if raw is None:
            continue
        table, problems = parse_features(
            raw,
            rings=rings,
            default_ring=default_ring,
            where=f"app {app.name!r} [features]",
            kinds=resolvers,
            app=app.name,
        )
        for problem in problems:
            _logger.warning("enlace_auth: %s", problem)
        if table and (problem := no_person_problem(app)):
            _logger.warning("enlace_auth: %s", problem)
            table = {}
        tables[app.name] = table
    gates = {r.app_id: r for r in rules}

    def features_of(app_id: str, principal: Principal, *, gate: bool = False):
        table = tables.get(app_id)
        if not table or not principal.email:
            return frozenset()
        if gate:
            # enlace core's one predicate (the launcher's, and the gate's
            # is_user_allowed for protected:user); a shared password names no
            # person, and an unknown level opens to nobody.
            rule = gates.get(app_id)
            if rule is None or not can_open_app(
                rule.level,
                principal.email,
                principal.email,
                allowed_users=rule.allowed_users,
                granted=granted_users(grants, app_id),
            ):
                return frozenset()
        return enabled_features(table, principal, app=app_id, resolvers=resolvers)

    features_of.declared = frozenset(tables)
    return features_of


def no_person_problem(app) -> Optional[str]:
    """Why no ``[features]`` of *app* can be on for anybody, or ``None``.

    >>> class App:
    ...     name, access = "cam", "protected:shared"
    >>> no_person_problem(App())
    "app 'cam' [features]: a shared password names no person, so they admit nobody"
    """
    if getattr(app, "access", None) != "protected:shared":
        return None
    return (
        f"app {app.name!r} [features]: a shared password names no person, "
        "so they admit nobody"
    )


def feature_resolvers(
    conditions=None, *, named: Mapping[str, str] = {}
) -> Mapping[str, Resolver]:
    """The audience resolvers of a platform with *conditions*
    (:func:`~enlace_auth.conditions.service.load_conditions`): ``accepted:<condition>``
    is there while ``[auth.conditions]`` is on, and says why when it cannot be read.
    *named* are those of ``[auth.feature_resolvers]``, imported here."""
    resolvers = load_resolvers(named)
    if conditions is None:
        return resolvers
    from enlace_auth.conditions.service import Accepted

    return {**resolvers, "accepted": Accepted(conditions)}


def platform_conditions(config, auth_cfg, *, signing_key: str, read_only: bool = False):
    """What ``[auth.conditions]`` says for this platform's apps (``None``: off)."""
    from enlace_auth.conditions.service import load_conditions

    return load_conditions(
        auth_cfg.conditions,
        app_names=[app.name for app in getattr(config, "apps", [])],
        store_root=auth_cfg.stores.path,
        signing_key=signing_key,
        read_only=read_only,
    )


def platform_features_of(config, auth_cfg, *, resolvers, rules=(), grants=None):
    """The platform's one ``features_of``: its apps' ``[features]`` against its rings
    and its *resolvers* (:func:`feature_resolvers`). Called by :func:`wire` (with the
    gate's rules and grants) and by the ``enlace-auth features`` CLI (without), so both
    answer alike."""
    return features_resolver(
        getattr(config, "apps", []),
        rings=auth_cfg.resolved_rings,
        default_ring=auth_cfg.resolved_default_ring,
        rules=rules,
        grants=grants,
        resolvers=resolvers,
    )


def access_of(app) -> str:
    """The access level that the gate holds *app* to, which may be more than it says.

    >>> from types import SimpleNamespace as App
    >>> access_of(App(access="public", allowed_users=["@admins"]))
    'protected:user'
    >>> access_of(App(access="public", allowed_users=["ann@example.com"]))
    'public'
    """
    named = getattr(app, "allowed_users", None) or ()
    return "protected:user" if any(map(is_group_ref, named)) else app.access


def _require_user_gate_for_admins_alias(app) -> None:
    """Make an app that names :data:`ADMINS_ALIAS` (or any ``@group``) protected:user.

    ``allowed_users`` is only enforced at the ``protected:user`` level; on a
    ``public``/``local`` (the default!) or ``protected:shared`` app it is
    ignored. The alias exists to lock owner-only tools down, so an app that
    uses it but forgot ``access = "protected:user"`` is raised to that level
    -- failing closed -- rather than silently served to everyone. Refusing to
    start would take every other app down with it.
    """
    if app.access != access_of(app):
        refs = [e for e in app.allowed_users if is_group_ref(e)]
        _logger.error(
            "enlace_auth: app %r lists %r in allowed_users but has access=%r, "
            "where allowed_users is not enforced; treating it as "
            "access='protected:user'. Set that in its app.toml.",
            app.name,
            refs[0],
            app.access,
        )
        app.access = access_of(app)


def app_csrf_prefixes(app) -> list[str]:
    """The path prefixes where an app's app.toml ``csrf`` asks for the CSRF check.

    ``csrf = true`` covers the whole app, a list covers those sub-paths, under
    both of the app's mounts (its API ``route_prefix`` and its page ``/{name}``).
    Absent or false gives ``[]``: the app keeps the ``/api/`` exemption
    (i2mint/enlace_auth#110).

    >>> from types import SimpleNamespace as App
    >>> app_csrf_prefixes(App(name="ed", route_prefix="/api/ed", csrf=["edit/"]))
    ['/ed/edit', '/api/ed/edit']
    >>> app_csrf_prefixes(App(name="ed", route_prefix="/api/ed", csrf=True))
    ['/ed', '/api/ed']
    >>> app_csrf_prefixes(App(name="ed", route_prefix="/api/ed"))
    []
    """
    from enlace.response_headers import app_mounts, validate_subpath_switch

    # Re-validated here too: a value that skipped enlace's check must fail, not
    # read as "off".
    switch = validate_subpath_switch(getattr(app, "csrf", False), key="csrf")
    if switch == []:
        _logger.warning("app %r sets csrf = []: no path is checked", app.name)
    if switch is False or switch == []:
        return []
    if (app.route_prefix or "").rstrip("/") == "":
        raise ValueError(
            f"app {app.name!r} sets csrf but is served at the site root, where "
            "its paths cannot be told apart from the platform's own; give it a "
            "route of its own"
        )
    subs = [""] if switch is True else switch
    return [
        f"{mount}/{sub}" if sub else mount for mount in app_mounts(app) for sub in subs
    ]


# Platform-owned path prefixes, besides the CSRF-exempt ones. No app's ``csrf`` may
# cover one (an app named ``api`` or ``auth`` would otherwise do so), and no proxied
# app's exemption reaches into one (``proxied_mounts``; ``/api`` aside, where only the
# stores are the platform's): a new one is added here.
PLATFORM_PREFIXES = ("/api", "/auth", "/_admin", "/_apps", "/_meta")


def confined_csrf_prefixes(apps, *, platform_prefixes: Iterable[str]) -> list[str]:
    """Every app's ``csrf`` prefixes, refusing any that reaches beyond its app.

    A prefix that is, or contains, a platform prefix or another app's mount
    would switch the check on for paths the app does not own (the OAuth
    endpoints, a sibling app's API), so the platform refuses to start instead.
    Compared as the CSRF middleware matches: whole segments, ignoring case.

    >>> from types import SimpleNamespace as App
    >>> ed = App(name="ed", route_prefix="/api/ed", csrf=True)
    >>> confined_csrf_prefixes([ed], platform_prefixes=["/api", "/auth"])
    ['/ed', '/api/ed']
    >>> api = App(name="api", route_prefix="/api/api", csrf=True)
    >>> confined_csrf_prefixes([api], platform_prefixes=["/api"])
    Traceback (most recent call last):
    ...
    ValueError: app 'api' sets csrf on /api, which covers /api, not its own: ...
    """
    from enlace.response_headers import app_mounts

    def norm(prefix: str) -> str:
        return prefix.rstrip("/").lower()

    def covers(prefix: str, other: str) -> bool:
        return other == prefix or other.startswith(prefix + "/")

    apps = list(apps)
    platform = {norm(p) for p in platform_prefixes} - {""}
    out = []
    for app in apps:
        prefixes = app_csrf_prefixes(app)
        others = platform | {
            norm(m) for a in apps if a is not app for m in app_mounts(a)
        }
        for prefix in prefixes:
            hit = next((o for o in sorted(others) if covers(norm(prefix), o)), None)
            if hit is not None:
                raise ValueError(
                    f"app {app.name!r} sets csrf on {prefix}, which covers {hit}, "
                    "not its own: rename the app, give it a route of its own, or "
                    "list sub-paths"
                )
        out += prefixes
    return out


def proxied_mounts(apps) -> dict[str, list[str]]:
    """Where each proxied app is served, with what in there is not its own.

    A ``process`` or ``external`` app is a black box that cannot take part in the CSRF
    check, so its paths are exempt from it: its own, never the platform's, nor another
    app's that lie inside its mount (as all of them do for one at the site root). An
    app has ``/{name}`` whether it serves a page there or not, as for the gate.

    >>> from types import SimpleNamespace as App
    >>> site = App(name="site", route_prefix="/", mode="external")
    >>> ed = App(name="ed", route_prefix="/api/ed", mode="asgi")
    >>> proxied_mounts([site, ed])
    {'': ['/auth', '/_admin', '/_apps', '/_meta', '/ed', '/api/ed']}
    >>> proxied_mounts([App(name="raw", route_prefix="/api/raw", mode="process"), ed])
    {'/api/raw': ['/auth', '/_admin', '/_apps', '/_meta']}
    >>> shop = App(name="shop", route_prefix="/Shop", mode="external")
    >>> adm = App(name="adm", route_prefix="/shop/adm", mode="asgi")
    >>> proxied_mounts([shop, adm])["/Shop"][-1]  # whatever the case it is written in
    '/shop/adm'
    """
    from enlace.response_headers import app_mounts

    # Not "/api": the platform has nothing of its own there but the stores, which are
    # checked whatever is exempt.
    platform = [p for p in PLATFORM_PREFIXES if p != "/api"]
    apps = list(apps)
    out = {}
    for app in apps:
        if getattr(app, "mode", "asgi") not in ("process", "external"):
            continue
        mount = app.route_prefix.rstrip("/")
        others = [m for a in apps if a is not app for m in app_mounts(a)]
        out[mount] = platform + [
            m for m in others if m.lower().startswith(mount.lower() + "/")
        ]
    return out


def _public_base_url(config, auth_cfg) -> Optional[str]:
    """The platform's public origin, if the config pins one.

    Same precedence as the ``reset-link`` CLI: the OAuth issuer, else
    ``https://{domain}``. ``None`` for the default ``localhost`` domain, so a
    local dev server keeps building links from the request it is serving.
    """
    osc = getattr(auth_cfg, "oauth_server", None)
    issuer = getattr(osc, "issuer", None) if getattr(osc, "enabled", True) else None
    if issuer:
        return issuer
    domain = getattr(config, "domain", None)
    if domain and domain != "localhost":
        return f"https://{domain}"
    return None


def _build_signup_policy(
    auth_cfg, admin_emails: tuple[str, ...], *, invites=None, tokens=None
):
    """The :class:`~enlace_auth.signup.policy.SignupPolicy` of ``[auth.signup]``.

    The platform-wide default is ``[auth.signup] default``, else the legacy
    ``registration_open`` (``open``) or ``allowlist``. The allowlist is
    ``[auth.signup] allowlist`` plus ``registration_allowlist_env``.

    An admin address is refused under every mode: self-registration proves
    nothing about who owns the address until it verifies, and an admin account
    must never come into being that way (i2mint/enlace_auth#35, #38). Admin
    accounts are made with ``enlace-auth add-user``, or by a first sign-in
    through an OAuth provider that verifies the address (``make_oauth_router``'s
    *admin_emails*). ``doctor`` flags any admin address that has no account.

    An admin address is refused in both canonical spellings
    (:func:`~enlace_auth.emails.account_spellings`): refusing only the spelling
    written would let registration claim the other one (#45 review). An
    allowlist entry admits both spellings of its one mailbox: every sign-up path
    now proves the address (a mailed code, or the provider) before it creates an
    account (#81), which is what made widening unsafe before.
    """
    from enlace_auth.signup.policy import SignupPolicy

    signup = getattr(auth_cfg, "signup", None)
    if getattr(signup, "default", None) is not None:
        default = signup.default
    else:
        default = (
            "open" if getattr(auth_cfg, "registration_open", False) else "allowlist"
        )
    allowlist = [
        *read_email_list(getattr(auth_cfg, "registration_allowlist_env", "")),
        *getattr(signup, "allowlist", ()),
    ]
    return SignupPolicy(
        default=default,
        apps=dict(getattr(signup, "apps", {}) or {}),
        allowlist=allowlist,
        invites=invites,
        admin_emails=admin_emails,
        tokens=tokens,
    )


def _build_can_register(
    auth_cfg, admin_emails: tuple[str, ...], *, invites=None
) -> Callable[[str], bool]:
    """``can_register(email)``: the platform-wide policy, for an OAuth first sign-in.

    See :func:`_build_signup_policy`; an OAuth sign-in names no app, so the
    platform default applies.
    """
    policy = _build_signup_policy(auth_cfg, admin_emails, invites=invites)
    return lambda email: policy.allows(email, None)


def offers_email_step(signup, *, sends_mail: bool) -> bool:
    """Whether the sign-in page offers "Continue with email", under *signup*
    (``[auth.signup]``). A page never promises a mail that cannot be sent, unless told.

    >>> from enlace_auth.config import SignupConfig
    >>> offers_email_step(SignupConfig(), sends_mail=True)
    True
    >>> offers_email_step(SignupConfig(), sends_mail=False)
    False
    >>> offers_email_step(SignupConfig(email_code=True), sends_mail=False)
    True
    >>> offers_email_step(SignupConfig(email_code=False), sends_mail=True)
    False
    """
    return sends_mail if signup.email_code is None else signup.email_code


def mail_host() -> str:
    """The mail server that the environment names, or ""."""
    return os.environ.get("ENLACE_SMTP_HOST", "").strip()


def _keeps_store(app) -> bool:
    """Whether *app* gets a per-user store: a ``protected:user`` one, or by its word."""
    from enlace_auth.stores.middleware import is_reserved_segment

    if is_reserved_segment(app.name):
        return False
    return (
        access_of(app) == "protected:user" or getattr(app, "user_store", False) is True
    )


def _store_apart(app) -> Optional[str]:
    """Where the per-user store of *app* is when that is not under the app itself.

    It is served there wherever the app is, and whichever app has ``/api``; nothing else
    is (StoreAndNothingElse).
    """
    if not _keeps_store(app) or app.route_prefix.rstrip("/") == f"/api/{app.name}":
        return None
    return f"/api/{app.name}/store"


def prefixes_of(app) -> list[str]:
    """Every prefix that *app* has an access rule for: its route, its name, its store.

    Its name counts also where it has no page: other things of it may be served there.

    >>> from types import SimpleNamespace as App
    >>> prefixes_of(App(name="a", route_prefix="/api/a", access="protected:user"))
    ['/api/a', '/a']
    >>> prefixes_of(App(name="a", route_prefix="/a", access="public", user_store=True))
    ['/a', '/api/a/store']
    """
    prefixes = [app.route_prefix or "/", f"/{app.name}"]
    if store := _store_apart(app):
        prefixes.append(store)
    return list(dict.fromkeys(prefixes))


def _build_email_sender():
    """Build an SMTP email sender from ``ENLACE_SMTP_*`` env vars, or None.

    Returns None when no SMTP host is set — the auth router then falls back to
    its console sender, which logs the password-reset link instead of mailing
    it. Recognized vars: ``ENLACE_SMTP_HOST`` (required to enable SMTP),
    ``ENLACE_SMTP_PORT`` (587), ``ENLACE_SMTP_USER``, ``ENLACE_SMTP_PASSWORD``,
    ``ENLACE_SMTP_FROM``, ``ENLACE_SMTP_TLS`` (``0`` to disable STARTTLS).
    """
    host = mail_host()
    if not host:
        return None
    from enlace_auth.auth.email import make_smtp_sender

    username = os.environ.get("ENLACE_SMTP_USER") or None
    from_addr = os.environ.get("ENLACE_SMTP_FROM") or username or "noreply@localhost"
    return make_smtp_sender(
        host=host,
        port=int(os.environ.get("ENLACE_SMTP_PORT", "587")),
        username=username,
        password=os.environ.get("ENLACE_SMTP_PASSWORD") or None,
        from_addr=from_addr,
        use_tls=os.environ.get("ENLACE_SMTP_TLS", "1") != "0",
    )


def _is_unnamed_proxy(peer: Optional[str], forwarded: Optional[str], trusted) -> bool:
    """Whether *peer* (None: a unix socket) passed on requests of others, unnamed.

    Only one on this machine or network is told from a client that sends the header
    itself. A peer that is among the *forwarded* addresses is a client: the server
    (uvicorn's ``--forwarded-allow-ips``) read the header and put it there.

    >>> from ipaddress import ip_network
    >>> peers = "127.0.0.1", "100.64.0.1", None, "9.9.9.9"
    >>> [_is_unnamed_proxy(peer, "8.8.8.8", []) for peer in peers]
    [True, True, True, False]
    >>> _is_unnamed_proxy("::ffff:127.0.0.1", "8.8.8.8", [ip_network("127.0.0.0/8")])
    False
    >>> [_is_unnamed_proxy("10.0.0.7", hops, []) for hops in ("10.0.0.7", None)]
    [False, False]
    """
    from enlace.ratelimit import parse_address

    if not forwarded:
        return False
    if not peer:
        return True
    address = parse_address(peer)
    if address is None or address.is_global:
        return False
    if any(address in network for network in trusted):
        return False
    return address not in map(parse_address, forwarded.split(","))


def _make_client_readers(config):
    """``client_ip(request)``: the client a rate limit counts; and
    ``is_everybody(request)``: whether that may be the address of all clients.

    It may, unless it is one of the internet: a proxy that tells nobody whose request it
    passes on, or that nothing names, is on this machine or network, or on a socket. One
    with an address of the internet cannot be told from a client, unless it is named.

    enlace's own rule (:func:`enlace.ratelimit.client_address`): ``X-Forwarded-For``
    is read only from a peer in ``[platform] trusted_proxies`` (or over a unix
    socket with ``trust_unix_socket``), right to left; IPv6 clients share a /64.
    """
    from enlace.ratelimit import (
        bucket_key,
        client_address,
        parse_address,
        parse_networks,
    )

    trusted = parse_networks(getattr(config, "trusted_proxies", None) or [])
    # NAT64: every IPv4 client, in one /64.
    (translated,) = parse_networks(["64:ff9b::/96"])
    unix = bool(getattr(config, "trust_unix_socket", False))
    warned = False

    def _addresses(request) -> tuple[Optional[str], Optional[str]]:
        # Every line of it: a proxy may add its own below one that the client sent.
        forwarded = ", ".join(request.headers.getlist("x-forwarded-for")) or None
        return (request.client.host if request.client else None), forwarded

    def _address(peer: Optional[str], forwarded: Optional[str]) -> str:
        return client_address(peer, forwarded, trusted=trusted, trust_unix_socket=unix)

    def is_everybody(request) -> bool:
        address = parse_address(_address(*_addresses(request)))
        if address is None or not address.is_global or address in translated:
            return True
        return any(address in network for network in trusted)

    def client_ip(request) -> str:
        nonlocal warned
        peer, forwarded = _addresses(request)
        address = _address(peer, forwarded)
        by_named_socket = not peer and unix
        if (
            not warned
            and not by_named_socket
            and _is_unnamed_proxy(peer, forwarded, trusted)
        ):
            warned = True
            _logger.warning(
                "enlace_auth: requests forwarded by a proxy (%s) all count as one "
                "client, so anybody's wrong passwords keep the others out: name it in "
                "[platform] trusted_proxies, or trust_unix_socket for a socket",
                peer or "a unix socket",
            )
        return bucket_key(address)

    return client_ip, is_everybody


def _wire_signup(
    config,
    auth_cfg,
    *,
    platform_factory,
    user_backend,
    session_store,
    signing_key: str,
    email_sender,
    policy,
    admin_emails: tuple[str, ...],
    delete_account,
    client_ip: Callable[..., str],
    rate_limits,
    single_use: Optional[Callable[[str], bool]] = None,
    terms_version: Union[str, Callable[[], str], None] = None,
) -> dict:
    """Build the sign-up router and the hooks it adds to the auth pages.

    Returns ``{"router", "reset_allowed", "login_page_extras",
    "account_page_extras"}``. ``[auth.signup] email_code = false`` mounts no
    router (and so no ``/auth/register``); unset, the endpoints are mounted and
    the sign-in page offers "continue with email" only when an SMTP sender is
    configured, so it never promises a mail that only reaches the log. The buttons
    of the outside providers are there either way.
    """
    from enlace_auth.auth.email import make_console_sender
    from enlace_auth.auth.oauth import provider_label, ready_providers
    from enlace_auth.signup.botcheck import TimedHoneypot
    from enlace_auth.signup.codes import PendingCodes
    from enlace_auth.signup.pages import (
        render_delete_section,
        render_email_section,
        render_provider_section,
    )
    from enlace_auth.signup.policy import app_from_next
    from enlace_auth.signup.routes import make_limit_gates, make_signup_router
    from enlace_auth.signup.texts import pick_lang

    cfg = auth_cfg.signup
    limits = cfg.limits.model_dump()
    mail_allowed, _ = make_limit_gates(rate_limits, limits)

    def reset_allowed(email: str, request) -> bool:
        return mail_allowed(email, client_ip(request), kind="reset")

    known_apps = [app.name for app in getattr(config, "apps", [])]
    for name in sorted(set(cfg.apps) - set(known_apps)):
        _logger.warning(
            "enlace_auth: [auth.signup] apps names %r, which is not an app; "
            "its policy applies to nothing",
            name,
        )
    default = auth_cfg.signup_default()
    if "open" in {default, *cfg.apps.values()}:
        from enlace_auth.diagnostics import open_to_every_account

        if exposed := open_to_every_account(config):
            _logger.error(
                "enlace_auth: sign-up is open and protected:user apps %s have no "
                "allowed_users, so anyone who signs up can open them. Give each "
                'an allowed_users list (["@admins"] at least).',
                exposed,
            )
    providers = [
        (provider_label(name), f"/auth/login/{name}")
        for name in sorted(ready_providers(auth_cfg.oauth))
    ]

    def page_context(request, next_url: str) -> dict:
        """What the email step and the provider buttons are both rendered with."""
        app = app_from_next(next_url, known_apps)
        return {
            "lang": pick_lang(request.headers.get("accept-language")),
            "next_url": next_url,
            "mode": policy.mode(app),
            "terms_url": cfg.terms_url,
            "privacy_url": cfg.privacy_url,
            "providers": providers,
        }

    def provider_extras(request, next_url: str) -> dict:
        section = render_provider_section(**page_context(request, next_url))
        return {"provider_section": section}

    hooks = {
        "router": None,
        "reset_allowed": reset_allowed,
        "login_page_extras": provider_extras,
        "account_page_extras": None,
    }
    if cfg.email_code is False:
        return hooks

    bot_check = TimedHoneypot(signing_key, min_seconds=cfg.bot_min_seconds)
    codes = PendingCodes(
        platform_factory("signin_codes"),
        claim_once=single_use,
        signing_key=signing_key,
        ttl=cfg.code_ttl_seconds,
        max_attempts=cfg.max_attempts,
    )
    hooks["router"] = make_signup_router(
        user_store=user_backend,
        session_store=session_store,
        signing_key=signing_key,
        send_email=(
            email_sender if email_sender is not None else make_console_sender()
        ),
        policy=policy,
        codes=codes,
        rate_limiter=rate_limits,
        bot_check=bot_check,
        limits=limits,
        client_ip=client_ip,
        known_apps=known_apps,
        delete_account=delete_account,
        cookie_name=auth_cfg.session_cookie_name,
        session_max_age=auth_cfg.session_max_age_seconds,
        secure_cookies=auth_cfg.secure_cookies,
        cookie_domain=auth_cfg.cookie_domain,
        former_cookie_domains=auth_cfg.former_cookie_domains,
        public_base_url=_public_base_url(config, auth_cfg),
        terms_version=terms_version,
    )
    offered = offers_email_step(cfg, sends_mail=email_sender is not None)

    def login_page_extras(request, next_url: str) -> dict:
        if not offered:
            return provider_extras(request, next_url)
        context = page_context(request, next_url)
        return {
            "lang": context["lang"],
            "email_section": render_email_section(
                **context,
                app=app_from_next(next_url, known_apps),
                challenge=bot_check.challenge(),
                min_seconds=cfg.bot_min_seconds,
                code_minutes=max(1, cfg.code_ttl_seconds // 60),
            ),
        }

    def account_page_extras(request, email: str) -> dict:
        if not offered or policy.is_admin(email):
            return {}
        lang = pick_lang(request.headers.get("accept-language"))
        return {"extra_section": render_delete_section(lang=lang, email=email)}

    hooks["login_page_extras"] = login_page_extras
    hooks["account_page_extras"] = account_page_extras
    return hooks


def _build_passkeys(
    config, auth_cfg, *, platform_factory, admin_emails: tuple[str, ...], signing_key
) -> Optional[dict]:
    """The passkey service, policy and relying party of ``[auth.passkeys]``.

    ``None`` when passkeys are off. Built before the session store, which takes
    the policy as its ``admit`` hook (``out["admit"]``).

    The policy applies only while passkey sign-in works: when py_webauthn is
    missing (installed with ``--no-deps``) or the relying party is misconfigured,
    the error is logged, no router is mounted, and ``admit`` is ``None``. A
    required account then signs in by its other methods instead of being locked
    out of every one by a deploy mistake. Only passkeys made for the active RP ID
    count toward the rule: one made for an older ``rp_id`` cannot sign in.
    """
    cfg = auth_cfg.passkeys
    if not cfg.enabled:
        return None
    import importlib.util

    from enlace_auth.passkeys.core import (
        PasskeyPolicy,
        PasskeyService,
        RelyingParty,
        required_accounts,
    )

    service = PasskeyService(
        platform_factory("passkeys"),
        signing_key=signing_key,
        usage=platform_factory("passkey_usage"),
        claim_once=_make_file_claim(
            Path(os.path.expanduser(auth_cfg.stores.path)) / "passkey_claims",
            keep_seconds=2
            * max(
                cfg.challenge_ttl_seconds,
                cfg.step_up_ttl_seconds,
                cfg.step_up_request_ttl_seconds,
            ),
        ),
        challenge_ttl=cfg.challenge_ttl_seconds,
        proof_ttl=cfg.step_up_ttl_seconds,
        request_ttl=cfg.step_up_request_ttl_seconds,
    )
    required = _expand_allowed_users(
        cfg.required,
        admin_emails,
        app_name="[auth.passkeys] required",
        groups=auth_cfg.groups,
    )
    if unresolved := [e for e in required if is_group_ref(e)]:
        _logger.error(
            "enlace_auth: [auth.passkeys] required names %s, which resolve to no "
            "account: nobody is required by them. Define the group (or the admin "
            "emails).",
            ", ".join(map(repr, unresolved)),
        )
    out = {"service": service, "policy": None, "relying_party": None, "admit": None}
    if importlib.util.find_spec("webauthn") is None:
        _logger.error(
            "enlace_auth: [auth.passkeys] is enabled but py_webauthn is not "
            "installed. Passkey endpoints will be MISSING and the passkey-required "
            "policy is OFF. Reinstall enlace_auth with its dependencies."
        )
        return out
    public = _public_base_url(config, auth_cfg)
    origins = list(cfg.origins) or ([public] if public else [])
    rp_id = cfg.rp_id or (_host_of(origins[0]) if origins else None)
    try:
        if origins:
            fixed = RelyingParty(
                rp_id, cfg.rp_name or rp_id, tuple(o.rstrip("/") for o in origins)
            )
            out["relying_party"] = lambda _request: fixed
        else:  # a local dev server: the origin it is being served from
            out["relying_party"] = lambda request: RelyingParty.for_origin(
                str(request.base_url), rp_id=cfg.rp_id, name=cfg.rp_name
            )
    except ValueError as e:
        _logger.error(
            "enlace_auth: [auth.passkeys] %s. Passkey endpoints will be MISSING "
            "and the passkey-required policy is OFF.",
            e,
        )
        return out
    policy = PasskeyPolicy(
        required_accounts(e for e in required if not is_group_ref(e)),
        count=lambda email: service.count(email, rp_id=rp_id),
        synced=lambda email: service.synced(email, rp_id=rp_id),
        enforce_from=cfg.enforce_from,
    )
    out.update(policy=policy, admit=policy.refusal)
    return out


def _passkey_records(*, platform_factory, signing_key):
    """The passkeys accounts have while ``[auth.passkeys]`` is off, to remove them with
    their account: one left behind would sign in again once the feature is back."""
    from enlace_auth.passkeys.core import PasskeyService

    return PasskeyService(
        platform_factory("passkeys"),
        signing_key=signing_key,
        usage=platform_factory("passkey_usage"),
    )


def _passkey_page_extras(passkeys: Optional[dict], signup: dict) -> dict:
    """The sign-in and account page hooks, with the passkey markup added.

    Returns ``{"login_page_extras", "account_page_extras"}`` for
    :func:`~enlace_auth.auth.routes.make_auth_router`: sign-up's hooks unchanged
    when passkeys are off or not mounted, else wrapped so the sign-in page gets
    the passkey button and autofill, and the account page a passkey card above
    sign-up's deletion card.
    """
    login, account = signup["login_page_extras"], signup["account_page_extras"]
    if not passkeys or passkeys["relying_party"] is None:
        return {"login_page_extras": login, "account_page_extras": account}
    from enlace_auth.passkeys.pages import (
        render_account_section,
        render_signin_section,
    )
    from enlace_auth.signup.texts import pick_lang

    def login_page_extras(request, next_url: str) -> dict:
        extras = dict(login(request, next_url) if login else {})
        lang = pick_lang(request.headers.get("accept-language"))
        extras["passkey_section"] = render_signin_section(lang=lang, next_url=next_url)
        return extras

    def account_page_extras(request, email: str) -> dict:
        extras = dict(account(request, email) if account else {})
        lang = pick_lang(request.headers.get("accept-language"))
        extras["extra_section"] = render_account_section(lang=lang) + extras.get(
            "extra_section", ""
        )
        return extras

    return {
        "login_page_extras": login_page_extras,
        "account_page_extras": account_page_extras,
    }


def _with_username_link(account_page_extras, *, enabled: bool):
    """The account page's extras, plus a "Your username" link while handles are on."""
    if not enabled:
        return account_page_extras

    def extras(request, email: str) -> dict:
        out = dict(account_page_extras(request, email) if account_page_extras else {})
        out["username_url"] = "/auth/handles/choose"
        return out

    return extras


def _connector_conditions(conditions, osc):
    """What the connectors' people must accept (``None``: nothing)."""
    if not osc.resource_conditions:
        return None
    from enlace_auth.conditions.connectors import ConnectorConditions

    return ConnectorConditions(conditions, osc.resource_conditions)


def _with_conditions_link(account_page_extras):
    """The account page's extras, plus a link to what this account accepted."""
    from enlace_auth.auth.pages import fill_template
    from enlace_auth.conditions.pages import texts
    from enlace_auth.conditions.service import CONDITIONS_PATH
    from enlace_auth.signup.texts import pick_lang

    def extras(request, email: str) -> dict:
        out = dict(account_page_extras(request, email) if account_page_extras else {})
        lang = pick_lang(request.headers.get("accept-language"))
        out["extra_section"] = fill_template(
            '<div class="card"><p><a href="{url}">{title}</a></p></div>',
            url=CONDITIONS_PATH,
            title=texts(lang)["mine_title"],
        ) + out.get("extra_section", "")
        return out

    return extras


def _host_of(origin: str) -> str:
    from urllib.parse import urlsplit

    return (urlsplit(origin).hostname or "").lower()


def wire(parent: "FastAPI", config) -> None:
    """Mount /auth/*, /_admin/*, store routes, and middleware on ``parent``.

    Plugin entry point. Safe to call when auth is disabled — does nothing.
    """
    auth_cfg = coerce_auth_config(getattr(config, "auth", None))
    # Process-wide, so set (or cleared) before any early return: a platform
    # that did not opt in never inherits another's check.
    from enlace_auth.auth.passwords import configure_breach_check, hibp_breach_check

    configure_breach_check(
        hibp_breach_check()
        if auth_cfg.enabled and auth_cfg.password_breach_check
        else None
    )
    if not auth_cfg.enabled:
        return

    signing_key = _require_signing_key(auth_cfg.signing_key_env)
    if signing_key is None:
        return

    from enlace_auth.admin.routes import make_admin_router
    from enlace_auth.auth import (
        CSRFMiddleware,
        GrantStore,
        PlatformAuthMiddleware,
        SessionStore,
        make_auth_router,
    )
    from enlace_auth.auth.accounts import (
        accounts_lock,
        deletions_lock,
        make_account_deleter,
        make_account_records,
    )
    from enlace_auth.auth.identities import LinkedIdentities
    from enlace_auth.auth.link_previews import (
        IMAGE_ROUTE,
        load_link_previews,
        page_owner_check,
    )
    from enlace_auth.auth.middleware import (
        ADMIN_RULE,
        ROOT_RULE,
        AccessRule,
        _normalize_path,
    )
    from enlace_auth.auth.share_links import ShareLinkStore
    from enlace_auth.auth.share_routes import make_share_router
    from enlace_auth.auth.shares import ShareStore, shares_lock
    from enlace_auth.locks import striped_file_locks
    from enlace_auth.ratelimit import RateLimits
    from enlace_auth.stores import (
        StoreInjectionMiddleware,
        make_file_store_factory,
    )
    from enlace_auth.stores.backends import every_key
    from enlace_auth.stores.middleware import (
        StoreAndNothingElse,
        is_reserved_segment,
        make_store_router,
    )

    platform_factory = make_file_store_factory(auth_cfg.stores.path)
    session_backend = platform_factory("sessions")
    # Disabled marks are kept apart from the records they mark (#71).
    user_backend = make_account_records(
        platform_factory,
        lock=accounts_lock(auth_cfg.stores.path),
        deletion_lock=deletions_lock(auth_cfg.stores.path),
    )
    admin_emails = platform_admin_emails(auth_cfg)
    passkeys = _build_passkeys(
        config,
        auth_cfg,
        platform_factory=platform_factory,
        admin_emails=admin_emails,
        signing_key=signing_key,
    )
    passkey_records = (
        passkeys["service"]
        if passkeys
        else _passkey_records(
            platform_factory=platform_factory, signing_key=signing_key
        )
    )

    def count_passkeys(email: str) -> int:
        from enlace_auth.passkeys.core import ANY_PURPOSE

        return passkey_records.count(email, purpose=ANY_PURPOSE)

    from enlace_auth.auth.accounts import reads_as_another

    session_store = SessionStore(
        session_backend,
        max_age=auth_cfg.session_max_age_seconds,
        sign_ins=platform_factory("sign_ins"),
        # Every sign-in path asks this before opening a session (open_session).
        admit=passkeys["admit"] if passkeys else None,
        # What it makes would be the other account's.
        usable=lambda email: not reads_as_another(user_backend, email),
    )

    # Runtime per-app access grants (additive, optional UTC expiry). Lives beside
    # sessions/ and users/ under the same persistent store root — outside the
    # repo/rsync target, so grants survive redeploys. ``root`` is passed so the
    # store can list a single app's grants efficiently on the hot path.
    grants_root = Path(os.path.expanduser(auth_cfg.stores.path)) / "grants"
    grant_store = GrantStore(platform_factory("grants"), root=grants_root)

    # Owner-granted data shares (ADR 0001): who may act on whose per-user data.
    # Beside grants, under the same root; a share may only name existing accounts.
    share_store = ShareStore(
        platform_factory("shares"),
        root=Path(os.path.expanduser(auth_cfg.stores.path)) / "shares",
        lock=shares_lock(auth_cfg.stores.path),
        account_exists=lambda email: email in user_backend,
        links=ShareLinkStore(
            platform_factory("share_links"),
            account_exists=lambda email: email in user_backend,
        ),
    )

    def grants_resolver(app_id: str) -> set[str]:
        """Emails with an active grant for ``app_id``; ``now`` read per call."""
        return grant_store.active_emails_for_app(app_id, now=time.time())

    stores_map = coerce_stores_map(getattr(config, "stores", None))
    user_data_cfg = stores_map.get("user_data")
    user_data_backend: Optional[object] = None
    user_data_lock = None
    if user_data_cfg is not None:
        user_data_factory = make_file_store_factory(user_data_cfg.path, any_key=True)
        user_data_backend = user_data_factory("user_data")
        # With the platform's own state, which every process of it shares, and not
        # among people's data.
        user_data_lock = striped_file_locks(
            Path(os.path.expanduser(auth_cfg.stores.path)) / "user_data_locks"
        )

    invites = platform_factory("invites")
    from enlace_auth.signup.invite_tokens import InviteTokenStore

    # What says that a code or an invitation is used by this request and no other.
    single_use = _make_file_claim(
        Path(os.path.expanduser(auth_cfg.stores.path)) / "signup_claims"
    )
    signup_policy = _build_signup_policy(
        auth_cfg,
        admin_emails,
        invites=invites,
        tokens=InviteTokenStore(
            platform_factory("invite_tokens"), claim_once=single_use
        ),
    )

    def can_register(email: str) -> bool:
        return signup_policy.allows(email, None)

    def can_register_for_app(email: str, app: Optional[str]) -> bool:
        """An OAuth first sign-in from *app* follows that app's policy (#85)."""
        return signup_policy.allows(email, app)

    email_sender = _build_email_sender()

    # Build access rules and shared-password lookup.
    # A rule for each of an app's prefixes (prefixes_of): without one, a request
    # falls through to the middleware's deny-by-default clause (issue #7).
    shared_hashes: dict[str, str] = {}
    access_rules: list[AccessRule] = []
    protected_user_apps: set[str] = set()
    store_apps: set[str] = set()
    stores_apart: list[str] = []
    for app in getattr(config, "apps", []):
        _require_user_gate_for_admins_alias(app)
        h: Optional[str] = None
        shared_env = getattr(app, "shared_password_env", None)
        if app.access == "protected:shared" and shared_env:
            h = os.environ.get(shared_env)
            if h:
                shared_hashes[app.name] = h
        if app.access == "protected:user":
            protected_user_apps.add(app.name)
        if is_reserved_segment(app.name):
            # Its store prefix would be every app's server-store prefix (or that of
            # what the store routes keep). Fail
            # closed for this one app (no store, no store routes) rather than
            # refuse to start and take every other app down with it.
            _logger.error(
                "enlace_auth: app %r is named like the server-store segment, or the "
                "one of the saves; it gets no per-user store. Rename it.",
                app.name,
            )
        elif _keeps_store(app):
            # Apps with a per-user store: protected:user ones, and any app (public
            # included) that opts in with ``user_store = true``. Kept apart from
            # protected_user_apps, which the grants admin uses.
            store_apps.add(app.name)
        allowed = tuple(
            _expand_allowed_users(
                getattr(app, "allowed_users", ()),
                admin_emails,
                app_name=app.name,
                groups=auth_cfg.groups,
            )
        )
        if list(allowed) != list(getattr(app, "allowed_users", ())):
            # Write the expansion back so enlace core's /_apps visibility check
            # (which reads app.allowed_users directly) agrees with the gate.
            app.allowed_users = list(allowed)
        access_rules += [
            AccessRule(
                prefix=prefix,
                level=app.access,
                app_id=app.name,
                shared_password_hash=h,
                allowed_users=allowed,
            )
            for prefix in prefixes_of(app)
        ]
        if _store_apart(app):
            stores_apart.append(app.name)

    # /_admin/* is admin-only when admin_emails is non-empty.
    if admin_emails:
        access_rules.append(
            AccessRule(
                prefix="/_admin",
                level="protected:user",
                app_id=ADMIN_RULE,
                allowed_users=admin_emails,
                deny_signed_in=True,
            )
        )

    # Root (/) and shared static assets — public. The platform landing page
    # must be reachable to anyone; per-app gating already covers everything
    # beneath a more specific prefix via longest-prefix match.
    access_rules.append(AccessRule(prefix="/", level="public", app_id=ROOT_RULE))

    # request.state.features and /auth/whoami?app=: each app's [features] against
    # the platform's [auth.rings] (enlace_auth.features).
    conditions = platform_conditions(config, auth_cfg, signing_key=signing_key)
    features_of = platform_features_of(
        config,
        auth_cfg,
        resolvers=feature_resolvers(conditions, named=auth_cfg.feature_resolvers),
        rules=access_rules,
        grants=grants_resolver,
    )

    # One hook for every path that changes an account's credentials: browser
    # sessions always go; the account's OAuth connector refresh families go too
    # when the OAuth server keeps them (i2mint/enlace_auth#26).
    from enlace_auth.auth.revocation import (
        make_on_credentials_changed,
        refresh_tombstone_ttl,
    )

    osc = auth_cfg.oauth_server
    _connector_revocation = (
        dict(
            refresh_store=platform_factory("oauth_refresh_tokens"),
            code_store=platform_factory("oauth_codes"),
            tombstone_ttl=refresh_tombstone_ttl(
                refresh_token_ttl=osc.refresh_token_ttl_seconds,
                refresh_reuse_detection=osc.refresh_reuse_detection_seconds,
            ),
            marker_ttl=osc.refresh_family_max_lifetime_seconds,
        )
        # Wired even while the OAuth server is off: families minted before it
        # was disabled come back to life if it is re-enabled.
        if refresh_tombstone_ttl(
            refresh_token_ttl=osc.refresh_token_ttl_seconds,
            refresh_reuse_detection=osc.refresh_reuse_detection_seconds,
        )
        > 0
        else {}
    )
    on_credentials_changed = make_on_credentials_changed(
        session_store, **_connector_revocation
    )

    # One deleter for the self-service deletion and the admin's (#92): both
    # remove the account and everything that hangs off it.
    # Handles (usernames): the public name of each account; emails stay private.
    # Built even when [auth.handles] is off, so deleting an account still releases
    # (and erases the email from) handles kept while it was on.
    from enlace_auth.handles import make_handle_registry

    handles_registry = make_handle_registry(
        auth_cfg.handles,
        store_factory=platform_factory,
        store_root=auth_cfg.stores.path,
        account_exists=lambda account: account in user_backend,
        groups=[*auth_cfg.groups, "admins"],
    )
    from enlace_auth.handles import DisplayNames

    display_names = DisplayNames(
        platform_factory("handle_display_names"),
        registry=handles_registry,
        account_exists=lambda account: account in user_backend,
        max_length=auth_cfg.handles.display_name_max_length,
    )
    handles = handles_registry if auth_cfg.handles.enabled else None
    from enlace_auth.conditions.service import make_forgetter

    # On the platform's disk, so every worker process counts against one budget.
    rate_limits = RateLimits(
        platform_factory("rate_limits"), secret=signing_key, list_keys=every_key
    )
    rate_limits.sweep()
    identities = LinkedIdentities(
        platform_factory("linked_identities"), user_backend, list_keys=every_key
    )
    delete_account = make_account_deleter(
        user_store=user_backend,
        credentials_changed=on_credentials_changed,
        share_store=share_store,
        grant_store=grant_store,
        user_data=user_data_backend,
        sign_ins=platform_factory("sign_ins"),
        passkeys=passkey_records,
        identities=identities,
        handles=handles_registry,
        display_names=display_names,
        forget_conditions=make_forgetter(
            auth_cfg.conditions,
            store_root=auth_cfg.stores.path,
            lock=conditions and conditions.ledger and conditions.lock,
        ),
        forget_limits=rate_limits.forget,
    )
    signed_in = _make_signed_in(
        session_store,
        cookie_name=auth_cfg.session_cookie_name,
        signing_key=signing_key,
        max_age=auth_cfg.session_max_age_seconds,
    )
    if conditions and conditions.ledger:
        from enlace_auth.conditions.routes import make_conditions_router

        parent.include_router(
            make_conditions_router(
                conditions,
                signed_in=signed_in,
                cookie_domain=auth_cfg.cookie_domain,
                rate_limiter=rate_limits,
            )
        )
    if handles is not None:
        from enlace_auth.handles.routes import make_handle_router

        parent.include_router(
            make_handle_router(
                registry=handles,
                display_names=display_names,
                rate_limiter=rate_limits,
                check_limit=auth_cfg.handles.check_per_minute,
                cookie_domain=auth_cfg.cookie_domain,
                signing_key=signing_key,
                signed_in=signed_in,
            )
        )
    terms_version = auth_cfg.signup.terms_version
    if (terms := auth_cfg.signup.terms_condition) is not None:
        terms_version = partial(conditions.in_force, terms)
        conditions.check_terms(terms, url=auth_cfg.signup.terms_url)
    client_ip, is_everybody = _make_client_readers(config)
    signup = _wire_signup(
        config,
        auth_cfg,
        platform_factory=platform_factory,
        user_backend=user_backend,
        session_store=session_store,
        signing_key=signing_key,
        email_sender=email_sender,
        policy=signup_policy,
        admin_emails=admin_emails,
        delete_account=delete_account,
        client_ip=client_ip,
        rate_limits=rate_limits,
        single_use=single_use,
        terms_version=terms_version,
    )
    passkey_pages = _passkey_page_extras(passkeys, signup)
    if conditions and conditions.ledger:
        passkey_pages["account_page_extras"] = _with_conditions_link(
            passkey_pages["account_page_extras"]
        )

    link_previews = load_link_previews(
        getattr(config, "apps", []), owns=page_owner_check(access_rules)
    )
    signin_limits = auth_cfg.signin_limits
    failure_limit = partial(rate_limits.failures, window=signin_limits.window_seconds)
    auth_router = make_auth_router(
        session_store=session_store,
        user_store=user_backend,
        signing_key=signing_key,
        cookie_name=auth_cfg.session_cookie_name,
        session_max_age=auth_cfg.session_max_age_seconds,
        secure_cookies=auth_cfg.secure_cookies,
        cookie_domain=auth_cfg.cookie_domain,
        former_cookie_domains=auth_cfg.former_cookie_domains,
        shared_password_for=shared_hashes.get,
        send_email=email_sender,
        public_base_url=_public_base_url(config, auth_cfg),
        on_credentials_changed=on_credentials_changed,
        count_passkeys=count_passkeys,
        reset_allowed=signup["reset_allowed"],
        account_failures=failure_limit(limit=signin_limits.failures_per_account),
        shared_failures=failure_limit(limit=signin_limits.failures_per_shared_app),
        address_failures=failure_limit(limit=signin_limits.address_limit),
        client_ip=client_ip,
        is_everybody=is_everybody,
        login_page_extras=passkey_pages["login_page_extras"],
        link_previews=link_previews,
        account_page_extras=_with_username_link(
            passkey_pages["account_page_extras"], enabled=handles is not None
        ),
        features_of=features_of,
    )
    parent.include_router(auth_router)
    if signup["router"] is not None:
        parent.include_router(signup["router"])
    if passkeys and passkeys["relying_party"] is not None:
        from enlace_auth.auth.email import make_console_sender
        from enlace_auth.passkeys.routes import make_passkey_router
        from enlace_auth.signup.texts import pick_lang

        parent.include_router(
            make_passkey_router(
                service=passkeys["service"],
                session_store=session_store,
                user_store=user_backend,
                signing_key=signing_key,
                relying_party=passkeys["relying_party"],
                policy=passkeys["policy"],
                # No SMTP: the notice goes to the log, like a sign-up code.
                send_email=email_sender or make_console_sender(),
                on_credentials_changed=on_credentials_changed,
                cookie_name=auth_cfg.session_cookie_name,
                session_max_age=auth_cfg.session_max_age_seconds,
                secure_cookies=auth_cfg.secure_cookies,
                cookie_domain=auth_cfg.cookie_domain,
                former_cookie_domains=auth_cfg.former_cookie_domains,
                fresh_seconds=auth_cfg.passkeys.fresh_seconds,
                public_base_url=_public_base_url(config, auth_cfg),
                pick_lang=pick_lang,
            )
        )

    # Optional OAuth router (lazy import of Authlib).
    if auth_cfg.oauth:
        try:
            from enlace_auth.auth.oauth import make_oauth_router

            oauth_router = make_oauth_router(
                providers=auth_cfg.oauth,
                session_store=session_store,
                user_store=user_backend,
                signing_key=signing_key,
                cookie_name=auth_cfg.session_cookie_name,
                session_max_age=auth_cfg.session_max_age_seconds,
                secure_cookies=auth_cfg.secure_cookies,
                cookie_domain=auth_cfg.cookie_domain,
                former_cookie_domains=auth_cfg.former_cookie_domains,
                can_register=can_register,
                can_register_for_app=can_register_for_app,
                known_apps=[a.name for a in getattr(config, "apps", [])],
                on_created=signup_policy.on_created,
                terms_version=terms_version,
                admin_emails=admin_emails,
                identities=identities,
            )
            if oauth_router is not None:
                parent.include_router(oauth_router)
        except ImportError:
            providers = ", ".join(sorted(auth_cfg.oauth)) or "(none)"
            _logger.error(
                "enlace_auth: [auth.oauth.*] is configured (%s) but authlib is "
                "not installed. OAuth endpoints will be MISSING. "
                "Install with `pip install enlace_auth[oauth]` to fix.",
                providers,
            )

    # OAuth 2.1 authorization server (issues JWTs for MCP custom connectors).
    if auth_cfg.oauth_server.enabled:
        try:
            from enlace_auth.auth.oauth_server import (
                OAuthKeys,
                make_oauth_server_router,
            )

            osc = auth_cfg.oauth_server
            _oauth_claim = _make_file_claim(
                Path(os.path.expanduser(auth_cfg.stores.path)) / "oauth_refresh_claims"
            )
            oauth_server_router = make_oauth_server_router(
                session_store=session_store,
                signing_key=signing_key,
                cookie_name=auth_cfg.session_cookie_name,
                session_max_age=auth_cfg.session_max_age_seconds,
                client_store=platform_factory("oauth_clients"),
                code_store=platform_factory("oauth_codes"),
                refresh_store=(
                    platform_factory("oauth_refresh_tokens")
                    if osc.refresh_token_ttl_seconds > 0
                    else None
                ),
                # Rotation is a read-modify-write and the platform runs several
                # worker PROCESSES over one shared store, so consumption needs a
                # cross-process claim. Without it two concurrent redemptions both
                # mint a live successor and reuse detection never fires.
                claim_once=_oauth_claim,
                release_claim=_oauth_claim.release,
                # A consent approval is one-shot (#55). The claim is keyed on the
                # request's binding, and a reload re-mints a token for the same
                # binding at any time in the session, so the claim must last as
                # long as the session can: aged out after only consent_ttl, a token
                # re-minted just before then would approve the request again.
                consent_claim_once=_make_file_claim(
                    Path(os.path.expanduser(auth_cfg.stores.path))
                    / "oauth_consent_claims",
                    keep_seconds=max(
                        osc.consent_ttl_seconds, auth_cfg.session_max_age_seconds
                    ),
                ),
                # Re-checked on every refresh: a deleted account must not keep
                # renewing its own connector session.
                is_active=_make_is_active(user_backend),
                keys=OAuthKeys(osc.key_dir),
                issuer=osc.issuer,
                cookie_domain=auth_cfg.cookie_domain,
                access_token_ttl=osc.access_token_ttl_seconds,
                refresh_token_ttl=osc.refresh_token_ttl_seconds,
                refresh_reuse_grace=osc.refresh_reuse_grace_seconds,
                refresh_reuse_detection=osc.refresh_reuse_detection_seconds,
                refresh_family_max_lifetime=osc.refresh_family_max_lifetime_seconds,
                client_ttl=osc.client_ttl_seconds,
                code_ttl=osc.code_ttl_seconds,
                consent_ttl=osc.consent_ttl_seconds,
                scopes_supported=tuple(osc.scopes_supported),
                require_consent=osc.require_consent,
                resource_allowlist=osc.resource_allowlist,
                allow_unlisted_resources=osc.allow_unlisted_resources,
                resource_display_names=osc.resource_display_names,
                conditions=_connector_conditions(conditions, osc),
            )
            parent.include_router(oauth_server_router)
        except ImportError:
            _logger.error(
                "enlace_auth: [auth.oauth_server] is enabled but joserfc/cryptography "
                "are not installed. The OAuth server will be MISSING. Install with "
                "`pip install enlace_auth[oauth]` to fix."
            )

    # Per-user store API.
    store_router = make_store_router(
        base_store_getter=lambda: user_data_backend,
        protected_apps=store_apps,
        share_access=lambda app_id, owner, grantee: share_store.access(
            app_id, owner, grantee
        ),
        share_scope=lambda app_id, owner, grantee: share_store.scope(
            app_id, owner, grantee
        ),
        link_access=lambda app_id, token: (
            lambda rec: rec if rec and rec["owner"] in user_backend else None
        )(share_store.links.resolve(app_id, token)),
        account_active=_make_is_active(user_backend),
        account_exists=lambda email: email in user_backend,
        signed_in=signed_in,
        owner_key=signing_key,
        lock=user_data_lock,
        **auth_cfg.user_store_limits.as_router_kwargs(),
    )
    parent.include_router(store_router)
    if stores_apart:
        parent.router.routes.append(
            StoreAndNothingElse(stores_apart, normalize=_normalize_path)
        )
    parent.include_router(
        make_share_router(
            share_store=share_store, store_apps=store_apps, signed_in=signed_in
        )
    )

    # App-metadata overlay: the editable launcher-metadata layer (owner-added
    # keywords + icon/title overrides). Core reads the overlay + can-edit closure
    # via parent.state; the write surface (PATCH/DELETE /_apps/{name}/meta) is
    # here so it inherits CSRF + auth. Editors default to the admin allowlist.
    from enlace_auth.appmeta import make_appmeta_can_edit, make_appmeta_router

    app_meta_cfg = getattr(config, "app_meta", None)
    explicit_editors = tuple(getattr(app_meta_cfg, "editors", ()) or ())
    if getattr(app_meta_cfg, "store_path", None):
        overlay_factory = make_file_store_factory(str(app_meta_cfg.store_path))
    else:
        overlay_factory = platform_factory  # beside sessions/users/grants
    overlay_store = overlay_factory("app_meta")
    # Only an explicit editor list is widened to both spellings: the admin
    # default stays exactly what the admin check admits (#45 review).
    can_edit_meta = make_appmeta_can_edit(
        explicit_editors or admin_emails, widen=bool(explicit_editors)
    )

    # DI slots read by enlace core (compose._overlay_entry / apps_listing).
    parent.state.app_meta_overlay = overlay_store
    parent.state.app_meta_can_edit = can_edit_meta
    # The grants resolver the gate consults, handed to enlace core too, so the
    # /_apps launcher shows a granted user the apps they can open (enlace #35).
    setattr(parent.state, GRANTS_STATE_ATTR, grants_resolver)
    _install_shared_pass_checker(
        parent,
        access_rules,
        signing_key=signing_key,
        max_age=auth_cfg.session_max_age_seconds,
    )

    parent.include_router(
        make_appmeta_router(
            apps=list(getattr(config, "apps", [])),
            config=config,
            overlay_store=overlay_store,
            can_edit=can_edit_meta,
        )
    )

    # Admin router (API + UI). UI is only mounted when there is at least one
    # admin email; otherwise the dashboard would be unreachable anyway.
    admin_router = make_admin_router(
        user_store=user_backend,
        session_store=session_store,
        admin_emails=admin_emails,
        apps=list(getattr(config, "apps", [])),
        grant_store=grant_store,
        protected_user_apps=protected_user_apps,
        share_store=share_store,
        store_apps=store_apps,
        signing_key=signing_key,
        resource_allowlist=auth_cfg.oauth_server.resource_allowlist,
        oauth_server_enabled=auth_cfg.oauth_server.enabled,
        public_base_url=_public_base_url(config, auth_cfg),
        on_credentials_changed=on_credentials_changed,
        count_passkeys=count_passkeys,
        delete_account=delete_account,
        handles=handles,
    )
    parent.include_router(admin_router)
    if conditions and conditions.ledger and conditions.lists_papers:
        from enlace_auth.conditions.admin import make_papers_router

        parent.include_router(
            make_papers_router(
                conditions, user_store=user_backend, admin_emails=admin_emails
            )
        )
    if admin_emails:
        from enlace_auth.admin.routes import make_admin_ui_router

        parent.include_router(make_admin_ui_router())

    # CSRF exempt prefixes: the default exempts /api/ (asgi-mode sub-app APIs
    # mounted at the conventional prefix). What a process or external app is served
    # at is exempt too, but for what is not its own there (``proxied_mounts``).
    csrf_exempt = ["/auth/callback", "/auth/login/", "/api/"]
    if passkeys:
        # A backend redeems a step-up proof with no cookie at all: the proof in
        # the body is the credential, so a double-submit token protects nothing.
        from enlace_auth.passkeys.routes import REDEEM_PATH, REQUEST_PATH

        csrf_exempt.append(REDEEM_PATH)
        # A backend creates a step-up request with its audience key, no cookie.
        csrf_exempt.append(REQUEST_PATH)
    if auth_cfg.oauth_server.enabled:
        # OAuth 2.1 server endpoints: /register + /token are cookieless
        # machine-to-machine calls (protected by PKCE + client validation), and
        # the consent POST carries its own signed CSRF token — so the platform's
        # double-submit CSRF must not gate them.
        csrf_exempt.append("/auth/oauth/")
    # What the platform itself owns; no app's ``csrf`` may cover it (#110).
    platform_prefixes = [*PLATFORM_PREFIXES, *csrf_exempt]

    # The CSRF cookie is minted only where a state-changing request can follow:
    # the auth routes (``/auth/csrf`` is where every client fetches its token),
    # the admin page, and the ``protected:*`` apps. A ``public`` app's pages set
    # no cookie, so an app that promises "nothing stored on the device" keeps
    # that promise when it runs on this platform (i2mint/enlace_auth#31).
    csrf_mint = ["/auth", "/_admin"] + [
        r.prefix for r in access_rules if r.level.startswith("protected:")
    ]

    # Register middleware in the order requests traverse them:
    # outermost = first added last. FastAPI/Starlette runs middleware in
    # reverse insertion order, so the last `add_middleware` call is the
    # outermost wrapper. We want: auth (outermost) -> store -> csrf -> app.
    if handles is not None:
        from enlace_auth.handles import HandleDirectory, HandleDirectoryMiddleware

        # request.state.handles: the read-only lookup every app uses for "by @name".
        parent.add_middleware(
            HandleDirectoryMiddleware,
            directory=HandleDirectory(handles, display_names=display_names),
        )
    parent.add_middleware(
        CSRFMiddleware,
        signing_key=signing_key,
        exempt_prefixes=csrf_exempt,
        exempt_mounts=proxied_mounts(getattr(config, "apps", [])),
        # The store routes always, and every path an app opted in with app.toml
        # ``csrf`` (#110), even under the exempt /api/ and proxied prefixes.
        enforce_prefixes=[f"/api/{name}/store" for name in sorted(store_apps)]
        + confined_csrf_prefixes(
            getattr(config, "apps", []), platform_prefixes=platform_prefixes
        ),
        mint_prefixes=csrf_mint,
        # Served to be kept by any cache, which would hand one visitor's token to all.
        mint_never=[IMAGE_ROUTE],
        # Secure as the session cookie is, and on any HTTPS request (#78).
        secure=auth_cfg.secure_cookies,
    )
    parent.add_middleware(StoreInjectionMiddleware, base_store=user_data_backend)
    parent.add_middleware(
        PlatformAuthMiddleware,
        access_rules=access_rules,
        session_store=session_store,
        signing_key=signing_key,
        cookie_name=auth_cfg.session_cookie_name,
        max_age=auth_cfg.session_max_age_seconds,
        # Browser navigations to a gated page are redirected here (with
        # ?login_required=1&next=<path>) instead of bounced to the landing
        # app, which would silently drop those hints. The auth router serves
        # the actual sign-in form at this path.
        login_redirect_path="/auth/login",
        # Consult runtime grants live, per request, on top of each rule's static
        # allowed_users. ``now`` is evaluated at call time so expiry is exact.
        dynamic_allowed_users=grants_resolver,
        cookie_domain=auth_cfg.cookie_domain,
        # request.state.user_groups: [auth.groups] names + "admins" (#108).
        groups_of=user_groups_resolver(auth_cfg.groups, admin_emails),
        # request.state.features: the app's [features] this account gets.
        features_of=features_of,
        # What must be accepted first, once the gate said yes: [auth.conditions].
        conditions=conditions,
        has_link_preview=link_previews.pages.__contains__,
    )


def _install_shared_pass_checker(
    parent: "FastAPI", access_rules, *, signing_key: str, max_age: int
) -> None:
    """Tell enlace core whether a request holds a ``protected:shared`` app's pass.

    The launcher (``/_apps``) lists such an app to everyone but gives its deploy
    time only to a pass holder; the check is the gate's own
    (:func:`enlace_auth.auth.middleware.holds_shared_pass`). An enlace too old to
    read it (no ``SHARED_PASS_STATE_ATTR``) is left alone.
    """
    import enlace.access

    from enlace_auth.auth.middleware import holds_shared_pass

    attr = getattr(enlace.access, "SHARED_PASS_STATE_ATTR", None)
    if attr is None:
        return
    hashes = {
        rule.app_id: rule.shared_password_hash
        for rule in access_rules
        if rule.level == "protected:shared"
    }

    def checker(app_id: str, cookies) -> bool:
        if app_id not in hashes:
            return False
        return holds_shared_pass(
            cookies,
            app_id=app_id,
            password_hash=hashes[app_id],
            signing_key=signing_key,
            max_age=max_age,
        )

    setattr(parent.state, attr, checker)


# Plugin protocol: a plain callable. Re-exported for clarity.
plugin = wire
