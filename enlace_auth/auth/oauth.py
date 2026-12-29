"""OAuth2/OIDC login via Authlib.

Lazy import — ``authlib`` lives behind the ``enlace[oauth]`` extra. Providers
are configured in ``platform.toml`` under ``[auth.oauth.{name}]`` with
``client_id_env`` / ``client_secret_env`` pointing at env vars (secrets never
in TOML). On callback we create a local session — the upstream tokens are
discarded because we use OAuth for identity only, not API access.

Two rules keep an OAuth login from being weaker than the account it opens:

- **The anti-CSRF state lives in a signed cookie** scoped to ``/auth``
  (:func:`_oauth_state_session`). Authlib keeps the ``state``, nonce and PKCE
  verifier in ``request.session``; the plugin installs no Starlette
  ``SessionMiddleware``, so this module supplies that session itself. A callback
  whose ``state`` was not issued to *this* browser is refused.
- **An identity is bound to the provider's stable subject** (``sub``, or
  ``tid``/``oid`` for Microsoft, GitHub's numeric ``id``), recorded as
  ``oauth_links[provider]`` on the account. A later login must present the same
  subject, and opens that account whatever address the provider shows by then
  (:mod:`enlace_auth.auth.identities`); only an identity that no account is known to
  have is looked up by its address. The ID token says who it is; the userinfo endpoint
  is asked for an address only, and one that answers about somebody else ends the
  sign-in. A person may have two names (Microsoft's ``sub`` and ``tid``/``oid``): an
  account linked to either opens, and once the provider has verified its address, it is
  linked to the second. An existing *password*
  account, or one linked to another provider, is never taken over by an email match
  alone.

Residual limits, by design: the state cookie is signed but not bound to the
browser, so a script that can set cookies on the platform origin (any
co-hosted app) could plant its own state for a browser that has none and so
log that browser in as the attacker (two cookies of the name are refused). An
account created by a provider before links existed is bound to the first
subject that signs in to it after the upgrade. A password reset (admin, emailed
link, CLI) unlinks every external sign-in. The cookie path assumes the router
is mounted at ``/auth`` with no root path.

Built-in provider presets for Google and GitHub auto-fill the well-known
endpoints; other providers need explicit URLs in the config. A GitHub profile that
shows no address is signed in by the account's primary verified one.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence, Union
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from enlace_auth.auth.accounts import (
    ADDRESS_HELD_DETAIL,
    DISABLED_DETAIL,
    AddressHeld,
    add_account,
    disabled_accounts,
    is_disabled,
    open_session,
    revise_account,
)
from enlace_auth.auth.cookie_policy import CookiePolicy, SessionCookies
from enlace_auth.auth.cookies import sign_cookie, verify_cookie
from enlace_auth.auth.identities import LinkedIdentities, is_linked
from enlace_auth.auth.middleware import _wants_html
from enlace_auth.auth.pages import (
    PRIVATE_PAGE_HEADERS,
    render_notice_page,
    safe_next,
)
from enlace_auth.auth.sessions import SessionStore
from enlace_auth.config import OAuthProviderConfig
from enlace_auth.emails import (
    is_canonical_key,
    lowercase_changes_letter,
    lowercase_folds_to_ascii,
    lowercase_misnames,
)
from enlace_auth.refusals import RefusalRoute
from enlace_auth.signup.policy import app_from_next
from enlace_auth.signup.texts import outside_refusal, pick_lang, t
from enlace_auth.stores.validation import sanitize_key

_logger = logging.getLogger("enlace_auth.oauth")

_PROVIDER_PRESETS = {
    "google": {
        "server_metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
        "scopes": ["openid", "profile", "email"],
    },
    "github": {
        "authorize_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "userinfo_url": "https://api.github.com/user",
        # Every address of the account, each marked verified or not. Asked when the
        # profile shows none, as it does unless the person made theirs public.
        "emails_url": "https://api.github.com/user/emails",
        "scopes": ["read:user", "user:email"],
    },
}


_NOT_NOW = "Sign-in is not possible now. Try again later."

#: Names that are not their key with a capital.
_PROVIDER_LABELS = {"github": "GitHub", "gitlab": "GitLab"}


def provider_label(name: str) -> str:
    """The name of a provider as a person knows it.

    >>> provider_label("github"), provider_label("google")
    ('GitHub', 'Google')
    """
    return _PROVIDER_LABELS.get(name, name.capitalize())


def _refused_page(
    request: Request, provider: str, refused: HTTPException, wanted: str = ""
) -> Response:
    """*refused* as a page, in the browser's language, with the way back to sign-in. For
    whoever did not ask for one, it is raised, and is the JSON it always was."""
    if not _wants_html(request.scope):
        raise refused
    lang = pick_lang(request.headers.get("accept-language"))
    title = t(lang, "outside_title")
    sign_in = "/auth/login" + (f"?{urlencode({'next': wanted})}" if wanted else "")
    return HTMLResponse(
        render_notice_page(
            title=title,
            heading=title,
            message=outside_refusal(
                lang,
                str(refused.detail).replace(f"'{provider}'", "'{}'"),
                provider=provider_label(provider),
            ),
            links=[(t(lang, "outside_again"), sign_in, True)],
            lang=lang,
        ),
        status_code=refused.status_code,
        headers={
            **(refused.headers or {}),
            **PRIVATE_PAGE_HEADERS,
            "Vary": "Accept, Accept-Language",
        },
    )


def _import_authlib():
    try:
        from authlib.integrations.starlette_client import OAuth  # type: ignore
    except ImportError as e:
        raise ImportError(
            "authlib is required for OAuth. Install via `pip install enlace[oauth]`."
        ) from e
    return OAuth


#: Presets whose userinfo exposes only verified emails, without a claim saying so.
_EMAIL_VERIFIED_BY_PRESET = frozenset({"github"})

#: Config fields that, set to anything but the preset's own value, point the
#: provider somewhere the preset knows nothing about.
_ENDPOINT_FIELDS = ("authorize_url", "token_url", "userinfo_url", "server_metadata_url")


def _preset_vouches(provider: str, cfg) -> bool:
    """Whether *provider* is a verifying preset talking to the preset's own endpoints.

    The trust is in github.com, not in the word "github": a provider configured
    under that name but pointed at another server (a GitHub Enterprise host, or
    any IdP) has not been shown to expose only verified emails.

    >>> from enlace_auth.config import OAuthProviderConfig as C
    >>> _preset_vouches("github", C(client_id_env="I", client_secret_env="S"))
    True
    >>> _preset_vouches("github", C(client_id_env="I", client_secret_env="S",
    ...     userinfo_url="https://ghe.example.com/api/v3/user"))
    False
    """
    if provider not in _EMAIL_VERIFIED_BY_PRESET:
        return False
    preset = _PROVIDER_PRESETS.get(provider, {})
    return all(
        getattr(cfg, field, None) in (None, preset.get(field))
        for field in _ENDPOINT_FIELDS
    )


def _primary_verified(addresses: Any) -> Optional[str]:
    """The account's main address in a GitHub ``/user/emails`` answer, if verified.

    Never another one: which of several addresses is the person's is not ours to pick.

    >>> _primary_verified([
    ...     {"email": "old@x.io", "primary": False, "verified": True},
    ...     {"email": "ann@x.io", "primary": True, "verified": True}])
    'ann@x.io'
    >>> _primary_verified([{"email": "ann@x.io", "primary": True, "verified": False}])
    >>> _primary_verified({"message": "Not Found"})
    """
    for entry in addresses if isinstance(addresses, list) else ():
        if (
            isinstance(entry, dict)
            and entry.get("primary") is True
            and entry.get("verified") is True
            and isinstance(entry.get("email"), str)
        ):
            return entry["email"]
    return None


async def _address_not_shown(
    provider: str, cfg, client, token, *, claims: dict
) -> Optional[str]:
    """The verified address of an account whose profile shows none, or None.

    Only from a preset that lists them, at the preset's own endpoints: another server
    under its name has not been shown to mark as verified only what is. And only for
    an identity the profile (*claims*) names: an account is tied to it.
    """
    url = _PROVIDER_PRESETS.get(provider, {}).get("emails_url")
    if not url or not _preset_vouches(provider, cfg):
        return None
    if not _stable_subject(provider, claims):
        return None
    try:
        answer = await client.get(url, token=token)
        if answer.status_code != 200:
            _logger.warning(
                "OAuth addresses of %s refused: HTTP %s (is user:email in its scopes?)",
                provider,
                answer.status_code,
            )
            return None
        return _primary_verified(answer.json())
    except Exception as e:  # noqa: BLE001 - no address, no sign-in
        _logger.warning("OAuth addresses of %s could not be read: %s", provider, e)
        return None


def _verified(flag) -> bool:
    """True only when an ``email_verified`` claim affirms the address.

    >>> _verified(True), _verified("true"), _verified(False), _verified(None)
    (True, True, False, False)
    >>> _verified(1)
    False
    """
    return flag is True or (isinstance(flag, str) and flag.strip().lower() == "true")


def _email_trusted(provider: str, cfg, claims: dict) -> bool:
    """Whether an email returned by *provider* may identify an account here."""
    if _verified(claims.get("email_verified")):
        return True
    if claims.get("email_verified") is not None:
        return False  # the provider said "not verified" (in whatever form)
    return _preset_vouches(provider, cfg) or bool(
        getattr(cfg, "trust_unverified_email", False)
    )


def _email_verified_by_provider(provider: str, cfg, claims: dict) -> bool:
    """Whether the PROVIDER vouches for the address: a claim, or a known preset.

    Stricter than :func:`_email_trusted`: the operator's
    ``trust_unverified_email`` opt-in does not count, since it is a statement
    about the operator's risk appetite, not about who owns the address.
    """
    if claims.get("email_verified") is not None:
        return _verified(claims.get("email_verified"))
    return _preset_vouches(provider, cfg)


def _is_entra_issuer(iss: str) -> bool:
    """True for Microsoft Entra ID token issuers."""
    from urllib.parse import urlparse

    try:
        host = (urlparse(iss).hostname or "").lower()
    except ValueError:  # no address at all
        return False
    return host in {"login.microsoftonline.com", "sts.windows.net"}


def _cookie_count(request: Request, name: str) -> int:
    """How many cookies called *name* the request carries (Starlette keeps one)."""
    raw = request.headers.get("cookie", "")
    return sum(1 for part in raw.split(";") if part.strip().split("=", 1)[0] == name)


def _stable_subject(provider: str, claims: dict) -> Optional[str]:
    """The provider's stable, non-reassignable id for the signed-in identity.

    >>> _stable_subject("google", {"sub": "123", "email": "a@x.io"})
    '123'
    >>> _stable_subject("microsoft", {"sub": "s", "tid": "T", "oid": "O",
    ...     "iss": "https://login.microsoftonline.com/T/v2.0"})
    'T/O'
    >>> _stable_subject("custom", {"sub": "s", "tid": "T", "oid": "O"})
    's'
    >>> _stable_subject("github", {"id": 42})
    '42'
    >>> _stable_subject("x", {"email": "a@x.io"}) is None
    True
    """
    tid, oid = claims.get("tid"), claims.get("oid")
    iss = str(claims.get("iss") or "")
    if tid and oid and _is_entra_issuer(iss):
        # Entra ID: `sub` is pairwise per app; tid/oid is the user. Only for
        # Entra's own issuers -- elsewhere these are ordinary, maybe
        # user-influenced, claims.
        return f"{tid}/{oid}"
    for key in ("sub", "id"):  # OIDC, then GitHub's /user
        value = claims.get(key)
        if value not in (None, ""):
            return str(value)
    return None


def _subjects(claims: dict) -> list[str]:
    """Every name that *claims* have for the person, the stable one first.

    Entra's profile has the ``sub`` of its ID token, but not the ``tid``/``oid``: who
    was once known by the profile is linked to the ``sub``.

    >>> _subjects({"sub": "s", "tid": "T", "oid": "O",
    ...     "iss": "https://login.microsoftonline.com/T/v2.0"})
    ['T/O', 's']
    >>> _subjects({"sub": "s"}), _subjects({"id": 42}), _subjects({})
    (['s'], ['42'], [])
    """
    said = [_stable_subject("", claims), claims.get("sub")]
    return list(dict.fromkeys(str(name) for name in said if name not in (None, "")))


def _profile_of(provider: str, id_token: dict, profile: dict) -> Optional[dict]:
    """The *profile*, if it may be used beside this ID token, or None.

    OpenID Connect (Core, 5.3.2): both say the same ``sub``, or the profile is not used.
    One about somebody else ends the sign-in. Where there is no ID token, as at GitHub,
    the profile is all there is.

    >>> _profile_of("x", {"sub": "1"}, {"sub": "1", "email": "a@x.io"})
    {'sub': '1', 'email': 'a@x.io'}
    >>> _profile_of("x", {"sub": "1"}, {"id": 7, "email": "a@x.io"})
    >>> _profile_of("x", {}, {"id": 7})
    {'id': 7}
    """
    if not _subjects(id_token):
        return profile
    if not profile.get("email"):  # it has nothing to add
        return None
    if profile.get("sub") in (None, ""):
        _logger.warning(
            "OAuth userinfo of %s not used: it has no sub, so whose it is it does not "
            "say",
            provider,
        )
        return None
    if str(profile["sub"]) != str(id_token.get("sub")):
        _logger.warning(
            "OAuth sign-in via %s refused: its ID token and its userinfo endpoint name "
            "two people",
            provider,
        )
        raise HTTPException(
            status_code=401, detail="The OAuth provider answered about somebody else"
        )
    return profile


def _names_for_good(provider: str, cfg, claims: dict) -> bool:
    """Whether the subject of *claims* can never become somebody else's.

    OpenID Connect promises that of ``sub``. Of a bare ``id`` it is known of GitHub's
    only: elsewhere it may be a login name, which one person gives up and another takes.

    >>> from enlace_auth.config import OAuthProviderConfig as C
    >>> cfg = C(client_id_env="I", client_secret_env="S")
    >>> _names_for_good("custom", cfg, {"sub": "1"})
    True
    >>> _names_for_good("github", cfg, {"id": 1}), _names_for_good("x", cfg, {"id": 1})
    (True, False)
    """
    return claims.get("sub") not in (None, "") or _preset_vouches(provider, cfg)


def _login_refusal(record: Any, provider: str, subject: Optional[str]) -> Optional[str]:
    """Why *record* must not be opened by this OAuth identity, or None if it may.

    >>> _login_refusal({"password_hash": "h"}, "google", "1") is not None
    True
    >>> _login_refusal({"oauth_links": {"google": "1"}}, "google", "1") is None
    True
    >>> _login_refusal({"oauth_links": {"google": "1"}}, "google", "2") is not None
    True
    >>> _login_refusal({"password_hash": None, "oauth_provider": "google"},
    ...                "google", "1") is None
    True
    >>> _login_refusal({"password_hash": None, "oauth_provider": "github"},
    ...                "google", "1") is not None
    True
    """
    if not isinstance(record, dict):
        return "This account cannot be opened with an external sign-in."
    links = record.get("oauth_links") or {}
    if provider in links:
        if subject is not None and links[provider] == subject:
            return None
        return "This sign-in does not match the identity linked to this account."
    if record.get("password_hash"):
        return (
            "This email belongs to a password account. Sign in with your "
            "password; an external sign-in is not linked to it."
        )
    if record.get("oauth_provider") == provider:
        return None  # created by this provider before links were recorded
    return "This account is linked to a different sign-in method."


def _place(provider: str, cfg) -> str:
    """Where *provider* is asked who signs in: its subjects are people of that place.

    >>> from enlace_auth.config import OAuthProviderConfig as C
    >>> _place("github", C(client_id_env="I", client_secret_env="S"))
    'https://api.github.com/user'
    >>> _place("github", C(client_id_env="I", client_secret_env="S",
    ...     userinfo_url="https://ghe.example.com/api/v3/user"))
    'https://ghe.example.com/api/v3/user'
    """
    preset = _PROVIDER_PRESETS.get(provider, {})
    fields = ("server_metadata_url", "userinfo_url", "token_url")
    places = (getattr(cfg, field, None) or preset.get(field) for field in fields)
    return next(filter(None, places), "")


def ready_providers(
    providers: Mapping[str, OAuthProviderConfig],
) -> dict[str, OAuthProviderConfig]:
    """Those of *providers* whose client id and secret are in the environment: the ones
    the routes know, and the sign-in page offers. None without Authlib.

    >>> ready_providers({"google": OAuthProviderConfig(
    ...     client_id_env="NOT_SET_ID", client_secret_env="NOT_SET_SECRET")})
    {}
    """
    ready = {name: cfg for name, cfg in providers.items() if not unset_keys(cfg)}
    if ready:  # else a platform that uses no provider would import Authlib too
        try:
            _import_authlib()
        except ImportError:
            return {}
    return ready


def unset_keys(cfg: OAuthProviderConfig) -> list[str]:
    """The settings of *cfg* that name a variable which is not set."""
    named = ("client_id_env", "client_secret_env")
    return [setting for setting in named if not os.getenv(getattr(cfg, setting))]


def _build_oauth_registry(providers: dict[str, OAuthProviderConfig]):
    OAuth = _import_authlib()
    oauth = OAuth()
    ready = ready_providers(providers)
    for name in sorted(providers.keys() - ready.keys()):
        _logger.warning(
            "enlace_auth: [auth.oauth.%s] is not offered: the environment lacks the "
            "variable of its %s",
            name,
            " and ".join(unset_keys(providers[name])),
        )
    for name, cfg in ready.items():
        preset = _PROVIDER_PRESETS.get(name, {})
        kwargs: dict[str, Any] = {
            "name": name,
            "client_id": os.environ[cfg.client_id_env],
            "client_secret": os.environ[cfg.client_secret_env],
            "client_kwargs": {
                "scope": " ".join(cfg.scopes or preset.get("scopes", [])),
            },
        }
        smu = cfg.server_metadata_url or preset.get("server_metadata_url")
        if smu:
            kwargs["server_metadata_url"] = smu
        else:
            if cfg.authorize_url or preset.get("authorize_url"):
                kwargs["authorize_url"] = cfg.authorize_url or preset.get(
                    "authorize_url"
                )
            if cfg.token_url or preset.get("token_url"):
                kwargs["access_token_url"] = cfg.token_url or preset.get("token_url")
            if cfg.userinfo_url or preset.get("userinfo_url"):
                kwargs["userinfo_endpoint"] = cfg.userinfo_url or preset.get(
                    "userinfo_url"
                )
        oauth.register(**kwargs)
    return oauth


def make_oauth_router(
    *,
    providers: dict[str, OAuthProviderConfig],
    session_store: SessionStore,
    user_store,  # MutableMapping[email -> {...}]
    signing_key: str,
    cookie_name: str = "enlace_session",
    session_max_age: int = 86400,
    secure_cookies: bool = True,
    cookie_domain: Optional[str] = None,
    former_cookie_domains: Sequence[str] = (),
    can_register: Callable[[str], bool] = lambda _: False,
    can_register_for_app: Optional[Callable[[str, Optional[str]], bool]] = None,
    known_apps: Iterable[str] = (),
    on_created: Optional[Callable[[str], None]] = None,
    terms_version: Union[str, Callable[[], str], None] = None,
    admin_emails: Iterable[str] = (),
    identities: Optional[LinkedIdentities] = None,
    state_cookie_name: str = "enlace_oauth_state",
    state_max_age: int = 600,
) -> Optional[APIRouter]:
    """Build an OAuth router or return None if no providers are configured.

    *state_cookie_name* / *state_max_age* name and bound the signed cookie that
    carries Authlib's per-login state between ``/auth/login/{provider}`` and the
    callback (see the module docstring). It is only used when no Starlette
    ``SessionMiddleware`` already provides ``request.session``.

    *cookie_domain* (``[auth] cookie_domain``, #94) goes on the session cookie
    when the callback ran on that host or one under it. The session cookies left on
    *former_cookie_domains* end then.

    *next* (``/auth/login/{provider}?next=``, #85) travels in the signed state
    cookie. At the callback it names the app the person is signing in to: when
    it resolves to one of *known_apps* and *can_register_for_app*
    ``(email, app)`` is given, that app's sign-up policy decides a first
    sign-in (an ``open`` app can create an account while the default stays
    ``closed``), otherwise *can_register* does. A successful callback with a
    ``next`` answers a 303 to it (passed through :func:`safe_next` again);
    without one it answers the JSON it always did. The provider-verified-email
    requirement is unchanged.

    A refused callback is what the person sees, so a browser gets a page: what
    happened, what to do, in its language, and the way back to the sign-in page (with
    its ``next``). Whoever does not ask for HTML gets the JSON it always did.

    *terms_version* is stored on each account made, as the terms there were then; or it
    is called to say which they are, when the account is made.

    *admin_emails* may create their account by a first sign-in, whatever
    *can_register* says, but only when the provider itself verified the address
    (:func:`_email_verified_by_provider`). That is the one self-service way to
    set up an admin who never uses a password: ``/auth/register`` cannot prove
    ownership and refuses admin addresses (i2mint/enlace_auth#38).

    *identities* finds the account of a person whose address at the provider changed.
    It learns an identity when it signs in with the account's own address, verified by
    the provider: until then its account is found by its address. The default is kept
    in memory, by this process alone: pass one over a store that lasts, and give the
    same one to :func:`enlace_auth.auth.accounts.make_account_deleter`.
    """
    if not providers:
        return None
    admins = frozenset(e.strip().lower() for e in admin_emails)
    apps = frozenset(known_apps)

    identities = identities or LinkedIdentities({}, user_store)
    oauth = _build_oauth_registry(providers)
    router = APIRouter(prefix="/auth", route_class=RefusalRoute)

    session_cookies = SessionCookies(
        cookie_name,
        signing_key=signing_key,
        max_age=session_max_age,
        policy=CookiePolicy(
            secure=secure_cookies,
            domain=cookie_domain,
            former=tuple(former_cookie_domains),
        ),
    )

    _state_salt = "oauth-state"
    _NEXT_KEY = "enlace_next"

    def _oauth_state_session(request: Request) -> bool:
        """Give Authlib a ``request.session`` backed by the signed state cookie.

        Returns True when this module owns the session (and so must write it
        back), False when a real ``SessionMiddleware`` already provides one.
        """
        if "session" in request.scope:
            return False
        data: dict = {}
        token = request.cookies.get(state_cookie_name)
        if _cookie_count(request, state_cookie_name) > 1:
            # Two cookies of this name means one was planted at another path
            # (cookie tossing) to smuggle in someone else's login state.
            token = None
        raw = (
            verify_cookie(token, signing_key, max_age=state_max_age, salt=_state_salt)
            if token
            else None
        )
        if raw:
            try:
                loaded = json.loads(raw)
                if isinstance(loaded, dict):
                    data = loaded
            except ValueError:
                pass
        request.scope["session"] = data
        return True

    def _state_cookie_header(session: dict) -> str:
        if session:
            value = sign_cookie(json.dumps(session), signing_key, salt=_state_salt)
            attrs = [
                f"{state_cookie_name}={value}",
                "Path=/auth",
                "HttpOnly",
                f"Max-Age={state_max_age}",
                "SameSite=Lax",
            ]
        else:
            attrs = [f"{state_cookie_name}=", "Path=/auth", "HttpOnly", "Max-Age=0"]
        if secure_cookies:
            attrs.append("Secure")
        return "; ".join(attrs)

    def _write_state_cookie(response: Response, session: dict) -> None:
        response.headers.append("set-cookie", _state_cookie_header(session))

    def _drop_provider_states(session: dict, provider: str) -> None:
        """A callback spends every pending state of its provider, win or lose."""
        for key in [
            k
            for k in session
            if k.startswith((f"_state_{provider}_", f"{_NEXT_KEY}_{provider}_"))
        ]:
            session.pop(key, None)

    def _client(provider: str):
        """Its client, or None: not configured, or its keys are not set. (*oauth* has
        attributes of its own.)"""
        return getattr(oauth, provider, None) if provider in providers else None

    def _unknown(request: Request, provider: str, wanted: str = "") -> Response:
        # A browser comes here by an old link, or an address typed by hand.
        refused = HTTPException(
            status_code=404, detail=f"Unknown provider '{provider}'"
        )
        return _refused_page(request, provider, refused, wanted)

    @router.get("/login/{provider}")
    async def login(provider: str, request: Request):
        wanted = safe_next(
            request.query_params.get("next"), default="", cookie_domain=cookie_domain
        )
        client = _client(provider)
        if client is None:
            return _unknown(request, provider, wanted)
        owns_session = _oauth_state_session(request)
        redirect_uri = str(request.url_for("oauth_callback", provider=provider))
        # One login, one ``next``: keyed by this login's own state, so two
        # logins in flight (two tabs, two providers) never share or swap it.
        state = secrets.token_urlsafe(32)
        # Authlib keeps one pending state per provider (a new login replaces it),
        # so a superseded login's ``next`` goes with it.
        for old in [
            k for k in request.session if k.startswith(f"{_NEXT_KEY}_{provider}_")
        ]:
            request.session.pop(old, None)
        if wanted:
            request.session[f"{_NEXT_KEY}_{provider}_{state}"] = wanted
        try:
            resp = await client.authorize_redirect(request, redirect_uri, state=state)
        except Exception as e:  # its metadata cannot be fetched, say
            _logger.error("OAuth sign-in with %s cannot start: %r", provider, e)
            refused = HTTPException(status_code=503, detail=_NOT_NOW)
            return _refused_page(request, provider, refused, wanted)
        if owns_session:
            _write_state_cookie(resp, request.session)
        return resp

    @router.get("/callback/{provider}", name="oauth_callback")
    async def callback(provider: str, request: Request):
        client = _client(provider)
        if client is None:
            return _unknown(request, provider)
        owns_session = _oauth_state_session(request)
        # Popped whoever owns the session (a shared SessionMiddleware keeps none).
        wanted = safe_next(
            request.session.pop(
                f"{_NEXT_KEY}_{provider}_{request.query_params.get('state', '')}", None
            ),
            default="",
            cookie_domain=cookie_domain,
        )
        try:
            resp = await _complete_login(provider, client, request, wanted)
        except HTTPException as e:
            if owns_session:
                _drop_provider_states(request.session, provider)
                e.headers = {
                    **(e.headers or {}),
                    "set-cookie": _state_cookie_header(request.session),
                }
            return _refused_page(request, provider, e, wanted)
        if owns_session:
            _drop_provider_states(request.session, provider)
            _write_state_cookie(resp, request.session)
        return resp

    def _vouched_address(provider: str, claims: dict, email: Any) -> str:
        """*email* as the provider wrote it, when it may say whose account to open."""
        if not email:
            raise HTTPException(status_code=401, detail="No email from OAuth provider")
        # Accounts are keyed by email, so an address the provider has not
        # verified would let someone sign in as whoever owns it here --
        # including an existing password account. Require the provider to
        # affirm it (OIDC ``email_verified``); providers that never send the
        # claim pass only if known to verify (github preset) or opted in.
        if not _email_trusted(provider, providers.get(provider), claims):
            raise HTTPException(
                status_code=401,
                detail="The OAuth provider has not verified this email address",
            )

        # Keyed exactly as the provider spelled it (lowercased), never
        # normalized: IDNA folds look-alike spellings (fullwidth letters, the
        # Kelvin sign) onto plain ASCII, so normalizing an address an untrusted
        # provider sent could land it on someone else's account (#41 review).
        # Even lowercasing folds a few (U+212A KELVIN SIGN -> "k"): refuse those.
        email = str(email).strip()
        if lowercase_folds_to_ascii(email):
            raise HTTPException(
                status_code=401,
                detail="The OAuth provider sent an address with a look-alike letter",
            )
        return email

    def _cannot_tell(provider: str, e: OSError) -> HTTPException:
        # Not "none": the person would be given a second, empty account.
        _logger.error("OAuth identities of %s cannot be read: %s", provider, e)
        return HTTPException(status_code=503, detail=_NOT_NOW)

    def _account_known(
        provider: str, lasting: Iterable[str]
    ) -> tuple[Optional[str], Optional[str]]:
        """The account that this identity opened before, whatever its address, and the
        name it was known by: of *lasting*, those that can never be somebody else's.

        Never an admin's: who may act as one is said by address (``admin_emails``), so
        the provider must show it at each sign-in.
        """
        place = _place(provider, providers.get(provider))
        for name in lasting:
            try:
                known = identities.account_of(provider, place, name)
            except OSError as e:
                raise _cannot_tell(provider, e) from e
            if known is not None and known.strip().lower() not in admins:
                return known, name
        return None, None

    def _remember(
        provider: str,
        claims: dict,
        subject: Optional[str],
        account: str,
        *,
        lasting: Iterable[str],
    ) -> bool:
        """Note whose account this is, as shown by its own address; whether it is noted.

        Only when the provider verified that address (*claims* showed it): on the
        operator's word alone (``trust_unverified_email``), taking the word back must
        end the access. And only under a name of *lasting*.
        """
        cfg = providers.get(provider)
        if subject not in lasting or not _email_verified_by_provider(
            provider, cfg, claims
        ):
            return False
        place = _place(provider, cfg)
        try:
            other = identities.remember(provider, place, subject, account=account)
        except OSError as e:  # found by its address, as it was now
            _logger.warning("OAuth identity of %s not noted: %s", provider, e)
            return False
        if other is not None:
            _logger.warning(
                "OAuth sign-in via %s: %s and %s are linked to one identity; its "
                "address opens the first",
                provider,
                account,
                other,
            )
        return True

    def _link_anew(
        provider: str,
        claims: dict,
        account: str,
        former: str,
        subject: str,
        *,
        lasting: Iterable[str],
    ) -> None:
        """Link *account* to *subject*, another name of the person of *former*.

        Not when they have another account under that name, which would be found no
        more; nor when this one is no longer linked to *former*: a reset unlinks. Noted
        first: once it is linked anew, the former name finds it no more.
        """
        place = _place(provider, providers.get(provider))
        try:
            if identities.account_of(provider, place, subject) not in (None, account):
                return
        except OSError as e:
            _logger.warning("OAuth identity of %s not linked anew: %s", provider, e)
            return
        if not _remember(provider, claims, subject, account, lasting=lasting):
            return

        def link(now: dict) -> dict:
            if not is_linked(now, provider, former):
                return now
            return {**now, "oauth_links": {**now["oauth_links"], provider: subject}}

        try:
            revise_account(user_store, account, link)
        except (KeyError, OSError) as e:  # it opens by the former, if it is there
            _logger.warning("OAuth identity of %s not linked anew: %s", provider, e)

    def _check_not_disabled(provider: str, names: Iterable[str], email: str) -> None:
        """Refuse another account to the identity of a disabled one, however old.

        By the provider's name and the person's *names* alone, which is all that an
        account's record says: where a provider's name was pointed at another server, or
        a login name was given to somebody else, a new person may be refused. The log
        names both.
        """
        try:
            shut = [
                email
                for email, record in disabled_accounts(user_store)
                if any(is_linked(record, provider, name) for name in names)
            ]
        except OSError as e:
            raise _cannot_tell(provider, e) from e
        if shut:
            _logger.warning(
                "OAuth sign-in via %s refused for %s: its identity is that of %s, "
                "which is disabled",
                provider,
                email,
                shut[0],
            )
            raise HTTPException(status_code=403, detail=DISABLED_DETAIL)

    async def _complete_login(
        provider: str, client, request: Request, wanted: str = ""
    ) -> Response:
        try:
            token = await client.authorize_access_token(request)
        except Exception as e:
            # The error text can echo attacker-supplied callback parameters.
            _logger.warning("OAuth callback failed for %s: %s", provider, e)
            raise HTTPException(status_code=401, detail="OAuth sign-in failed") from e

        # What the ID token says, if any, and *claims*: what showed the address.
        said = token.get("userinfo") if isinstance(token, dict) else None
        id_token = claims = said if isinstance(said, dict) else {}
        email = claims.get("email")

        if not email and hasattr(client, "userinfo"):
            try:
                # Without the ID token's claims: Authlib 1.10 compares the two itself,
                # and raises as for a server that is down. That one of them is about
                # somebody else ends the sign-in, on every version (_profile_of).
                asked_with = {k: v for k, v in token.items() if k != "userinfo"}
                info = await client.userinfo(token=asked_with)
            except Exception:
                info = None
            if isinstance(info, dict):
                info = _profile_of(provider, id_token, info)
                if info is not None:
                    claims, email = info, info.get("email")

        if not email:
            email = await _address_not_shown(
                provider, providers.get(provider), client, token, claims=claims
            )

        # Who it is, the ID token alone says, where there is one: a profile may have
        # names that a person chooses. Of two, the one that the answer with the address
        # has is looked for first: it was the one.
        who = id_token if _subjects(id_token) else claims
        names = _subjects(who)
        subject = named = names[0] if names else None
        names.sort(key=lambda name: name != _stable_subject(provider, claims))
        lasting = (
            names if _names_for_good(provider, providers.get(provider), who) else []
        )
        try:
            raw_email, not_vouched = _vouched_address(provider, claims, email), None
        except HTTPException as e:
            raw_email, not_vouched = None, e
        email = raw_email.lower() if raw_email else None
        # First by the address: an account that says itself that it is linked needs no
        # index, so one that cannot be read stops only who has another address by now.
        record = user_store.get(email) if email is not None else None
        known = None
        linked = next((name for name in names if is_linked(record, provider, name)), "")
        if linked:
            subject = linked
        else:
            known, by = _account_known(provider, lasting)
        if known is not None:
            raw_email, email, subject = known, known, by
            record = user_store.get(known)
            if record is None:  # deleted since it was looked up
                raise HTTPException(status_code=401, detail="Invalid credentials")
        elif not_vouched is not None:
            raise not_vouched
        verified_by_provider = _email_verified_by_provider(
            provider, providers.get(provider), claims
        )
        if linked:
            # Also when it is refused below: a disabled account must be known by then.
            _remember(provider, claims, subject, email, lasting=lasting)
        if record is None:
            # A new key must name the mailbox the provider verified: lowercasing
            # İ or ẞ changes the letter, not its case, and a password reset is
            # mailed to the key (#57). An account already keyed so still signs in.
            if lowercase_changes_letter(raw_email.rpartition("@")[0] or raw_email):
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "This address changes letters when lowercased, so no "
                        "account can be made for it. Contact the platform admin."
                    ),
                )
            # A new key must also be an address registration would accept, in a
            # spelling registration would store (not one that only becomes valid
            # by folding a look-alike), and one the store can hold: one validation
            # path for every account key. Never folded: the key stays as the
            # provider spelled it (see above).
            try:
                if not is_canonical_key(raw_email):
                    raise ValueError(raw_email)
                sanitize_key(email)
            except ValueError:
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "The sign-in provider sent an address that is not a valid "
                        "email address, so no account can be made for it."
                    ),
                ) from None
            app = None
            if email in admins:
                # A subject binds the account to THIS identity at the provider;
                # without one, any later identity presenting the address would
                # be let in (_login_refusal has no link to compare against).
                permitted = bool(subject) and verified_by_provider
            else:
                app = app_from_next(wanted, apps) if wanted else None
                if app is not None and can_register_for_app is not None:
                    permitted = can_register_for_app(email, app)
                else:
                    permitted = can_register(email)
            if not permitted:
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "This account is not permitted to register on this "
                        "platform. Contact the platform admin."
                    ),
                )
            _check_not_disabled(provider, names, email)
            created = {
                "password_hash": None,
                "created_at": time.time(),
                "created_via": f"oauth:{provider}",
                # Whether the PROVIDER vouched for the address, as opposed to the
                # operator trusting it (trust_unverified_email). The doctor uses
                # it to flag an account that later became an admin's.
                "email_verified_by_provider": verified_by_provider,
                "oauth_provider": provider,
                "oauth_links": {provider: subject} if subject else {},
            }
            # Like the email-code sign-up: where, and which terms, it came from.
            if app is not None:
                created["signup_app"] = app
            if terms_version:
                created.update(
                    terms_version=(
                        terms_version() if callable(terms_version) else terms_version
                    ),
                    terms_accepted_at=time.time(),
                )
            try:
                added = add_account(user_store, email, created)
            except AddressHeld:
                raise HTTPException(
                    status_code=409, detail=ADDRESS_HELD_DETAIL
                ) from None
            if not added:
                # Made meanwhile, by this same sign-in sent twice or by somebody
                # else: checked below like any account there is.
                record = user_store.get(email)
            elif on_created is not None:
                on_created(email)  # uses up an invitation, as email sign-up does
        if record is not None:
            refusal = _login_refusal(record, provider, subject)
            if (
                refusal is None
                and provider not in (record.get("oauth_links") or {})
                and lowercase_misnames(raw_email)
            ):
                # An account not yet linked to an identity opens for whoever the
                # provider vouches for under this key; a spelling that lowercases
                # to another mailbox's key (final sigma) must not be that one.
                refusal = (
                    "This sign-in cannot be used for this account. "
                    "Contact the platform admin."
                )
            if refusal is None and is_disabled(record):
                refusal = DISABLED_DETAIL
            if refusal is not None:
                _logger.warning(
                    "OAuth sign-in via %s refused for %s: %s", provider, email, refusal
                )
                raise HTTPException(status_code=403, detail=refusal)
            links = record.get("oauth_links") or {}
            if subject and provider not in links:
                # A legacy account this provider created: bind it to the
                # subject now, so the email alone never opens it again.
                def bind(now: dict) -> dict:
                    again = _login_refusal(now, provider, subject)
                    if again or is_disabled(now):
                        raise HTTPException(403, detail=again or DISABLED_DETAIL)
                    links = {**(now.get("oauth_links") or {}), provider: subject}
                    return {**now, "oauth_links": links}

                _check_not_disabled(provider, names, email)
                try:
                    revise_account(user_store, email, bind)
                except KeyError:
                    raise HTTPException(
                        status_code=401, detail="Invalid credentials"
                    ) from None
        if known is None and not linked:  # it is by now
            _remember(provider, claims, subject, email, lasting=lasting)
        elif linked and linked != named:
            _link_anew(provider, claims, email, linked, named, lasting=lasting)
        session_id = open_session(
            session_store,
            user_store,
            email,
            method="oauth",
            # A reset meanwhile unlinks external sign-ins, this one too.
            still=lambda now: any(
                _login_refusal(now, provider, name) is None for name in names or [None]
            ),
        )
        if wanted:
            resp = RedirectResponse(wanted, status_code=303)
        else:
            resp = JSONResponse({"ok": True, "email": email})
        session_cookies.set(request, resp, session_id)
        return resp

    return router
