"""Auth-side configuration models.

These were originally in ``enlace.base``. They have moved here because they
describe the auth subsystem's behavior, not the platform's composition. enlace
itself no longer imports anything from here; ``enlace_auth.plugin`` reads them
off ``PlatformConfig`` via ``getattr(config, "auth", None)`` and the loose
``stores`` mapping.

The TOML loader in ``enlace.base.PlatformConfig.from_toml`` accepts
``[auth.*]`` and ``[stores.*]`` tables and forwards them through the model;
we just deserialize them into typed objects here when the plugin runs.
"""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_validator,
    model_serializer,
    model_validator,
)

from enlace_auth.features import parse_resolver_names, parse_rings
from enlace_auth.groups import expand_groups, parse_groups
from enlace_auth.resource_policy import (
    check_require_consent,
    parse_resource_allowlist,
    parse_resource_conditions,
    parse_resource_display_names,
)

# "local" is a legacy alias for "public" — middleware treats it as public.
AccessLevel = Literal["public", "protected:shared", "protected:user", "local"]


class _StrictModel(BaseModel):
    """Refuses unknown keys, so a misspelled or misnested setting is an error.

    These models are read from hand-written TOML. Ignoring an unknown key turns a
    typo into a silently applied default, and for security settings the default
    is often the open one (``resource_allowlists = {...}`` used to mean "no
    allowlist").
    """

    model_config = ConfigDict(extra="forbid")


class StoreBackendConfig(_StrictModel):
    """Backend configuration for a MutableMapping-backed store."""

    backend: str = "file"
    path: str = "~/.enlace/platform_store"


class UserStoreLimits(_StrictModel):
    """Per user and app limits on ``/api/{app}/store`` (``[auth.user_store_limits]``).

    A write past one answers 413 naming it. ``0`` lifts a limit.
    """

    max_value_bytes: int = Field(default=1_000_000, ge=0)
    max_keys: int = Field(default=10_000, ge=0)
    max_total_bytes: int = Field(default=50_000_000, ge=0)

    def as_router_kwargs(self) -> dict:
        """The ``make_store_router`` keywords: ``0`` becomes ``None`` (no limit)."""
        return {name: (getattr(self, name) or None) for name in type(self).model_fields}


class OAuthProviderConfig(_StrictModel):
    """Configuration for a single OAuth2/OIDC provider."""

    client_id_env: str
    client_secret_env: str
    # Empty: the preset's own. For ``github``, keep ``user:email`` (or ``user``, which
    # has it) in a list of yours: it is what lets in a person whose profile shows no
    # address. For OpenID Connect, keep ``openid``, and for Microsoft Entra ``profile``
    # too: without it a person has their other name only, and who is linked to the first
    # is refused.
    scopes: list[str] = Field(default_factory=list)
    authorize_url: Optional[str] = None
    token_url: Optional[str] = None
    userinfo_url: Optional[str] = None
    server_metadata_url: Optional[str] = None
    # Accounts are matched by email, so by default a provider must affirm the
    # address (``email_verified`` true). Set this only for a provider that
    # verifies emails but does not send the claim; the ``github`` preset is
    # trusted without it (GitHub exposes only verified emails on /user).
    # Never set it for Microsoft Entra ID: its ``email`` is tenant-editable.
    # A person whose address changes keeps their account only where the provider sends
    # the claim (or is the ``github`` preset), and names people by a ``sub`` that is
    # never given to somebody else. Editing the addresses above forgets who was who:
    # each is known again after a sign-in with the account's own address.
    trust_unverified_email: bool = False


class OAuthServerConfig(_StrictModel):
    """OAuth 2.1 authorization-server settings (for MCP connectors).

    When ``enabled``, ``enlace_auth`` issues signed JWT access tokens that a
    Claude.ai custom connector validates — reusing the platform user store and
    session login. See :mod:`enlace_auth.auth.oauth_server`.
    """

    enabled: bool = False
    issuer: Optional[str] = Field(
        default=None,
        description=(
            "Token issuer + discovery origin (e.g. https://apps.thorwhalen.com). "
            "When unset, derived from each request's base URL."
        ),
    )
    key_dir: str = "~/.enlace/oauth_keys"
    access_token_ttl_seconds: int = 3600
    refresh_token_ttl_seconds: int = Field(
        default=2592000,
        description=(
            "Lifetime of a refresh token (default 30 days). Refresh tokens let a "
            "connector renew its own access token unattended; without them an "
            "access token's expiry ends the session until a human re-runs the "
            "browser authorization. Set to 0 to disable the refresh grant "
            "entirely -- only sensible if every client can tolerate being "
            "re-authorized by hand roughly every access_token_ttl_seconds."
        ),
    )
    refresh_reuse_grace_seconds: int = Field(
        default=60,
        description=(
            "How long after a refresh token is spent its holder may retry with "
            "it. The server consumes the token before the response is written, "
            "so a dropped response leaves an honest client holding a spent "
            "token; within this window that is treated as a retry and reissued "
            "rather than as theft. Zero means any re-presentation revokes the "
            "session, which makes a single lost response cost a manual "
            "re-authorization."
        ),
    )
    refresh_reuse_detection_seconds: int = Field(
        default=86400,
        description=(
            "How long a spent refresh token is remembered so that replaying it "
            "is recognised as theft rather than merely unknown. Below this, "
            "reuse detection silently stops working; far above it, tombstones "
            "accumulate."
        ),
    )
    refresh_family_max_lifetime_seconds: int = Field(
        default=7776000,
        description=(
            "Absolute ceiling on one authorization (default 90 days). "
            "refresh_token_ttl_seconds is an IDLE timeout that every rotation "
            "resets, so without this ceiling an actively-used connector would "
            "never face a human again."
        ),
    )
    client_ttl_seconds: int = Field(
        default=15552000,
        description=(
            "How long an unused dynamic client registration is kept (default "
            "180 days). Registration is unauthenticated by design, so without "
            "an expiry the client store is an anonymous, never-reclaimed "
            "disk-write primitive. A client still being used has its expiry "
            "extended on every successful token exchange."
        ),
    )
    code_ttl_seconds: int = 120
    consent_ttl_seconds: int = Field(
        default=600,
        gt=0,
        description=(
            "How long a rendered consent form can be submitted (default 10 "
            "minutes). Its CSRF token is bound to the session and to the one "
            "request the page showed, and expires after this (#49)."
        ),
    )
    scopes_supported: list[str] = Field(default_factory=lambda: ["mcp:read"])
    require_consent: StrictBool = Field(
        default=True,
        description=(
            "Must stay true. Client registration is open to anyone, so skipping "
            "the consent screen would let any website mint an authorization code "
            "for a signed-in visitor; false is refused at load "
            "(i2mint/enlace_auth#46)."
        ),
    )
    resource_allowlist: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "Per-connector access control: maps a connector resource URL to the "
            "emails allowed to authorize for it. Fails closed: an unlisted "
            'resource is refused to everyone. List a resource with ["*"] to '
            "open it to every authenticated account. Required when the server "
            "is enabled, unless allow_unlisted_resources is set."
        ),
    )
    allow_unlisted_resources: StrictBool = Field(
        default=False,
        description=(
            "Run the OAuth server with NO resource_allowlist, so every resource "
            "is open to every authenticated account. Must be set explicitly: an "
            "enabled server with an empty allowlist and this unset refuses to "
            "start, because a misspelled or misnested allowlist table arrives as "
            "an empty one. Conflicts with a non-empty resource_allowlist."
        ),
    )
    resource_display_names: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Per-connector consent copy: maps a connector resource URL (the same "
            "key resource_allowlist uses) to the human name shown on the consent "
            "screen. One authorization server renders that screen for every "
            "connector, so a resource with no entry gets generic copy naming no "
            "product — never fall back to a specific connector's name."
        ),
    )
    resource_conditions: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "What must be accepted before a connector gets a token: maps a connector "
            "resource URL (the same key resource_allowlist uses) to conditions of "
            "[auth.conditions]. Asked before the consent screen, and again at every "
            "refresh."
        ),
    )

    @model_validator(mode="after")
    def _check_resource_policy(self) -> "OAuthServerConfig":
        """Refuse a malformed allowlist, and an enabled server with none.

        A disabled server issues no tokens, so it may go without an allowlist; one
        that is written out is still checked, because the dashboard reports it.
        """
        listed = parse_resource_allowlist(
            self.resource_allowlist,
            allow_unlisted_resources=(
                self.allow_unlisted_resources
                or (not self.enabled and not self.resource_allowlist)
            ),
        )
        parse_resource_display_names(self.resource_display_names)
        parse_resource_conditions(self.resource_conditions, listed=listed)
        check_require_consent(self.require_consent)
        return self


#: Who may create an account from an app: nobody, the listed addresses, the
#: invited addresses (an allowlisted address counts as invited), or anyone.
SignupMode = Literal["closed", "allowlist", "invite", "open"]


class SignupLimitsConfig(_StrictModel):
    """Rate limits on the endpoints that send mail or check a code.

    Each is a count per ``window_seconds``. "address" is the target email, "ip"
    the client address the ASGI server reports (uvicorn rewrites it from the
    proxy's ``X-Forwarded-For`` when the proxy is in ``forwarded_allow_ips``).
    """

    window_seconds: int = Field(default=3600, gt=0)
    mail_per_address: int = Field(default=5, ge=1)
    mail_per_ip: int = Field(default=20, ge=1)
    mail_global: int = Field(default=500, ge=1)
    verify_per_address: int = Field(default=10, ge=1)
    verify_per_ip: int = Field(default=50, ge=1)
    verify_global: int = Field(
        default=300,
        ge=1,
        description=(
            "Code checks by all clients together: what bounds the guesses an "
            "attacker spread over many addresses and IPs gets."
        ),
    )


#: A class or an office: how many people a limit per client address leaves room for.
PEOPLE_BEHIND_ONE_ADDRESS = 30


class SigninLimitsConfig(_StrictModel):
    """How many wrong passwords one client may send (``[auth.signin_limits]``).

    Counted per client address AND account (or shared-password app) together, so that
    nobody can shut the owner of an account out from elsewhere; a browser already signed
    in to the account has a count of its own. Right passwords are not counted. What one
    address may send for all accounts together is ``failures_per_address``. Behind a
    proxy, ``[platform] trusted_proxies`` (or ``trust_unix_socket``) tells one client
    from another, unless the server already does (uvicorn's ``--forwarded-allow-ips``):
    with neither they all share one count per account.
    """

    window_seconds: int = Field(default=300, gt=0)
    failures_per_account: int = Field(default=10, ge=1)
    failures_per_shared_app: int = Field(
        default=100,
        ge=1,
        description="Higher: a room behind one address shares it, typos included.",
    )

    failures_per_address: Optional[int] = Field(
        default=None,
        ge=1,
        description=(
            "For all accounts together. Unset: see `address_limit`. Raise it where "
            "many people sign in from one address (a school, a mobile carrier)."
        ),
    )

    @property
    def address_limit(self) -> int:
        """``failures_per_address``, or as many as a room of 30 people can use up, each
        at an account of their own; never below 300, so that a strict limit per account
        does not shut a room out for its typos.

        >>> SigninLimitsConfig().address_limit
        300
        >>> SigninLimitsConfig(failures_per_account=20).address_limit
        600
        >>> SigninLimitsConfig(failures_per_address=1000).address_limit
        1000
        """
        if self.failures_per_address is not None:
            return self.failures_per_address
        return max(300, PEOPLE_BEHIND_ONE_ADDRESS * self.failures_per_account)

    @model_serializer(mode="wrap")
    def _without_unset(self, dump):
        """Leave ``failures_per_address`` out while it is not set."""
        fields = dump(self)
        if fields.get("failures_per_address", 0) is None:
            del fields["failures_per_address"]
        return fields


class SignupConfig(_StrictModel):
    """Self-service sign-up and email-code sign-in (``[auth.signup]``).

    The account is platform-wide; *where* it may be created is per app. Which
    apps an account may open is still decided by each app's ``access`` and
    ``allowed_users``, never by this table. Note what that means: a
    ``protected:user`` app with an empty ``allowed_users`` opens to *every*
    account, so any non-closed policy opens it to whoever signs up. Give such an
    app an ``allowed_users`` list (``["@admins"]`` at least) before opening
    sign-up anywhere; ``enlace doctor`` fails until you do.
    """

    default: Optional[SignupMode] = Field(
        default=None,
        description=(
            "The policy for an app with no entry in `apps`, and for a sign-up "
            "that names no app. Unset: 'open' when the legacy "
            "registration_open is true, else 'allowlist'."
        ),
    )
    apps: dict[str, SignupMode] = Field(default_factory=dict)
    allowlist: list[str] = Field(
        default_factory=list,
        description=(
            "Addresses admitted by the 'allowlist' and 'invite' policies, "
            "together with those in registration_allowlist_env. An entry admits "
            "both the punycode and the Unicode spelling of its domain."
        ),
    )
    email_code: Optional[bool] = Field(
        default=None,
        description=(
            "Offer 'continue with email' (a one-time code). Unset: on when an "
            "SMTP sender is configured, so a page never promises a mail the "
            "platform cannot send."
        ),
    )
    code_ttl_seconds: int = Field(default=600, gt=0, le=3600)
    max_attempts: int = Field(default=3, ge=1, le=10)
    bot_min_seconds: float = Field(
        default=2.0,
        ge=0,
        description="How long a sign-up form must have been open before it is sent.",
    )
    privacy_url: Optional[str] = None
    terms_url: Optional[str] = None
    terms_version: Optional[str] = Field(
        default=None,
        description="Stored on each account created, as the terms there were then.",
    )
    terms_condition: Optional[str] = Field(
        default=None,
        description=(
            "In place of terms_version, a condition of [auth.conditions] that holds "
            "the terms ('platform.terms'): each account created keeps its name and "
            "the version in force then ('platform.terms@3')."
        ),
    )
    limits: SignupLimitsConfig = Field(default_factory=SignupLimitsConfig)

    @field_validator("allowlist")
    @classmethod
    def _check_allowlist(cls, emails: list[str]) -> list[str]:
        for entry in emails:
            e = entry.strip()
            if e.count("@") != 1 or "," in e or any(c.isspace() for c in e):
                raise ValueError(
                    f"[auth.signup] allowlist: {entry!r} is not a single email "
                    "address (write one address per list entry)"
                )
        return emails

    @model_validator(mode="after")
    def _check_terms(self) -> "SignupConfig":
        if self.terms_condition is not None:
            if self.terms_version is not None:
                raise ValueError(
                    "[auth.signup] takes terms_version or terms_condition, not both"
                )
            if not self.terms_condition.strip():
                raise ValueError("[auth.signup] terms_condition names no condition")
        return self

    @field_validator("privacy_url", "terms_url")
    @classmethod
    def _check_url(cls, url: Optional[str]) -> Optional[str]:
        if url is not None and not (
            url.startswith("https://")
            or url.startswith("http://")
            or url.startswith("/")
        ):
            raise ValueError(f"{url!r} must be an http(s) URL or a site path")
        return url


class PasskeysConfig(_StrictModel):
    """``[auth.passkeys]``: sign-in and step-up confirmation by passkey (WebAuthn).

    Off unless ``enabled``. See
    :mod:`enlace_auth.passkeys`.
    """

    enabled: StrictBool = False
    rp_id: Optional[str] = Field(
        default=None,
        description=(
            "The WebAuthn relying-party ID: a host every origin is on or under. "
            "Default: the host of the platform's public origin. Set it to the "
            "parent domain (e.g. 'example.com') for one passkey to cover sibling "
            "hosts. Changing it later orphans every passkey already made."
        ),
    )
    rp_name: Optional[str] = Field(
        default=None, description="The name a device shows; default: the RP ID."
    )
    origins: list[str] = Field(
        default_factory=list,
        description=(
            "Origins a passkey answer may come from (https://host). Default: the "
            "platform's public origin."
        ),
    )
    required: list[str] = Field(
        default_factory=list,
        description=(
            "Accounts that must sign in with a passkey: emails, '@group' names "
            "from [auth.groups], or '@admins'. Applies once the account has "
            "enforce_from passkeys."
        ),
    )
    enforce_from: int = Field(
        default=2,
        ge=1,
        description=(
            "How many passkeys a required account needs before the rule applies "
            "(one synced passkey also counts). Below it, the account keeps its "
            "other sign-in methods so it can enrol: one lost device must not lock "
            "an account out."
        ),
    )
    fresh_seconds: int = Field(
        default=900,
        gt=0,
        description="How recent a sign-in must be to add or remove a passkey.",
    )
    challenge_ttl_seconds: int = Field(default=300, gt=0, le=3600)
    step_up_ttl_seconds: int = Field(
        default=120,
        gt=0,
        le=900,
        description="How long a step-up proof may wait before it is redeemed.",
    )
    step_up_request_ttl_seconds: int = Field(
        default=900,
        gt=0,
        le=3600,
        description=(
            "How long a backend's step-up request stays confirmable; it must "
            "cover a sign-in on the way to the confirmation page."
        ),
    )

    @field_validator("rp_id")
    @classmethod
    def _check_rp_id(cls, rp_id: Optional[str]) -> Optional[str]:
        if rp_id is not None and (
            not rp_id or any(c in rp_id for c in "/:@ ") or rp_id != rp_id.lower()
        ):
            raise ValueError(
                f"[auth.passkeys] rp_id {rp_id!r} must be a lower-case host name "
                "(no scheme, port or path)"
            )
        return rp_id


class HandlesConfig(_StrictModel):
    """``[auth.handles]``: usernames, the public name of each account.

    On by default: every account gets a private default handle (its email's local
    part, then ``1``, ``2`` ...), confirms or changes it once, and from then on apps
    show it instead of the email. See :mod:`enlace_auth.handles`.
    """

    enabled: StrictBool = True
    reserved: list[str] = Field(
        default_factory=list,
        description=(
            "Names no account may take, on top of the built-in list "
            "(enlace_auth.handles.RESERVED) and the [auth.groups] names."
        ),
    )
    min_length: int = Field(default=3, ge=1, le=64)
    max_length: int = Field(default=30, ge=12, le=64)
    quarantine_days: float = Field(
        default=90,
        ge=0,
        description=(
            "How long a released name (after a rename or an account deletion) "
            "stays out of others' reach; a renamed one redirects meanwhile."
        ),
    )
    rename_cooldown_days: float = Field(
        default=30,
        ge=0,
        description="The least time between two renames (the first choice is free).",
    )
    display_name_max_length: int = Field(
        default=50,
        ge=1,
        le=200,
        description=(
            "Longest display name (the free-form name beside the handle), in "
            "characters."
        ),
    )
    check_per_minute: int = Field(
        default=120,
        ge=1,
        description="Availability checks per account per minute (as-you-type).",
    )
    screen: StrictBool = Field(
        default=True,
        description=(
            "Hold a chosen name that matches the offensive-words lists, or reads "
            "as the platform speaking, for an admin's review (never a refusal)."
        ),
    )
    screen_words: list[str] = Field(
        default_factory=list, description="Words to flag, on top of the lists."
    )
    screen_substrings: list[str] = Field(
        default_factory=list,
        description="Substrings to flag anywhere in a name (the platform's brand).",
    )
    screen_allow: list[str] = Field(
        default_factory=list, description="Names or tokens never flagged."
    )

    @model_validator(mode="after")
    def _check_lengths(self) -> "HandlesConfig":
        """Refuse lengths the default search could never satisfy (it would loop)."""
        from enlace_auth.handles.core import HandlePolicy

        HandlePolicy(min_length=self.min_length, max_length=self.max_length)
        return self


class ConditionsConfig(_StrictModel):
    """``[auth.conditions]``: what must be accepted before an app opens.

    Off unless ``enabled``. Needs the ``enlace_conditions`` package. See
    :mod:`enlace_auth.conditions`.
    """

    enabled: StrictBool = False
    sources: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "For each owner of conditions, the folder of its condition files: "
            "{notes = '/srv/notes/conditions'} declares the 'notes.*' ones."
        ),
    )
    rules: dict[str, dict[str, Any]] = Field(
        default_factory=dict,
        description=(
            "For each app, which conditions its paths ask for: [auth.conditions.rules."
            "notes] '/' = ['notes.terms'], '/family/' = {require = [...], offer = "
            "[...]}. Paths start where the app is mounted, and a rule holds under "
            "every prefix the app is served at. A deeper rule only adds."
        ),
    )
    subject_key_env: str = Field(
        default="ENLACE_CONDITIONS_KEY",
        description=(
            "Env var holding the key that turns an account into the name the ledger "
            "knows it by (32 characters or more). Never change it: every acceptance "
            "would be asked again, and a deleted account's older ones not found."
        ),
    )
    ask_ttl_seconds: int = Field(
        default=3600,
        gt=0,
        le=86400,
        description="How long the page that asks for the conditions stays usable.",
    )
    keep_facts: StrictBool = Field(
        default=False,
        description=(
            "Keep who accepted what (under a name that is no address, and without the "
            "act it was for) when an account is deleted. An account made again with "
            "that address has then accepted it."
        ),
    )


class AuthConfig(_StrictModel):
    """Platform-wide authentication configuration."""

    enabled: bool = False
    session_cookie_name: str = "enlace_session"
    session_max_age_seconds: int = 86400
    signing_key_env: str = "ENLACE_SIGNING_KEY"
    secure_cookies: bool = True
    cookie_domain: Optional[str] = Field(
        default=None,
        description=(
            "One sign-in for apps on sibling subdomains of this host (#94): "
            "sign-in cookies carry Domain=<cookie_domain>, an app host under it "
            "sends its visitors to sign in on it, and ?next= may name an https:// "
            "URL under it. Every host under it must be one the platform serves. "
            "Unset: host-only cookies, relative next only."
        ),
    )
    former_cookie_domains: list[str] = Field(
        default_factory=list,
        description=(
            "What cookie_domain was before it was changed or taken away. Signing in "
            "and signing out also end the cookies left there, which a browser would "
            "send before the new ones. Not for a domain below the new one: give "
            "session_cookie_name a new value then. Keep a domain here until the "
            "session_max_age_seconds of before the change have passed since the "
            "restart with it; then no cookie of it is left."
        ),
    )
    password_breach_check: bool = Field(
        default=False,
        description=(
            "Refuse a new password that appears in the Have I Been Pwned "
            "database (k-anonymity range query: only a 5-character hash prefix "
            "leaves the server; fails open if the service is unreachable). Off "
            "by default: it makes an outbound request when a password is set."
        ),
    )
    stores: StoreBackendConfig = Field(default_factory=StoreBackendConfig)
    user_store_limits: UserStoreLimits = Field(default_factory=UserStoreLimits)
    oauth: dict[str, OAuthProviderConfig] = Field(default_factory=dict)
    oauth_server: OAuthServerConfig = Field(default_factory=OAuthServerConfig)
    admin_emails: list[str] = Field(
        default_factory=list,
        description=(
            "Admin emails declared in platform.toml, so granting admin is a "
            "reviewable config change. Unioned with the admin_emails_env list."
        ),
    )

    @field_validator("cookie_domain")
    @classmethod
    def _check_cookie_domain(cls, domain: Optional[str]) -> Optional[str]:
        """A plain lower-case host name with a dot, or a clear error at load."""
        if domain is None:
            return None
        from enlace_auth.auth.cookie_policy import cookie_domain_problem

        if problem := cookie_domain_problem(domain):
            raise ValueError(f"[auth] cookie_domain: {problem}")
        return domain

    @field_validator("former_cookie_domains")
    @classmethod
    def _check_former_cookie_domains(cls, domains: list[str]) -> list[str]:
        """Each one could have been a ``cookie_domain``, or a clear error at load."""
        from enlace_auth.auth.cookie_policy import cookie_domain_problem

        for domain in domains:
            if problem := cookie_domain_problem(domain):
                raise ValueError(f"[auth] former_cookie_domains: {problem}")
        return domains

    @model_validator(mode="after")
    def _check_former_domains_can_be_cleared(self) -> "AuthConfig":
        """A browser takes no word about a cookie of a host below the one it is on."""
        from enlace_auth.auth.cookie_policy import former_problem

        for domain in self.former_cookie_domains:
            if problem := former_problem(domain, self.cookie_domain):
                raise ValueError(f"[auth] former_cookie_domains: {problem}")
        return self

    @field_validator("admin_emails")
    @classmethod
    def _check_admin_emails(cls, emails: list[str]) -> list[str]:
        """One address per entry: a typo would otherwise match nobody, silently."""
        for entry in emails:
            e = entry.strip()
            if e.count("@") != 1 or "," in e or any(c.isspace() for c in e):
                raise ValueError(
                    f"[auth] admin_emails: {entry!r} is not a single email address "
                    "(write one address per list entry)"
                )
        return emails

    admin_emails_env: str = Field(
        default="ENLACE_ADMIN_EMAILS",
        description=(
            "Env var holding a comma-separated list of admin emails. Admins "
            "see the dashboard at /_admin and can manage users. Unioned with "
            "admin_emails."
        ),
    )
    registration_open: bool = Field(
        default=False,
        description=(
            "Whether anyone can self-register via /auth/register or OAuth. "
            "When False (default), only emails listed in "
            "registration_allowlist_env can complete signup; everyone else "
            "gets 403. Admin emails are not self-registrable: create admin "
            "accounts with `enlace-auth add-user`. Existing users can always "
            "log in regardless of this setting."
        ),
    )
    registration_allowlist_env: str = Field(
        default="ENLACE_REGISTRATION_ALLOWLIST",
        description=(
            "Env var holding a comma-separated list of emails permitted to "
            "self-register (via /auth/register or OAuth callback) when "
            "registration_open is False. Admin emails are not implied: "
            "self-registration does not prove address ownership, so an admin "
            "address with no account would go to whoever claims it first."
        ),
    )

    signin_limits: SigninLimitsConfig = Field(default_factory=SigninLimitsConfig)
    signup: SignupConfig = Field(default_factory=SignupConfig)
    passkeys: PasskeysConfig = Field(default_factory=PasskeysConfig)
    handles: HandlesConfig = Field(default_factory=HandlesConfig)
    conditions: ConditionsConfig = Field(default_factory=ConditionsConfig)
    groups: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "Named lists of emails ([auth.groups] acme = [...]), referenced as "
            "'@acme' in an app's allowed_users and in a connector's "
            "resource_allowlist entry, so one audience is listed once. 'admins' "
            "is built in. See enlace_auth.groups."
        ),
    )
    rings: Optional[dict[str, list[str]]] = Field(
        default=None,
        description=(
            "Release rings, innermost first ([auth.rings] owner = ['@admins'], "
            "family = ['@family'], ..., everyone = ['*']); each contains the rings "
            "above it. An app's [features] names a ring per feature. Absent: owner "
            "(the admins) and everyone. See enlace_auth.features."
        ),
    )
    default_ring: Optional[str] = Field(
        default=None,
        description=(
            "The ring `feature = true` means in an app's [features]; default the "
            "innermost ring. What is not ready for everyone ships to this ring."
        ),
    )
    feature_resolvers: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Who decides an entry 'kind:value' of an app's [features]: "
            "[auth.feature_resolvers] tier = 'acme_billing.features:has_tier' names "
            "an object of a package the platform has installed, imported at start "
            "and called as (value, principal, (app, feature)) -> bool. It is told the "
            "address and the groups of whoever visits. See "
            "enlace_auth.features."
        ),
    )

    @field_validator("feature_resolvers")
    @classmethod
    def _check_feature_resolvers(cls, names: dict[str, str]) -> dict[str, str]:
        """Each one a kind of its own, and written ``module:object``."""
        return parse_resolver_names(names)

    @model_validator(mode="after")
    def _check_conditions_are_on(self) -> "AuthConfig":
        """Refuse a setting that names a condition while conditions are off."""
        if self.conditions.enabled:
            return self
        if self.signup.terms_condition is not None:
            raise ValueError(
                "[auth.signup] terms_condition names a condition, and "
                "[auth.conditions] is off: turn it on, or use terms_version"
            )
        if self.oauth_server.resource_conditions:
            raise ValueError(
                "[auth.oauth_server.resource_conditions] names conditions, and "
                "[auth.conditions] is off: turn it on, or remove the table"
            )
        return self

    @model_validator(mode="before")
    @classmethod
    def _expand_group_refs(cls, data: Any) -> Any:
        """Replace ``@name`` in each connector allowlist entry by its group's emails.

        Done before the allowlist is validated, so the authorization server, the admin
        dashboard and the doctor all read plain emails. An unknown group is an error,
        like every malformed allowlist entry. App ``allowed_users`` are expanded by the
        plugin (an unknown group there admits nobody rather than stopping every app).
        """
        if not isinstance(data, dict):
            return data
        groups = parse_groups(data.get("groups"))
        osc = data.get("oauth_server")
        if isinstance(osc, BaseModel):
            osc = osc.model_dump()
        if not isinstance(osc, dict) or not isinstance(
            osc.get("resource_allowlist"), dict
        ):
            return data
        allowlist = {
            resource: (
                expand_groups(
                    entries,
                    groups,
                    where=f"resource_allowlist[{resource!r}]",
                )
                if isinstance(entries, (list, tuple))
                else entries
            )
            for resource, entries in osc["resource_allowlist"].items()
        }
        return {**data, "oauth_server": {**osc, "resource_allowlist": allowlist}}

    @model_validator(mode="after")
    def _check_rings(self) -> "AuthConfig":
        """``[auth.rings]`` names only known groups, and ``default_ring`` a ring."""
        rings = parse_rings(self.rings, groups=self.groups)
        if self.default_ring is not None and self.default_ring not in rings:
            raise ValueError(
                f"[auth] default_ring = {self.default_ring!r} names no ring "
                f"(rings: {', '.join(rings)})"
            )
        return self

    @property
    def resolved_rings(self) -> dict[str, tuple[str, ...]]:
        """``{ring: audience}``, each ring containing the inner ones."""
        return parse_rings(self.rings, groups=self.groups)

    @property
    def resolved_default_ring(self) -> Optional[str]:
        """``default_ring``, else the innermost ring: what ``feature = true`` means."""
        return self.default_ring or next(iter(self.resolved_rings), None)

    @model_validator(mode="after")
    def _check_signup_alias(self) -> "AuthConfig":
        """``registration_open`` is the old name for ``[auth.signup] default = "open"``.

        Both written and disagreeing is refused rather than one silently winning.
        """
        if (
            self.registration_open
            and self.signup.default is not None
            and self.signup.default != "open"
        ):
            raise ValueError(
                "[auth] registration_open = true conflicts with [auth.signup] "
                f"default = {self.signup.default!r}; remove registration_open"
            )
        return self

    def signup_default(self) -> str:
        """The effective platform-wide sign-up policy."""
        if self.signup.default is not None:
            return self.signup.default
        return "open" if self.registration_open else "allowlist"


def coerce_auth_config(raw: Any) -> AuthConfig:
    """Accept dict / AuthConfig / None and return an AuthConfig.

    Used by the plugin so it can read whatever ``PlatformConfig`` happens to
    hold without forcing enlace to know about ``AuthConfig`` itself.
    """
    if raw is None:
        return AuthConfig()
    if isinstance(raw, AuthConfig):
        return raw
    if isinstance(raw, BaseModel):
        return AuthConfig(**raw.model_dump())
    return AuthConfig(**raw)


def coerce_stores_map(raw: Any) -> dict[str, StoreBackendConfig]:
    """Accept the loose ``config.stores`` dict and yield typed configs."""
    if not raw:
        return {}
    out: dict[str, StoreBackendConfig] = {}
    for k, v in dict(raw).items():
        if isinstance(v, StoreBackendConfig):
            out[k] = v
        elif isinstance(v, BaseModel):
            out[k] = StoreBackendConfig(**v.model_dump())
        else:
            out[k] = StoreBackendConfig(**v)
    return out
