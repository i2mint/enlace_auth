# enlace_auth.config

Auth-side configuration models.

These were originally in `enlace.base`. They have moved here because they
describe the auth subsystem’s behavior, not the platform’s composition. enlace
itself no longer imports anything from here; `enlace_auth.plugin` reads them
off `PlatformConfig` via `getattr(config, "auth", None)` and the loose
`stores` mapping.

The TOML loader in `enlace.base.PlatformConfig.from_toml` accepts
`[auth.*]` and `[stores.*]` tables and forwards them through the model;
we just deserialize them into typed objects here when the plugin runs.

### Module Attributes

| [`SignupMode`](#enlace_auth.config.SignupMode)                | nobody, the listed addresses, the invited addresses (an allowlisted address counts as invited), or anyone.   |
|----------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| [`PEOPLE_BEHIND_ONE_ADDRESS`](#enlace_auth.config.PEOPLE_BEHIND_ONE_ADDRESS) | how many people a limit per client address leaves room for.                                                  |

### Functions

| [`coerce_auth_config`](#enlace_auth.config.coerce_auth_config)(raw)   | Accept dict / AuthConfig / None and return an AuthConfig.      |
|----------------------------------------------------------------------------|----------------------------------------------------------------|
| [`coerce_stores_map`](#enlace_auth.config.coerce_stores_map)(raw)    | Accept the loose `config.stores` dict and yield typed configs. |

### Classes

| [`AuthConfig`](#enlace_auth.config.AuthConfig)(\*[, enabled, ...])                     | Platform-wide authentication configuration.                                 |
|-----------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`ConditionsConfig`](#enlace_auth.config.ConditionsConfig)(\*[, enabled, sources, ...])      | `[auth.conditions]`: what must be accepted before an app opens.             |
| [`HandlesConfig`](#enlace_auth.config.HandlesConfig)(\*[, enabled, reserved, ...])        | `[auth.handles]`: usernames, the public name of each account.               |
| [`OAuthProviderConfig`](#enlace_auth.config.OAuthProviderConfig)(\*, client_id_env, ...[, ...]) | Configuration for a single OAuth2/OIDC provider.                            |
| [`OAuthServerConfig`](#enlace_auth.config.OAuthServerConfig)(\*[, enabled, issuer, ...])      | OAuth 2.1 authorization-server settings (for MCP connectors).               |
| [`PasskeysConfig`](#enlace_auth.config.PasskeysConfig)(\*[, enabled, rp_id, rp_name, ...]) | `[auth.passkeys]`: sign-in and step-up confirmation by passkey (WebAuthn).  |
| [`SigninLimitsConfig`](#enlace_auth.config.SigninLimitsConfig)(\*[, window_seconds, ...])      | How many wrong passwords one client may send (`[auth.signin_limits]`).      |
| [`SignupConfig`](#enlace_auth.config.SignupConfig)(\*[, default, apps, allowlist, ...])  | Self-service sign-up and email-code sign-in (`[auth.signup]`).              |
| [`SignupLimitsConfig`](#enlace_auth.config.SignupLimitsConfig)(\*[, window_seconds, ...])      | Rate limits on the endpoints that send mail or check a code.                |
| [`StoreBackendConfig`](#enlace_auth.config.StoreBackendConfig)(\*[, backend, path])            | Backend configuration for a MutableMapping-backed store.                    |
| [`UserStoreLimits`](#enlace_auth.config.UserStoreLimits)(\*[, max_value_bytes, ...])        | Per user and app limits on `/api/{app}/store` (`[auth.user_store_limits]`). |

### *class* enlace_auth.config.AuthConfig(\*, enabled=False, session_cookie_name='enlace_session', session_max_age_seconds=86400, signing_key_env='ENLACE_SIGNING_KEY', secure_cookies=True, cookie_domain=None, former_cookie_domains=<factory>, password_breach_check=False, stores=<factory>, user_store_limits=<factory>, oauth=<factory>, oauth_server=<factory>, admin_emails=<factory>, admin_emails_env='ENLACE_ADMIN_EMAILS', registration_open=False, registration_allowlist_env='ENLACE_REGISTRATION_ALLOWLIST', signin_limits=<factory>, signup=<factory>, passkeys=<factory>, handles=<factory>, conditions=<factory>, groups=<factory>, rings=None, default_ring=None, feature_resolvers=<factory>)

Bases: `_StrictModel`

Platform-wide authentication configuration.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

#### *property* resolved_default_ring *: [Optional](https://docs.python.org/3/library/typing.html#typing.Optional)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]*

what `feature = true` means.

* **Type:**
  `default_ring`, else the innermost ring

#### *property* resolved_rings *: [dict](https://docs.python.org/3/builtins/stdtypes.html#dict)[[str](https://docs.python.org/3/builtins/stdtypes.html#str), [tuple](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[str](https://docs.python.org/3/builtins/stdtypes.html#str), ...]]*

`{ring: audience}`, each ring containing the inner ones.

#### signup_default()

The effective platform-wide sign-up policy.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### *class* enlace_auth.config.ConditionsConfig(\*, enabled=False, sources=<factory>, rules=<factory>, subject_key_env='ENLACE_CONDITIONS_KEY', ask_ttl_seconds=3600, keep_facts=False)

Bases: `_StrictModel`

`[auth.conditions]`: what must be accepted before an app opens.

Off unless `enabled`. Needs the `enlace_conditions` package. See
[`enlace_auth.conditions`](enlace_auth.conditions.html.md#module-enlace_auth.conditions).

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.HandlesConfig(\*, enabled=True, reserved=<factory>, min_length=3, max_length=30, quarantine_days=90, rename_cooldown_days=30, display_name_max_length=50, check_per_minute=120, screen=True, screen_words=<factory>, screen_substrings=<factory>, screen_allow=<factory>)

Bases: `_StrictModel`

`[auth.handles]`: usernames, the public name of each account.

On by default: every account gets a private default handle (its email’s local
part, then `1`, `2` …), confirms or changes it once, and from then on apps
show it instead of the email. See [`enlace_auth.handles`](enlace_auth.handles.html.md#module-enlace_auth.handles).

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.OAuthProviderConfig(\*, client_id_env, client_secret_env, scopes=<factory>, authorize_url=None, token_url=None, userinfo_url=None, server_metadata_url=None, trust_unverified_email=False)

Bases: `_StrictModel`

Configuration for a single OAuth2/OIDC provider.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.OAuthServerConfig(\*, enabled=False, issuer=None, key_dir='~/.enlace/oauth_keys', access_token_ttl_seconds=3600, refresh_token_ttl_seconds=2592000, refresh_reuse_grace_seconds=60, refresh_reuse_detection_seconds=86400, refresh_family_max_lifetime_seconds=7776000, client_ttl_seconds=15552000, code_ttl_seconds=120, consent_ttl_seconds=600, scopes_supported=<factory>, require_consent=True, resource_allowlist=<factory>, allow_unlisted_resources=False, resource_display_names=<factory>, resource_conditions=<factory>)

Bases: `_StrictModel`

OAuth 2.1 authorization-server settings (for MCP connectors).

When `enabled`, `enlace_auth` issues signed JWT access tokens that a
Claude.ai custom connector validates — reusing the platform user store and
session login. See [`enlace_auth.auth.oauth_server`](enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server).

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### enlace_auth.config.PEOPLE_BEHIND_ONE_ADDRESS *= 30*

how many people a limit per client address leaves room for.

* **Type:**
  A class or an office

### *class* enlace_auth.config.PasskeysConfig(\*, enabled=False, rp_id=None, rp_name=None, origins=<factory>, required=<factory>, enforce_from=2, fresh_seconds=900, challenge_ttl_seconds=300, step_up_ttl_seconds=120, step_up_request_ttl_seconds=900)

Bases: `_StrictModel`

`[auth.passkeys]`: sign-in and step-up confirmation by passkey (WebAuthn).

Off unless `enabled`. See
[`enlace_auth.passkeys`](enlace_auth.passkeys.html.md#module-enlace_auth.passkeys).

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.SigninLimitsConfig(`*`, window_seconds=300, failures_per_account=10, failures_per_shared_app=100, failures_per_address=None)

Bases: `_StrictModel`

How many wrong passwords one client may send (`[auth.signin_limits]`).

Counted per client address AND account (or shared-password app) together, so that
nobody can shut the owner of an account out from elsewhere; a browser already signed
in to the account has a count of its own. Right passwords are not counted. What one
address may send for all accounts together is `failures_per_address`. Behind a
proxy, `[platform] trusted_proxies` (or `trust_unix_socket`) tells one client
from another, unless the server already does (uvicorn’s `--forwarded-allow-ips`):
with neither they all share one count per account.

#### *property* address_limit *: [int](https://docs.python.org/3/builtins/functions.html#int)*

`failures_per_address`, or as many as a room of 30 people can use up, each
at an account of their own; never below 300, so that a strict limit per account
does not shut a room out for its typos.

```pycon
>>> SigninLimitsConfig().address_limit
300
>>> SigninLimitsConfig(failures_per_account=20).address_limit
600
>>> SigninLimitsConfig(failures_per_address=1000).address_limit
1000
```

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.SignupConfig(\*, default=None, apps=<factory>, allowlist=<factory>, email_code=None, code_ttl_seconds=600, max_attempts=3, bot_min_seconds=2.0, privacy_url=None, terms_url=None, terms_version=None, terms_condition=None, limits=<factory>)

Bases: `_StrictModel`

Self-service sign-up and email-code sign-in (`[auth.signup]`).

The account is platform-wide; *where* it may be created is per app. Which
apps an account may open is still decided by each app’s `access` and
`allowed_users`, never by this table. Note what that means: a
`protected:user` app with an empty `allowed_users` opens to *every*
account, so any non-closed policy opens it to whoever signs up. Give such an
app an `allowed_users` list (`["@admins"]` at least) before opening
sign-up anywhere; `enlace doctor` fails until you do.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.SignupLimitsConfig(`*`, window_seconds=3600, mail_per_address=5, mail_per_ip=20, mail_global=500, verify_per_address=10, verify_per_ip=50, verify_global=300)

Bases: `_StrictModel`

Rate limits on the endpoints that send mail or check a code.

Each is a count per `window_seconds`. “address” is the target email, “ip”
the client address the ASGI server reports (uvicorn rewrites it from the
proxy’s `X-Forwarded-For` when the proxy is in `forwarded_allow_ips`).

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### enlace_auth.config.SignupMode

nobody, the listed addresses, the
invited addresses (an allowlisted address counts as invited), or anyone.

* **Type:**
  Who may create an account from an app

alias of [`Literal`](https://docs.python.org/3/library/typing.html#typing.Literal)[‘closed’, ‘allowlist’, ‘invite’, ‘open’]

### *class* enlace_auth.config.StoreBackendConfig(`*`, backend='file', path='~/.enlace/platform_store')

Bases: `_StrictModel`

Backend configuration for a MutableMapping-backed store.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.UserStoreLimits(`*`, max_value_bytes=1000000, max_keys=10000, max_total_bytes=50000000)

Bases: `_StrictModel`

Per user and app limits on `/api/{app}/store` (`[auth.user_store_limits]`).

A write past one answers 413 naming it. `0` lifts a limit.

#### as_router_kwargs()

The `make_store_router` keywords: `0` becomes `None` (no limit).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### enlace_auth.config.coerce_auth_config(raw)

Accept dict / AuthConfig / None and return an AuthConfig.

Used by the plugin so it can read whatever `PlatformConfig` happens to
hold without forcing enlace to know about `AuthConfig` itself.

* **Return type:**
  [`AuthConfig`](#enlace_auth.config.AuthConfig)

### enlace_auth.config.coerce_stores_map(raw)

Accept the loose `config.stores` dict and yield typed configs.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`StoreBackendConfig`](#enlace_auth.config.StoreBackendConfig)]
