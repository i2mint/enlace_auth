# enlace_auth.auth.oauth

OAuth2/OIDC login via Authlib.

Lazy import — `authlib` lives behind the `enlace[oauth]` extra. Providers
are configured in `platform.toml` under `[auth.oauth.{name}]` with
`client_id_env` / `client_secret_env` pointing at env vars (secrets never
in TOML). On callback we create a local session — the upstream tokens are
discarded because we use OAuth for identity only, not API access.

Two rules keep an OAuth login from being weaker than the account it opens:

- **The anti-CSRF state lives in a signed cookie** scoped to `/auth`
  (`_oauth_state_session()`). Authlib keeps the `state`, nonce and PKCE
  verifier in `request.session`; the plugin installs no Starlette
  `SessionMiddleware`, so this module supplies that session itself. A callback
  whose `state` was not issued to *this* browser is refused.
- **An identity is bound to the provider’s stable subject** (`sub`, or
  `tid`/`oid` for Microsoft, GitHub’s numeric `id`), recorded as
  `oauth_links[provider]` on the account. A later login must present the same
  subject, and opens that account whatever address the provider shows by then
  ([`enlace_auth.auth.identities`](enlace_auth.auth.identities.html.md#module-enlace_auth.auth.identities)); only an identity that no account is known to
  have is looked up by its address. The ID token says who it is; the userinfo endpoint
  is asked for an address only, and one that answers about somebody else ends the
  sign-in. A person may have two names (Microsoft’s `sub` and `tid`/`oid`): an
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
is mounted at `/auth` with no root path.

Built-in provider presets for Google and GitHub auto-fill the well-known
endpoints; other providers need explicit URLs in the config. A GitHub profile that
shows no address is signed in by the account’s primary verified one.

### Functions

| [`make_oauth_router`](#enlace_auth.auth.oauth.make_oauth_router)(\*, providers, ...[, ...])   | Build an OAuth router or return None if no providers are configured.                                                           |
|-------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------|
| [`provider_label`](#enlace_auth.auth.oauth.provider_label)(name)                           | The name of a provider as a person knows it.                                                                                   |
| [`ready_providers`](#enlace_auth.auth.oauth.ready_providers)(providers)                     | Those of *providers* whose client id and secret are in the environment: the ones the routes know, and the sign-in page offers. |
| [`unset_keys`](#enlace_auth.auth.oauth.unset_keys)(cfg)                                | The settings of *cfg* that name a variable which is not set.                                                                   |

### enlace_auth.auth.oauth.make_oauth_router(\*, providers, session_store, user_store, signing_key, cookie_name='enlace_session', session_max_age=86400, secure_cookies=True, cookie_domain=None, former_cookie_domains=(), can_register=<function <lambda>>, can_register_for_app=None, known_apps=(), on_created=None, terms_version=None, admin_emails=(), identities=None, state_cookie_name='enlace_oauth_state', state_max_age=600)

Build an OAuth router or return None if no providers are configured.

*state_cookie_name* / *state_max_age* name and bound the signed cookie that
carries Authlib’s per-login state between `/auth/login/{provider}` and the
callback (see the module docstring). It is only used when no Starlette
`SessionMiddleware` already provides `request.session`.

*cookie_domain* (`[auth] cookie_domain`, #94) goes on the session cookie
when the callback ran on that host or one under it. The session cookies left on
*former_cookie_domains* end then.

*next* (`/auth/login/{provider}?next=`, #85) travels in the signed state
cookie. At the callback it names the app the person is signing in to: when
it resolves to one of *known_apps* and *can_register_for_app*
`(email, app)` is given, that app’s sign-up policy decides a first
sign-in (an `open` app can create an account while the default stays
`closed`), otherwise *can_register* does. A successful callback with a
`next` answers a 303 to it (passed through `safe_next()` again);
without one it answers the JSON it always did. The provider-verified-email
requirement is unchanged.

A refused callback is what the person sees, so a browser gets a page: what
happened, what to do, in its language, and the way back to the sign-in page (with
its `next`). Whoever does not ask for HTML gets the JSON it always did.

*terms_version* is stored on each account made, as the terms there were then; or it
is called to say which they are, when the account is made.

*admin_emails* may create their account by a first sign-in, whatever
*can_register* says, but only when the provider itself verified the address
(`_email_verified_by_provider()`). That is the one self-service way to
set up an admin who never uses a password: `/auth/register` cannot prove
ownership and refuses admin addresses (i2mint/enlace_auth#38).

*identities* finds the account of a person whose address at the provider changed.
It learns an identity when it signs in with the account’s own address, verified by
the provider: until then its account is found by its address. The default is kept
in memory, by this process alone: pass one over a store that lasts, and give the
same one to [`enlace_auth.auth.accounts.make_account_deleter()`](enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_deleter).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[`APIRouter`]

### enlace_auth.auth.oauth.provider_label(name)

The name of a provider as a person knows it.

```pycon
>>> provider_label("github"), provider_label("google")
('GitHub', 'Google')
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.oauth.ready_providers(providers)

Those of *providers* whose client id and secret are in the environment: the ones
the routes know, and the sign-in page offers. None without Authlib.

```pycon
>>> ready_providers({"google": OAuthProviderConfig(
...     client_id_env="NOT_SET_ID", client_secret_env="NOT_SET_SECRET")})
{}
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`OAuthProviderConfig`](enlace_auth.config.html.md#enlace_auth.config.OAuthProviderConfig)]

### enlace_auth.auth.oauth.unset_keys(cfg)

The settings of *cfg* that name a variable which is not set.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]
