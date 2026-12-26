# enlace_auth

Authentication layer for the [enlace](https://github.com/i2mint/enlace) multi-app platform: sessions, CSRF, admin dashboard, per-user stores, owner-granted shares, runtime access grants, OAuth2/OIDC login, and an OAuth 2.1 authorization server for MCP connectors. enlace itself is auth-agnostic; this package plugs in at compose time through `build_backend(config, plugins=[enlace_auth.plugin])`. It is the security boundary for every app on the platform, so treat a behavior change here as a security change.

## Run the tests

```bash
uv venv -q .venv && . .venv/bin/activate
uv pip install -q -e ".[dev,oauth]" pip
python -m pytest -q --doctest-modules enlace_auth tests
```

CI installs the `dev` extra (`[tool.wads.ci.install]`): without `httpx` and `authlib` the TestClient-based tests fail at collection. Python 3.10 and 3.12 are tested. Lint with `ruff check` and `ruff format`; CI reformats after merge and bumps the version itself, so do not edit `version` in `pyproject.toml`.

## Architecture

- `plugin.py` is the only wiring point. `wire(app, config)` builds the stores, routers and middleware. It is a no-op when `config.auth.enabled` is false. Order of execution per request: `PlatformAuthMiddleware` (outermost) -> `StoreInjectionMiddleware` -> `CSRFMiddleware` -> app.
- `auth/middleware.py` holds `PlatformAuthMiddleware` (access rule by longest route prefix, deny by default) and `CSRFMiddleware` (signed double-submit). Both are pure ASGI. Never use `BaseHTTPMiddleware`.
- `auth/routes.py` is `/auth/*`. `auth/pages.py` is the sign-in HTML. `auth/link_previews.py` is what that page may say about the gated page asked for: only pages an app lists by name, read once at startup, looked up and never opened. `auth/oauth.py` is OAuth login; `auth/identities.py` finds the account an outside identity is linked to, an index that is always checked against the account's own `oauth_links`. `auth/oauth_server.py` is the connector authorization server. `auth/share_routes.py` is `/auth/shares/*`.
- `auth/cookie_policy.py`: `SessionCookies` is the one reader (and writer) of the session cookie: the FIRST cookie of the name, as the gate reads it. Never `request.cookies.get(...)` for a sign-in or CSRF cookie: Starlette keeps the last.
- `auth/sessions.py`, `grants.py`, `shares.py`, `reset_tokens.py`, `revocation.py` are storage-backed state, each over a `MutableMapping` (see `stores/backends.py`). Tests use plain dicts or the file backend under `tmp_path`.
- `signup/` is self-service sign-up: `routes.py` (`/auth/email/*`, the verify-first `/auth/register`, `/auth/account/delete`), `policy.py` (per-app `[auth.signup]` modes, invitations), `codes.py` (hashed one-time codes), `botcheck.py`, `texts.py` (French and English copy). `ratelimit.py` at the package root imports nothing from enlace_auth (extraction candidate: i2mint/enlace#111), and its `RateLimits` holds every count of the platform in one store, under names made with the signing key: a key that names an account is an `AccountKey`, so that the account's deletion finds it; client IPs come from `enlace.ratelimit.client_address`.
- `passkeys/` is WebAuthn (py_webauthn, a dependency imported on first use): `core.py` (ceremonies, stateless HMAC challenges, the step-up proof, `PasskeyPolicy`; no web imports), `routes.py` (`/auth/passkeys/*`), `pages.py` + `passkeys.js` (the browser side). The policy is enforced in `accounts.open_session` through `SessionStore(admit=)`: every sign-in path passes its `method=`. Tests drive a software authenticator (`tests/passkey_helpers.py`).
- `conditions/` is the gate's third answer, "yes, once you accept these" (`[auth.conditions]`, off by default): `service.py` (settings to `AppConditions.check`, asked by the gate after `is_user_allowed`; the signed `Ask`), `routes.py` (`/auth/conditions*`; the page and `/auth/conditions/asked`, its JSON twin, are made from one function), `pages.py`, `backend.py` (`require_conditions`, `require_purposes`, `require_use` for what is asked each time, and `request.state.conditions` for an app's own code; the gate answers for it, in place of the app's 403), `connectors.py` (`[auth.oauth_server.resource_conditions]`: asked by the authorization server at the consent page and at each token), `admin.py` (`/_admin/api/papers`: an agreement signed on paper, recorded by an admin; nothing there changes or removes one). What a condition is, and the ledger, belong to `enlace_conditions`, imported only when this is on. No route may take a path and say what it asks for. An account is named to the ledger by its key exactly as stored; every deletion passes `forget_conditions=make_forgetter(...)`, also while this is off. `tests/test_conditions.py` needs that package and is skipped without it (CI has none until it is published): run it with the package's checkout on `PYTHONPATH`. `tests/test_conditions_gate.py` runs everywhere.
- `admin/routes.py` is `/_admin/api/*` and the dashboard page (`admin/static/index.html`). `appmeta.py` is the launcher-metadata overlay. `stores/` is the per-user store (`request.state.store`); `stores/saves.py` keeps the ids of a value's last writes (`X-Saves`), written before the value, so that what it cannot tell reads as "not known" and never as "not stored".
- `refusals.py`: every router says `route_class=RefusalRoute` (a test looks). A 422 of FastAPI then names the field and leaves the value out: it may be a password, and `NaN` made a 500 of the answer. Half a character (`"\ud800"`) in a JSON body is refused before the route sees it. A route that reads `request.body()` itself has to look for both.
- A password that anybody may send is checked through `_matches` in `auth/routes.py`: it limits failures (`[auth.signin_limits]`, `ratelimit.FailureLimit`) and runs in a small pool of threads (`passwords.in_password_thread`). Never call `verify_password` in a route directly.
- `emails.py` is the single normal form for an address. Compare addresses only through it (`normalize_email`, `account_spellings`); an account key from an untrusted party is compared exactly as stored.
- `diagnostics.py` holds the doctor checks that `enlace doctor` discovers. `__main__.py` is the `enlace-auth` CLI (`python -m enlace_auth --help`).

## Conventions that bite

- Fail closed. An unknown access level, an unlisted connector resource, an app with no shared password all deny.
- `enlace.access.is_user_allowed` is the one predicate for "may this user open this app". The gate and the launcher both call it. Do not fork it.
- Every state-changing request needs the `X-CSRF-Token` header from `GET /auth/csrf`. The CSRF cookie is minted only on `/auth`, `/_admin` and `protected:*` app prefixes (`mint_prefixes`), never on public pages (#31). A test that needs a token calls `/auth/csrf`, not an arbitrary GET.
- An account record is written only through `add_account`, `revise_account` and `set_disabled` (`auth/accounts.py`), which hold the store's lock (`locks.py`): never write back a copy read earlier. Do what is slow first, and re-check in the change what was decided before it. A sign-in that proved something tells `open_session` how to check it again (`still=`).
- A file being written is named so that no key can name it (`stores/backends.py`, `is_temp_name`). Never hide a file by a name `sanitize_key` accepts: it escapes the limits, the listing and the erasure of an account.
- A deletion holds the address until every step went through (`make_account_deleter`, `AddressHeld`): a store that keeps something under an account's address gets a step there, which raises when it cannot do its work and may be run twice. What writes such a thing asks again after the write whether the account is there, and takes it back if not.
- A credential change must end sessions and connector refresh families together: route it through `on_credentials_changed` (`auth/revocation.py`).
- What may be used once is claimed (`_make_file_claim`, `claim_once=`), then deleted. Deleting alone is no claim: on macOS, several processes that unlink one file at once are all told that they did.
- What a person reads is in a table, in English and French (`signup/texts.py`, `passkeys/texts.py`, `handles/texts.py`, `conditions/pages.py`), never in a script. A sentence the server refuses with needs its line in `signup/texts.py` (`_SERVER_FR_ABOUT`; `{}` for a value), and the page shows it through `said()`: `tests/test_pages_in_french.py` reads the code and fails without it. A refusal of `auth/oauth.py` needs one in `_OUTSIDE` there, which its page shows (`tests/test_oauth_refused_page.py` checks).
- Tests build a real platform: write apps into `tmp_path`, `discover_apps`, `build_backend(config, plugins=[auth_plugin])`, `TestClient`. Copy a nearby test (`tests/test_csrf_scope.py` is the smallest) rather than mocking the middleware.
- A bug fix lands with a test that fails first. Security-relevant changes also get a test for the unchanged denial path.

## Skills

Consumer skill (ships with the wheel): `enlace_auth/data/skills/enlace-auth-usage`. Developer skill: `skills/enlace-auth-dev`. `.claude/skills/` holds relative symlinks to both.
