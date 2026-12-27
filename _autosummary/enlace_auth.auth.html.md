# enlace_auth.auth

Authentication subsystem for enlace.

Apps never import from here. The contract exposed to mounted apps is just
`request.state.user_id` and (optionally) `request.state.user_email`.

Public helpers:

- `PlatformAuthMiddleware` — pure-ASGI auth middleware.
- `CSRFMiddleware` — signed double-submit CSRF.
- `SessionStore` — MutableMapping-backed session storage.
- `GrantStore` — MutableMapping-backed runtime per-app access grants.
- `ShareLinkStore` — time-limited read-only share links (hashed tokens).
- `ShareStore` — owner-granted data shares (who may act on whose per-user data).
- `hash_password` / `verify_password` — argon2id helpers.
- `make_auth_router` — FastAPI router for `/auth/*` endpoints.

### Functions

| [`hash_password`](#enlace_auth.auth.hash_password)(password)                         | Return an argon2id hash string for `password`.                     |
|--------------------------------------------------------------------------------------------------|--------------------------------------------------------------------|
| [`make_auth_router`](#enlace_auth.auth.make_auth_router)(\*, session_store, ...[, ...]) | Build a FastAPI router exposing `/auth/*` endpoints.               |
| [`parse_expires_at`](#enlace_auth.auth.parse_expires_at)(value, \*[, now])              | Coerce a user-supplied expiry into epoch seconds (UTC), or `None`. |
| [`sign_cookie`](#enlace_auth.auth.sign_cookie)(value, signing_key, \*[, salt])     | Return a signed, URL-safe token carrying `value`.                  |
| [`verify_cookie`](#enlace_auth.auth.verify_cookie)(token, signing_key, \*[, ...])    | Return the original value iff the token is valid and unexpired.    |
| [`verify_password`](#enlace_auth.auth.verify_password)(hashed, password)               | Return True iff `password` matches the stored `hashed` value.      |

### Classes

| [`AccessRule`](#enlace_auth.auth.AccessRule)(prefix, level, app_id[, ...])           | Auth policy for a single mount prefix.                              |
|-----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------|
| [`CSRFMiddleware`](#enlace_auth.auth.CSRFMiddleware)(app, \*, signing_key[, ...])        | Signed double-submit CSRF for state-changing requests.              |
| [`GrantStore`](#enlace_auth.auth.GrantStore)(backend, \*[, root])                    | Thin adapter over a `MutableMapping` that speaks grant semantics.   |
| [`PlatformAuthMiddleware`](#enlace_auth.auth.PlatformAuthMiddleware)(app, \*, access_rules, ...) | Pure-ASGI auth middleware.                                          |
| [`SessionStore`](#enlace_auth.auth.SessionStore)(store, \*[, max_age, ...])            | Thin adapter around a MutableMapping that speaks session semantics. |
| [`ShareLinkStore`](#enlace_auth.auth.ShareLinkStore)(backend, \*[, account_exists])      | Share-link semantics over a `MutableMapping` (`backend`).           |
| [`ShareStore`](#enlace_auth.auth.ShareStore)(backend, \*[, root, ...])               | Share semantics over a `MutableMapping`.                            |

### Exceptions

| [`ShareError`](#enlace_auth.auth.ShareError)(message, \*[, code])   | An invalid share.   |
|------------------------------------------------------------------------------------|---------------------|

### *class* enlace_auth.auth.AccessRule(prefix, level, app_id, shared_password_hash=None, allowed_users=(), deny_signed_in=True)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Auth policy for a single mount prefix.

### *class* enlace_auth.auth.CSRFMiddleware(app, `*`, signing_key, cookie_name='enlace_csrf', header_name='X-CSRF-Token', exempt_prefixes=('/auth/callback', '/auth/login/', '/api/'), exempt_mounts=mappingproxy({}), enforce_prefixes=(), mint_prefixes=None, mint_never=(), secure=False)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Signed double-submit CSRF for state-changing requests.

On safe-method requests, sets an `enlace_csrf` cookie if one isn’t
present. On state-changing requests, requires the cookie and an
`X-CSRF-Token` header to match after signature verification.

`mint_prefixes` narrows *where* the cookie is set (not where the check
runs): a request outside every prefix never receives one. The default,
`None`, mints on every safe request. The platform plugin passes the
places a state-changing request can follow, so a `public` app’s pages
set no cookie (i2mint/enlace_auth#31).

Exempt paths skip the check entirely. Defaults exempt sub-app APIs
under `/api/` because the `enlace_session` cookie is `SameSite=Lax`:
a cross-site POST from an attacker site arrives without credentials and
is rejected by PlatformAuthMiddleware regardless of CSRF. This keeps
pre-enlace apps working out of the box without each having to implement
the `/auth/csrf` double-submit flow. The auth endpoints themselves
(`/auth/login`, `/auth/register`, `/auth/logout`) stay protected.

### *class* enlace_auth.auth.GrantStore(backend, `*`, root=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Thin adapter over a `MutableMapping` that speaks grant semantics.

* **Parameters:**
  * **backend** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – the per-name store (e.g. `factory("grants")`).
  * **root** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Path`](https://docs.python.org/3/library/pathlib.html#pathlib.Path)]) – the resolved filesystem directory backing `backend`
    (`.../grants`). Used ONLY for efficient per-app listing
    (`root/{app_id}/*`). All reads/writes go through `backend` so the
    storage codec stays in one place. When `None` (e.g. a dict backend
    in tests), listing falls back to filtering the backend’s keys.

#### active_emails_for_app(app_id, `*`, now=None)

The currently-active granted emails for `app_id` (hot path).

Each in both canonical spellings, so a grant written with a punycode
domain admits the account keyed in Unicode, and vice versa.

* **Return type:**
  [`set`](https://docs.python.org/3/builtins/stdtypes.html#set)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### grant(app_id, email, `*`, expires_at=None, granted_by=None, note=None, now=None)

Create or replace a grant. `expires_at` is epoch seconds UTC or None.

Use [`parse_expires_at()`](#enlace_auth.auth.parse_expires_at) to turn a date/ISO string into `expires_at`
before calling this.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### list_all()

All grant records across all apps. Admin-only / infrequent.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### remove_exact(app_id, email)

Remove the grant stored under exactly *email*; True if there was one.

Unlike [`revoke()`](#enlace_auth.auth.GrantStore.revoke), the other spelling of the address is left alone:
it may be a distinct account (account deletion uses this).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### revoke(app_id, email)

Remove the grant to *email* in both spellings; return the emails removed.

Empty (falsy) when there was none. Two entries may be two distinct
accounts (an OAuth account keyed in punycode, a registered one keyed in
Unicode), which is why the caller is told which.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.auth.PlatformAuthMiddleware(app, `*`, access_rules, session_store, signing_key, cookie_name='enlace_session', max_age=86400, auth_path_prefix='/auth', login_redirect_path='/', shared_login_path=None, dynamic_allowed_users=None, cookie_domain=None, groups_of=None, features_of=None, conditions=None, has_link_preview=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Pure-ASGI auth middleware. See module docstring for behavior.

### *class* enlace_auth.auth.SessionStore(store, `*`, max_age=None, sweep_batch=100, sweep_interval=3600.0, sign_ins=None, admit=None, usable=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Thin adapter around a MutableMapping that speaks session semantics.

#### create(user_id, email=None, `*`, method=None, admitted=True)

Make a session, and return its id.

`admitted=False` when the sign-in may still be refused: it is then for the
caller to [`note_sign_in()`](#enlace_auth.auth.SessionStore.note_sign_in) once it is not.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### forget_sign_in(user)

Take back what [`note_sign_in()`](#enlace_auth.auth.SessionStore.note_sign_in) wrote, for an account that is gone.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### last_sign_in(user)

When *user* last opened a session (epoch seconds), if recorded.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`float`](https://docs.python.org/3/builtins/functions.html#float)]

#### note_sign_in(user)

Remember that *user* signed in now ([`last_sign_in()`](#enlace_auth.auth.SessionStore.last_sign_in)).

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### revoke_user(user, `*`, keep=None, exact=False)

Delete every session belonging to *user*; return how many went.

A session is matched on its `user_id` or its `email`,
case-insensitively (emails are the platform’s user ids, and a record
written before lower-casing was consistent must still be caught).
*keep* names one session id to spare – the browser that just changed
its own password stays signed in while every other copy of the
account is logged out.
*exact* matches letter for letter: for an account whose key reads, but for
capitals or spaces, as another account’s.

Call this whenever an account’s credentials change hands: deletion,
an admin password reset, a self-service change, a reset-link redemption.
Without it a session outlives the change for the full cookie lifetime.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### sweep_expired(`*`, now=None)

Delete up to *sweep_batch* records older than *max_age*; return count.

No-op without a *max_age*. A cursor carries the position across calls
(wrapping at the end) so successive sweeps walk the whole store. A
record without a numeric `created_at` is left alone.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

### *exception* enlace_auth.auth.ShareError(message, `*`, code='invalid')

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

An invalid share. `code` says which: `"no_account"`, `"no_share"`,
`"wider"` (it reaches more, or allows more, than was asked), `"expired"` or
`"invalid"`.

### *class* enlace_auth.auth.ShareLinkStore(backend, `*`, account_exists=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Share-link semantics over a `MutableMapping` (`backend`).

With `account_exists` (`email -> bool`), no link is made for an owner without an
account, nor left behind for one deleted meanwhile.

#### create(app_id, owner, `*`, expires_at, prefixes=None, label=None, now=None)

Mint a link: `(token, record)`. The token is shown once and not stored.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### granted(app_id, owner, `*`, now=None)

The links `owner` made in `app_id`, each with `"active"` (no token).

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### remove_account(email)

Delete every link `email` made. Returns how many.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### resolve(app_id, token, `*`, now=None)

The record a live token opens in `app_id`, else `None` (fail closed).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### revoke(app_id, owner, link_id)

Delete `owner`’s link `link_id` in `app_id`; whether there was one.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### *class* enlace_auth.auth.ShareStore(backend, `*`, root=None, account_exists=None, links=None, lock=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Share semantics over a `MutableMapping`.

* **Parameters:**
  * **backend** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – the per-name store (e.g. `factory("shares")`).
  * **root** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Path`](https://docs.python.org/3/library/pathlib.html#pathlib.Path)]) – the filesystem directory backing `backend`, used only to list one
    app’s shares without scanning every key (as `GrantStore` does).
    `None` (a dict backend in tests) falls back to filtering all keys.
  * **account_exists** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `email -> bool`. When given, [`share()`](#enlace_auth.auth.ShareStore.share) refuses an
    owner or grantee with no account. `None` skips the check (tests).
  * **lock** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]]) – held from the read to the write of every change. The default holds in this
    process only; the platform’s is `shares_lock()`.

#### access(app_id, owner, grantee, `*`, now=None)

`"rw"`, `"ro"` or `None`: what `grantee` may do with the data.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### add_prefix(app_id, owner, grantee, prefix, `*`, access=None, now=None)

Let the share reach one more prefix; its other fields stay as they are.

Two at once are both kept. A share of the whole store stays one. Where there is
no share, one of this prefix is made with *access*.

A [`ShareError`](#enlace_auth.auth.ShareError) without *access* where there is no share (`"no_share"`),
when the share has expired (`"expired"`: nobody would reach the prefix), and
when *access* is `"ro"` and the share allows writing (`"wider"`): one share
has one access, and the prefix would be given with more than was asked.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### granted(app_id, owner, `*`, now=None)

Every share `owner` made in `app_id`, each with `"active"`.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### list_all()

Every share in every app. Admin-only, infrequent.

Only genuine records are listed (see `_is_genuine()`): a record that is
damaged, or disagrees with its key, grants nothing, and callers can index
`app_id`, `owner` and `grantee` on what they get.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### received(app_id, grantee, `*`, now=None)

The **active** shares made to `grantee` in `app_id` that reach
something.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### remove_account(email, `*`, exact=False)

Delete every share `email` is part of, either side. Returns how many.

Anything stored under a key `{app_id}/{owner}/{grantee}` that names
`email` goes, whatever the record holds (a damaged or null record
included), and so does a complete record whose fields name `email`.
Account deletion never raises on a damaged record.

Shares are kept under the address in lower case. *exact* takes *email* as it is,
for an account whose key reads as another account’s: those are the other’s.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### remove_prefix(app_id, owner, grantee, prefix)

Take one prefix out of the share.

Without its last one it reaches nothing, and stays until it is revoked: a
[`share()`](#enlace_auth.auth.ShareStore.share) that says no prefixes keeps those there are, and with no share to
keep them from, it would open the whole store.

A [`ShareError`](#enlace_auth.auth.ShareError) when the grantee would reach *prefix* all the same
(`"wider"`), and when it is not one of the share’s (`"no_share"`).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### revoke(app_id, owner, grantee, `*`, widen_owner=False, widen_grantee=False, first_only=False)

Delete the share `owner` -> `grantee`; return the `(owner, grantee)`
pairs removed (empty, so falsy, when there was none).

A side that was *typed* (an admin’s pick, a URL segment) may be widened
to both canonical spellings of its address, as [`share()`](#enlace_auth.auth.ShareStore.share) resolved it
when the share was made. Never widen a side that is the caller’s own
session key: its other spelling may be someone else’s account.

With *first_only*, stop at the first share found, trying the spellings
as written first: a user naming one owner or grantee means one account,
though the two spellings may be two accounts. An admin revokes both.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

#### scope(app_id, owner, grantee, `*`, now=None)

The key prefixes `grantee`’s share reaches: `None` is the whole store,
a list is those prefixes only. A malformed `prefixes` field reaches nothing
(`[]`), and so does no active share (fail closed).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

#### share(app_id, owner, grantee, \*, access=<object object>, label=None, expires_at=None, granted_by=None, prefixes=<object object>, now=None)

Create or replace the share `owner` → `grantee` in `app_id`.

`access` and `prefixes` left out are those of the share that is there: it
is never widened by leaving something out. A new share is `"rw"`, on the
whole store.

`expires_at` is epoch seconds UTC or `None`; turn a date string into it
with [`enlace_auth.auth.grants.parse_expires_at()`](enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.parse_expires_at) first.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

### enlace_auth.auth.hash_password(password)

Return an argon2id hash string for `password`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.make_auth_router(\*, session_store, user_store, signing_key, cookie_name='enlace_session', session_max_age=86400, secure_cookies=True, cookie_domain=None, former_cookie_domains=(), shared_password_for=<function <lambda>>, send_email=None, reset_token_max_age=1800, public_base_url=None, on_credentials_changed=None, count_passkeys=<function <lambda>>, reset_allowed=<function <lambda>>, account_failures=None, shared_failures=None, address_failures=None, client_ip=<function \_peer_host>, is_everybody=<function <lambda>>, login_page_extras=None, link_previews=None, account_page_extras=None, features_of=None)

Build a FastAPI router exposing `/auth/*` endpoints.

* **Parameters:**
  * **user_store** (*session_store /*) – backing stores.
  * **signing_key** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – HMAC key for session, CSRF, shared, and reset tokens.
  * **secure_cookies** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – session-cookie policy.
  * **cookie_domain** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – `[auth] cookie_domain` (#94). Sign-in cookies set on
    that host or one under it carry `Domain`, so one sign-in serves
    apps on sibling subdomains; `?next=` may then name an `https://`
    URL on such a host; and a signed-in visit to the sign-in page moves
    an older host-only session cookie onto the domain. None: host-only.
  * **former_cookie_domains** ([`Sequence`](https://docs.python.org/3/library/typing.html#typing.Sequence)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – `[auth] former_cookie_domains`: signing in and
    signing out end the cookies left on these.
  * **shared_password_for** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]) – maps an app id to its shared-password hash.
  * **send_email** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`EmailSender`](enlace_auth.auth.email.html.md#enlace_auth.auth.email.EmailSender)]) – delivers password-reset emails. `None` means no delivery
    channel is configured: the flow falls back to the console sender
    (which logs the link) *and* the forgot-password page says so, rather
    than telling the user to check an inbox nothing was sent to.
  * **reset_token_max_age** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – lifetime of an emailed password-reset link, in
    seconds (default 30 minutes). Links an admin mints by hand carry
    their own, longer lifetime — see `enlace_auth.auth.reset_tokens`.
  * **public_base_url** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – the platform’s public origin (`https://example.com`),
    used to build the link in a password-reset email. Set it in any
    deployment: without it the link is built from the request’s
    `Host` header, which the requester controls – a forged `Host`
    would mail the victim a link that hands their reset token to
    another site, unless a proxy in front only forwards known hosts.
  * **on_credentials_changed** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`CredentialsChanged`](enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.CredentialsChanged)]) – `hook(email, *, keep=None, ...)` called after a
    password change or reset. Defaults to revoking the account’s
    browser sessions only; the plugin injects one that also revokes the
    account’s OAuth connector refresh families (see
    `enlace_auth.auth.revocation`).
  * **count_passkeys** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`int`](https://docs.python.org/3/builtins/functions.html#int)]) – `count(email) -> int`. A reset keeps the account’s
    passkeys (whoever reads its mail must not swap them for their own),
    so its answer says how many are still registered, as `passkeys_kept`.
  * **reset_allowed** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), `Request`], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – `allowed(email, request)`, the rate limit on
    password-reset mail; False answers 429.
  * **shared_failures** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`FailureLimit`](enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)]) – how many wrong passwords one client may
    send for one account, and for one `protected:shared` app; over it the
    answer is 429, whatever the password (default: 10, and 100, in 5 minutes,
    counted in memory).
  * **address_failures** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`FailureLimit`](enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)]) – how many wrong passwords one client may send for all accounts
    together, but for those that its browsers are signed in to. None: no limit.
    Pass *is_everybody* with it.
  * **client_ip** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`Request`], [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – `(request) -> str`, the client those count (the plugin reads
    `X-Forwarded-For` only from a trusted proxy).
  * **is_everybody** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`Request`], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – `(request) -> bool`, whether that address may be every client’s
    (a proxy’s). *address_failures* does not apply then: anybody could shut
    everybody out.
  * **account_page_extras** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`Request`, [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]]) – `(request, next_url or
    email) -> kwargs` added to the sign-in and account pages (the
    sign-up router’s “continue with email” step and deletion card).
  * **link_previews** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`LinkPreviews`](enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.LinkPreviews)]) – the gated pages whose title, line and picture the sign-in
    page may carry ([`enlace_auth.auth.link_previews`](enlace_auth.auth.link_previews.html.md#module-enlace_auth.auth.link_previews)). None: no page.
  * **features_of** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)]]) – `(app_id, principal, *, gate) -> frozenset`
    (`enlace_auth.plugin.features_resolver()`); `/auth/whoami?app=`
    returns its answer as `features`, for an app in its `declared`
    set only. `None`: never a `features` field.
* **Return type:**
  `APIRouter`

### enlace_auth.auth.parse_expires_at(value, `*`, now=None)

Coerce a user-supplied expiry into epoch seconds (UTC), or `None`.

Accepts:

- `None` → `None` (never expires). A blank string is refused: it is what an
  empty form field or an unset shell variable sends, and not a “never”.
- a number → treated as epoch seconds, returned as a float (milliseconds, or
  anything else past the year 9999, are refused).
- `"YYYY-MM-DD"` → **end of that day UTC** (`23:59:59`), so the grant is
  valid through the whole named day (least-surprising “expires on this date”).
- a full ISO-8601 timestamp (`...THH:MM[:SS][±TZ|Z]`) → that instant. A
  trailing `Z` is honored (Python 3.10’s `fromisoformat` can’t) and a
  naive timestamp is assumed to be UTC.

Raises `GrantError` for blank or unparseable input, or an already-past
expiry.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`float`](https://docs.python.org/3/builtins/functions.html#float)]

### enlace_auth.auth.sign_cookie(value, signing_key, `*`, salt='enlace-cookie')

Return a signed, URL-safe token carrying `value`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.verify_cookie(token, signing_key, `*`, max_age=None, salt='enlace-cookie')

Return the original value iff the token is valid and unexpired.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.verify_password(hashed, password)

Return True iff `password` matches the stored `hashed` value.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### Modules

| [`accounts`](enlace_auth.auth.accounts.html.md#module-enlace_auth.auth.accounts)           | Disabled accounts, and the one way a sign-in opens a session.                       |
|------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|
| [`cookie_policy`](enlace_auth.auth.cookie_policy.html.md#module-enlace_auth.auth.cookie_policy) | Where the platform's sign-in cookies go, in one place (#94).                        |
| [`cookies`](enlace_auth.auth.cookies.html.md#module-enlace_auth.auth.cookies)             | Signed cookie helpers built on itsdangerous.                                        |
| [`email`](enlace_auth.auth.email.html.md#module-enlace_auth.auth.email)                 | Outbound email for enlace_auth — used by the password-recovery flow.                |
| [`end_dates`](enlace_auth.auth.end_dates.html.md#module-enlace_auth.auth.end_dates)         | The body of a request that gives access until a date: no unknown name in it.        |
| [`grants`](enlace_auth.auth.grants.html.md#module-enlace_auth.auth.grants)               | Runtime per-app access grants, with optional UTC expiry.                            |
| [`identities`](enlace_auth.auth.identities.html.md#module-enlace_auth.auth.identities)       | Which account an outside identity opens, whatever address it shows today.           |
| [`link_previews`](enlace_auth.auth.link_previews.html.md#module-enlace_auth.auth.link_previews) | Link previews of gated pages: what the sign-in page says about the page asked for.  |
| [`middleware`](enlace_auth.auth.middleware.html.md#module-enlace_auth.auth.middleware)       | Platform auth middleware (pure ASGI).                                               |
| [`oauth`](enlace_auth.auth.oauth.html.md#module-enlace_auth.auth.oauth)                 | OAuth2/OIDC login via Authlib.                                                      |
| [`oauth_server`](enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server)   | OAuth 2.1 authorization server — issue tokens for MCP custom connectors.            |
| [`pages`](enlace_auth.auth.pages.html.md#module-enlace_auth.auth.pages)                 | HTML pages for the enlace_auth browser-facing flows.                                |
| [`passwords`](enlace_auth.auth.passwords.html.md#module-enlace_auth.auth.passwords)         | Password hashing via argon2id.                                                      |
| [`reset_tokens`](enlace_auth.auth.reset_tokens.html.md#module-enlace_auth.auth.reset_tokens)   | Password-reset tokens — minting, verification, and the link they live in.           |
| [`revocation`](enlace_auth.auth.revocation.html.md#module-enlace_auth.auth.revocation)       | Credential revocation: end everything an account holds when its credentials change. |
| [`routes`](enlace_auth.auth.routes.html.md#module-enlace_auth.auth.routes)               | Auth HTTP routes: login, logout, shared-login, csrf, recovery.                      |
| [`sessions`](enlace_auth.auth.sessions.html.md#module-enlace_auth.auth.sessions)           | Session storage backed by a MutableMapping.                                         |
| [`share_links`](enlace_auth.auth.share_links.html.md#module-enlace_auth.auth.share_links)     | Time-limited share links: read-only access to some of an owner's per-user data.     |
| [`share_routes`](enlace_auth.auth.share_routes.html.md#module-enlace_auth.auth.share_routes)   | `/auth/shares/*` — the signed-in user manages the shares of their own data.         |
| [`shares`](enlace_auth.auth.shares.html.md#module-enlace_auth.auth.shares)               | Owner-granted data shares: let named users at one user's per-user data in one app.  |
| [`step_up`](enlace_auth.auth.step_up.html.md#module-enlace_auth.auth.step_up)             | Step-up proofs and step-up requests, independent of how the person confirmed.       |
