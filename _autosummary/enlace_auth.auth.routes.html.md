# enlace_auth.auth.routes

Auth HTTP routes: login, logout, shared-login, csrf, recovery.

This router serves both the JSON API (`POST /auth/login` etc., consumed by
app frontends) and the browser-facing HTML pages (`GET /auth/login`,
`GET /auth/account`, the password-recovery screens) so the platform is usable
from a bare URL with no app frontend in the way.

The three ways a password can be set, and who can use each:

- `GET /auth/account` — a signed-in user changing their own.
- `GET /auth/forgot-password` — a locked-out user, *if* SMTP is configured.
- `enlace-auth reset-link` — an admin, handing a link over out-of-band.

The last exists because the middle one needs a mail server. Without one the
forgot-password page says so plainly instead of promising an email that is only
written to the log.

OAuth routes live in `enlace.auth.oauth` and are attached separately so the
Authlib dependency stays lazy. Sign-up (`/auth/register` and the email-code
flow) lives in [`enlace_auth.signup.routes`](enlace_auth.signup.routes.html.md#module-enlace_auth.signup.routes), which verifies an address before
it creates the account.

### Module Attributes

| [`Counts`](#enlace_auth.auth.routes.Counts)   | each limit, and the key it is counted under there.   |
|-----------------------------------------------------------|------------------------------------------------------|

### Functions

| [`make_auth_router`](#enlace_auth.auth.routes.make_auth_router)(\*, session_store, ...[, ...])   | Build a FastAPI router exposing `/auth/*` endpoints.   |
|----------------------------------------------------------------------------------------------------|--------------------------------------------------------|

### enlace_auth.auth.routes.Counts

each limit, and the key it is counted under there.

* **Type:**
  What a failed password adds to

alias of [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`FailureLimit`](enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.auth.routes.make_auth_router(\*, session_store, user_store, signing_key, cookie_name='enlace_session', session_max_age=86400, secure_cookies=True, cookie_domain=None, former_cookie_domains=(), shared_password_for=<function <lambda>>, send_email=None, reset_token_max_age=1800, public_base_url=None, on_credentials_changed=None, count_passkeys=<function <lambda>>, reset_allowed=<function <lambda>>, account_failures=None, shared_failures=None, address_failures=None, client_ip=<function \_peer_host>, is_everybody=<function <lambda>>, login_page_extras=None, link_previews=None, account_page_extras=None, features_of=None)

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
