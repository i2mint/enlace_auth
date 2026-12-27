# enlace_auth.auth.middleware

Platform auth middleware (pure ASGI).

Runs before any mounted sub-app. Responsibilities:

1. Normalize the request path and reject known traversal bypasses.
2. Strip client-provided identity headers so apps can’t be fooled by spoofed
   `X-User-ID` / `X-Forwarded-User` / similar.
3. Resolve the access level for the request by longest-prefix match on the
   route prefix of each mounted app. Deny-by-default: an unmatched path is
   treated as `protected:user`. Where several apps claim one prefix, one rule holds,
   or the path is closed: 403 for everybody ([`paths_claimed_twice()`](#enlace_auth.auth.middleware.paths_claimed_twice)).
4. For `public` / `local`, pass through with `user_id=None`.
5. For `protected:shared`, look for a per-app signed cookie; on failure
   return 401 (JSON) or redirect browsers to `login_redirect_path`.
6. For `protected:user`, look for the platform session cookie, load the
   session from `SessionStore`, set `user_id` / `user_email`; on
   failure return 401 (JSON) or redirect browsers to `login_redirect_path`.

Wherever `user_email` is set, `user_groups` is set beside it: a `frozenset` of the
group names the account belongs to (`[auth.groups]`, plus `"admins"`), from the
`groups_of` resolver, and `user_slug`: the account’s per-user directory name,
`enlace.identity.user_slug` of the email (else the user id), injective where a
readable transform is not (i2mint/enlace#109). All four are assigned at the top of
every request, never `setdefault`, so neither a client (headers are stripped, the
session cookie is signed) nor another app’s lifespan state can seed them; with no
account they are empty. A `protected:shared` app reads no user session, so its
`user_groups` is always empty (i2mint/enlace_auth#108) and its `user_slug` is
`None`: the shared password names no person.

`features` (`request.state.features`) is the `frozenset` of the app’s
`[features]` this account gets ([`enlace_auth.features`](enlace_auth.features.html.md#module-enlace_auth.features)), set once the request
has passed its app’s gate; empty for no account and on `protected:shared` apps.

Browser vs. API deny behavior: GET/HEAD navigations that look like a browser
(`Accept` header contains `text/html`) get a 303 redirect to the login
page with `?login_required=1&next=<original-path>`, so the user lands
somewhere meaningful instead of seeing a raw JSON error. Non-HTML requests
(XHR, fetch with `Accept: application/json`, curl, etc.) keep getting the
machine-readable 401.

Conditions (`[auth.conditions]`, [`enlace_auth.conditions`](enlace_auth.conditions.html.md#module-enlace_auth.conditions)) are looked at last,
once the rule above admitted the request: something still to accept sends a browser to
`/auth/conditions` (303) and answers anything else 403 `conditions_required`. The
app’s own code asks for more through `request.state.conditions`
([`enlace_auth.conditions.backend`](enlace_auth.conditions.backend.html.md#module-enlace_auth.conditions.backend); `None` when they are off), and is answered for
in the same way.

Design notes:

- Pure ASGI three-callable pattern. Never `BaseHTTPMiddleware` (see
  CLAUDE.md).
- Exempts `/auth/*` from auth checks so login/register pages stay reachable.

### Module Attributes

| [`CLOSED`](#enlace_auth.auth.middleware.CLOSED)     | The level of a path that nobody may open ([`paths_claimed_twice()`](#enlace_auth.auth.middleware.paths_claimed_twice)).   |
|-------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------|
| [`ADMIN_RULE`](#enlace_auth.auth.middleware.ADMIN_RULE) | What the platform's own two rules have for an app.                                                                   |
| [`ROOT_RULE`](#enlace_auth.auth.middleware.ROOT_RULE)  | What the platform's own two rules have for an app.                                                                   |

### Functions

| [`holds_shared_pass`](#enlace_auth.auth.middleware.holds_shared_pass)(cookies, \*, app_id, ...)       | Whether *cookies* open the `protected:shared` app *app_id*: the gate's check.                                          |
|----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------|
| [`other_cookie_clears`](#enlace_auth.auth.middleware.other_cookie_clears)(scope, cookie_domain, name)   | What ends the *name* cookies that can hide the one sign-in uses.                                                       |
| [`paths_claimed_twice`](#enlace_auth.auth.middleware.paths_claimed_twice)(rules, \*[, with_conditions]) | For each path that several apps claim: the one rule that holds there, and the apps.                                    |
| [`said_twice`](#enlace_auth.auth.middleware.said_twice)(path, rule, apps)                      | A path of [`paths_claimed_twice()`](#enlace_auth.auth.middleware.paths_claimed_twice), for the log and for `enlace doctor`. |
| [`shared_cookie_name`](#enlace_auth.auth.middleware.shared_cookie_name)(app_id)                        | The cookie a `protected:shared` app's password form sets.                                                              |

### Classes

| [`AccessRule`](#enlace_auth.auth.middleware.AccessRule)(prefix, level, app_id[, ...])           | Auth policy for a single mount prefix.                 |
|-----------------------------------------------------------------------------------------------------|--------------------------------------------------------|
| [`CSRFMiddleware`](#enlace_auth.auth.middleware.CSRFMiddleware)(app, \*, signing_key[, ...])        | Signed double-submit CSRF for state-changing requests. |
| [`PlatformAuthMiddleware`](#enlace_auth.auth.middleware.PlatformAuthMiddleware)(app, \*, access_rules, ...) | Pure-ASGI auth middleware.                             |

### enlace_auth.auth.middleware.ADMIN_RULE *= '_admin'*

What the platform’s own two rules have for an app.

### *class* enlace_auth.auth.middleware.AccessRule(prefix, level, app_id, shared_password_hash=None, allowed_users=(), deny_signed_in=True)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Auth policy for a single mount prefix.

### enlace_auth.auth.middleware.CLOSED *= 'closed'*

The level of a path that nobody may open ([`paths_claimed_twice()`](#enlace_auth.auth.middleware.paths_claimed_twice)).

### *class* enlace_auth.auth.middleware.CSRFMiddleware(app, `*`, signing_key, cookie_name='enlace_csrf', header_name='X-CSRF-Token', exempt_prefixes=('/auth/callback', '/auth/login/', '/api/'), exempt_mounts=mappingproxy({}), enforce_prefixes=(), mint_prefixes=None, mint_never=(), secure=False)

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

### *class* enlace_auth.auth.middleware.PlatformAuthMiddleware(app, `*`, access_rules, session_store, signing_key, cookie_name='enlace_session', max_age=86400, auth_path_prefix='/auth', login_redirect_path='/', shared_login_path=None, dynamic_allowed_users=None, cookie_domain=None, groups_of=None, features_of=None, conditions=None, has_link_preview=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Pure-ASGI auth middleware. See module docstring for behavior.

### enlace_auth.auth.middleware.ROOT_RULE *= '_root'*

What the platform’s own two rules have for an app.

### enlace_auth.auth.middleware.holds_shared_pass(cookies, `*`, app_id, password_hash, signing_key, max_age)

Whether *cookies* open the `protected:shared` app *app_id*: the gate’s check.

The cookie must carry the fingerprint of the app’s CURRENT shared password
hash: rotating the password ends every older cookie, and an app with no
configured password admits no cookie at all. The launcher asks the same
question (through `enlace.access.SHARED_PASS_STATE_ATTR`) before it shows
when such an app was last deployed.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.middleware.other_cookie_clears(scope, cookie_domain, name)

What ends the *name* cookies that can hide the one sign-in uses.

The gate reads the first cookie of a name. When that one no longer opens the app and
hides a good one behind it, the parent, where the person is signed in, sends them
straight back, and so on without end. One from before *cookie_domain* was set is
host-only. When the request carries several, the first can also have a
longer path or another `Domain`, so every place it can have come from is cleared,
except the one sign-in uses: `Path=/` on *cookie_domain*, which always stays.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.middleware.paths_claimed_twice(rules, `*`, with_conditions=())

For each path that several apps claim: the one rule that holds there, and the
apps.

An app answers under its name and under its route, and a route may be written like
another app’s name; which of the two serves the path is not known here. The one that
asks something of a visitor (a sign-in, a password, a condition, which the apps in
*with_conditions* have) decides for all. Where several do, none can speak for the
others: the path is [`CLOSED`](#enlace_auth.auth.middleware.CLOSED). The platform’s `/_admin` stays its own, and
its public root gives way to an app that is served there.

```pycon
>>> free = AccessRule("/a", "public", "a")
>>> asks = AccessRule("/a", "protected:user", "b")
>>> paths_claimed_twice([free, asks])["/a"][0].app_id
'b'
>>> rule, apps = paths_claimed_twice([asks, replace(asks, app_id="c")])["/a"]
>>> rule.level, apps
('closed', ['b', 'c'])
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`AccessRule`](#enlace_auth.auth.middleware.AccessRule), [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]]

### enlace_auth.auth.middleware.said_twice(path, rule, apps)

A path of [`paths_claimed_twice()`](#enlace_auth.auth.middleware.paths_claimed_twice), for the log and for `enlace doctor`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.middleware.shared_cookie_name(app_id)

The cookie a `protected:shared` app’s password form sets.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)
