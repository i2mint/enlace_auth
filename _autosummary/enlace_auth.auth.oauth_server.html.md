# enlace_auth.auth.oauth_server

OAuth 2.1 authorization server — issue tokens for MCP custom connectors.

The companion to [`enlace_auth.auth.oauth`](enlace_auth.auth.oauth.html.md#module-enlace_auth.auth.oauth) (which is a login *client*, “sign in
with Google”). This module makes `enlace_auth` an authorization **server**: it
issues and signs the bearer tokens a Claude.ai custom connector — an OAuth
*resource server* — validates. It reuses the platform’s existing user store and
session login, so a connector authenticates against the same accounts as the rest
of the platform.

The flow Claude.ai drives (OAuth 2.1 authorization-code + PKCE, RFC 7591 dynamic
client registration, RFC 8707 resource indicators):

1. The connector replies 401, pointing at its protected-resource metadata, which
   names this server as the authorization server.
2. The client discovers our endpoints via `/.well-known/oauth-authorization-server`.
3. It registers itself (DCR) at `/auth/oauth/register`.
4. `GET /auth/oauth/authorize` — the user signs in (reusing `/auth/login`) and
   consents; we issue a short-lived, PKCE-bound authorization code.
5. `POST /auth/oauth/token` — the code + PKCE verifier is exchanged for a signed
   JWT whose `aud` is the connector (the `resource` parameter).
6. The connector’s FastMCP `JWTVerifier` validates that JWT against
   `/auth/oauth/jwks`.
7. Before the access token expires, the client exchanges its **refresh token**
   (`grant_type=refresh_token`) for a fresh pair — no browser, no human. This is
   what keeps a connector alive: without it an access token’s expiry ends the
   session outright, and the only way back is for a person to re-run the whole
   browser authorization. See [`make_oauth_server_router()`](#enlace_auth.auth.oauth_server.make_oauth_server_router) for the rotation and
   reuse-detection rules.

Endpoints (mounted on the platform root, so they sit at the issuer origin):

```default
GET  /.well-known/oauth-authorization-server   metadata (RFC 8414)
GET  /auth/oauth/jwks                            signing public keys
POST /auth/oauth/register                        dynamic client registration
GET  /auth/oauth/authorize                        sign-in + consent → code
POST /auth/oauth/authorize                        consent submit → code
POST /auth/oauth/token                            code + PKCE → JWT
                                                  refresh_token → JWT
```

### Functions

| [`make_oauth_server_router`](#enlace_auth.auth.oauth_server.make_oauth_server_router)(\*, session_store, ...)   | Build the OAuth 2.1 authorization-server router (see the module docstring).   |
|-----------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|

### Classes

| [`Identity`](#enlace_auth.auth.oauth_server.Identity)(email[, binding])   | Who is signed in, as the authorization server sees it (#98).   |
|-------------------------------------------------------------------------------|----------------------------------------------------------------|
| [`OAuthKeys`](#enlace_auth.auth.oauth_server.OAuthKeys)(key_dir)           | The server's RSA signing key — persisted, exposed as a JWKS.   |

### *class* enlace_auth.auth.oauth_server.Identity(email, binding=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Who is signed in, as the authorization server sees it (#98).

*binding* is opaque: the platform’s session id, or another gateway’s
revocation epoch. The consent form is bound to it, and codes and refresh
families carry it, so *may_authorize* can re-check it on every refresh.

### *class* enlace_auth.auth.oauth_server.OAuthKeys(key_dir)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The server’s RSA signing key — persisted, exposed as a JWKS.

Generates a 2048-bit RSA key on first use under *key_dir* (`private_key.pem`,
mode 0600) and reuses it thereafter, so tokens stay verifiable across restarts.
Signs JWTs (RS256) and publishes the public half as a one-key JWKS for the
connector’s verifier to fetch.

### enlace_auth.auth.oauth_server.make_oauth_server_router(`*`, session_store, signing_key, cookie_name, session_max_age, client_store, code_store, keys, issuer=None, refresh_store=None, claim_once=None, release_claim=None, consent_claim_once=None, is_active=None, access_token_ttl=3600, refresh_token_ttl=2592000, refresh_reuse_grace=60, refresh_reuse_detection=86400, refresh_family_max_lifetime=7776000, client_ttl=15552000, code_ttl=120, consent_ttl=600, scopes_supported=('mcp:read',), require_consent=True, resource_allowlist=None, allow_unlisted_resources=False, resource_display_names=None, conditions=None, current_identity=None, login_url=None, may_authorize=None, cookie_domain=None)

Build the OAuth 2.1 authorization-server router (see the module docstring).

*issuer* pins the token `iss` and the discovery URLs; when `None` it is
derived from each request’s base URL (so the same code serves any domain). The
consent step reuses the platform session — an unauthenticated `/authorize`
redirects to `/auth/login` and returns.

*cookie_domain* is the platform’s `[auth] cookie_domain`: an app host under it
also receives the session, but the consent page is the issuer’s alone, so a request
for it on an app host is sent there, and a decision posted to one is refused.

*refresh_store* backs the `refresh_token` grant. Supply it and clients renew
their own access tokens in the background, unattended; omit it and this server
issues bare access tokens whose expiry silently ends the session, recoverable
only by a human re-running the browser authorization. It is optional purely for
backwards compatibility — **always pass it in a deployment**, and see
`enlace_auth.diagnostics.check_oauth_server()` which reports its absence as
a fault. Tokens are stored hashed (`_hash_refresh()`), never verbatim.

Refresh tokens **rotate**: each use consumes the presented token and returns a
new one. Consumption goes through *claim_once*, which must be atomic across
PROCESSES — several workers share one store, and a plain read-then-write lets
two concurrent redemptions both mint a live successor, which is precisely the
double-spend rotation exists to detect.

A spent token presented again is theft *unless* it looks like a retry. The
token is consumed before the response is written, so a dropped response
leaves an honest client holding a spent token; revoking there would strand
the connector exactly as having no refresh grant does. Within
*refresh_reuse_grace*, from the same client, with the successor still unused
and the subject still authorized, it is reissued instead. Anything else
revokes the whole family (OAuth 2.1 §4.3.1). Spent tokens are remembered for
*refresh_reuse_detection* so a replay is recognised rather than merely
unknown.

*refresh_token_ttl* is an IDLE timeout that each rotation resets;
*refresh_family_max_lifetime* is the absolute ceiling, fixed when the session
is authorized. Both *resource_allowlist* and *is_active* are re-evaluated on
every refresh — with no denylist and no revocation endpoint, they are the
only way a session ends before its own expiry, which is why access tokens
should stay short.

*resource_allowlist* maps a connector resource URL to the emails permitted to
authorize for it — per-connector access control (e.g. restrict a private
connector to its own staff). Once it lists anything it **fails closed**: a
resource that is not in the map is refused to everyone, at authorization, code
exchange and every refresh, so a connector that is newly added, renamed or
mounted at a second path stays shut until someone lists it. Opening a resource
to every authenticated account is an explicit act: list it with
`[ANY_ACCOUNT]` (`["*"]`). An empty or absent map would leave every resource
open, so it raises `ValueError` unless *allow_unlisted_resources* asks for
exactly that (and is then logged as a warning); a malformed map raises too.
See [`enlace_auth.resource_policy`](enlace_auth.resource_policy.html.md#module-enlace_auth.resource_policy). Secure to key on the resource: the
connector only accepts tokens whose `aud` is that exact resource, so a denied
user can’t get a usable token another way. The `aud` is minted from the same
normalized resource the allowlist was checked against, so the two never
disagree about a trailing slash.

*require_consent* must stay `True`; `False` raises `ValueError`.
Registration is open to anyone, so a server that skipped the consent screen
would hand any website a code for a signed-in visitor on a cross-site GET
(see `enlace_auth.resource_policy.check_require_consent()`).

*consent_ttl* is how long, in seconds, a rendered consent form can be
submitted. Its CSRF token approves exactly one request — this session, this
client, redirect URI, PKCE challenge, state, scope and resource — and nothing
after it expires (see `_consent_binding()`). It must be positive. It is
also **one-shot**: the first submit that is answered (approve or deny, not one that
is sent to accept something first) spends it, through *consent_claim_once*, so a
double-click or a replayed POST gets the stale-form page instead of a second code
(#55). So is the code it leads to, spent through the
same claim when it is exchanged. Like *claim_once* it must be atomic across
processes. The key is the request’s binding, and a page reload re-mints a token
for the same binding, so it must remember a claim for as long as the session
can live (the platform uses `max(consent_ttl, session_max_age)`); when it is
`None` an in-process set is used, which is one-shot only within one worker.

*resource_display_names* maps the **same** resource URL to the human name the
consent screen shows. One authorization server serves every connector on the
platform, so this string must be per-connector: a name baked into the template
is correct for one connector and wrong — and disclosing — for every other. A
resource with no entry gets generic copy that names no product at all; never
default to a specific connector’s name, or the next connector added inherits
it.

*conditions* says what a person has to accept before a connector acts for them
([`ConnectorConditions`](enlace_auth.conditions.connectors.html.md#enlace_auth.conditions.connectors.ConnectorConditions)): asked after the
checks of who may, before the consent page, and again at the code exchange and at
every refresh. What was not accepted, or was taken back, is `invalid_grant`, and
the client brings its person to the page that asks. The session is not revoked: it
goes on once they accept. What cannot be read now is a 503, and ends nothing.
A resource that they do not name asks for nothing, so each of their `resources`
must be in *resource_allowlist* (`ValueError`), and then no resource outside it is
authorized, whatever *may_authorize* says: it may be one of them, spelled otherwise.
Conditions of your own have `resources` too; empty, they are asked about every
resource, and must know each of its spellings themselves.

Three seams let a login other than enlace’s sit in front of this server
(#98), each defaulting to the platform’s own behaviour:

- *current_identity* `(request) -> Identity | None`: who is signed in. The
  default reads the platform session cookie (*cookie_name*, *session_store*);
  its binding is the session id.
- *login_url* `(next) -> url`: where an unauthenticated `/authorize` is
  sent. The default is `/auth/login?login_required=1&next=...`.
- *may_authorize* `(email, resource, binding) -> reason | None`: why an
  identity may NOT hold a token for a resource, or `None`. Consulted at the
  consent page, the consent submit, the code exchange and every refresh
  (with the binding the code or family recorded; `None` for one minted
  before #98). The default is *resource_allowlist* plus *is_active*. A
  custom one replaces both, so it must apply its own resource policy: the
  accounts in the list are not read (nor is the list, but for *conditions*). It
  must return `None` or a non-empty string (anything else raises), and
  should refuse a `None` binding when its rule depends on one. An identity
  with an empty email counts as not signed in.

* **Return type:**
  `APIRouter`
