---
name: enlace-auth-usage
description: >-
  How to add sign-in, sessions, CSRF protection, admin accounts, per-app access
  levels, runtime grants and per-user storage to an enlace multi-app platform
  with the enlace_auth plugin. Use when the user mentions enlace_auth, the
  enlace-auth CLI, protected:user or protected:shared apps, ENLACE_SIGNING_KEY,
  ENLACE_ADMIN_EMAILS, X-CSRF-Token or /auth/csrf, request.state.store, add-user,
  reset-link, grant, share, invite, [auth.signup], sign-up, "continue with
  email" or account deletion, passkeys, WebAuthn, Face ID or Touch ID sign-in,
  a step-up confirmation or step-up proof, usernames or handles
  (request.state.handles, /auth/handles, "by @name", set-handle); or wants to put
  login, self-service sign-up, a username, or a "confirm this action with your
  passkey" tap in front of apps served by enlace.
metadata:
  audience: users
---

# Using enlace_auth

`enlace_auth` is an enlace plugin. Install it next to enlace, give the platform a signing key, mark apps with an access level, and every request is gated.

## 1. Wire it in

```python
from enlace import PlatformConfig, build_backend
from enlace_auth import plugin as auth_plugin

config = PlatformConfig.from_toml("platform.toml")
app = build_backend(config, plugins=[auth_plugin])
```

With `uvicorn --factory enlace.compose:create_app`, set `ENLACE_PLUGINS=enlace_auth:plugin` instead. The plugin does nothing unless `[auth] enabled = true`.

## 2. Configure

`python -m enlace_auth init` prints a starter `[auth]` block. `python -m enlace_auth generate-signing-key` prints a value for `ENLACE_SIGNING_KEY` (32+ characters; the platform refuses to start without one, and `ENLACE_ALLOW_UNSIGNED=1` boots it with authentication disabled, for diagnostics only). `ENLACE_ADMIN_EMAILS` (comma separated) names who may open `/_admin`.

An app declares `access` in its `app.toml`: `public`, `protected:shared` (one shared password, `shared_password_env` holds its argon2 hash from `python -m enlace_auth hash-password`) or `protected:user` (a signed-in account, optionally narrowed by `allowed_users`). **An app with no `access` is `local`, which the gate treats as open to everyone.** Always write `access` explicitly. A request path that matches no app falls under the platform's public root rule, and an unrecognized `access` value is denied.

Apps on sibling subdomains (`a.apps.example.com`, each its own origin) share one sign-in with `[auth] cookie_domain = "apps.example.com"`: sign-in cookies carry that `Domain`, an app host sends visitors to sign in on the parent, and `next` may then be an `https://` URL under it. Every host under it receives the session cookie, so each must be served by the platform. When you change or remove the setting, name the old domain in `former_cookie_domains` in the same edit (the README says until when, and what to do instead when the new domain is a parent of the old one).

## 3. Accounts and access from the CLI

All commands take `--toml platform.toml`.

| Task | Command |
|---|---|
| Create an account (the only way to make an admin) | `enlace-auth add-user EMAIL` |
| Give someone a one-time password link | `enlace-auth reset-link EMAIL` |
| Grant an app to a user at runtime | `enlace-auth grant APP EMAIL --expires 2026-12-31` |
| Share one user's data in an app | `enlace-auth share APP OWNER GRANTEE --access ro` |
| Invite an address to sign up | `enlace-auth invite EMAIL --apps APP` (`uninvite`, `list-invites`) |
| See who may sign up where | `enlace-auth signup-policy` |
| List what exists | `list-users`, `list-sessions`, `list-grants`, `list-shares` |

## 3b. Self-service sign-up

Off by default. `[auth.signup]` sets a policy per app: `default = "closed"` plus `apps = { game = "open", studio = "invite" }`; the modes are `closed`, `allowlist` (`allowlist = [...]` or `ENLACE_REGISTRATION_ALLOWLIST`), `invite` (`enlace-auth invite`) and `open` (shown as "for people aged 15 and over"). `registration_open = true` is the old spelling of `default = "open"`. An admin address can never self-register.

- The sign-in page offers "Continue with email" when `ENLACE_SMTP_HOST` is set: a 6-digit code is mailed, and the account is created only when it checks out. From an app, link to `/auth/login?next=/<app>/`; the app's policy is taken from `next`.
- A non-browser client calls `GET /auth/email/challenge`, waits `min_seconds`, then `POST /auth/email/start {email, app, next, challenge}` (always the same 202, or 429), then `POST /auth/email/verify {email, code}`.
- **The account is platform-wide, and access is unchanged: a `protected:user` app with no `allowed_users` opens to every account.** Give it `allowed_users = ["@admins"]` (or a list) before opening sign-up anywhere; `enlace doctor` fails until you do.
- Set `privacy_url`, `terms_url` and `terms_version` (or, with `[auth.conditions]` on, `terms_condition`: the condition whose version in force is noted on each account made). Signed-in users delete their own account from `/auth/account`, confirmed by a mailed code. An operator erases one for them with `enlace-auth delete-user EMAIL` or the admin page's Delete; all three remove the same things. If `failed` names something, nobody can sign up with that address until the deletion is asked again and finishes. Children under 15 must not sign up themselves; managed profiles held by an adult are planned (i2mint/enlace_auth#81).

## 3c. Passkeys, and confirming an action with one (step-up)

Off by default: set `[auth.passkeys] enabled = true` (py_webauthn comes with enlace_auth). The relying party is the platform's public origin (the OAuth issuer, else `https://{domain}`); set `rp_id = "example.com"` to let one passkey cover sibling hosts, and `origins = [...]` to accept more than one. Changing `rp_id` later orphans every passkey already made (they stop counting toward the policy too).

- **Add and remove** from `/auth/account` (any signed-in account, several per account, each named). Both need a sign-in from the last 15 minutes (`fresh_seconds`), and once the account has a passkey, a sign-in **with a passkey**: a password holder cannot plant one. Each change is mailed to the account, and a removal ends its other sessions and connector sessions. To enrol two devices that do not share a keychain, enrol the phone first, then on the computer sign in with the phone's passkey (the browser shows a QR code) and add the computer's. Recovery for a lost device: `enlace-auth list-passkeys EMAIL`, `enlace-auth remove-passkey EMAIL --passkey-id ID` (or `--all`).
- **Sign in** with the "Sign in with a passkey" button or the email field's autofill on `/auth/login`. The email code and password stay as the way back in.
- **Require it** for some accounts: `required = ["@admins", "@family", "a@x.io"]`. The rule applies once an account has `enforce_from` passkeys (default 2) or one synced passkey (iCloud Keychain, Google Password Manager), so one lost device never locks an account out. From then on every other sign-in method, and the password reset, answers 403 for it, and the sessions it opened by password end. Below the threshold, or while passkey sign-in is not mounted (a configuration error, logged), the account keeps its other methods. A required account cannot remove a passkey from the page while that would take it back to its threshold.

**Step-up: a backend asks the account holder to confirm one action in person.** The proof is single-use, lives 120 seconds (`step_up_ttl_seconds`), and names the account and the exact action text it was signed for.

**Prefer the backend-requested form.** The backend writes the action, the platform's own page shows it with the backend's audience, and the one proof it mints redeems only for that audience: no page chooses the action a proof is for, and a proof made for one app never redeems at another. What the person *sees* is guaranteed only when `/auth` is on an origin no app shares (apps on their own hosts with `[auth] cookie_domain`, passkey `origins` naming only the parent): on one shared origin an app's script can drive the same calls or script the page. The request id is signed, not encrypted, so never put a secret in the action text.

1. Once, the operator gives the backend its audience key: `enlace-auth step-up-key myapp` (keep it with the backend's secrets; it rotates with the signing key).
2. The backend creates the request and sends the person to the confirmation page:

   ```python
   r = httpx.post(
       f"{PLATFORM}/auth/passkeys/step-up/request",
       json={
           "email": owner_email,
           "action": "myapp: start job 42",
           "audience": "myapp",
           "return_url": "/myapp/jobs/42",
       },  # a path on the platform
       headers={"Authorization": f"Bearer {MYAPP_STEP_UP_KEY}"},
   )
   confirm_url = r.json()["confirm_url"]  # open it (link, redirect, window)
   ```

   After Face ID or Touch ID, the page goes to `return_url#enlace_step_up=<proof>`; the page there reads the proof from the fragment and posts it to its backend.
3. The backend redeems it naming its audience: `{"proof", "action", "email", "audience": "myapp"}`. Add `"methods": ["passkey"]` to refuse any weaker step-up method added later. A proof from the page-driven form below has no audience, so this redeem refuses it.

The page-driven form, still supported:

1. On a page of a signed-in user (any app on the platform), show the action and **prepare the request before the tap** (Safari only opens the passkey prompt straight from a tap):

   ```html
   <script src="/auth/passkeys/passkeys.js"></script>
   <script type="module">
     const action = "equerry: start job 42 on owner/repo, 'title'";  // shown on the page
     const prepared = await enlacePasskeys.prepareStepUp(action);
     confirmButton.onclick = async () => {
       const {proof} = await enlacePasskeys.stepUp(prepared);     // Face ID / Touch ID
       await fetch("/api/myapp/jobs/42/confirm", {method: "POST", body: JSON.stringify({proof})});
     };
   </script>
   ```

   A prepared request is good for four minutes (prepare again on focus). `prepareStepUp` rejects with `err.status === 409` when the account has no passkey yet (send the user to `/auth/account`); `stepUp` rejects with `err.name === "NotAllowedError"` when the user cancels.
2. The backend, before acting, redeems it. No cookie and no CSRF token are needed. Name the action you are about to perform AND the account that must have confirmed it; the server compares both:

   ```python
   r = httpx.post(
       f"{PLATFORM}/auth/passkeys/step-up/redeem",
       json={"proof": proof, "action": action, "email": owner_email},
   )
   confirmed = r.status_code == 200
   # 200 -> {"ok": true, "email", "action", "audience", "verified_at", "method": "passkey", "passkey"}
   ```

   A proof for another action or another account, a second redemption, an expired proof, or one whose passkey was removed answers 400; a disabled account 403; a missing field 422. Build the action text on the backend from the job itself (never from what the browser sends back) and prefix it with your app's name, since every app on the platform shares the origin.

**Purpose-bound passkeys** (one passkey for one kind of action, recognisable at the tap): enrol with `enlacePasskeys.prepareRegister({purpose: "confirm-jobs", label: "Start a job on my Mac"})`, then `register("", prepared)`. The system sheet names it by the label, the authenticator keeps it beside the sign-in passkey, sign-in refuses it, and a step-up uses it only when it names the purpose: `prepareStepUp({action, purpose})`, or `"purpose"` in the backend's `step-up/request`. It does not count toward `enforce_from`. `GET /auth/passkeys?purpose=confirm-jobs` returns the account's own ones with `credential_id` and `public_key` (COSE, base64url) for a verifier that pins them.

`stepUp` also resolves with `credential`, the signed WebAuthn assertion that was verified, for a verifier that checks it against public keys it pinned.

Raw endpoints, for a client without the helper: `POST /auth/passkeys/step-up/options {action}` returns WebAuthn request options (base64url JSON, user verification required); `POST /auth/passkeys/step-up/verify {action, credential}` takes the `PublicKeyCredential` as JSON and returns `{proof, action, expires_in}`. Both need the session cookie and the CSRF pair.

## 4. Calling the HTTP API correctly

Every POST, PUT, PATCH and DELETE needs the CSRF pair, except the OAuth callback and consent routes (`/auth/callback`, `/auth/login/<provider>`, `/auth/oauth/`), the step-up request and redeem (`/auth/passkeys/step-up/request`, `/auth/passkeys/step-up/redeem`), sub-app APIs under `/api/` (but not `/api/{app}/store`, nor the paths an app opts in with `csrf`), and proxied `process`/`external` apps on the paths below their route (never the platform's, nor another app's in there, by its route or its `/{name}`). That covers `/auth`, `/_admin`, `/_apps/{name}/meta` and the per-user store. Fetch the token first, then echo it in a header:

```python
token = client.get("/auth/csrf").json()["csrf"]
client.post(
    "/auth/login", json={"email": e, "password": p}, headers={"X-CSRF-Token": token}
)
```

The cookie is set only by `/auth/*`, `/_admin` and `protected:*` apps. Public pages set no cookie, so a public page that must POST has to call `/auth/csrf` itself. Sub-app APIs under `/api/` are exempt because the session cookie is `SameSite=Lax`.

Too many wrong passwords from one client for one account (10 in five minutes), for all accounts together (300 at least; clients with an address of the internet only) or for one shared-password app (100) get a 429 from `/auth/login`, `/auth/shared-login` and `/auth/me/password`, whatever the password: wait the `Retry-After` seconds. `[auth.signin_limits]` changes the numbers.

An app opts its own write paths into the check from its `app.toml`: `csrf = ["edit"]` (those sub-paths, under both `/api/{app}/` and `/{app}/`) or `csrf = true` (the whole app, proxied apps included). Its client then fetches `/auth/csrf` and sends `X-CSRF-Token` on every POST, PUT, PATCH and DELETE there. Without the key nothing changes. An app served at the site root cannot opt in.

## 5. Inside an app

For `protected:user` apps (and public apps with `user_store = true`), read `request.state.user_id`, `request.state.user_email` and `request.state.store`, a `MutableMapping` scoped to that user and app. The browser reads and writes `store` too (through `/api/{app}/store/...`, and so does anyone the user shares it with read-write), so a value the backend must trust (a quota, an id it minted, a record it witnessed) goes in `request.state.server_store`: same user and app, but under `{user}/_server/{app}/`, a prefix no route builds. Both are deleted with the account; on a `protected:shared` app every visitor is the same user (`shared`), so both are shared. For files an app keeps per user on disk, name the directory `request.state.user_slug` (the sha256 of the trimmed, lower-cased email or user id, `None` when anonymous or on a `protected:shared` app); never build a readable name from the email, which collides (`a+b@x` and `a-b@x`). Never trust an `X-User-ID`-style header: the middleware strips them.

**A `public` app that is private except for a few routes** (a share link, a landing page) must refuse everyone else itself, and must do it **before the route reads its body**: FastAPI validates a request body before the handler runs, so a check inside the handler answers a visitor 422 first, and a sweep test that accepts 422 proves nothing. Gate in one middleware by route template: match the request against `app.router.routes` (`route.matches(scope)`, which works under enlace's mount at `/api/{app}`), keep the allowed `"METHOD /template"` set per audience (visitor, signed-in outsider) beside it, and test with a sweep over every route asserting the exact refusal (401 or 403), once on the bare app and once under `Mount("/api/{app}", app)`. Refuse oversized or length-less bodies there too when a route takes small JSON (the platform cap is per app, not per route).

**From the browser, use the npm package `enlace-store`** (this repo's `js/`) rather than writing a client: `createUserDoc({app, key, schema})` for one JSON document (optimistic changes as functions, re-applied after a 412, never saving over a document the schema rejects, safe across sign-out), `createPersonalDoc({app, key, schema, merge})` for the same document in an app where accounts are optional (on the device for a visitor, in the account once signed in, with an explicit hand-over), `createKeeper({app, key, schema, merge, store, read, write})` when the app's state already lives in a zustand-like store (it keeps that store and the document the same: edits wait through a failed save and an ended sign-in and never reach another account; give list items an `id`, sign in from another tab, and use its `undoable` and `signOut`), and `createUserStoreProvider({app, prefix})` from `enlace-store/zodal` for a collection as a zodal `DataProvider`. Store responses say `Cache-Control: no-store, private` (and expose `ETag`, `X-Store-Owner` and `X-Saves` to CORS), return the `etag` in the body as well (a compressing proxy may rewrite the header), and name whose store answered in `X-Store-Owner`; a write carrying `X-Expect-Owner` that no longer matches (another account signed in, in another tab) is refused with 409 `owner_changed`. A write may carry an id of its own (`X-Save-Id`, 8 to 40 letters, digits, `_`, `-`); every read of one key, and every answer to a write with an id, then lists the last ids in `X-Saves`, so a client whose answer was lost can tell whether its write was stored, and `X-Save-After: <the last id it read>` makes a late one 412. A hand-written client should do the same, or better, use the package. Writes are capped per user and app (`[auth.user_store_limits]`: `max_value_bytes` 1 MB, `max_keys` 10 000, `max_total_bytes` 50 MB by default; `0` lifts one): past a cap the answer is 413 with `detail` `{code: "over_limit", limit, max, message}`.

**A "your account" link** goes to `/auth/account?next=/<app>/`: the page has a "Sign out" button that ends the session on this browser and returns to `next` (same rules as on the sign-in page: a path on this host, or an `https://` URL under `cookie_domain`; anything else becomes `/`), so an app needs no sign-out button of its own. An app that wants one calls `GET /auth/csrf`, then `POST /auth/logout` with the `X-CSRF-Token` header. Signing out does not end a `protected:shared` app's password cookie.

To let only some signed-in people do something (edit a public app, say), read `request.state.user_groups`: a `frozenset[str]` of the account's `[auth.groups]` names, plus `"admins"` for a platform admin, set on every `public` and `protected:user` app whenever there is a session, empty otherwise (and always empty on a `protected:shared` app, which reads no user session). Write `"editors" in request.state.user_groups` and declare `editors = [...]` under `[auth.groups]` in `platform.toml`, rather than keeping an allowlist in the app: membership then has one source, and it matches `allowed_users = ["@editors"]` exactly. `GET /auth/whoami` returns the same names as `groups`, for a frontend deciding whether to show edit controls (the backend still checks). Make every gated write a POST, PUT or DELETE, never a GET, and set `csrf = true` (or list the write sub-paths) in the app's `app.toml`: without it the platform does not check CSRF under `/api/<app>/` (outside the per-user store), and `SameSite=Lax` does not stop a page on a sibling host from posting with the visitor's session. The check never covers GET, so a write that a link or top-level navigation can trigger stays open to any site.

## 5b. Features and rings: "feature X is for ring R"

Use this whenever part of an app is not ready for everyone (an experiment, a feature that stores recordings, a paid extra): **deploy it, behind a ring**, rather than holding the deploy or building a second app. Merged work then always reaches the innermost rings (the operator and the people closest to them), and only the widening waits; hold the deploy itself only for a reason that applies to them too (privacy, cost, legal, safety).

**The platform names its rings once**, innermost first, in `platform.toml`. Each ring contains every ring above it, and is written in `[auth.groups]` names, emails and `*` (every signed-in account):

```toml
[auth]
default_ring = "family"      # what `feature = true` means; the default for not-ready features
[auth.rings]
owner = ["@admins"]
family = ["@family"]
alpha = []                   # inner rings only, until members are named ("@testers")
beta = []
everyone = ["*"]
```

With no `[auth.rings]` the rings are `owner` (`@admins`) and `everyone`. An unknown group in a ring, or a `default_ring` naming no ring, stops the platform loading.

**An app says who gets each feature**, in its `app.toml`:

```toml
[features]
camera_describe = "family"                       # a ring (and every ring above it)
studio_daw = ["family", "@testers"]              # an audience: rings, @groups, emails, "*"
experiment = true                                # the default ring
retired = false                                  # nobody: a kill switch
```

A feature the table does not name is off, and an empty audience admits nobody (the opposite of `allowed_users`, where empty admits everyone). An unknown ring or group here admits nobody and is logged, without stopping the platform. Visitors with no account, and `protected:shared` apps, get no features. A feature also reaches only people who can open the app: its `access` and `allowed_users` still apply first. To move a feature outward, change one word (`"family"` to `"alpha"`). To move a person, edit their group.

**The backend** reads `request.state.features`, a `frozenset` of the names this account gets in this app, set on every request to an app (empty without an account). Check it on the route that does the gated thing (the upload, the paid call), not only in the page. To keep the app working standalone (enlace's rule), fall back when no platform is present:

```python
import os


def has_feature(request, name):
    feats = getattr(request.state, "features", None)
    return name in feats if feats is not None else not os.environ.get("ENLACE_MANAGED")
```

**The page** asks `GET /auth/whoami?app=<app>`. When the app declares `[features]`, the answer carries `"features": [...]`, the same set, and `[]` for an account the app's gate refuses. When it declares none (or no such app), the field is absent, so the page can tell "no policy here" from "nothing for you". Show a gated control only once that answer is in and lists the feature: render nothing while it loads, so it never flashes. The backend still decides; hiding the button is not the gate.

**Check before deploying**: `enlace-auth features APP [--email E] [--json]` prints the resolved rings, the app's features with their audiences, any problems, and what one account gets.

**For who accepted something** (with `[auth.conditions]` on): `ai_tips = "accepted:notes.ai"` is on for the accounts whose acceptance of the condition `notes.ai` counts now. It is read at each request, so taking it back turns the feature off at once. The entries of a list are alternatives: `["family", "accepted:notes.ai"]` is on for the family too, whatever they accepted. So for a consent to a use of data, name the condition alone. The app's own rules in `platform.toml` must ask for the condition, or offer it beside one they ask for (`enlace-auth features` reports it otherwise). Declare it with `kind = "purpose"` or `revocable = true`, or nobody can take it back. Ask for it on a path of its own (`"/ai/" = ["notes.ai"]`) and link there from where the feature would be: that is where people turn it on, also after they took it back. An `offer` is made once, beside something still to accept, so a feature that hangs on one stays off for whoever said no, and may go off for good when the words change.

**An agreement signed on paper** is recorded by an admin in the dashboard (`/_admin/`): the account, the agreement and its version, the day it was signed, the file. Only the file's fingerprint leaves the admin's device, so the file must be kept. It cannot be corrected afterwards: check the day, the version and the account first. Only agreements that cannot be withdrawn, never a consent; nobody records their own.

**From the app's own code**, where no path stands for what is asked (`from enlace_auth.conditions import require_conditions, require_purposes`): `Depends(require_conditions("notes.family"))` on a route, or `request.state.conditions.require("notes.ai")` anywhere in a request (not in an app that runs in a process of its own: 503). Whoever has not accepted gets the gate's own answer (the page that asks, or the 403 with `accept_url`), so the app writes no refusal of its own; one it does write, for another reason, is left as it is. An `HTTPException` handler of the app's own must pass `exc.headers` on, or nobody is asked. Without FastAPI, answer with the exception's `status_code` and `headers`. `require_purposes` takes only conditions of `kind = "purpose"`; put it where the data is used, not where the button is shown. It also gives a page to accept later what an `offer` asked only once.

**Asked in the app's own page**, so that nothing typed or playing is lost: `withConditions(fetch.bind(globalThis), { ask: askInDialog })` of `enlace-conditions` (the `js/` folder of enlace_conditions, not on npm yet) sends the request, asks in a dialog when it is refused, and sends it again. It reads `GET /auth/conditions/asked?ask=...`, which says what `/auth/conditions` would show. A dialog of the app's own shows every word it gets, each with an empty box of its own, the offers apart, all the sentences of `say` that apply (`once`, `again` with the `change_summary`, `take_back`), and "not now" as easy to press as "continue"; the README of `js/` has the whole list.

**Asked each time** (a condition of the app's own, declared with `mode = "per_use"`): `require_use(request, "notes.publish", action=f"publish:{id}")` in the route, last, right before the act: it uses the right up. Not a dependency, and never in answer to a GET. The page that gets the 403 opens `accept_url + "&next=" + encodeURIComponent(<its own address>)` and sends its request again when the person is back. `action` is an id (letters, digits, `:._/-`) that the person reads, that is kept in the ledger, and that can be read in an address: name nobody in it. In an `async` route: `await run_in_threadpool(require_use, request, ..., action=...)`.

**For a connector** (an MCP client carries a token and no session, so the gate cannot ask): name what its person must have accepted in `[auth.oauth_server.resource_conditions]`, by the same resource URL as in `resource_allowlist`, which it needs. It is asked before the consent screen and at every refresh; "Don't connect" answers the client `error=access_denied`. An app's own rules do not hold for its connector.

**For a rule of the platform's own** (`tier:pro` for a paid tier, `pct:10` for a canary): name who decides the kind in `platform.toml`, `[auth.feature_resolvers] tier = "acme_billing.features:has_tier"` (`module:object`, in a package installed in the platform's environment), and write `studio = "tier:pro"` in the app's `[features]`. The resolver is called as `(value, principal, (app, feature))`, so a canary can hash per feature, and must return exactly `True` for a yes. It runs at each request, in the event loop: no network call, no slow read. It must not be async, nor a class (name an instance). A kind with no resolver, or one that cannot be imported or fails, admits nobody; the log and `enlace-auth features` say why. It is told the address and the groups of whoever visits; every app may write the kind and learns the answer about its visitors (so may any page of the origin, by `/auth/whoami?app=`), so one meant for some apps answers for those only (`key[0]`). What it keeps under an address is its package's to erase: deleting an account does not reach it. No such kind ships but `accepted`, which cannot be renamed or replaced.

## 6. Usernames (handles): show "by @name", never an email

Every account has a handle: lowercase `a-z0-9` with `.` `_` `-` as separators, 3 to 30 characters, unique ignoring case, separators and look-alikes (`th0r.whalen` is `thorwhalen`). The email stays the account key (`request.state.user_id`). The default handle is the email's local part (`ann.lee`, then `ann.lee1`, `ann.lee2` ...), and it is **private until the person confirms it**: no lookup returns it and the availability check calls its name free, because a name made from an email gives part of the address away.

**In an app's server**, store the `user_id` of whoever made something and render the name when you show it:

```python
handles = request.state.handles  # read-only, on every request
handles.handle_of(item["owner"])  # "thorwhalen", or None (no confirmed handle yet)
handles.handles_of(owners)  # {user_id: handle} for a list page
handles.account_of("@ThorWhalen")  # user_id, for "everything by @x" (never send it on)
handles.resolve(
    "old-name"
)  # {"handle": "new", "renamed_from": "old-name"} after a rename
handles.display_name_of(item["owner"])  # "Thor Whalen", or None
handles.display_names_of(owners)  # {user_id: display name}
```

A **display name** is the free-form name a person gives themselves (any script, not unique). It shows only beside a public handle, so render both ("Thor Whalen @thorwhalen"): two people may share a display name, never a handle.

Never store the handle itself (renames would leave it stale) and never send `user_id` or the email to the browser. Show nothing, or a neutral word, when `handle_of` is `None`.

**In the browser** (signed-in only; no route returns an email):

- **No step of your own?** Send the person to `/auth/handles/choose?next=<your path>`: the platform's own "choose your username" page (the default prefilled, the check as you type, suggestions, "Continue as @name"), which returns to `next` (a same-origin path). A signed-out visitor signs in first. `/auth/account` links to it for renames.
- `GET /auth/handles/me` gives `{"handle", "chosen"}`. While `chosen` is false, show a "choose your username" step: the prefilled default, where it came from, and one button "Continue as @name". A 404 means the platform has no handles: skip the step.
- `GET /auth/handles/check?handle=<typed>` gives `{"handle", "available", "problem", "code", "suggestions"}` (`handle` is the normalised preview, `code` is `invalid`, `reserved` or `taken`). Call it debounced (about 350 ms) and drop replies to older drafts; it is rate-limited per account.
- `POST /auth/handles/me {"handle"}` with the CSRF pair sets it, or confirms the default when it is the same name (a private default can meanwhile have been taken by someone else: the confirmation then answers 409 with suggestions, and `GET /me` offers the next default). Refusals are `{"detail": {"code", "message", "suggestions"}}`: 409 taken, 422 invalid or reserved, 429 a rename inside the cooldown (30 days after the last change; the first choice is free).
- `GET /auth/handles/<name>` gives `{"handle"}` (or `{"handle", "renamed_from"}`), plus `"display_name"` when the account has one; 404 when no account holds it publicly.
- **Held for review**: a chosen name that matches the offensive-words lists (whole tokens after the look-alike fold, so `sussex` passes) or reads as the platform speaking (`admin`, `official`, the platform's own `screen_substrings`) is not refused: `POST /me` answers **409** `{"detail": {"code": "review", "message", "pending": {handle, at}}}` (an error status, so a client unaware of the code shows the message rather than "saved"). The account keeps its current name, nobody else can take the held one, and `GET /me` carries `pending: {handle, at}` until an admin approves or refuses it (then a `notice` of kind `approved` or `rejected`; a refusal costs no cooldown). The check answers `available: true, code: "review"` with a `note` to show beside the field (`problem` stays null). Held names do not expire: an admin clears the queue. A name the account already holds is not screened again. Private defaults and admins' renames are not screened.
- `PUT /auth/handles/me/display-name {"display_name"}` with the CSRF pair sets it (empty clears it) and returns the stored form; 422 `{"detail": {"code": "invalid", "message"}}` for a refusal (more than 50 characters, an `@` anywhere, control or formatting characters, a flood of accents, a staff word such as `admin` or `official`, or exactly another account's handle; a shared real name is fine). `GET /me` carries `"display_name"` once there is one. Never prefill it from the email or an identity provider's name.

**Admins** (the dashboard's Usernames section, `/_admin/api/handles`, or the CLI): `enlace-auth list-handles`; `enlace-auth set-handle EMAIL NAME` renames as an admin, which skips the account's cooldown without starting one, with explicit overrides `--skip-reserved`, `--take-quarantined` and `--block-old` (a moderation rename: the old name neither redirects nor frees until `enlace-auth unblock-handle NAME`) and a `--reason` (`--force` = the first two); `enlace-auth release-handle EMAIL [--block]` takes a public name away, so the account is back on a private default and chooses again without a cooldown (the old name is held from everyone, the account too, for the quarantine, or blocked); `enlace-auth block-handle NAME` blocks a name nobody holds publicly; `enlace-auth list-pending-handles`, `approve-handle EMAIL`, `reject-handle EMAIL [--block] [--reason]` (also the dashboard's "Waiting for review" table); `enlace-auth list-blocked-handles`; `enlace-auth assign-handles`; `enlace-auth sweep-handles` (frees names whose quarantine is over; run it daily). An admin's change leaves a `notice` (`{kind: renamed|released, from, to, at, reason?}`) on `GET /auth/handles/me`: show it once, then `DELETE /auth/handles/me/notice`. A name another account holds publicly is never taken. **Config**: `[auth.handles]` (`enabled`, `reserved`, `min_length`, `max_length`, `quarantine_days` 90, `rename_cooldown_days` 30, `check_per_minute`, `display_name_max_length` 50, `screen` true, `screen_words`, `screen_substrings`, `screen_allow`); `[auth.groups]` names are reserved automatically. A released name is held for the quarantine and a renamed one redirects meanwhile; deleting an account releases its names with the email erased, also when `[auth.handles]` has been turned off. All routes but `GET /me` are rate-limited per account.

## Gotchas

- Changing a password, deleting a user or rotating a shared password ends the affected sessions (and connector refresh tokens). That is intended.
- `enlace doctor` runs this package's checks (signing key, admin accounts, OAuth refresh, sign-up policy) when enlace is new enough to discover plugin checks.
- To test an app behind the plugin, build a platform in a temp directory and use Starlette's `TestClient`; `README.md` has a complete runnable example.
