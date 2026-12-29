> built 2026-12-29 00:13 UTC from fb7a61d (main) · enlace_auth 0.1.153. Details: build_info.json

# index.html.md

# enlace_auth

Sign-in, sessions, CSRF protection, an admin dashboard and per-user data stores for the [enlace](https://github.com/i2mint/enlace) multi-app platform, added as a plugin.

Humans who still type their code by hand: [For the free-range, hand-coded developer]().

## For coding agents

Read [`CLAUDE.md`](CLAUDE.md) first: it has the architecture map, the test command and the invariants a change must keep. This package is the security boundary of the platform, so a behavior change here is a security change.

Two skills live in this repo:

| Skill               | For                                                         | Where                                                            |
|---------------------|-------------------------------------------------------------|------------------------------------------------------------------|
| `enlace-auth-usage` | using the plugin: wiring, access levels, CLI, the CSRF flow | `enlace_auth/data/skills/enlace-auth-usage` (ships in the wheel) |
| `enlace-auth-dev`   | working on this codebase: tests, invariants, the fix loop   | `skills/enlace-auth-dev`                                         |

Enable them with either route:

```bash
gh skill install i2mint/enlace_auth enlace-auth-usage --agent claude-code
gh skill install i2mint/enlace_auth enlace-auth-dev --agent claude-code

# or, from the installed package (needs `pip install skill`):
skill link-skills "$(python -c 'import enlace_auth, os; print(os.path.join(enlace_auth.__path__[0], "data", "skills"))')"
```

Inside a checkout, `.claude/skills/` already holds relative symlinks to both.

What an agent can do with it: put `public`, `protected:shared` and `protected:user` gates in front of any enlace app, manage accounts, grants and data shares with the `enlace-auth` CLI, and give each signed-in user a private `request.state.store`. This example builds a platform in a temp directory and checks the gates end to end:

```python
import os, tempfile
from pathlib import Path

from enlace import PlatformConfig, build_backend
from enlace.discover import discover_apps
from starlette.testclient import TestClient

from enlace_auth import plugin as auth_plugin

os.environ["ENLACE_SIGNING_KEY"] = "a-demo-key-of-at-least-32-characters"
root = Path(tempfile.mkdtemp())

# Two apps: a public one and one that needs a signed-in user.
for name, access in [("hello", "public"), ("vault", "protected:user")]:
    (root / "apps" / name).mkdir(parents=True)
    (root / "apps" / name / "server.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/ping')\n"
        "def ping():\n"
        "    return {'ok': True}\n"
    )
    (root / "apps" / name / "app.toml").write_text(f'access = "{access}"\n')

config = PlatformConfig(
    apps_dir=root / "apps",
    auth={
        "enabled": True,
        "secure_cookies": False,  # plain http in this demo
        "stores": {"backend": "file", "path": str(root / "platform")},
    },
    stores={"user_data": {"backend": "file", "path": str(root / "user_data")}},
)
client = TestClient(build_backend(discover_apps(config), plugins=[auth_plugin]))

assert client.get("/api/hello/ping").status_code == 200  # public: open, no cookie set
assert "enlace_csrf" not in client.cookies
assert client.get("/api/vault/ping").status_code == 401  # protected: denied

# An account, made the way `enlace-auth add-user` makes one.
from enlace_auth.auth import hash_password
from enlace_auth.stores import make_file_store_factory

users = make_file_store_factory(str(root / "platform"))("users")
users["ada@example.com"] = {"password_hash": hash_password("correct horse battery")}

token = client.get("/auth/csrf").json()["csrf"]  # every POST echoes this token
headers = {"X-CSRF-Token": token}
body = {"email": "ada@example.com", "password": "correct horse battery"}
assert client.post("/auth/login", json=body, headers=headers).status_code == 200
assert client.get("/api/vault/ping").status_code == 200  # now signed in
print(client.get("/auth/whoami").json())
```

## What it adds

- `/auth/login`, `/auth/logout`, `/auth/whoami`, `/auth/csrf`, `/auth/me/password`, `/auth/shared-login`
- self-service sign-up and sign-in by emailed code (`/auth/email/*`, the verify-first `/auth/register`), with a per-app sign-up policy; see [Self-service sign-up]()
- `/auth/account`: the signed-in user signs out, changes their own password, adds or removes passkeys, or deletes their account
- passkeys (WebAuthn): sign-in with autofill, a step-up confirmation that hands an app a single-use proof, and a per-account “passkey required” policy; see [Passkeys and step-up]()
- `/auth/forgot-password`: self-service reset by emailed link
- `/_admin/api/*`: list, create and delete users, mint a password-reset link, set a password directly, view app policy, and **grant or revoke per-app access at runtime** (optional expiry). Gated by an admin allowlist.
- per-user data injection via `request.state.store` (the user’s own, which the browser reads and writes) and `request.state.server_store` (which only the backend can write)
- usernames (handles): a public, unique, case-insensitive name per account while the email stays private; `request.state.handles` for apps (“by @name”), `/auth/handles/*` for a “choose your username” step, `enlace-auth set-handle` for admins. The default is the email’s local part plus a number and stays private until the person confirms it. A free-form display name (any script, not unique) can sit beside the handle. A chosen name that matches the offensive-words lists (LDNOOBW, CC-BY-4.0, see `enlace_auth/handles/data/offensive/NOTICE`) is held for an admin’s review rather than refused. Details in the consumer skill; research in `misc/docs/research/general/usernames.md`
- `PlatformAuthMiddleware` and `CSRFMiddleware`
- optional OAuth2 / OIDC login via Authlib, and an OAuth 2.1 authorization server for MCP connectors. The sign-in page has no button for a provider whose client id or secret is not in the environment, and the log says which of the two it lacks. Who signed in with an address that the provider verified is known by the identity it names from then on: when their address there changes, they open the same account here, under the address it has here. It is not so for an account in `admin_emails`, where the provider must show that address each time. Who loses the mailbox therefore keeps the account: disable it to keep somebody out, which holds for a new account with that identity too, or let its owner reset the password, which unlinks it from every provider. A sign-in that is refused gives a browser a page that says why and what to do, in English or French, and a program that does not ask for HTML the JSON

`enlace` itself is auth-agnostic: it composes apps and routes traffic. This package plugs in at compose time.

## Quick start

```python
from enlace import build_backend, PlatformConfig
from enlace_auth import plugin as auth_plugin

config = PlatformConfig.from_toml("platform.toml")
app = build_backend(config, plugins=[auth_plugin])
```

Or, if you serve via `uvicorn --factory enlace.compose:create_app`, set:

```bash
export ENLACE_PLUGINS=enlace_auth:plugin
```

## Configuration

In `platform.toml`:

```toml
[auth]
enabled = true
session_cookie_name = "enlace_session"
session_max_age_seconds = 86400
signing_key_env = "ENLACE_SIGNING_KEY"
secure_cookies = true

[auth.stores]
backend = "file"
path = "~/.enlace/platform_store"

[stores.user_data]
backend = "file"
path = "~/.enlace/user_data"
```

### One sign-in across sibling subdomains

To give each app its own browser origin (its own storage, its own service worker) and still sign in once, serve the apps on subdomains of one parent and name the parent:

```toml
[auth]
cookie_domain = "apps.example.com"   # sign-in on apps.example.com; apps on a.apps.example.com, ...
```

Then sign-in cookies set on that host or one under it carry `Domain=apps.example.com`, so every app host receives the session. A signed-out visitor on an app host is sent to `https://apps.example.com/auth/login` with an absolute `next` back to the page, and `next` may name an `https://` URL on a host under the domain (nothing else absolute is accepted). A request to any other host (an IP address, a second name) keeps a host-only cookie. Sign-out clears both forms. On these hosts the name of the session cookie belongs to the platform: when a page refuses one of several cookies of that name, the others that could hide the sign-in are cleared too, up to the parent domains (so two platforms on nested domains need different `session_cookie_name`s). A session made before the key was set moves onto the domain the next time its holder opens the sign-in page (a shared password’s pass: the shared-password page), so nobody has to sign in again. The CSRF cookie stays host-only: each host mints its own.

Every host under `cookie_domain` receives the session cookie, so each must be served by the platform; never point a subdomain under it at an outside service. Separate hosts isolate the apps’ browser storage, not the platform: every host serves the whole backend, so a script running on one app host can still call `/_admin/api` or another app’s `/api/` there with the visitor’s cookie, exactly as on a single origin. Keep the platform’s own pages (`/auth`, `/_admin`) on the parent. Unset (the default), cookies are host-only and `next` is a relative path, as before. For passkeys to work on every app host, set `[auth.passkeys] rp_id` to the same parent. OAuth sign-in still lands on `/` (#85).

To change the setting later, or to take it away, name the domain it had, in the same edit:

```toml
[auth]
cookie_domain = "apps.example.org"            # the new one, or no line at all
former_cookie_domains = ["apps.example.com"]  # what it was
```

The cookies left there are older than the new ones, and a browser sends the older first. With the line, whoever signs in or out on a host under the former domain loses them, and whoever is signed in stays signed in on the hosts where they were. Until those cookies expire, a browser still sends them to every host under the former domain, so all of these must stay served by the platform.

Take the line out once `session_max_age_seconds` (the value from before, if you lowered it too) have passed since the restart with the new setting: none of those cookies is left then.

A domain below the new one (`apps.example.com` when `cookie_domain` becomes `example.com`) is refused at the start: people sign in on the new one, and a browser does not let it end a cookie of a host below it. Give `session_cookie_name` a new value instead; everybody with an account signs in once more. The cookie of a shared password keeps its name: an old one goes on opening its app until it expires, or, once the password is changed, until the next page visit that refuses it.

### Self-service sign-up

“Continue with email” signs a person in with a 6-digit code mailed to them, and creates their account only once the code checks out, so nobody can claim an address they do not receive mail at, and the answer never says whether an address has an account. Where an account may be created is a policy per app:

```toml
[auth.signup]
default = "closed"               # closed | allowlist | invite | open
apps = { game = "open", studio = "invite" }
allowlist = ["friend@example.com"]
privacy_url = "https://example.com/privacy"
terms_url = "https://example.com/terms"
terms_version = "2026-11"        # stored on each account made; or terms_condition, below
```

- With `[auth.conditions]` on, `terms_condition = "platform.terms"` in place of `terms_version` keeps the name and the version of that condition in force when the account is made (`platform.terms@3`), so nobody has to remember to change a date here when the terms change. Set `terms_url` too: without it the sign-in page names no terms, and the log says so. It is noted on the account, and nothing is written in the ledger: an app whose rules ask for the condition still asks.
- `open` admits anyone, and the page says sign-up is for people aged 15 and over. `invite` admits invited addresses (`enlace-auth invite friend@example.com --apps studio`) and allowlisted ones. `allowlist` admits only the allowlist. An admin address is never created this way.

**Invitation links.** `enlace-auth invite-link --apps studio --days 7 --next /studio/` prints a single-use link that names no address: whoever opens it may create one account from the `invite`-mode apps it names, once, before it expires (at most 30 days). Only the token’s SHA-256 is stored, and the token travels in the URL fragment (`#invite=...`), so no server or log sees it. The sign-in page sends it with the sign-up request; the account’s creation spends it, and of two people holding the link only the first to verify an emailed code gets in. So a link needs the email step: with no `ENLACE_SMTP_HOST`, or with `email_code = false`, nobody can take it up, and the command warns, going by the environment it runs in. A link does not open a `closed` or `allowlist` app, never creates an admin account, and leaves the address-list invitations (`enlace-auth invite`) as they are.

- The account is platform-wide; which apps it opens is still each app’s `access` and `allowed_users`. A `protected:user` app with no `allowed_users` opens to every account, so give it one before opening sign-up anywhere: `enlace doctor` fails until you do, and warns about the app whatever the sign-up policy.
- The mail goes through `ENLACE_SMTP_*` (SMTP). Without it the sign-in page does not offer the email step, and the code only reaches the server log. Set SPF, DKIM and DMARC for the sending domain.
- Mail and code checks are rate-limited per address, per IP and overall (`[auth.signup.limits]`), and the form carries a honeypot plus a time-to-submit check. Behind a proxy, run uvicorn with `--forwarded-allow-ips` set to the proxy so the per-IP limit sees real clients.
- **Sharing less than a whole store.** `PUT /auth/shares/{app}/{grantee}` takes `prefixes` (`["playlists/a"]`) to limit a share to those keys of the owner’s data (`null` is the whole store); `access` and `prefixes` left out are those the share has already, so it is never widened by omission (`expires_at` left out is still “never”, and a blank one is a 422). A name that a share does not have (`expires`) is a 422, and nothing is shared. To share one item more or less, `POST` or `DELETE /auth/shares/{app}/{grantee}/prefixes/{prefix}`: the rest of the share stays as it is, and two devices that do it at once both succeed. The `POST` takes `{"access": "ro"}` to make the share when there is none (404 without it), and no other field: a share that needs an end date is made with `PUT`, its `prefixes` and its `expires_at` together (a new share that names no `prefixes` is the whole store). A share that is there keeps its access: `"rw"` asked of a read-only one leaves it read-only, as the answer says. Only one that reaches nothing takes the access asked for; a share without its last prefix reaches nothing, and stays, with its access and label, until it is given one or is deleted. A 409 says why nothing was changed: a wider prefix still reaches the item to take out, the share has expired, or it allows writing where `"ro"` was asked. `POST /auth/shares/{app}/links` mints a time-limited, read-only link (`expires_at` required, at most 30 days; the token is shown once and sent as an `X-Share-Token` header, kept in the link’s URL fragment). Links work on `user_store = true` apps. See ADR 0001, “Amendment”.
- A signed-in user deletes their own account from `/auth/account`, confirmed by a mailed code; that removes its sessions, connector sessions, shares, grants and per-user data.
- An operator deletes an account on someone’s behalf (a data-erasure request, say) from the **Delete** button in `/_admin/` or with `enlace-auth delete-user EMAIL` (add `--keep-data` to keep its per-user data). Both remove exactly what the self-service deletion removes, the last sign-in time and passkeys included, and say what they removed from each store. For the account’s rate-limit counts the command needs the server’s own signing key in its environment: without one it says so and leaves them (they name nobody), and with another it finds none, says 0, and frees the address.
- When something of an account cannot be removed, the answer names it under `failed`, and the address is held: nobody can sign up with it and get what is left. The admin page lists it as unfinished. Put right what the server log says, then choose **Finish deleting** there or run `enlace-auth delete-user EMAIL` again, with the address spelled as it is listed. Data that the first run was to keep (`--keep-data`) is kept. For what can never be removed (a lost `ENLACE_CONDITIONS_KEY`, say), `enlace-auth delete-user EMAIL --give-up conditions` frees the address all the same; whoever signs up with it next may get what was left, so look first. What would let the old holder in (sessions, connector sessions, passkeys, shares and share links) cannot be given up. Deletions that stopped halfway on a version older than this are not listed, and hold nothing: look in `/_admin/` for the grants and shares they left. When the sessions cannot be ended, nothing is removed and the account is still there: the same request does it later.
- `registration_open = true` still works and means `default = "open"`. `/auth/register` (email plus a password of at least 15 characters) now mails a code too, and creates the account at verify.

### Wrong passwords

One client may send 10 wrong passwords for one account, and 100 for one `protected:shared` app, in five minutes; then the answer is 429 with a `Retry-After`, whatever the password. Failures are counted per client address and account together, so a stranger elsewhere shuts nobody out; right passwords are not counted. A browser already signed in to the account has a count of its own for its password. People behind one address share theirs for an app’s password, but for those who are signed in, who each have their own: raise that number for a large room, and where sign-up is open, choose an app’s password that would hold without a limit.

One client may also send about 300 for all accounts together, which is what one password tried on many accounts comes to. That leaves a room of 30 people all their tries at their own passwords (it is 30 times `failures_per_account`, and 300 at least). Over it, nobody at that address signs in with a password until the tries stop, but for browsers that confirm the password of the account they are signed in to; passkeys, emailed codes and outside providers still work. One person there can do that to the others, and the log says that it happened: set `failures_per_address` higher where many people share an address (a school, a mobile carrier; IPv6 clients of one /64 count as one).

This limit applies to clients with an address of the internet only. Any other (this machine, a private network, a socket, a proxy that is named) may be a proxy that all clients come through, and anybody could then shut everybody out. So it does not hold for a client on the platform’s own network.

Behind a proxy, `[platform] trusted_proxies` must name it (or `trust_unix_socket`, for a socket), unless uvicorn already resolves the client (`--forwarded-allow-ips`; a proxy on the same machine by default). With neither, every client counts as the proxy, and a stranger’s wrong passwords do shut the owner of the account out (everybody, when the proxy has an address of the internet). The log warns of a proxy that nothing names when it connects from the same machine, network or socket. It cannot tell one with a public address, or a second one behind the first, from a client: name every hop.

What the limits count (these, the sign-up ones, and the rest) is in `rate_limits/` of the platform’s store. Its names are made with the signing key, so that hashing addresses does not find whom they count. What counts no more is cleared at each start, and an account’s own goes when the account is deleted, but for its tries at an app’s shared password, which guard the app. After a change of the signing key, the counts begin afresh and the old ones go when they are too old.

```toml
[auth.signin_limits]
# failures_per_address = 1000  # for all accounts together; unset: 300, or more
window_seconds = 300
failures_per_account = 10
failures_per_shared_app = 100
```

### Passkeys and step-up

Off by default; py_webauthn comes with enlace_auth. Turn them on:

```toml
[auth.passkeys]
enabled = true
# rp_id = "example.com"          # default: the host of the public origin
# required = ["@admins"]         # must sign in by passkey, once they have enforce_from
# enforce_from = 2               # passkeys before the rule applies (lockout guard)
```

- Any signed-in account adds passkeys from `/auth/account`. Adding or removing one needs a sign-in from the last 15 minutes, made with a passkey once the account has one; each change is mailed to the account, and a removal ends its other sessions. The sign-in page gets a passkey button and passkey autofill on its email field.
- **Step-up**: a page prepares `enlacePasskeys.prepareStepUp("myapp: start job 42")` (from `/auth/passkeys/passkeys.js`), then on the tap calls `enlacePasskeys.stepUp(prepared)`; the user confirms with Face ID or Touch ID and gets a proof, valid once for 120 seconds; the app or connector backend calls `POST /auth/passkeys/step-up/redeem {proof, action, email}` before acting. The answer the authenticator signs commits to the action text, so a proof for one action never redeems for another. Stronger: the backend creates the request itself (`POST /auth/passkeys/step-up/request`, authenticated by its audience key from `enlace-auth step-up-key AUDIENCE`), the platform’s own page `/auth/passkeys/confirm` shows the backend’s text, and the one proof it mints redeems only where that audience is named. The displayed text is guaranteed only when `/auth` is on an origin no app shares (`cookie_domain`); on one origin an app’s script can drive the same calls. A passkey can be bound to one purpose (`register/options {purpose, label}`): the system sheet shows its label, it never signs in, a step-up uses it only when it names that purpose, and it does not count toward `enforce_from`. Proofs are method-agnostic (`enlace_auth/auth/step_up.py`): `redeem` reports the `method` and accepts `methods=[...]` to refuse weaker ones. Details in the consumer skill (`enlace_auth/data/skills/enlace-auth-usage`).
- `required` accounts refuse every other sign-in method once they have `enforce_from` passkeys (or one synced passkey). A lost device is removed with `enlace-auth remove-passkey EMAIL --passkey-id ID`.
- **A new password removes no passkey.** Not a reset, not one set by an admin, nor `enlace-auth set-password`: else whoever reads an account’s mail could replace its passkeys with their own, and confirm things as its owner. The answer says how many are left (`passkeys_kept`). When somebody else had the password, look at `enlace-auth list-passkeys EMAIL` and remove what they may have added with `enlace-auth remove-passkey EMAIL --passkey-id ID`.

### Conditions to accept first

An app can ask for something to be accepted before it opens: terms, an agreement for one section, a notice. Somebody who opens a page is shown only what they have not accepted yet. Off by default.

```toml
[auth.conditions]
enabled = true
sources = { notes = "/srv/notes/conditions" }   # a folder of condition files; declares the "notes.*" ones

[auth.conditions.rules.notes]                    # the app's own paths, wherever it is mounted
"/" = ["notes.terms"]
"/family/" = { require = ["notes.family"], offer = ["notes.share"] }
```

It needs the `enlace_conditions` package, which is not on PyPI yet, and a key of at least 32 characters in `ENLACE_CONDITIONS_KEY`: the record of who accepted what names nobody, only a keyed hash of the account. Keep that key: with another one, everybody is asked again.

- **The gate’s third answer.** Conditions are looked at once the app’s own `access` said yes (a path with a `.` or `..` step is refused with 400 on an app that has rules), so who may not open an app never learns that it has any. A browser is sent to `/auth/conditions`; anything else gets 403 `{"auth": "conditions_required", "pending": [...], "accept_url": ...}`. On a public app, a rule means that visitors sign in.
- **Rules add up.** A deeper prefix adds to those above it, under every prefix the app is served at (`/notes/`, `/api/notes/`, its store). `offer` is shown apart, unticked, and never needed: a consent to a use of data that the page can do without belongs there.
- **Asked without leaving the page.** `GET /auth/conditions/asked?ask=<the ask of accept_url>` says as JSON what that page would show the same person: `required` and `offered` (words, title, label, hashes), and `say`, the sentences around them, in their language. `POST /auth/conditions/accept` with `{ask, accepted, declined}` records the answers. An answer that is not taken is a 409 whose `detail.code` is `expired`, `other_account` or `changed`. What a connector needs is asked on that page only (409, `own_page`). Show all of it, each with an empty box of its own and the offers apart: what is recorded is what was given to show. A browser side, a `fetch` that asks and tries again and a dialog, is in `enlace_conditions` (`js/`); it is not on npm yet.
- **`/auth/conditions`** shows an account what it accepted, and lets it withdraw what can be withdrawn. `GET /auth/conditions/mine` is the same as JSON.
- **When something is wrong** (no package, no key, a file or a rule that cannot be read), the apps with rules answer 503 and the others go on. The log says why. A rule for a name that is no app is only logged.
- **An agreement signed on paper** is recorded in the dashboard (`/_admin/`, or `POST /_admin/api/papers/{email}`, after a `GET` that says which account that is): which agreement and version, the day it was signed, and the fingerprint (SHA-256) of the signed file. The ledger keeps those, with who recorded it (a keyed hash of their account) and when.
  - The file stays with the admin, who keeps it: nothing here knows where it is, so nothing here deletes it with the account.
  - Only an agreement that stays once accepted (`kind = "agreement"`, not `revocable`), signed once those words were in force (give each later version its `effective_from`: without one, any day is taken). What a person may take back is theirs to give. Nobody records a paper of their own.
  - A record is never changed or removed there, the same paper recorded again changes nothing, and the same file under another day, or for another version of the agreement, is refused. To take away a wrong one, `enlace-auth forget-conditions` erases all that the account answered, which is then asked again (with `keep_facts` it erases only what each act was for: run it with `--toml` and a copy of `platform.toml` that says `keep_facts = false`).
  - The person sees every paper recorded for them on `/auth/conditions`, when it was recorded, and that they can say it is wrong.
  - The admin sees the papers, not what the person answered on the page. The hash of an admin stays in what they recorded when their own account is deleted. Whether somebody may sign (a minor, say) is for the admin to check.
- **Deleting an account** removes what it accepted, also while `[auth.conditions]` is off. If that cannot be done (no key, no package), the answer names `conditions` under `failed`: put it right, then finish the deletion as for any other step. (`enlace-auth forget-conditions EMAIL` removes only what an account accepted; it exits with 1 when nothing is recorded, which is also so of an account that never accepted anything.) A record made with another key cannot be found. Set `keep_facts = true` to keep it, without a name, when your retention rule asks for proof: an account made again with that address has then accepted it.
- **An `offer` is only shown beside something to accept.** Alone, it stops nobody and is not shown.
- **A feature for who accepted.** `[features] ai_tips = "accepted:notes.ai"` in the app’s `app.toml` turns the feature on for the accounts whose acceptance of `notes.ai` counts now, and off from the next request once they take it back. The app’s own rules must ask for `notes.ai`, or offer it beside one they ask for; any other name admits nobody, and the log and `enlace-auth features` say why. **Ask for it on a path of its own**, `"/ai/" = ["notes.ai"]`: whoever goes there can accept it, now or later. Declare it with `kind = "purpose"` (or `revocable = true`), or it cannot be taken back. An `offer` is no place for it: it is made once, beside something still to accept, so whoever said no, or accepted older words, may never see it again.
- **From an app’s own code**, for what has no path of its own (an album that somebody made, a button that uses their data):
  ```python
  from fastapi import Depends
  from enlace_auth.conditions import require_conditions, require_purposes


  @app.get("/albums/{id}", dependencies=[Depends(require_conditions("notes.family"))])
  def album(id: str): ...


  @app.post("/summary", dependencies=[Depends(require_purposes("notes.ai"))])  # a fetch
  def summarize(): ...
  ```

  Whoever has not accepted gets the gate’s own answer: a browser is sent to the page that asks for just that, anything else gets the 403 with `accept_url`. An app may name its own conditions (`notes.*`), and any that its rules name; another one, or one of the wrong kind, answers 503 and the log says why. `require_purposes` takes only conditions with `kind = "purpose"`: put it where the data is used, so that taking the consent back holds from the next request. A form that a page posts gets the 403 as JSON, like the path rules’ own: ask on the page that holds the form too. If the app has a handler of its own for `HTTPException`, it must pass `exc.headers` on: the gate knows the refusal by them, and without them the person gets a bare refusal and is never asked (the log says so). Without FastAPI: `request.state.conditions.require("notes.ai")`, and answer with the `status_code` and the `headers` of the exception it raises; it is `None` when `[auth.conditions]` is off, which is a no. An app that runs in a process of its own (`mode = "process"`) has no `request.state` from the platform, so there these answer 503: use path rules.
- **Asked each time.** A condition declared with `mode = "per_use"` is accepted for one act. The route asks right before it acts, once nothing else can refuse:
  ```python
  from enlace_auth.conditions import require_use


  @app.post("/albums/{id}/publish")
  def publish(id: int, request: Request):
      ...  # may they? is it complete?
      require_use(
          request, "notes.publish", action=f"publish:{id}"
      )  # the right is used up here
      ...  # publish it
  ```

  The page that sent the request gets the 403 with `accept_url`. It goes there with `&next=<its own address>` added, and sends its request again when the person is back: that goes through once. The right is for that person and that `action`, lasts an hour, and ends when they withdraw (where the condition can be withdrawn). One account may answer 60 times an hour, so it can do 60 such acts an hour at most. The `action` is an id (letters, digits and `:._/-`) that the page shows, “For this one time only: publish:42”. It is kept with the answer in the ledger, and whoever sees the address of the page that asks can read it: name nobody in it. An app may ask this for its own conditions only, and not in answer to a `GET` or a websocket (503, and the log says why). A path rule, a connector or an `accepted:` feature cannot ask each time.

  So the ledger has a dated list of what each person accepted this way, for as long as the account is there: nothing in it expires. The person sees it on `/auth/conditions`. Your privacy notice has to say so. When the account is deleted, the list goes, or loses the `action`s with `keep_facts`.
- **Connectors** (the authorization server below) carry a token and no session, so the gate cannot ask them. Name what they need for each one, in `[auth.oauth_server.resource_conditions]`: the person accepts it on the way to the consent screen. The page that asks names the connector when `resource_display_names` does, and “Don’t connect” on it sends the application `error=access_denied`, as a no on the consent screen does. The rules of an app do not hold for its connector unless they are written there too, and a connector on a public app that has a rule gets 401, since nobody is signed in to accept it: write such an app’s rules on the paths its pages use, not on `/`.

### OAuth 2.1 authorization server (MCP connectors)

`enlace_auth` can act as the authorization server that issues the JWTs an MCP
custom connector validates. **One** server serves *every* connector on the
platform, so anything a user reads during the connect flow must be keyed on the
connector — the `resource` the client asks for:

```toml
[auth.oauth_server]
enabled = true
issuer = "https://apps.example.com"

# How long a connector works before it must renew (default 3600); how long it
# may sit IDLE before its refresh token lapses (default 30 days); and the
# absolute ceiling on one authorization regardless of activity (default 90 days).
access_token_ttl_seconds = 3600
refresh_token_ttl_seconds = 2592000
refresh_family_max_lifetime_seconds = 7776000

# Who may authorize for each connector. Fails closed: a resource this table does
# not list is refused to everyone, so a new or renamed connector stays shut until
# it is added here. "*" opens a resource to every authenticated account, and has
# to be written out. It fails loudly too: an unknown key anywhere under [auth]
# (a misspelled or misnested table), a key that is not an http(s) URL, a value
# that is not a list of emails, or a pattern such as "*@example.com" stops the
# platform at startup, and `enlace doctor` names it. An enabled server with no
# allowlist refuses to start unless `allow_unlisted_resources = true` says an
# open server is intended.
[auth.oauth_server.resource_allowlist]
"https://apps.example.com/connector-a-mcp" = ["alice@example.com"]
"https://apps.example.com/connector-b-mcp" = ["*"]

# The name the consent screen shows, keyed by the SAME resource URL. A resource
# with no entry gets generic copy that names no product — never default to one
# connector's name, or every other connector's consent screen inherits it.
[auth.oauth_server.resource_display_names]
"https://apps.example.com/connector-a-mcp" = "Connector A"
"https://apps.example.com/connector-b-mcp" = "Connector B"

# What the person must have accepted before the connector gets a token (conditions of
# [auth.conditions]), keyed by the SAME resource URL. Asked before the consent screen
# and checked at every refresh, so something taken back, or new terms, stops the
# connector when its access token ends, and accepting lets it go on.
# Every connector here must be in resource_allowlist: without one, a client that spells
# the resource in another way would be asked nothing.
[auth.oauth_server.resource_conditions]
"https://apps.example.com/connector-a-mcp" = ["notes.terms"]
```

#### Keeping a connector alive

Access tokens are short-lived by design; **refresh tokens are what keep a
connector working**. With the refresh grant enabled (the default) a client
renews its own access token in the background and a person is involved only
once, at first connect. Set `refresh_token_ttl_seconds = 0` and you get the
opposite: every session dies `access_token_ttl_seconds` after it started, the
connector returns 401 forever, and the *only* way back is a human re-running the
browser authorization. Nothing errors when this happens — the connector process
stays healthy and expiry is logged at INFO on the resource server — so it
surfaces as a user saying the connector “has been down all day”. `enlace_auth`’s
doctor checks (`oauth_refresh` and the discovery-metadata HTTP check) fail on
exactly this, including the case where config enables refresh but the *deployed*
build is older than the config and cannot honour it. They run wherever
`enlace doctor` runs, via `enlace.doctor.discover_plugin_checks` — which needs
`enlace` new enough to have it (i2mint/enlace#34); on older `enlace` the checks
exist but nothing invokes them.

`refresh_token_ttl_seconds` is an **idle** timeout, not a session ceiling: every
rotation resets it, so a connector refreshing hourly would otherwise never face a
human again. `refresh_family_max_lifetime_seconds` is the absolute cap, set once
when the session is authorized and carried unchanged through every rotation.

Refresh tokens rotate: each use consumes the presented token and returns a
successor. Tokens are stored hashed, never verbatim.

Replaying a spent token is theft *unless* it looks like a retry. The server
consumes a token before its response is written, so a dropped response (proxy
502, TLS reset, client timeout) leaves an honest client holding a spent token —
and revoking there would strand the connector exactly as an absent refresh grant
does. Within `refresh_reuse_grace_seconds`, from the same client, with the
successor still unused and the subject still authorized, that is treated as a
retry and reissued. Anything else revokes the whole family. Spent tokens are
remembered for `refresh_reuse_detection_seconds` so that a replay is recognised
rather than merely unknown.

Because access tokens are self-contained JWTs with no denylist, **the allowlist
is re-evaluated on every refresh** — that is the only revocation path this server
has. Removing someone from `resource_allowlist` (and redeploying) stops them
within one access-token lifetime rather than one refresh-token lifetime. Keep
`access_token_ttl_seconds` short for that reason: with refresh in place, a short
access token costs nothing and is what bounds revocation lag.

**A credential change ends connector sessions too.** Deleting a user, an admin
password set, a self-service password change, a reset-link redemption and the
`set-password` CLI all revoke the account’s browser sessions *and* its refresh
families (plus any unredeemed authorization codes); the connector must be
re-authorized. Already-issued access tokens live out their TTL. To end connector sessions without a credential change: `enlace-auth revoke-connector-session --family=<id>`, or `--email <address>` (`list-connector-sessions` shows the ids), as the user the server runs as.

**Rotating a shared password ends its cookies.** A `shared_auth_<app>` cookie
carries a keyed fingerprint of the app’s shared-password hash at the time it was
minted, so after you change the hash (and restart), every cookie from the old
password is refused. Upgrading to this version signs everyone out of
shared-password apps once.

Plus environment variables:

- `ENLACE_SIGNING_KEY` — signing key (32+ chars). Generate with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
- `ENLACE_ADMIN_EMAILS` — comma-separated admin emails (gate `/_admin`). Admins can also be declared in `platform.toml` as `[auth] admin_emails = [...]`, which makes granting admin a reviewable config change; the two lists are unioned. A signed-in account that is not an admin gets a 403 page at `/_admin` (saying who is signed in, with a link to switch account), not a sign-in redirect. An admin address can never self-register, not even with `registration_open` or an allowlist entry, because `/auth/register` cannot prove who owns it. An admin account comes from `enlace-auth add-user <email>` (a password account), or from the admin’s first sign-in through a configured OAuth provider that itself verifies the address (an `email_verified` claim, or the `github` preset; `trust_unverified_email` does not count). Every account records how it was made (`created_via`). `enlace doctor` warns about an admin address with no account, and about an admin account that was self-registered.
- `ENLACE_REGISTRATION_ALLOWLIST` — comma-separated emails allowed to self-register while `registration_open` is false (the default).
- `ENLACE_ALLOW_UNSIGNED=1` — opt-out from fail-fast (diagnostics only).
- `ENLACE_SMTP_HOST` (+ `_PORT`, `_USER`, `_PASSWORD`, `_FROM`, `_TLS`) — mail
  sender for password-reset emails. Unset means **no email is sent**; see below.

#### Mounting the authorization server behind another login

`make_oauth_server_router` does not need enlace’s login. Three keyword arguments replace the parts that are enlace’s, each defaulting to the platform’s behaviour: `current_identity(request) -> Identity(email, binding) | None` (who is signed in; `binding` is opaque, a session id or a revocation epoch), `login_url(next) -> url` (where an unauthenticated `/authorize` goes), and `may_authorize(email, resource, binding) -> reason | None` (consulted at consent, at the code exchange and on every refresh, with the binding the code or refresh family recorded; a custom one replaces the resource allowlist and `is_active`, so it applies its own policy, and the accounts in the list are not read). With `conditions`, each connector that has some must be in `resource_allowlist`, or the router refuses to start, and no resource outside that list is authorized, whatever `may_authorize` says. The stateless checks (PKCE S256, redirect-URI vetting with `https_hosts=` and `allow_loopback=`, refresh-token hashing, the RS256 key) are public in `enlace_auth.oauth_rules`, which itself imports no web framework (importing it through the package still loads the plugin and FastAPI). `may_authorize` must return `None` or a non-empty reason (anything else raises, so a yes/no answer cannot fail open), and should refuse a `None` binding (a record minted before the seam existed) when its rule needs one.

## CSRF

Every `POST`, `PUT`, `PATCH` and `DELETE` must carry an `X-CSRF-Token` header that matches the signed `enlace_csrf` cookie. That covers `/auth`, `/_admin`, `/_apps/{name}/meta` and the per-user store `/api/{app}/store`. Exempt: `/auth/callback`, `/auth/login/<provider>`, `/auth/oauth/`, other sub-app APIs under `/api/`, and proxied `process` and `external` apps on the paths below their route (never the platform’s, nor another app’s in there, by its route or its `/{name}`: for an app at the site root, that is all of them). A client gets the token from `GET /auth/csrf`, which also sets the cookie.

An app can put its own write paths under the check with one `app.toml` key (enlace >= 0.1.69):

```toml
csrf = ["edit"]   # POST/PUT/PATCH/DELETE under /api/{app}/edit and /{app}/edit
# csrf = true     # every state-changing request to the app
```

Its client then fetches `GET /auth/csrf` and sends `X-CSRF-Token` on those requests, exactly as for the store. Use it when a `public` app lets some signed-in people write (`request.state.user_groups`): `SameSite=Lax` does not stop a page on a sibling host under `cookie_domain` from posting with the visitor’s session, and the token does. It works for proxied `process` and `external` apps too. The listed sub-paths match by whole segments, ignoring case, repeated slashes, dot segments, `;params` and one extra level of percent-encoding; `true` is the safer choice when the app’s router is lenient in other ways (a format suffix such as `/edit.json`). A websocket handshake under those paths is refused when its `Origin` is not the host it was sent to (a proxy in front must pass the public `Host` on, as Caddy does by default). `GET` is never checked, so a write must not be reachable by `GET` either way. Every state-changing request there needs the pair, so a client that calls with a bearer token and no cookie (a connector) has to fetch `/auth/csrf` too, or use a path outside the list. The platform refuses to start when a `csrf` path is, or contains, a platform path (`/api`, `/auth`, `/_admin`, `/_apps`, the exempt callbacks) or another app’s mount, or when the app is served at the site root. A value other than `true`, `false` or a list of plain sub-paths, or a near miss such as `csrf_paths` or `CSRF`, fails discovery. Without the key nothing changes.

The cookie is set only on `/auth/*`, `/_admin` and `protected:*` apps. A `public` app’s pages set no cookie, so an app that promises “nothing is stored on your device” keeps that promise on this platform. A public page that has to `POST` to the auth routes fetches `/auth/csrf` first. Sub-app APIs under `/api/` are exempt from the check because the session cookie is `SameSite=Lax`, except the per-user store routes.

The cookie is `Secure` when `secure_cookies` is on, and on any HTTPS request (directly, or per `X-Forwarded-Proto`). If you use `CSRFMiddleware` directly, pass `secure=True` to mark it always; `mint_prefixes` limits where it sets the cookie (default: every safe request); the check itself always runs.

## Passwords

Three ways a password gets set, for three different situations:

| Situation                                  | Path                                       |
|--------------------------------------------|--------------------------------------------|
| User knows their password, wants a new one | `/auth/account`                            |
| User is locked out, **SMTP configured**    | `/auth/forgot-password` → emailed link     |
| User is locked out, **no SMTP**            | admin mints a link and delivers it by hand |

That last one is what keeps the platform usable with no mail server:

```bash
enlace-auth reset-link someone@example.com          # prints a 72h, single-use link
enlace-auth reset-link someone@example.com --hours 4
```

or the **Reset link** button in `/_admin/`. Prefer it to setting a password for
someone: the admin never invents, learns, or transmits another person’s
credential, and the recipient chooses their own.

`enlace-auth set-password <email>` still exists for break-glass use.

Reset links are signed, not stored. Each carries a fingerprint of the account’s
current password hash and of when the account was made, and its own absolute expiry, so a link dies on first
use — and any other password change invalidates every link outstanding for that
account. With no SMTP configured, `/auth/forgot-password` says so and points at
the admin rather than promising an email that only reaches the log.

## Per-app access & runtime grants

Each app declares an `access` level in its `app.toml`
(`public | protected:shared | protected:user`). A `protected:user` app may also
declare a static baseline allow-list:

```toml
access = "protected:user"
allowed_users = ["owner@example.com"]   # always allowed; edit-in-code baseline
```

`"@admins"` in that list stands for the platform admins (the emails in
`admin_emails_env`), so an owner-only tool can be declared without committing
an address: `allowed_users = ["@admins"]`. If no admins are configured, such an
app admits nobody. Because `allowed_users` is only enforced for
`protected:user`, an app using the alias is treated as `protected:user` even if
its `access` says otherwise (an error is logged) — it never falls open.

A team listed once in `platform.toml` (`[auth.groups] acme = ["ann@acme.com", "bob@acme.com"]`) is written `"@acme"` in any app’s `allowed_users` and in any `[auth.oauth_server.resource_allowlist]` entry, so adding or removing a person is one edit. An undefined group admits nobody in `allowed_users` and stops the config from loading in an allowlist; an empty group is refused (an empty `allowed_users` would admit everyone); `admins` is reserved, and `@admins` is not expanded in an allowlist. A host that decides from `app.toml` alone whether an app is public (a deploy writing an edge config) must treat any `@name` entry as `protected:user`, as enlace_auth does.

**Features and release rings.** Part of an app can be for fewer people than the app: `platform.toml` names rings once, innermost first, each containing the ones above it (`[auth.rings] owner = ["@admins"]`, `family = ["@family"]`, …, `everyone = ["*"]`; `[auth] default_ring`), and an app’s `app.toml` names who gets each feature (`[features] camera_describe = "family"`, a list of rings, `@groups` and emails, `true` for the default ring, `false` for nobody). The app’s backend reads `request.state.features`, its page `GET /auth/whoami?app=<app>` (`features`, present only when the app declares the table). An undeclared feature is off and an unknown ring admits nobody. `enlace-auth features APP --email E` prints who gets what. Entries `kind:value` are decided by a resolver: `accepted:<condition>` (who accepted it, with `[auth.conditions]`) is the one that ships. See `enlace_auth.features`.

**A kind of your own** (a paid tier, one visitor in ten) is named in `platform.toml`:

```toml
[auth.feature_resolvers]
tier = "acme_billing.features:has_tier"   # then an app writes studio = "tier:pro"
```

`has_tier(value, principal, key)` gets `"pro"`, who asks (`principal.email`, `principal.groups`) and `(app, feature)`, and answers `True`; any other answer admits nobody. It is code that runs in the gate’s own process and is told who visits, so an `app.toml` can use a kind but never name its code. It is imported once at start, from a package installed in the platform’s environment (a file beside the apps folder is not enough: `enlace-auth features` would not find it), and asked at each request of a signed-in account to an app with such a feature, and by `GET /auth/whoami?app=`: make it quick. When it cannot be imported, is async, or fails, that kind admits nobody, the rest goes on, and the log says why. An object with a `problem(value, key)` method can say at start what is wrong with an entry, which is then left out (`enlace-auth features` prints it).

Who learns the answer: every app may write the kind and so learns it about its visitors, and any page of the same origin can ask `/auth/whoami?app=`. `key[0]` is the app asked about; a resolver meant for some apps answers for those only. What a resolver keeps under an address is its own package’s to erase: deleting an account does not reach it.

**One path, one app.** An app answers under its name (`/notes`) and under its `route`. Where two apps claim one path, because a `route` is written like the name of another app, the app that asks something of a visitor (a sign-in, a password, a condition) decides for that path; where both do, the path is closed and answers 403, in JSON for a browser too. An app has its name even without a page: beside an app `notes` that asks for a sign-in, one that asks for something at `route = "/notes"` closes the path. The log says so at start, and `enlace doctor` names the path and the apps: give one of them another route or name.

A signed-in user who is not on `allowed_users` (or an active grant) gets a **403** (a 403 page in a browser, JSON `{"auth": "forbidden"}` otherwise), not the sign-in redirect or a 401; a signed-out request still gets the redirect or 401. This is `AccessRule.deny_signed_in`, now `True` by default for every rule (it was admin-only). Upgrade note: a frontend that treats any 401 as “go sign in” will now see a 403 for a signed-in user who lacks access, and should show a “not allowed for this account” message instead.

On top of that baseline you can grant access **at runtime — no redeploy** — from
the admin dashboard or the CLI. Runtime grants are *additive* (effective access =
`allowed_users ∪ active grants`) and may carry an optional UTC expiry:

```bash
enlace-auth grant vault alice@example.com --expires 2026-12-31   # end of day UTC
enlace-auth list-grants --app vault
enlace-auth revoke-grant vault alice@example.com
```

Grants live in a `grants/` store alongside `sessions/` and `users/` under
`[auth.stores] path`, so they persist across restarts and redeploys. A grant on
an app with an *empty* `allowed_users` (open to any authenticated user) is
rejected — it would have no additive effect and would unintentionally restrict an
open app. To remove a user listed in `allowed_users`, edit `app.toml` (that layer
is intentionally code-managed); the admin panel manages the runtime layer.

## Link previews of gated pages

A chat app that is sent a link to a gated app fetches it with no session, is redirected to the sign-in page, and shows “Sign in”. An app may name the pages whose title, one line and picture **anyone** may see. The sign-in page then carries those (Open Graph tags) when one of them is the page asked for:

```toml
# app.toml, before any [table]: a file of the app's frontend folder
link_previews = "link-previews.json"
```

```json
{"site_name": "Demo",
 "pages": [{"path": "play/one.html", "title": "One", "description": "A game.", "image": "previews/one.png"}]}
```

`path` is relative to the app, `image` to the file. The page itself stays behind the gate: it is never read, and who may open it does not change. A page that is not listed gets the usual sign-in page, so nothing says whether it exists. The list and its pictures (PNG, JPEG or WebP, up to 600 kB, inside the frontend folder) are read once, at startup, so restart after changing them. A bad entry is logged and left out. All pictures together are held to 40 MB; past that a card has no picture. The pictures need the platform’s public address (`domain`, or the OAuth issuer).

An app can only list pages the gate takes to be its own, at `/{app name}/...`, in a `protected:user` app with a `frontend_dir`. `""` is the app’s home with its final slash. On a host of its own under `cookie_domain`, an app’s pages get no card.

## Owner-granted data shares

Grants say who may *open* an app. A **share** says who may act on *someone else’s* data in it: in app `A`, the owner’s per-user store is readable (and, by default, writable) by a named grantee, signed in as themselves. Use it for data that belongs to one person and is looked after by others — a child’s practice log kept by her parents.

```bash
enlace-auth share practice kid@example.com parent@example.com --label Kid   # admin, from the server
enlace-auth share practice kid@example.com teacher@example.com --access ro
enlace-auth list-shares
enlace-auth revoke-share practice kid@example.com parent@example.com
```

A signed-in owner manages their own shares at `/auth/shares/{app}` (`GET`, `PUT …/{grantee}`, `DELETE …/{grantee}`, `POST` and `DELETE …/{grantee}/prefixes/{prefix}`; a grantee leaves with `DELETE …/received/{owner}`); an admin uses `/_admin/api/shares`. A grantee then reads the owner’s data with `?owner=<email>` on the per-user store: `GET /api/{app}/store?prefix=…&owner=…` lists it, and every route takes `If-Match` so two devices cannot silently overwrite each other. A share names existing accounts only and is removed with either account.

Upgrading: store writes (`PUT`/`DELETE /api/{app}/store/...`) now require the `X-CSRF-Token` header (from `GET /auth/csrf`), and `/api/{app}/store` is reserved for the platform. A share does not bypass an app’s `allowed_users`.

An app gets a per-user store when its `access` is `protected:user`, or when its `app.toml` sets `user_store = true` — which lets a **public** app keep data for the visitors who sign in while staying open to everyone else. The design and its review are in [`misc/docs/decisions/0001-owner-granted-data-shares.md`](misc/docs/decisions/0001-owner-granted-data-shares.md).

The browser store is the user’s to change, and so is everything in it. A value the app’s backend must trust (a quota, an id it minted, a consent record it witnessed) goes in `request.state.server_store` instead: the same user and app, kept under `{user}/_server/{app}/`, a prefix no route builds (no app may be named `_server`, nor `_saves`, where the store routes keep the ids of the last writes of a value), so neither the user nor a grantee can read or overwrite it. It is deleted with the account, like the rest of the user’s data. On a `protected:shared` app every visitor is the one user `shared`, so both stores are shared by all of them.

## Doctor checks

```python
from enlace.doctor import run_doctor
from enlace_auth.diagnostics import static_checks, http_checks

report = run_doctor(
    config,
    base_url="http://localhost:8000",
    extra_static_checks=static_checks,
    extra_http_checks=http_checks,
)
```

## For the free-range, hand-coded developer

Set up and run the tests:

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
uv venv -q .venv && . .venv/bin/activate
uv pip install -q -e ".[dev,oauth]" pip
python -m pytest -q --doctest-modules enlace_auth tests
```

- **Design.** Pure ASGI middleware, deny by default, storage behind `MutableMapping`s so tests use dicts or a temp directory. The reasoning for owner-granted shares is in [`misc/docs/decisions/0001-owner-granted-data-shares.md`](misc/docs/decisions/0001-owner-granted-data-shares.md).
- **Status.** Extracted from `enlace` 0.0.11. The Python API is stable; an admin frontend ships separately as a normal enlaced app.
- **Contributing.** Open an issue first for anything larger than a focused fix. A fix comes with a test that fails without it. CI formats the code and bumps the version, so leave `version` alone.
- **Questions and bugs.** [GitHub issues](https://github.com/i2mint/enlace_auth/issues).
- **License.** MIT; the word lists in `enlace_auth/handles/data/offensive/` are CC BY 4.0, see the NOTICE there.


# api.html.md

# API reference

| [`enlace_auth`](_autosummary/enlace_auth.html.md#module-enlace_auth)   | enlace_auth — authentication, sessions, admin dashboard, and per-user stores.   |
|-----------------------------------------------------------------------------------|---------------------------------------------------------------------------------|


# _autosummary/enlace_auth.html.md

# enlace_auth

enlace_auth — authentication, sessions, admin dashboard, and per-user stores.

Plug into `enlace` at compose time:

```default
from enlace import build_backend, PlatformConfig
from enlace_auth import plugin as auth_plugin

config = PlatformConfig.from_toml()
app = build_backend(config, plugins=[auth_plugin])
```

When `config.auth.enabled` is True the plugin mounts:

- `/auth/*`      — login, logout, register, whoami, csrf, me/password,
  account (change your own), forgot-password / reset-password
- `/_admin/api/*` — admin user/app management (gated by admin allowlist)
- `/api/{app}/store/*` — per-user data store
- `/auth/handles/*` — usernames (`enlace_auth.handles`), and
  `request.state.handles` for apps
- middleware: PlatformAuthMiddleware, CSRFMiddleware, StoreInjectionMiddleware,
  HandleDirectoryMiddleware

When it’s False the plugin is a no-op, so installing this package never
changes platform behavior unless the operator opts in.

### Functions

| [`plugin`](_autosummary/enlace_auth.html.md#enlace_auth.plugin)(parent, config)   | Mount /auth/ *, /_admin/*, store routes, and middleware on `parent`.   |
|---------------------------------------------------------------------------|------------------------------------------------------------------------|
| [`wire`](_autosummary/enlace_auth.html.md#enlace_auth.wire)(parent, config)     | Mount /auth/ *, /_admin/*, store routes, and middleware on `parent`.   |

### Classes

| [`AuthConfig`](_autosummary/enlace_auth.html.md#enlace_auth.AuthConfig)(\*[, enabled, ...])                     | Platform-wide authentication configuration.              |
|-----------------------------------------------------------------------------------------------------|----------------------------------------------------------|
| [`OAuthProviderConfig`](_autosummary/enlace_auth.html.md#enlace_auth.OAuthProviderConfig)(\*, client_id_env, ...[, ...]) | Configuration for a single OAuth2/OIDC provider.         |
| [`StoreBackendConfig`](_autosummary/enlace_auth.html.md#enlace_auth.StoreBackendConfig)(\*[, backend, path])            | Backend configuration for a MutableMapping-backed store. |

### Exceptions

| [`EnlaceAuthConfigError`](_autosummary/enlace_auth.html.md#enlace_auth.EnlaceAuthConfigError)   | Raised when auth configuration is unusable at startup.   |
|--------------------------------------------------------------------------|----------------------------------------------------------|

### *class* enlace_auth.AuthConfig(\*, enabled=False, session_cookie_name='enlace_session', session_max_age_seconds=86400, signing_key_env='ENLACE_SIGNING_KEY', secure_cookies=True, cookie_domain=None, former_cookie_domains=<factory>, password_breach_check=False, stores=<factory>, user_store_limits=<factory>, oauth=<factory>, oauth_server=<factory>, admin_emails=<factory>, admin_emails_env='ENLACE_ADMIN_EMAILS', registration_open=False, registration_allowlist_env='ENLACE_REGISTRATION_ALLOWLIST', signin_limits=<factory>, signup=<factory>, passkeys=<factory>, handles=<factory>, conditions=<factory>, groups=<factory>, rings=None, default_ring=None, feature_resolvers=<factory>)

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

### *exception* enlace_auth.EnlaceAuthConfigError

Bases: [`RuntimeError`](https://docs.python.org/3/builtins/exceptions.html#RuntimeError)

Raised when auth configuration is unusable at startup.

### *class* enlace_auth.OAuthProviderConfig(\*, client_id_env, client_secret_env, scopes=<factory>, authorize_url=None, token_url=None, userinfo_url=None, server_metadata_url=None, trust_unverified_email=False)

Bases: `_StrictModel`

Configuration for a single OAuth2/OIDC provider.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.StoreBackendConfig(`*`, backend='file', path='~/.enlace/platform_store')

Bases: `_StrictModel`

Backend configuration for a MutableMapping-backed store.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### enlace_auth.plugin(parent, config)

Mount /auth/ *, /_admin/*, store routes, and middleware on `parent`.

Plugin entry point. Safe to call when auth is disabled — does nothing.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.wire(parent, config)

Mount /auth/ *, /_admin/*, store routes, and middleware on `parent`.

Plugin entry point. Safe to call when auth is disabled — does nothing.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### Modules

| [`admin`](_autosummary/enlace_auth.admin.html.md#module-enlace_auth.admin)                     | Admin subsystem for enlace_auth.                                                               |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------|
| [`appmeta`](_autosummary/enlace_auth.appmeta.html.md#module-enlace_auth.appmeta)                 | Editable app-metadata overlay: the write surface for the launcher.                             |
| [`auth`](_autosummary/enlace_auth.auth.html.md#module-enlace_auth.auth)                       | Authentication subsystem for enlace.                                                           |
| [`conditions`](_autosummary/enlace_auth.conditions.html.md#module-enlace_auth.conditions)           | Conditions to accept before an app opens: the gate's third answer.                             |
| [`config`](_autosummary/enlace_auth.config.html.md#module-enlace_auth.config)                   | Auth-side configuration models.                                                                |
| [`diagnostics`](_autosummary/enlace_auth.diagnostics.html.md#module-enlace_auth.diagnostics)         | Auth-specific doctor checks that plug into `enlace.doctor.run_doctor`.                         |
| [`emails`](_autosummary/enlace_auth.emails.html.md#module-enlace_auth.emails)                   | One normal form for an email address, wherever one is compared.                                |
| [`features`](_autosummary/enlace_auth.features.html.md#module-enlace_auth.features)               | Per-user features and release rings: "feature X is for ring R".                                |
| [`groups`](_autosummary/enlace_auth.groups.html.md#module-enlace_auth.groups)                   | Named groups of accounts: one list of emails, referenced as `@name` wherever an email list is. |
| [`handles`](_autosummary/enlace_auth.handles.html.md#module-enlace_auth.handles)                 | Handles (usernames): the public, unique, case-insensitive name of an account.                  |
| [`locks`](_autosummary/enlace_auth.locks.html.md#module-enlace_auth.locks)                     | One lock for a "read, check, write back" that several processes may do at once.                |
| [`oauth_rules`](_autosummary/enlace_auth.oauth_rules.html.md#module-enlace_auth.oauth_rules)         | The stateless rules of the OAuth 2.1 authorization server, importable alone.                   |
| [`passkeys`](_autosummary/enlace_auth.passkeys.html.md#module-enlace_auth.passkeys)               | Passkeys (WebAuthn): sign-in, a step-up confirmation, and a per-account requirement.           |
| [`ratelimit`](_autosummary/enlace_auth.ratelimit.html.md#module-enlace_auth.ratelimit)             | Rate limits over any `MutableMapping`, in enlace_auth's per-call shape.                        |
| [`refusals`](_autosummary/enlace_auth.refusals.html.md#module-enlace_auth.refusals)               | What a request is told when its body is not one that a route takes: where, and why.            |
| [`resource_policy`](_autosummary/enlace_auth.resource_policy.html.md#module-enlace_auth.resource_policy) | The OAuth per-connector allowlist: its shape, its parsing and its one rule.                    |
| [`signup`](_autosummary/enlace_auth.signup.html.md#module-enlace_auth.signup)                   | Self-service sign-up and email-code sign-in.                                                   |
| [`stores`](_autosummary/enlace_auth.stores.html.md#module-enlace_auth.stores)                   | Per-user stores for enlace.                                                                    |


# _autosummary/enlace_auth.admin.html.md

# enlace_auth.admin

Admin subsystem for enlace_auth.

Exposes `/_admin/api/*` endpoints for managing users and viewing app access
policy. Gated by an admin email allowlist supplied at construction time.

The middleware (`PlatformAuthMiddleware`) is what enforces “admin only” — it
sees the `/_admin` access rule with `allowed_users=admin_emails` and rejects
everyone else. The router itself only needs to enforce the *narrower* “any
authenticated user” gate for self-service endpoints like `/me/password`.

### Functions

| [`make_admin_router`](_autosummary/enlace_auth.admin.html.md#enlace_auth.admin.make_admin_router)(\*, user_store, session_store)   | Build a FastAPI router exposing `/_admin/api/*` endpoints.   |
|-----------------------------------------------------------------------------------------------------|--------------------------------------------------------------|

### enlace_auth.admin.make_admin_router(\*, user_store, session_store, admin_emails=(), apps=(), grant_store=None, protected_user_apps=(), share_store=None, store_apps=(), signing_key=None, reset_link_ttl=259200, resource_allowlist=None, oauth_server_enabled=False, public_base_url=None, on_credentials_changed=None, count_passkeys=<function <lambda>>, delete_account=None, handles=None)

Build a FastAPI router exposing `/_admin/api/*` endpoints.

`admin_emails` is captured by closure so the router can enforce
last-admin protection on delete. The middleware handles the broader
“must be an admin to see /_admin” check.

`grant_store` (a [`GrantStore`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantStore)) and
`protected_user_apps` enable the runtime grant endpoints. When
`grant_store` is None those endpoints return 503.

`signing_key` enables the reset-link endpoint (same key the auth router
signs with, so the link it mints verifies there). Omit it and that endpoint
returns 503, mirroring how `grant_store` gates the grant endpoints.
`public_base_url` is the platform’s public origin for minted reset links
(falls back to the request origin).

`reset_link_ttl` is how long a minted link stays usable — longer than an
emailed one, because delivery is a human round trip.

`resource_allowlist` is the OAuth server’s per-connector allow-list (see
`enlace_auth.auth.oauth_server`). It exists here purely so `/apps` can
tell the truth about connectors: an OAuth resource server is declared
`access = "public"` because enlace must NOT gate it at the session layer
— it authenticates its own bearer tokens instead. Reporting that as a bare
“public” badge invites the reader to conclude private data is world-open
(it isn’t) or, worse, to make some *other* app public by analogy (which
would be). Passing the allow-list lets the dashboard show who can actually
reach each one. `oauth_server_enabled` lets it also say what happens to a
resource that is NOT listed: refused to everyone while an allowlist is set,
open to every account when the server runs without one.

`on_credentials_changed` (`hook(email, *, keep=None, exact=False)`, see
[`CredentialsChanged`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.CredentialsChanged)) runs after a
user is deleted or has their password set. The default revokes the
account’s browser sessions; the plugin injects one that also revokes its
OAuth connector refresh families (`enlace_auth.auth.revocation`).

`delete_account` (`delete(email) -> {what: count}`, see
[`make_account_deleter()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_deleter)) removes a deleted
user’s account and everything that hangs off it. The default is built from
the stores given here (the record, sessions, shares, grants); the plugin
injects the one the self-service deletion uses, which also removes the
account’s per-user data, last sign-in and passkeys, so an operator deleting
an account on someone’s behalf erases as much as they would themselves.

* **Return type:**
  `APIRouter`

### Modules

| [`routes`](_autosummary/enlace_auth.admin.routes.html.md#module-enlace_auth.admin.routes)   | Admin HTTP routes: user CRUD, password reset, app policy + grants.   |
|-------------------------------------------------------------------------------------------|----------------------------------------------------------------------|


# _autosummary/enlace_auth.admin.routes.html.md

# enlace_auth.admin.routes

Admin HTTP routes: user CRUD, password reset, app policy + grants.

Endpoints (all under `/_admin/api/`):

- `GET    /users`                — list registered users
- `POST   /users`                — create a user (admin-created)
- `DELETE /users/{email}`        — delete a user (refuses last admin)
- `POST   /users/{email}/password` — admin reset another user’s password
- `POST   /users/{email}/reset-link` — mint a one-time link the user follows
  to choose their *own* password. Preferred over the endpoint above: the admin
  never learns, transmits, or has to invent a credential. It is also the only
  recovery path that works when no SMTP sender is configured, since the admin
  delivers the link by hand.
- `GET    /apps`                 — list apps with their access policy +
  (for `protected:user` apps) their runtime grants
- `POST   /grants`               — grant a user runtime access to an app
- `DELETE /grants/{app_id}/{email}` — revoke a runtime grant
- `GET    /handles`              — every account’s handle, and the blocked names
- `POST   /handles/{email}`      — an admin rename, with explicit overrides
  (`skip_reserved`, `take_quarantined`, `block_old`) and a `reason`
- `POST   /handles/{email}/release` — take the public name away (`block`)
- `POST   /handles/{email}/approve` — publish a name held for review
- `POST   /handles/{email}/reject` — refuse it (`block`, `reason`)
- `POST   /handles/blocked` — block a name nobody holds publicly
- `DELETE /handles/blocked/{handle}` — lift a block

With `[auth.conditions]` on, [`enlace_auth.conditions.admin`](_autosummary/enlace_auth.conditions.admin.html.md#module-enlace_auth.conditions.admin) adds `/papers`:
agreements that were signed on paper.

A minimal HTML dashboard is also mounted at `GET /_admin/` (and
`/_admin/index.html`); it consumes the JSON endpoints above. The HTML
lives next to this file at `static/index.html` and is served via
`importlib.resources` so it ships in the wheel without any build step.

Self-service `POST /auth/me/password` (change own password) lives in
`enlace_auth.auth.routes` so it’s reachable to any authenticated user — it
is NOT under `/_admin` because the admin access rule would block non-admins.

Access control:

- `/_admin/*` is gated by `PlatformAuthMiddleware` via the access rule the
  plugin installs (`allowed_users=admin_emails`). By the time a request
  reaches this router, the caller is an admin.

Runtime grants are ADDITIVE on top of each app’s static `app.toml`
`allowed_users` and carry an optional UTC expiry — see
`enlace_auth.auth.grants`.

### Functions

| [`account_key`](_autosummary/enlace_auth.admin.routes.html.md#enlace_auth.admin.routes.account_key)(email, user_store)                   | The key of the account a path's *email* names, in either spelling.                                                  |
|---------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|
| [`admin_check`](_autosummary/enlace_auth.admin.routes.html.md#enlace_auth.admin.routes.admin_check)(admin_emails)                        | `require_admin(request) -> email`: the admin who asks, in lower case, or 403.                                       |
| [`existing_account`](_autosummary/enlace_auth.admin.routes.html.md#enlace_auth.admin.routes.existing_account)(email, user_store)              | The key of the account that *email* names ([`account_key()`](_autosummary/enlace_auth.admin.routes.html.md#enlace_auth.admin.routes.account_key)), or 404. |
| [`make_admin_router`](_autosummary/enlace_auth.admin.routes.html.md#enlace_auth.admin.routes.make_admin_router)(\*, user_store, session_store) | Build a FastAPI router exposing `/_admin/api/*` endpoints.                                                          |
| [`make_admin_ui_router`](_autosummary/enlace_auth.admin.routes.html.md#enlace_auth.admin.routes.make_admin_ui_router)()                           | Build a FastAPI router that serves the bundled HTML dashboard.                                                      |

### enlace_auth.admin.routes.account_key(email, user_store)

The key of the account a path’s *email* names, in either spelling.

A punycode domain and its Unicode form are one mailbox; the admin may
type either, while the account is keyed in the one that made it. An
exact match wins. Falls back to the lowercased path (then a 404).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.admin.routes.admin_check(admin_emails)

`require_admin(request) -> email`: the admin who asks, in lower case, or 403.

Defense in depth: the gate should have refused anybody else already, but a
misconfigured access rule shouldn’t expose admin.

### enlace_auth.admin.routes.existing_account(email, user_store)

The key of the account that *email* names ([`account_key()`](_autosummary/enlace_auth.admin.routes.html.md#enlace_auth.admin.routes.account_key)), or 404.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.admin.routes.make_admin_router(\*, user_store, session_store, admin_emails=(), apps=(), grant_store=None, protected_user_apps=(), share_store=None, store_apps=(), signing_key=None, reset_link_ttl=259200, resource_allowlist=None, oauth_server_enabled=False, public_base_url=None, on_credentials_changed=None, count_passkeys=<function <lambda>>, delete_account=None, handles=None)

Build a FastAPI router exposing `/_admin/api/*` endpoints.

`admin_emails` is captured by closure so the router can enforce
last-admin protection on delete. The middleware handles the broader
“must be an admin to see /_admin” check.

`grant_store` (a [`GrantStore`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantStore)) and
`protected_user_apps` enable the runtime grant endpoints. When
`grant_store` is None those endpoints return 503.

`signing_key` enables the reset-link endpoint (same key the auth router
signs with, so the link it mints verifies there). Omit it and that endpoint
returns 503, mirroring how `grant_store` gates the grant endpoints.
`public_base_url` is the platform’s public origin for minted reset links
(falls back to the request origin).

`reset_link_ttl` is how long a minted link stays usable — longer than an
emailed one, because delivery is a human round trip.

`resource_allowlist` is the OAuth server’s per-connector allow-list (see
`enlace_auth.auth.oauth_server`). It exists here purely so `/apps` can
tell the truth about connectors: an OAuth resource server is declared
`access = "public"` because enlace must NOT gate it at the session layer
— it authenticates its own bearer tokens instead. Reporting that as a bare
“public” badge invites the reader to conclude private data is world-open
(it isn’t) or, worse, to make some *other* app public by analogy (which
would be). Passing the allow-list lets the dashboard show who can actually
reach each one. `oauth_server_enabled` lets it also say what happens to a
resource that is NOT listed: refused to everyone while an allowlist is set,
open to every account when the server runs without one.

`on_credentials_changed` (`hook(email, *, keep=None, exact=False)`, see
[`CredentialsChanged`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.CredentialsChanged)) runs after a
user is deleted or has their password set. The default revokes the
account’s browser sessions; the plugin injects one that also revokes its
OAuth connector refresh families (`enlace_auth.auth.revocation`).

`delete_account` (`delete(email) -> {what: count}`, see
[`make_account_deleter()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_deleter)) removes a deleted
user’s account and everything that hangs off it. The default is built from
the stores given here (the record, sessions, shares, grants); the plugin
injects the one the self-service deletion uses, which also removes the
account’s per-user data, last sign-in and passkeys, so an operator deleting
an account on someone’s behalf erases as much as they would themselves.

* **Return type:**
  `APIRouter`

### enlace_auth.admin.routes.make_admin_ui_router()

Build a FastAPI router that serves the bundled HTML dashboard.

Mounted at `/_admin/`; gated by the same admin access rule as the API,
so unauthenticated browsers get redirected to login by the auth
middleware before they ever reach this handler.

* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.appmeta.html.md

# enlace_auth.appmeta

Editable app-metadata overlay: the write surface for the launcher.

enlace core owns the *read* model for launcher metadata (title / description /
keywords / icon) — it harvests app-declared values and serves `/_apps` and the
icon endpoint. But the *editable* layer — an owner-curated overlay of added
keywords and icon/title/description overrides, mutated live from the launcher UI
— needs authentication, CSRF, an admin allowlist, and durable per-app storage.
Those are exactly the concerns enlace core delegates to this plugin, so the
overlay lives here, mirroring the runtime-grants pattern
([`enlace_auth.auth.grants`](_autosummary/enlace_auth.auth.grants.html.md#module-enlace_auth.auth.grants)).

The contract with core is two dependency-injection slots on the parent app’s
`state` (read by core, written here):

- `app_meta_overlay`  — a `MutableMapping[str, dict]` of per-app overlay
  records; core reads it when resolving `/_apps` and the icon.
- `app_meta_can_edit` — `Callable[[Optional[str]], bool]` deciding whether
  an email may edit; core surfaces the result as `can_edit_meta`.

Without this plugin (or on an older enlace_auth), those slots default in core to
an empty overlay and “nobody can edit”, so the launcher still works read-only.

Overlay record schema (one JSON file per app under `<store>/app_meta/{name}`):

```default
{
  "keywords":     ["owner", "added", "tags"],  # additive; unioned by core
  "icon":         "emoji:🎸" | "assets/x.png" | null,
  "display_name": "Override Title" | null,
  "description":  "Override blurb" | null
}
```

Empty records are deleted, so “no overlay” and “empty overlay” coincide.

### Functions

| [`make_appmeta_can_edit`](_autosummary/enlace_auth.appmeta.html.md#enlace_auth.appmeta.make_appmeta_can_edit)(editors, \*[, widen])   | Build the `app_meta_can_edit` closure over a normalized editor set.                                                                          |
|------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------|
| [`make_appmeta_router`](_autosummary/enlace_auth.appmeta.html.md#enlace_auth.appmeta.make_appmeta_router)(\*, apps, config, ...)    | Build the `PATCH/DELETE /_apps/{name}/meta` router (CSRF-gated by the plugin's middleware, since `/_apps/*` is not in the CSRF-exempt list). |

### enlace_auth.appmeta.make_appmeta_can_edit(editors, `*`, widen=True)

Build the `app_meta_can_edit` closure over a normalized editor set.

Case-insensitive, and with *widen* each editor admits both canonical
spellings of its address ([`account_spellings()`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.account_spellings)).
Pass `widen=False` for the admin list, which is compared as written
everywhere else. An empty editor set
means *nobody* can edit (safe default, so a misconfigured deploy fails closed
rather than open).

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### enlace_auth.appmeta.make_appmeta_router(`*`, apps, config, overlay_store, can_edit)

Build the `PATCH/DELETE /_apps/{name}/meta` router (CSRF-gated by the
plugin’s middleware, since `/_apps/*` is not in the CSRF-exempt list).

Editor authz is enforced per request via `can_edit`. The app name is
validated against the known-apps set (unknown ⇒ 404), which also keeps the
store key confined to a real app name — defense-in-depth over the `[^/]+`
path convertor that already blocks traversal.

* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.auth.html.md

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

| [`hash_password`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.hash_password)(password)                         | Return an argon2id hash string for `password`.                     |
|--------------------------------------------------------------------------------------------------|--------------------------------------------------------------------|
| [`make_auth_router`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.make_auth_router)(\*, session_store, ...[, ...]) | Build a FastAPI router exposing `/auth/*` endpoints.               |
| [`parse_expires_at`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.parse_expires_at)(value, \*[, now])              | Coerce a user-supplied expiry into epoch seconds (UTC), or `None`. |
| [`sign_cookie`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.sign_cookie)(value, signing_key, \*[, salt])     | Return a signed, URL-safe token carrying `value`.                  |
| [`verify_cookie`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.verify_cookie)(token, signing_key, \*[, ...])    | Return the original value iff the token is valid and unexpired.    |
| [`verify_password`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.verify_password)(hashed, password)               | Return True iff `password` matches the stored `hashed` value.      |

### Classes

| [`AccessRule`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.AccessRule)(prefix, level, app_id[, ...])           | Auth policy for a single mount prefix.                              |
|-----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------|
| [`CSRFMiddleware`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.CSRFMiddleware)(app, \*, signing_key[, ...])        | Signed double-submit CSRF for state-changing requests.              |
| [`GrantStore`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.GrantStore)(backend, \*[, root])                    | Thin adapter over a `MutableMapping` that speaks grant semantics.   |
| [`PlatformAuthMiddleware`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.PlatformAuthMiddleware)(app, \*, access_rules, ...) | Pure-ASGI auth middleware.                                          |
| [`SessionStore`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.SessionStore)(store, \*[, max_age, ...])            | Thin adapter around a MutableMapping that speaks session semantics. |
| [`ShareLinkStore`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareLinkStore)(backend, \*[, account_exists])      | Share-link semantics over a `MutableMapping` (`backend`).           |
| [`ShareStore`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareStore)(backend, \*[, root, ...])               | Share semantics over a `MutableMapping`.                            |

### Exceptions

| [`ShareError`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareError)(message, \*[, code])   | An invalid share.   |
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

Use [`parse_expires_at()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.parse_expires_at) to turn a date/ISO string into `expires_at`
before calling this.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### list_all()

All grant records across all apps. Admin-only / infrequent.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### remove_exact(app_id, email)

Remove the grant stored under exactly *email*; True if there was one.

Unlike [`revoke()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.GrantStore.revoke), the other spelling of the address is left alone:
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
caller to [`note_sign_in()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.SessionStore.note_sign_in) once it is not.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### forget_sign_in(user)

Take back what [`note_sign_in()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.SessionStore.note_sign_in) wrote, for an account that is gone.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### last_sign_in(user)

When *user* last opened a session (epoch seconds), if recorded.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`float`](https://docs.python.org/3/builtins/functions.html#float)]

#### note_sign_in(user)

Remember that *user* signed in now ([`last_sign_in()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.SessionStore.last_sign_in)).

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
  * **account_exists** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `email -> bool`. When given, [`share()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareStore.share) refuses an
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

A [`ShareError`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareError) without *access* where there is no share (`"no_share"`),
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
[`share()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareStore.share) that says no prefixes keeps those there are, and with no share to
keep them from, it would open the whole store.

A [`ShareError`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareError) when the grantee would reach *prefix* all the same
(`"wider"`), and when it is not one of the share’s (`"no_share"`).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### revoke(app_id, owner, grantee, `*`, widen_owner=False, widen_grantee=False, first_only=False)

Delete the share `owner` -> `grantee`; return the `(owner, grantee)`
pairs removed (empty, so falsy, when there was none).

A side that was *typed* (an admin’s pick, a URL segment) may be widened
to both canonical spellings of its address, as [`share()`](_autosummary/enlace_auth.auth.html.md#enlace_auth.auth.ShareStore.share) resolved it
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
with [`enlace_auth.auth.grants.parse_expires_at()`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.parse_expires_at) first.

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
  * **send_email** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`EmailSender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.EmailSender)]) – delivers password-reset emails. `None` means no delivery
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
  * **on_credentials_changed** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`CredentialsChanged`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.CredentialsChanged)]) – `hook(email, *, keep=None, ...)` called after a
    password change or reset. Defaults to revoking the account’s
    browser sessions only; the plugin injects one that also revokes the
    account’s OAuth connector refresh families (see
    `enlace_auth.auth.revocation`).
  * **count_passkeys** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`int`](https://docs.python.org/3/builtins/functions.html#int)]) – `count(email) -> int`. A reset keeps the account’s
    passkeys (whoever reads its mail must not swap them for their own),
    so its answer says how many are still registered, as `passkeys_kept`.
  * **reset_allowed** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), `Request`], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – `allowed(email, request)`, the rate limit on
    password-reset mail; False answers 429.
  * **shared_failures** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)]) – how many wrong passwords one client may
    send for one account, and for one `protected:shared` app; over it the
    answer is 429, whatever the password (default: 10, and 100, in 5 minutes,
    counted in memory).
  * **address_failures** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)]) – how many wrong passwords one client may send for all accounts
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
  * **link_previews** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`LinkPreviews`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.LinkPreviews)]) – the gated pages whose title, line and picture the sign-in
    page may carry ([`enlace_auth.auth.link_previews`](_autosummary/enlace_auth.auth.link_previews.html.md#module-enlace_auth.auth.link_previews)). None: no page.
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

| [`accounts`](_autosummary/enlace_auth.auth.accounts.html.md#module-enlace_auth.auth.accounts)           | Disabled accounts, and the one way a sign-in opens a session.                       |
|------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|
| [`cookie_policy`](_autosummary/enlace_auth.auth.cookie_policy.html.md#module-enlace_auth.auth.cookie_policy) | Where the platform's sign-in cookies go, in one place (#94).                        |
| [`cookies`](_autosummary/enlace_auth.auth.cookies.html.md#module-enlace_auth.auth.cookies)             | Signed cookie helpers built on itsdangerous.                                        |
| [`email`](_autosummary/enlace_auth.auth.email.html.md#module-enlace_auth.auth.email)                 | Outbound email for enlace_auth — used by the password-recovery flow.                |
| [`end_dates`](_autosummary/enlace_auth.auth.end_dates.html.md#module-enlace_auth.auth.end_dates)         | The body of a request that gives access until a date: no unknown name in it.        |
| [`grants`](_autosummary/enlace_auth.auth.grants.html.md#module-enlace_auth.auth.grants)               | Runtime per-app access grants, with optional UTC expiry.                            |
| [`identities`](_autosummary/enlace_auth.auth.identities.html.md#module-enlace_auth.auth.identities)       | Which account an outside identity opens, whatever address it shows today.           |
| [`link_previews`](_autosummary/enlace_auth.auth.link_previews.html.md#module-enlace_auth.auth.link_previews) | Link previews of gated pages: what the sign-in page says about the page asked for.  |
| [`middleware`](_autosummary/enlace_auth.auth.middleware.html.md#module-enlace_auth.auth.middleware)       | Platform auth middleware (pure ASGI).                                               |
| [`oauth`](_autosummary/enlace_auth.auth.oauth.html.md#module-enlace_auth.auth.oauth)                 | OAuth2/OIDC login via Authlib.                                                      |
| [`oauth_server`](_autosummary/enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server)   | OAuth 2.1 authorization server — issue tokens for MCP custom connectors.            |
| [`pages`](_autosummary/enlace_auth.auth.pages.html.md#module-enlace_auth.auth.pages)                 | HTML pages for the enlace_auth browser-facing flows.                                |
| [`passwords`](_autosummary/enlace_auth.auth.passwords.html.md#module-enlace_auth.auth.passwords)         | Password hashing via argon2id.                                                      |
| [`reset_tokens`](_autosummary/enlace_auth.auth.reset_tokens.html.md#module-enlace_auth.auth.reset_tokens)   | Password-reset tokens — minting, verification, and the link they live in.           |
| [`revocation`](_autosummary/enlace_auth.auth.revocation.html.md#module-enlace_auth.auth.revocation)       | Credential revocation: end everything an account holds when its credentials change. |
| [`routes`](_autosummary/enlace_auth.auth.routes.html.md#module-enlace_auth.auth.routes)               | Auth HTTP routes: login, logout, shared-login, csrf, recovery.                      |
| [`sessions`](_autosummary/enlace_auth.auth.sessions.html.md#module-enlace_auth.auth.sessions)           | Session storage backed by a MutableMapping.                                         |
| [`share_links`](_autosummary/enlace_auth.auth.share_links.html.md#module-enlace_auth.auth.share_links)     | Time-limited share links: read-only access to some of an owner's per-user data.     |
| [`share_routes`](_autosummary/enlace_auth.auth.share_routes.html.md#module-enlace_auth.auth.share_routes)   | `/auth/shares/*` — the signed-in user manages the shares of their own data.         |
| [`shares`](_autosummary/enlace_auth.auth.shares.html.md#module-enlace_auth.auth.shares)               | Owner-granted data shares: let named users at one user's per-user data in one app.  |
| [`step_up`](_autosummary/enlace_auth.auth.step_up.html.md#module-enlace_auth.auth.step_up)             | Step-up proofs and step-up requests, independent of how the person confirmed.       |


# _autosummary/enlace_auth.auth.accounts.html.md

# enlace_auth.auth.accounts

Disabled accounts, and the one way a sign-in opens a session.

A user record is a plain dict in the user store. `disabled_at` (epoch
seconds) marks an account that exists, keeps its grants, shares and history,
but cannot sign in by any path; its connector grants are refused too (see
`enlace_auth.plugin._make_is_active`). Disabling also ends its sessions;
re-enabling only removes the mark.

The platform keeps that mark in its own mapping, not in the stored record
([`AccountRecords`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords), #71): several paths rewrite a whole record from a copy
read moments earlier (password change, reset, OAuth subject binding), and the
file store has no compare-and-set, so a mark inside the record could be undone
by any of them. Reads still show `disabled_at` on the record, so every
`is_disabled(record)` check is unchanged; only [`set_disabled()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.set_disabled) writes it.

Every sign-in path opens its session through [`open_session()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.open_session), which
re-checks the record after creating the session, so a sign-in racing an admin’s
disable, a deletion or a password change cannot keep a session the revocation
already missed.

An account is only ever written under the store’s lock: [`add_account()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.add_account) makes one,
[`revise_account()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.revise_account) changes one from the record as it is by then, never from a copy
read earlier. So of a reset and a password change at once neither undoes the other
unseen, and nothing brings a deleted account back.

Deleting an account takes several steps, and any can fail. Its address is held until all
are done ([`AddressHeld`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AddressHeld)): nobody can sign up with it while something of the old
account is still there, and the deletion can be asked again until nothing is
([`make_account_deleter()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_deleter)).

The last sign-in time is NOT kept on the user record (a read-modify-write there
at every login could overwrite a concurrent disable); `SessionStore` records
it in its own mapping (`sign_ins`).

### Module Attributes

| [`DISABLED_DETAIL`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.DISABLED_DETAIL)     | What a disabled account is told when it tries to sign in.              |
|----------------------------------------------------------------------|------------------------------------------------------------------------|
| [`ADDRESS_HELD_DETAIL`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.ADDRESS_HELD_DETAIL) | What whoever asks for the address of an account being deleted is told. |
| [`ANY_PASSWORD`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.ANY_PASSWORD)        | an admin's, a reset.                                                   |

### Functions

| [`account_to_delete`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.account_to_delete)(user_store, email)               | The key that a request to delete a written *email* is about: an account, or one whose deletion is unfinished.                                                    |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`accounts_lock`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.accounts_lock)(store_root)                          | The lock every process that writes accounts under *store_root* holds.                                                                                            |
| [`add_account`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.add_account)(user_store, email, record)             | Make an account; `False`, writing nothing, when there is one already.                                                                                            |
| [`check_address_is_free`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.check_address_is_free)(user_store, email)           | Raise [`AddressHeld`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AddressHeld) when no account can be made for *email* yet.                                                  |
| [`deletions_lock`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.deletions_lock)(store_root)                         | The lock every process that deletes an account under *store_root* holds.                                                                                         |
| [`disabled_accounts`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.disabled_accounts)(user_store)                      | Each disabled account and its record; an `OSError` when they cannot be listed.                                                                                   |
| [`is_being_deleted`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.is_being_deleted)(user_store, email)                | Whether a deletion of *email* began and has not finished.                                                                                                        |
| [`is_disabled`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.is_disabled)(record)                                | True when *record* is a user record marked disabled.                                                                                                             |
| [`is_listed`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.is_listed)(user_store, key)                         | Whether *key* is, letter for letter, an account's or an unfinished deletion's.                                                                                   |
| [`make_account_deleter`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_deleter)(\*, user_store, ...[, ...])   | Return `delete(email, *, keep_data=False, give_up=())`: remove an account and what hangs off it (all but its per-user data, with `keep_data`).                   |
| [`make_account_records`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_records)(store_factory, \*[, ...])     | The platform's user records: `users`, the `disabled_accounts` marks, and the `unfinished_deletions`.                                                             |
| [`open_session`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.open_session)(session_store, user_store, email, \*) | Create a session for *email* and return its id, unless it is disabled.                                                                                           |
| [`reads_as_another`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.reads_as_another)(user_store, key)                  | Whether *key* is an old one (capitals, a space) beside the account it reads as.                                                                                  |
| [`record_or_none`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.record_or_none)(store, key)                         | What is stored under *key*, or None when nothing is.                                                                                                             |
| [`revise_account`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.revise_account)(user_store, email, change)          | Write `change(record)` over the account's record as it is now; return it.                                                                                        |
| [`set_disabled`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.set_disabled)(user_store, email, disabled, \*)      | Mark *email*'s record disabled (or not); return the new record.                                                                                                  |
| [`unfinished_deletions`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.unfinished_deletions)(user_store)                   | The accounts that are gone, but not all that hung off them, in order; with what could not be removed of each (nothing for one that stopped before it could say). |
| [`with_new_password`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.with_new_password)(password_hash, \*[, over])       | The change that sets a password, for [`revise_account()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.revise_account).                                                          |

### Classes

| [`AccountRecords`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords)(users, disabled, \*[, ...])   | User records whose disabled mark lives in its own mapping.   |
|-----------------------------------------------------------------------------------------------|--------------------------------------------------------------|

### Exceptions

| [`AddressHeld`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AddressHeld)(email[, held])   | The last account of this address is not completely deleted: a new one would get what is left of it.   |
|-------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------|
| [`PasswordChanged`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.PasswordChanged)              | Somebody else changed the password since this request proved to know it.                              |

### enlace_auth.auth.accounts.ADDRESS_HELD_DETAIL *= 'This address cannot be used yet: the account it belonged to is not completely deleted. Contact the platform admin.'*

What whoever asks for the address of an account being deleted is told.

### enlace_auth.auth.accounts.ANY_PASSWORD *= <object object>*

an admin’s, a reset.

* **Type:**
  [`with_new_password()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.with_new_password) over whatever password there is

### *class* enlace_auth.auth.accounts.AccountRecords(users, disabled, `*`, deletions=None, lock=None, deletion_lock=None)

Bases: [`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)

User records whose disabled mark lives in its own mapping.

Reading a record adds `disabled_at` from *disabled*; writing one drops
that key, so a path that rewrites a record from a copy read before an
admin’s disable cannot undo it. Only [`set_disabled()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.set_disabled) writes
*disabled*, one key at a time, with no read-modify-write.

```pycon
>>> users = AccountRecords({"a@x.io": {"password_hash": "old"}}, {})
>>> copy = users["a@x.io"]                   # a password change reads...
>>> _ = users.set_disabled("a@x.io", True, now=5)  # ...an admin disables...
>>> users["a@x.io"] = {**copy, "password_hash": "new"}  # ...it writes back
>>> is_disabled(users["a@x.io"]), users["a@x.io"]["password_hash"]
(True, 'new')
```

A mark that exists but cannot be read counts as disabled (fail closed). A
record written before this split (#70) may still carry the key itself:
[`make_account_records()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_records) moves such marks out at startup, and until then
the record stays disabled (rewrites keep it) until an enable clears it.

*lock* makes the context manager every write holds, and *deletion_lock* the one a
whole deletion does; the defaults hold within this process only. Give
[`enlace_auth.locks.file_lock()`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.file_lock) when several share the store.

*deletions* holds the address of each account whose deletion began and did not
finish (the default forgets them with the process: give one that lasts as long as
the accounts). No account can be made for one:

```pycon
>>> users = AccountRecords({"a@x.io": {}}, {})
>>> _ = users.start_deletion("a@x.io")
>>> users.add("a@x.io", {})
Traceback (most recent call last):
...
enlace_auth.auth.accounts.AddressHeld: a@x.io
>>> users.finish_deletion("a@x.io")
>>> users.add("a@x.io", {})
True
```

#### add(email, record)

Make an account; `False`, writing nothing, when there is one already.
Raises [`AddressHeld`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AddressHeld) while the last one’s deletion is unfinished.

```pycon
>>> users = AccountRecords({"a@x.io": {}}, {})
>>> users.add("a@x.io", {"password_hash": "h"}), users.add("b@x.io", {})
(False, True)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### deleting()

Held for a whole deletion. A second one that ran beside the first could still
be removing things when the address is given to somebody else.

* **Return type:**
  [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)

#### every_key()

The accounts, or an error when some cannot be listed.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### finish_deletion(email)

Free the address: nothing of the account is left.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### is_being_deleted(email)

Whether a deletion of *email* began and has not finished.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### left_behind(email, what)

Note *what* a deletion could not remove: the address stays held.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### migrate_legacy_marks()

Move marks written into records (before #71) to *disabled*; return how many.

```pycon
>>> records = AccountRecords({"a@x.io": {"disabled_at": 3.0}}, {})
>>> records.migrate_legacy_marks(), records.users, records.disabled
(1, {'a@x.io': {}}, {'a@x.io': 3.0})
```

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### revise(email, change)

Write `change(record)` over *email*’s record as it is now; return it.

Raises `KeyError` when there is no such account (any more). *change* may
raise to leave the record as it is.

```pycon
>>> users = AccountRecords({"a@x.io": {"n": 1}}, {})
>>> users.revise("a@x.io", lambda record: {**record, "n": record["n"] + 1})
{'n': 2}
>>> users.revise("b@x.io", dict)
Traceback (most recent call last):
...
KeyError: 'b@x.io'
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### set_disabled(email, disabled, `*`, now=None)

Mark *email* disabled (or not); return its record as now read.

Raises `KeyError` when there is no such account.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### start_deletion(email, `*`, keep_data=False)

Remove the record, and hold the address until [`finish_deletion()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords.finish_deletion).

Returns whether the account’s data is kept: as asked now, or when the deletion
that removed the record was asked, so that finishing it never erases what was to
stay. One that stopped before that is asked afresh.

```pycon
>>> users = AccountRecords({"a@x.io": {}}, {})
>>> users.start_deletion("a@x.io", keep_data=True)
True
>>> users.start_deletion("a@x.io")
True
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### *exception* enlace_auth.auth.accounts.AddressHeld(email, held=None)

Bases: [`Exception`](https://docs.python.org/3/builtins/exceptions.html#Exception)

The last account of this address is not completely deleted: a new one would get
what is left of it.

`held` is the key under deletion: an old one may be written another way.

### enlace_auth.auth.accounts.DISABLED_DETAIL *= 'This account is disabled. Contact the platform admin.'*

What a disabled account is told when it tries to sign in.

### *exception* enlace_auth.auth.accounts.PasswordChanged

Bases: [`Exception`](https://docs.python.org/3/builtins/exceptions.html#Exception)

Somebody else changed the password since this request proved to know it.

### enlace_auth.auth.accounts.account_to_delete(user_store, email)

The key that a request to delete a written *email* is about: an account, or one
whose deletion is unfinished.

The very key that is listed wins, even one that no address is written like today
(capitals, a space). Then an exact match, whichever of the two it is: the other
spelling of an
internationalized domain can be another account. When there is none, *email* in
lower case, which names nobody.

```pycon
>>> users = AccountRecords({"ann@bücher.example": {}}, {})
>>> account_to_delete(users, "ann@xn--bcher-kva.example")
'ann@bücher.example'
>>> users.users["ann@xn--bcher-kva.example"] = {}
>>> _ = users.start_deletion("ann@bücher.example")
>>> account_to_delete(users, "ann@bücher.example")
'ann@bücher.example'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.accounts.accounts_lock(store_root)

The lock every process that writes accounts under *store_root* holds.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.auth.accounts.add_account(user_store, email, record)

Make an account; `False`, writing nothing, when there is one already.

Two sign-ups of one address at once make one account, and the second does not
replace the first one’s password. On [`AccountRecords`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords) (the platform’s store)
this holds its lock, and raises [`AddressHeld`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AddressHeld) while the last account of that
address is not completely deleted; a plain mapping is written as it is.

```pycon
>>> s = {}
>>> add_account(s, "a@x.io", {"n": 1}), add_account(s, "a@x.io", {"n": 2}), s
(True, False, {'a@x.io': {'n': 1}})
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.check_address_is_free(user_store, email)

Raise [`AddressHeld`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AddressHeld) when no account can be made for *email* yet.

In either spelling of it: what is left of one can admit the other. Nor while an old
key that reads as this address (capitals, a space) is being deleted: most of what it
leaves is stored under the address.

```pycon
>>> users = AccountRecords({"Ann@x.io": {}}, {})
>>> _ = users.start_deletion("Ann@x.io")
>>> check_address_is_free(users, "ann@x.io")
Traceback (most recent call last):
...
enlace_auth.auth.accounts.AddressHeld: ann@x.io
```

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.accounts.deletions_lock(store_root)

The lock every process that deletes an account under *store_root* holds.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.auth.accounts.disabled_accounts(user_store)

Each disabled account and its record; an `OSError` when they cannot be listed.
A mark counts, readable or not. An account whose record cannot be read is left out,
and said in the log: it must not stand in the way of everybody else.

```pycon
>>> users = AccountRecords({"a@x.io": {}, "b@x.io": {}}, {})
>>> _ = users.set_disabled("a@x.io", True, now=5)
>>> list(disabled_accounts(users))
[('a@x.io', {})]
```

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]]

### enlace_auth.auth.accounts.is_being_deleted(user_store, email)

Whether a deletion of *email* began and has not finished.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.is_disabled(record)

True when *record* is a user record marked disabled.

```pycon
>>> is_disabled({"disabled_at": 1.0}), is_disabled({}), is_disabled(None)
(True, False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.is_listed(user_store, key)

Whether *key* is, letter for letter, an account’s or an unfinished deletion’s.

Not `in`: where file names ignore case, a file store has `Ann@x.io` when it has
`ann@x.io`, and everything else of that account is under the second.

```pycon
>>> is_listed(AccountRecords({"ann@x.io": {}}, {}), "Ann@x.io")
False
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.make_account_deleter(`*`, user_store, credentials_changed, share_store=None, grant_store=None, user_data=None, sign_ins=None, passkeys=None, identities=None, handles=None, display_names=None, forget_conditions=None, forget_limits=None)

Return `delete(email, *, keep_data=False, give_up=())`: remove an account and
what hangs off it (all but its per-user data, with `keep_data`).

1. Its sessions and connector refresh families end (`credentials_changed`). When
   the sessions cannot be ended this raises, and nothing else is removed.
2. The record goes, and the address is held. From here every guard that asks whether
   the account is there turns away what is under way.
3. The sessions of whoever signed in meanwhile end. Then, each optional and each
   failing alone: the shares naming it, its runtime grants (stored under exactly its
   key: the other spelling of the address may be another account), its per-user data
   (every key under `{email}/` in the base store), its last-sign-in time, its
   passkeys, which outside identities open it, its handle (released into quarantine
   with the email erased) and display name, what it accepted
   (`forget_conditions`), and what the rate limits counted
   of it (`forget_limits`, [`enlace_auth.ratelimit.RateLimits.forget()`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits.forget)), but
   for its tries at an app’s shared password, which guard the app.
4. When nothing failed, the address is free again.

So nobody gets what a failed step left behind, and asking for the same deletion
again does what is left (and keeps the data that the first one was to keep). Raises
`KeyError` when there is no such account, nor a deletion of it to finish. One
deletion runs at a time.

`give_up` names steps that may fail for good (a lost key, a store that is beyond
repair): they are tried and reported like the others, and hold the address no more.
What they leave is the next account’s of that address, so only an operator who has
looked says so. `ValueError` for a step that lets its old holder in (sessions,
connector sessions, passkeys, shares), and for a name that is no step.

It returns what it removed: `{what: count}` for each store it was given (without
`"user data"` when that is kept), and `None` for a step that failed (logged), so
an operator can tell a partial erasure from a complete one. `credentials_changed`
may return such counts too.

An old store can have `Ann@x.io` beside `ann@x.io`. What is kept under the
address in lower case is the second one’s: to delete the first, the steps that would
read its key as the other’s take it letter for letter (`exact=True`, given only
then).

Holding the address needs the platform’s [`AccountRecords`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords): with a plain
mapping only a retry through this same function works.

```pycon
>>> users, ended = {"a@x.io": {}, "b@x.io": {}}, []
>>> data = {"a@x.io/game/progress": 1, "b@x.io/game/progress": 2}
>>> delete = make_account_deleter(
...     user_store=users, credentials_changed=ended.append, user_data=data
... )
>>> delete("a@x.io")
{'sessions': 0, 'user data': 1}
>>> sorted(users), ended, sorted(data)
(['b@x.io'], ['a@x.io', 'a@x.io'], ['b@x.io/game/progress'])
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

### enlace_auth.auth.accounts.make_account_records(store_factory, `*`, lock=None, deletion_lock=None)

The platform’s user records: `users`, the `disabled_accounts` marks, and the
`unfinished_deletions`.

Marks still inside records (written before #71) are moved out first. The locks are
[`AccountRecords`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords)’.

```pycon
>>> stores = {}
>>> records = make_account_records(lambda name: stores.setdefault(name, {}))
>>> sorted(stores)
['disabled_accounts', 'unfinished_deletions', 'users']
```

* **Return type:**
  [`AccountRecords`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords)

### enlace_auth.auth.accounts.open_session(session_store, user_store, email, `*`, method='unknown', still=None)

Create a session for *email* and return its id, unless it is disabled.

*method* names how the account proved itself (`password`, `email-code`,
`oauth`, `passkey`, …). Before anything is created, the session store’s
`admit(email, method)` hook, when it has one, may refuse it (the
passkey-required policy, [`enlace_auth.passkeys`](_autosummary/enlace_auth.passkeys.html.md#module-enlace_auth.passkeys)): every sign-in path
comes through here, so a path that forgets to name its method is refused
like any method that is not a passkey.

The account is read again AFTER the session exists. If it was disabled or deleted
(and its sessions ended) while this sign-in was in flight, if `admit` no longer
lets this method in (it became passkey-only), or if `still(record)`
says that what the sign-in proved holds no more (the password was changed), the new
session is deleted here and the sign-in refused: whoever changed the account wrote
it before ending its sessions, so one of the two sees the other. Raises
`fastapi.HTTPException`: 403, or 401 when what was proved holds no more.

An old key beside the account it reads as is refused ([`reads_as_another()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.reads_as_another)).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.accounts.reads_as_another(user_store, key)

Whether *key* is an old one (capitals, a space) beside the account it reads as.

What is stored under the address in lower case is then that other account’s, and
much is stored so (shares, usernames, the values an app keeps for its user): whoever
was signed in with the old key would act as the other. So it opens no session, and
can only be deleted.

```pycon
>>> users = {"Ann@x.io": {}, "ann@x.io": {}, "Bob@x.io": {}}
>>> [reads_as_another(users, key) for key in users]
[True, False, False]
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.record_or_none(store, key)

What is stored under *key*, or None when nothing is. Raises `OSError` when
something is there and cannot be read, or is damaged.

```pycon
>>> record_or_none({"a@x.io": {"n": 1}}, "a@x.io"), record_or_none({}, "a@x.io")
({'n': 1}, None)
```

* **Return type:**
  [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)

### enlace_auth.auth.accounts.revise_account(user_store, email, change)

Write `change(record)` over the account’s record as it is now; return it.

Do what is slow (hashing, asking a server) before, and check in *change* that what
was decided then still holds: it may raise, and nothing is written. Raises
`KeyError` when there is no such account (any more).

```pycon
>>> s = {"a@x.io": {"n": 1}}
>>> revise_account(s, "a@x.io", lambda record: {**record, "n": 2}), s
({'n': 2}, {'a@x.io': {'n': 2}})
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

### enlace_auth.auth.accounts.set_disabled(user_store, email, disabled, `*`, now=None)

Mark *email*’s record disabled (or not); return the new record.

Raises `KeyError` when there is no such account. On
[`AccountRecords`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.AccountRecords) (the platform’s store) the mark is written apart
from the record; on a plain mapping it is written into the record.

```pycon
>>> s = {"a@x.io": {"created_at": 0}}
>>> is_disabled(set_disabled(s, "a@x.io", True, now=5))
True
>>> is_disabled(set_disabled(s, "a@x.io", False))
False
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

### enlace_auth.auth.accounts.unfinished_deletions(user_store)

The accounts that are gone, but not all that hung off them, in order; with what
could not be removed of each (nothing for one that stopped before it could say).

Not one whose deletion stopped before the account itself went: it is still an
account like any other.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.auth.accounts.with_new_password(password_hash, \*, over=<object object>, recovery)

The change that sets a password, for [`revise_account()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.revise_account).

*over* is the hash the request proved to know: when the record has another one by
now, somebody changed it meanwhile, and [`PasswordChanged`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.PasswordChanged) is raised rather
than their change undone. *recovery* (a reset, an admin’s or the operator’s) unlinks
external sign-ins too, or whoever linked one walks straight back in.

```pycon
>>> change = with_new_password("new", over="old", recovery=True)
>>> change({"password_hash": "old", "oauth_links": {"x": "1"}, "created_at": 0})
{'password_hash': 'new', 'created_at': 0}
>>> change({"password_hash": "other"})
Traceback (most recent call last):
...
enlace_auth.auth.accounts.PasswordChanged
```


# _autosummary/enlace_auth.auth.cookie_policy.html.md

# enlace_auth.auth.cookie_policy

Where the platform’s sign-in cookies go, in one place (#94).

Every sign-in path (password, reset, email code, passkey, OAuth, shared password)
sets the same kind of cookie, and every sign-out clears it. They used to build the
`Set-Cookie` line each on its own; [`CookiePolicy`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.CookiePolicy) builds it once, so adding
an attribute (`Domain`) cannot miss a path.

`cookie_domain` (`[auth] cookie_domain`) lets one sign-in serve apps on sibling
subdomains of one parent (`a.apps.example.com`, `b.apps.example.com`, sign-in on
`apps.example.com`): sign-in cookies then carry `Domain=apps.example.com` when
the request came to that host or one under it. On any other host (an IP, a second
name) the cookie stays host-only, as a browser would refuse the `Domain` there.
Unset, nothing changes.

Every host under `cookie_domain` receives the session cookie, so it must be one
the platform serves: an outside service on a sibling subdomain would see it.

```pycon
>>> p = CookiePolicy(secure=True, domain="apps.example.com")
>>> p.set_header("s", "v", max_age=60, host="a.apps.example.com")
's=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax; Secure; Domain=apps.example.com'
>>> p.set_header("s", "v", max_age=60, host="10.0.0.5")
's=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax; Secure'
>>> len(p.clear_headers("s"))  # the Domain form and the host-only one
2
```

The cookies of a domain the setting named before (`[auth] former_cookie_domains`) are
older than the ones set now, so a browser sends them first, and the gate reads the
first. Signing in and signing out therefore end them too. A host can do that only for a
domain it is on, so one below the domain in use is refused ([`former_problem()`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.former_problem)):

```pycon
>>> p = CookiePolicy(secure=False, former=("apps.example.com",))
>>> for header in p.set_headers("s", "v", max_age=60, host="a.apps.example.com"):
...     print(header)
s=; Path=/; Max-Age=0; SameSite=Lax; Domain=apps.example.com
s=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax
```

### Functions

| [`absolute_next_problem`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.absolute_next_problem)(raw, domain)   | None when *raw* is an `https://` URL on *domain* or a host under it.        |
|---------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`cookie_domain_problem`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.cookie_domain_problem)(domain)        | Why *domain* cannot be a `cookie_domain`, or None when it can.              |
| [`cookies_named`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.cookies_named)(headers, name)         | Every *name* cookie a request carries, in the order the browser sent them.  |
| [`first_cookie`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.first_cookie)(headers, name)          | The FIRST *name* cookie a request carries, as the auth middleware reads it. |
| [`former_problem`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.former_problem)(former, domain)       | Why *former* cannot be a former domain once *domain* is in use, or None.    |
| [`host_within`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.host_within)(host, domain)            | Whether *host* (a bare host name, no port) is *domain* or under it.         |
| [`request_host`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.request_host)(headers)                | The lower-case host name a request was sent to (`Host` without its port).   |
| [`request_port`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.request_port)(headers)                | The port in a request's `Host` header, when it names one (digits only).     |

### Classes

| [`CookiePolicy`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.CookiePolicy)([secure, domain, former])            | The attributes of the platform's sign-in cookies.                               |
|----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`SessionCookies`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.SessionCookies)(name, signing_key[, max_age, ...]) | The platform's session cookie: whose session a request carries, and setting it. |

### *class* enlace_auth.auth.cookie_policy.CookiePolicy(secure=True, domain=None, former=())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The attributes of the platform’s sign-in cookies.

`secure` adds `Secure`; `domain` is `[auth] cookie_domain`, and `former`
what it was before (`[auth] former_cookie_domains`): no cookie is set there any
more, and those left are ended. The domain in use is never a former one.

#### clear_cookie(response, name, `*`, path='/', also=())

Append [`clear_headers()`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.CookiePolicy.clear_headers) to a Starlette *response*.

*also* are further values that end *name*, at other places; one that would set
it, or touches another cookie, is refused.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### clear_headers(name, `*`, path='/')

`Set-Cookie` values that remove *name*: host-only, and the Domain forms.

All, whatever the host: a browser holding a cookie from before
`cookie_domain` was set, or changed, must lose it too.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### domain_for(host)

The `Domain` to set for a request to *host*, or None (host-only).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### move_to_domain(request, response, name, value, `*`, max_age)

Put a host-only *name* cookie of *request*, still good, on the domain.

One from before `cookie_domain` was set never reaches the apps’ own hosts.
The signed *value* stays as it is, so its age does too. Off the domain, or
with none set, there is nothing to do. Nobody signs in here, so a cookie of a
former domain stays: elsewhere on it, it is what keeps its holder signed in.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### set_cookie(response, name, value, \*\*kwargs)

Append [`set_headers()`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.CookiePolicy.set_headers) to a Starlette *response*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### set_header(name, value, `*`, max_age, host=None, path='/')

The `Set-Cookie` value for a sign-in cookie sent to *host*.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### set_headers(name, value, `*`, max_age, host=None, path='/')

The `Set-Cookie` values that leave exactly one *name* cookie in place.

An older one elsewhere (host-only when the cookie goes on the domain, or on a
former domain) is cleared first: a browser would otherwise keep sending it
first, and the platform, reading the first, would keep seeing a session that
may be dead.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.auth.cookie_policy.SessionCookies(name, signing_key, max_age=86400, policy=CookiePolicy(secure=True, domain=None, former=()))

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The platform’s session cookie: whose session a request carries, and setting it.

One reader for the gate and every router, so that they cannot disagree on who is
asking: the session of a request is the one its FIRST session cookie names
([`first_cookie()`](_autosummary/enlace_auth.auth.cookie_policy.html.md#enlace_auth.auth.cookie_policy.first_cookie)), and a later one names nobody.

```pycon
>>> cookies = SessionCookies("s", signing_key="k" * 32)
>>> value = cookies.sign("session-1")
>>> cookies.session_id({"cookie": f"s={value}; s={cookies.sign('session-2')}"})
'session-1'
>>> cookies.session_id({"cookie": f"s=damaged; s={value}"}) is None
True
```

#### session_id(headers)

The id of the session a request is made with, or None.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### set(request, response, session_id)

Give the browser behind *request* the session *session_id*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### sign(session_id)

The cookie value that names *session_id*.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### verify(value)

The session id in a cookie *value*, or None when it does not verify.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.absolute_next_problem(raw, domain)

None when *raw* is an `https://` URL on *domain* or a host under it.

Strict on purpose: the authority must be a plain host name (an optional port),
so a backslash, `@` or percent sign that a browser reads differently from
Python is refused, not parsed.

```pycon
>>> d = "apps.example.com"
>>> absolute_next_problem("https://a.apps.example.com/x?y=1", d)
>>> absolute_next_problem("https://evil.com\\.apps.example.com/", d)
'control or ambiguous character'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.cookie_domain_problem(domain)

Why *domain* cannot be a `cookie_domain`, or None when it can.

```pycon
>>> cookie_domain_problem("apps.example.com") is None
True
>>> cookie_domain_problem("localhost")
"'localhost' has no dot: browsers refuse a Domain cookie for a single label"
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.cookies_named(headers, name)

Every *name* cookie a request carries, in the order the browser sent them.

*headers* is an ASGI header list or a mapping. As the gate, it reads one `Cookie`
header, and a value as it is written (quotes are part of it).

```pycon
>>> cookies_named({"cookie": "s=a; t=x; s=b"}, "s")
['a', 'b']
>>> cookies_named([(b"Cookie", b"s=a; t=x; s=b")], "s")
['a', 'b']
```

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.first_cookie(headers, name)

The FIRST *name* cookie a request carries, as the auth middleware reads it.

A browser sends the more specific (older, host-only) cookie first, and a
sibling subdomain can plant a second one; Starlette’s `request.cookies`
keeps the last. Anything that re-issues “the session” must act on the one that
was authenticated, which is the first.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.former_problem(former, domain)

Why *former* cannot be a former domain once *domain* is in use, or None.

People sign in on *domain*, and a browser takes no word from there about a cookie of
a host below it.

```pycon
>>> former_problem("apps.example.com", None)
>>> former_problem("example.com", "apps.example.com")
>>> former_problem("apps.example.com", "example.com")[:51]
"'apps.example.com' is below cookie_domain 'example."
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.host_within(host, domain)

Whether *host* (a bare host name, no port) is *domain* or under it.

```pycon
>>> host_within("a.apps.example.com", "apps.example.com")
True
>>> host_within("apps.example.com", "apps.example.com")
True
>>> host_within("evilapps.example.com", "apps.example.com")
False
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.cookie_policy.request_host(headers)

The lower-case host name a request was sent to (`Host` without its port).

*headers* is an ASGI header list or a mapping. Returns None for anything that
is not a plain host name.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.request_port(headers)

The port in a request’s `Host` header, when it names one (digits only).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.auth.cookies.html.md

# enlace_auth.auth.cookies

Signed cookie helpers built on itsdangerous.

We wrap `URLSafeTimedSerializer` so signing_key rotation and `max_age` checks
are centralised; callers never touch itsdangerous directly.

### Functions

| [`sign_cookie`](_autosummary/enlace_auth.auth.cookies.html.md#enlace_auth.auth.cookies.sign_cookie)(value, signing_key, \*[, salt])   | Return a signed, URL-safe token carrying `value`.               |
|------------------------------------------------------------------------------------------------|-----------------------------------------------------------------|
| [`verify_cookie`](_autosummary/enlace_auth.auth.cookies.html.md#enlace_auth.auth.cookies.verify_cookie)(token, signing_key, \*[, ...])  | Return the original value iff the token is valid and unexpired. |

### enlace_auth.auth.cookies.sign_cookie(value, signing_key, `*`, salt='enlace-cookie')

Return a signed, URL-safe token carrying `value`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.cookies.verify_cookie(token, signing_key, `*`, max_age=None, salt='enlace-cookie')

Return the original value iff the token is valid and unexpired.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.auth.email.html.md

# enlace_auth.auth.email

Outbound email for enlace_auth — used by the password-recovery flow.

Email is deliberately a thin, injectable seam. `make_auth_router` takes an
`EmailSender` callable; the platform wires a real one (SMTP) when configured
and otherwise falls back to the console sender, which *logs* the message
instead of sending it. That fallback means:

- local development needs no SMTP account — the reset link shows up in the log;
- a misconfigured production box degrades to “operator can recover the link
  from `journalctl`” instead of a hard failure.

A sender is `send(*, to: str, subject: str, body: str) -> None`. Senders
never raise into the request path: delivery failures are logged, because the
password-reset endpoint must return the same response whether or not the
address exists (so it can’t be used to enumerate accounts).

### Functions

| [`make_console_sender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.make_console_sender)()                             | Return a sender that logs the email instead of delivering it.   |
|----------------------------------------------------------------------------------------------------|-----------------------------------------------------------------|
| [`make_smtp_sender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.make_smtp_sender)(\*, host[, port, username, ...]) | Return a sender that delivers via SMTP.                         |

### Classes

| [`EmailSender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.EmailSender)(\*args, \*\*kwargs)   | Callable that delivers one plain-text email.   |
|------------------------------------------------------------------------------------|------------------------------------------------|

### *class* enlace_auth.auth.email.EmailSender(\*args, \*\*kwargs)

Bases: [`Protocol`](https://docs.python.org/3/library/typing.html#typing.Protocol)

Callable that delivers one plain-text email. Must not raise.

### enlace_auth.auth.email.make_console_sender()

Return a sender that logs the email instead of delivering it.

The default when no SMTP config is present. The full body — including any
reset link — is logged at WARNING so it stands out in `journalctl`.

* **Return type:**
  [`EmailSender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.EmailSender)

### enlace_auth.auth.email.make_smtp_sender(`*`, host, port=587, username=None, password=None, from_addr, use_tls=True, timeout=15.0)

Return a sender that delivers via SMTP.

* **Parameters:**
  * **host** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – SMTP server hostname.
  * **port** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – SMTP port (587 for STARTTLS, 465 for implicit TLS, 25 plain).
  * **password** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)) – SMTP auth credentials; omit for an open relay.
  * **from_addr** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the envelope/`From` address.
  * **use_tls** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – STARTTLS after connecting (ignored when `port == 465`,
    which uses implicit TLS).
  * **timeout** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – socket timeout in seconds.
* **Return type:**
  [`EmailSender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.EmailSender)

Delivery errors are caught and logged — the caller’s flow continues so
account existence never leaks through a differing response.


# _autosummary/enlace_auth.auth.end_dates.html.md

# enlace_auth.auth.end_dates

The body of a request that gives access until a date: no unknown name in it.

A misspelled `expires_at` that is ignored gives access for ever, and answers 200. So a
name that means nothing is refused, but for those of a record as it was read, which a
client may send back whole: each body says which these are (`read_back`).

```pycon
>>> class Body(EndDateBody):
...     read_back = frozenset({"owner", "active"})
>>> Body.model_validate({"expires_at": "2027-06-01", "owner": "ann@x.io"})
Body(expires_at='2027-06-01')
>>> Body.model_validate({"expires": "2027-06-01"})
Traceback (most recent call last):
...
fastapi.exceptions.HTTPException: 422: Not a name that this takes: 'expires'
```

### Classes

| [`EndDateBody`](_autosummary/enlace_auth.auth.end_dates.html.md#enlace_auth.auth.end_dates.EndDateBody)(\*[, expires_at])   | What a request that makes a share, a share link or a grant may say.   |
|----------------------------------------------------------------------------------|-----------------------------------------------------------------------|

### *class* enlace_auth.auth.end_dates.EndDateBody(`*`, expires_at=None)

Bases: `BaseModel`

What a request that makes a share, a share link or a grant may say.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

#### read_back *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[[frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]]* *= frozenset({})*

accepted, and never used.

* **Type:**
  What the record says beside what its maker chose


# _autosummary/enlace_auth.auth.grants.html.md

# enlace_auth.auth.grants

Runtime per-app access grants, with optional UTC expiry.

A *grant* gives a specific user (by email) access to a specific `protected:user`
app at runtime, **without a redeploy**. Grants are ADDITIVE on top of the static
`allowed_users` declared in an app’s `app.toml`: the effective allow-set for
an app is `config allowed_users ∪ {active grants}`. A grant is *active* when its
`expires_at` is `None` (never expires) or lies in the future (UTC).

Storage mirrors [`enlace_auth.auth.sessions.SessionStore`](_autosummary/enlace_auth.auth.sessions.html.md#enlace_auth.auth.sessions.SessionStore): a thin adapter
over a `MutableMapping` whose keys are `"{app_id}/{email}"` and whose values
are JSON grant records:

```default
{
    "app_id": str,
    "email": str,              # normalized to lowercase
    "expires_at": float | None,  # epoch seconds, UTC; None = never
    "granted_at": float,       # epoch seconds, UTC
    "granted_by": str | None,  # admin email who created it
    "note": str | None,
}
```

The composite key groups grants per app on disk (`grants/{app_id}/{email}`), so
the hot path — [`GrantStore.active_emails_for_app()`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantStore.active_emails_for_app), consulted by the auth
middleware on every `protected:user` request — lists a single app’s
subdirectory rather than scanning every grant for every app.

### Functions

| [`parse_expires_at`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.parse_expires_at)(value, \*[, now])   | Coerce a user-supplied expiry into epoch seconds (UTC), or `None`.   |
|---------------------------------------------------------------------------------------|----------------------------------------------------------------------|

### Classes

| [`GrantStore`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantStore)(backend, \*[, root])   | Thin adapter over a `MutableMapping` that speaks grant semantics.   |
|------------------------------------------------------------------------------------|---------------------------------------------------------------------|

### Exceptions

| [`GrantError`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantError)   | Raised when a grant argument is invalid (bad email/app_id, past expiry).   |
|---------------------------------------------------------------|----------------------------------------------------------------------------|

### *exception* enlace_auth.auth.grants.GrantError

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

Raised when a grant argument is invalid (bad email/app_id, past expiry).

### *class* enlace_auth.auth.grants.GrantStore(backend, `*`, root=None)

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

Use [`parse_expires_at()`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.parse_expires_at) to turn a date/ISO string into `expires_at`
before calling this.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### list_all()

All grant records across all apps. Admin-only / infrequent.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### remove_exact(app_id, email)

Remove the grant stored under exactly *email*; True if there was one.

Unlike [`revoke()`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantStore.revoke), the other spelling of the address is left alone:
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

### enlace_auth.auth.grants.parse_expires_at(value, `*`, now=None)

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

Raises [`GrantError`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantError) for blank or unparseable input, or an already-past
expiry.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`float`](https://docs.python.org/3/builtins/functions.html#float)]


# _autosummary/enlace_auth.auth.identities.html.md

# enlace_auth.auth.identities

Which account an outside identity opens, whatever address it shows today.

A provider names a person by a stable subject, and shows an address that they can
change. The account a subject is linked to is written on the account itself
(`oauth_links`, see [`enlace_auth.auth.oauth`](_autosummary/enlace_auth.auth.oauth.html.md#module-enlace_auth.auth.oauth)); this is the way back, from the
subject to the account’s key, so that a sign-in need not read every account.

It is an index and never a proof: [`LinkedIdentities.account_of()`](_autosummary/enlace_auth.auth.identities.html.md#enlace_auth.auth.identities.LinkedIdentities.account_of) answers with an
account only when that account’s record, as it is now, says that it is linked to this
subject. So a reset, which unlinks, needs to do nothing here, and an entry that is
missing or stale costs no more than a look-up by address, which makes it anew.

An entry is for one provider *at one place*. A provider’s name is the operator’s word:
pointed at another server, `github` has other people under the same numbers. The other
side of that: an operator who edits the address of a provider empties its index.

### Functions

| [`is_linked`](_autosummary/enlace_auth.auth.identities.html.md#enlace_auth.auth.identities.is_linked)(record, provider, subject)   | Whether the account of *record* is linked to this identity.   |
|-----------------------------------------------------------------------------------------|---------------------------------------------------------------|

### Classes

| [`LinkedIdentities`](_autosummary/enlace_auth.auth.identities.html.md#enlace_auth.auth.identities.LinkedIdentities)(entries, accounts, \*[, ...])   | From an identity to the account it opens, over *entries*; checked against *accounts*.   |
|---------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------|

### *class* enlace_auth.auth.identities.LinkedIdentities(entries, accounts, \*, list_keys=<class 'list'>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

From an identity to the account it opens, over *entries*; checked against
*accounts*. *list_keys* lists the entries, and raises when it cannot.

```pycon
>>> accounts = {"ann@x.io": {"oauth_links": {"google": "1"}}}
>>> known = LinkedIdentities({}, accounts)
>>> google = "google", "https://accounts.google.com", "1"
>>> known.account_of(*google)
>>> known.remember(*google, account="ann@x.io")
>>> known.account_of(*google)
'ann@x.io'
>>> accounts["ann@x.io"] = {"password_hash": "reset"}
>>> known.account_of(*google)
```

#### account_of(provider, place, subject)

The key of the account linked to this identity, or None when none is known.

Raises `OSError` for an entry, or the account it names, that cannot be read
or is damaged: taken for none, the person would be given a second account.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### forget_account(account)

Remove the entries of *account*, and those that are damaged, which may be;
return how many were the account’s. Does all it can, then raises `OSError`
for what it could not list, read or remove: an entry holds the address.

```pycon
>>> known = LinkedIdentities({}, {"ann@x.io": {}, "bea@x.io": {}})
>>> known.remember("google", "", "1", account="ann@x.io")
>>> known.remember("google", "", "2", account="bea@x.io")
>>> known.forget_account("ann@x.io"), known.forget_account("ann@x.io")
(1, 0)
```

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### remember(provider, place, subject, `*`, account)

Note that *account* is linked to this identity, as a sign-in has shown.
Return the other account that was noted, if it is linked to it still.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.identities.is_linked(record, provider, subject)

Whether the account of *record* is linked to this identity.

```pycon
>>> ann = {"oauth_links": {"google": "1"}}
>>> is_linked(ann, "google", "1"), is_linked(ann, "google", "2")
(True, False)
>>> is_linked(ann, "github", None), is_linked(None, "google", "1")
(False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.auth.link_previews.html.md

# enlace_auth.auth.link_previews

Link previews of gated pages: what the sign-in page says about the page asked for.

A chat app that is sent a link fetches it with no session, so for a gated app it is
redirected to the sign-in page and shows “Sign in”. An app may list, by name, the pages
whose title, one line and picture anyone may see; the sign-in page then carries those as
Open Graph tags when that page is the one it will return to. The page itself stays
behind the gate: nothing here reads it, and nothing here decides who may open it.

What an app writes at the top of its `app.toml`, a file of its frontend folder:

```default
link_previews = "link-previews.json"
```

and in that file (`path` is relative to the app, `image` to the file):

```default
{"site_name": "Demo",
 "pages": [{"path": "play/one.html", "title": "One", "description": "A game.",
            "image": "previews/one.png"}]}
```

Rules that keep it from opening anything else:

- Everything is read once, at startup, into memory. A request is only ever looked up:
  the path in `next` in a dict, the picture’s name (a digest of its bytes) in another.
  No request becomes a file path.
- A path not listed gets the sign-in page it always got, so the answer does not say
  whether such a page exists. The query and the fragment are not looked at and never
  shown.
- For a listed page only, the gate also sends a signed-out request that names no type
  (`Accept: */*`, as many crawlers do) to the sign-in page, where it would answer 401.
- An app speaks only for pages the gate itself takes to be that app’s (`owns`): what
  it is called says nothing, since another app’s route can start with the same words.
- Files are taken only from the app’s own frontend folder (links resolved), and a
  picture only when its first bytes say PNG, JPEG or WebP.
- A bad entry is logged and left out; it never stops the platform or takes the others
  along. So whatever goes wrong while reading is caught: a list is no reason not to
  start.

### Module Attributes

| [`IMAGE_ROUTE`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.IMAGE_ROUTE)      | Where the pictures are served (under `/auth/`, which the gate leaves open).           |
|-------------------------------------------------------------------|---------------------------------------------------------------------------------------|
| [`MAX_IMAGE_BYTES`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.MAX_IMAGE_BYTES)  | Chat apps skip larger pictures, and every one is held in memory.                      |
| [`MAX_IMAGES_BYTES`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.MAX_IMAGES_BYTES) | All pictures of the platform together, in each worker; past it a card has no picture. |

### Functions

| [`head_tags`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.head_tags)(preview, \*, base_url)   | The `<head>` markup of *preview*, every value escaped; `""` for none.          |
|-------------------------------------------------------------------------------------|--------------------------------------------------------------------------------|
| [`load_link_previews`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.load_link_previews)(apps, \*, owns) | Read the lists of every app in *apps* that sets `link_previews`.               |
| [`page_owner_check`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.page_owner_check)(access_rules)     | `(app_name, path) -> bool`: does the gate send *path* to sign in for that app? |

### Classes

| [`LinkPreview`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.LinkPreview)(title[, description, site_name, ...])   | What anyone may know about one gated page.                                |
|------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------|
| [`LinkPreviews`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.LinkPreviews)([pages, images])                       | Every listed page of the platform, by its path, and the pictures by name. |
| [`PreviewImage`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.PreviewImage)(name, media_type, body)                | A listed picture: its bytes as read at startup, and what they are.        |

### enlace_auth.auth.link_previews.IMAGE_ROUTE *= '/auth/link-previews'*

Where the pictures are served (under `/auth/`, which the gate leaves open).

### *class* enlace_auth.auth.link_previews.LinkPreview(title, description='', site_name='', image=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

What anyone may know about one gated page.

### *class* enlace_auth.auth.link_previews.LinkPreviews(pages=dict(), images=dict())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Every listed page of the platform, by its path, and the pictures by name.

#### for_next(next_url)

The preview of the page a sign-in returns to, if an app listed it.

```pycon
>>> previews = LinkPreviews(pages={"/demo/one.html": LinkPreview("One")})
>>> previews.for_next("/demo/one.html?set=a#b").title
'One'
>>> previews.for_next("/demo/two.html") is None
True
```

An address on another host is another page, whatever its path:

```pycon
>>> previews.for_next("https://x.example.com/demo/one.html") is None
True
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`LinkPreview`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.LinkPreview)]

### enlace_auth.auth.link_previews.MAX_IMAGES_BYTES *= 40000000*

All pictures of the platform together, in each worker; past it a card has no picture.

### enlace_auth.auth.link_previews.MAX_IMAGE_BYTES *= 600000*

Chat apps skip larger pictures, and every one is held in memory.

### *class* enlace_auth.auth.link_previews.PreviewImage(name, media_type, body)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

A listed picture: its bytes as read at startup, and what they are.

### enlace_auth.auth.link_previews.head_tags(preview, `*`, base_url)

The `<head>` markup of *preview*, every value escaped; `""` for none.

The picture needs an absolute address, so it is left out when the platform’s public
address is not known. It is never taken from the request, whose `Host` anyone can
write. There is no `og:url`: it would name a page that redirects back here.

```pycon
>>> print(head_tags(LinkPreview('A "B" <c>'), base_url=None))
<meta property="og:type" content="website">
<meta property="og:title" content="A &quot;B&quot; &lt;c&gt;">
<meta name="twitter:card" content="summary">
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.link_previews.load_link_previews(apps, `*`, owns)

Read the lists of every app in *apps* that sets `link_previews`.

`owns(app_name, path)` says whether the gate holds *path* to be a page of that app
that a sign-in opens; a page it is not true of is left out.

* **Return type:**
  [`LinkPreviews`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.LinkPreviews)

### enlace_auth.auth.link_previews.page_owner_check(access_rules)

`(app_name, path) -> bool`: does the gate send *path* to sign in for that app?

The gate’s own answer, not one made from the app’s name, so an app cannot list a
page of another one, nor one of the platform’s own, whatever it is called.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]


# _autosummary/enlace_auth.auth.middleware.html.md

# enlace_auth.auth.middleware

Platform auth middleware (pure ASGI).

Runs before any mounted sub-app. Responsibilities:

1. Normalize the request path and reject known traversal bypasses.
2. Strip client-provided identity headers so apps can’t be fooled by spoofed
   `X-User-ID` / `X-Forwarded-User` / similar.
3. Resolve the access level for the request by longest-prefix match on the
   route prefix of each mounted app. Deny-by-default: an unmatched path is
   treated as `protected:user`. Where several apps claim one prefix, one rule holds,
   or the path is closed: 403 for everybody ([`paths_claimed_twice()`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.paths_claimed_twice)).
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
`[features]` this account gets ([`enlace_auth.features`](_autosummary/enlace_auth.features.html.md#module-enlace_auth.features)), set once the request
has passed its app’s gate; empty for no account and on `protected:shared` apps.

Browser vs. API deny behavior: GET/HEAD navigations that look like a browser
(`Accept` header contains `text/html`) get a 303 redirect to the login
page with `?login_required=1&next=<original-path>`, so the user lands
somewhere meaningful instead of seeing a raw JSON error. Non-HTML requests
(XHR, fetch with `Accept: application/json`, curl, etc.) keep getting the
machine-readable 401.

Conditions (`[auth.conditions]`, [`enlace_auth.conditions`](_autosummary/enlace_auth.conditions.html.md#module-enlace_auth.conditions)) are looked at last,
once the rule above admitted the request: something still to accept sends a browser to
`/auth/conditions` (303) and answers anything else 403 `conditions_required`. The
app’s own code asks for more through `request.state.conditions`
([`enlace_auth.conditions.backend`](_autosummary/enlace_auth.conditions.backend.html.md#module-enlace_auth.conditions.backend); `None` when they are off), and is answered for
in the same way.

Design notes:

- Pure ASGI three-callable pattern. Never `BaseHTTPMiddleware` (see
  CLAUDE.md).
- Exempts `/auth/*` from auth checks so login/register pages stay reachable.

### Module Attributes

| [`CLOSED`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.CLOSED)     | The level of a path that nobody may open ([`paths_claimed_twice()`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.paths_claimed_twice)).   |
|-------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------|
| [`ADMIN_RULE`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.ADMIN_RULE) | What the platform's own two rules have for an app.                                                                   |
| [`ROOT_RULE`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.ROOT_RULE)  | What the platform's own two rules have for an app.                                                                   |

### Functions

| [`holds_shared_pass`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.holds_shared_pass)(cookies, \*, app_id, ...)       | Whether *cookies* open the `protected:shared` app *app_id*: the gate's check.                                          |
|----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------|
| [`other_cookie_clears`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.other_cookie_clears)(scope, cookie_domain, name)   | What ends the *name* cookies that can hide the one sign-in uses.                                                       |
| [`paths_claimed_twice`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.paths_claimed_twice)(rules, \*[, with_conditions]) | For each path that several apps claim: the one rule that holds there, and the apps.                                    |
| [`said_twice`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.said_twice)(path, rule, apps)                      | A path of [`paths_claimed_twice()`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.paths_claimed_twice), for the log and for `enlace doctor`. |
| [`shared_cookie_name`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.shared_cookie_name)(app_id)                        | The cookie a `protected:shared` app's password form sets.                                                              |

### Classes

| [`AccessRule`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.AccessRule)(prefix, level, app_id[, ...])           | Auth policy for a single mount prefix.                 |
|-----------------------------------------------------------------------------------------------------|--------------------------------------------------------|
| [`CSRFMiddleware`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.CSRFMiddleware)(app, \*, signing_key[, ...])        | Signed double-submit CSRF for state-changing requests. |
| [`PlatformAuthMiddleware`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.PlatformAuthMiddleware)(app, \*, access_rules, ...) | Pure-ASGI auth middleware.                             |

### enlace_auth.auth.middleware.ADMIN_RULE *= '_admin'*

What the platform’s own two rules have for an app.

### *class* enlace_auth.auth.middleware.AccessRule(prefix, level, app_id, shared_password_hash=None, allowed_users=(), deny_signed_in=True)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Auth policy for a single mount prefix.

### enlace_auth.auth.middleware.CLOSED *= 'closed'*

The level of a path that nobody may open ([`paths_claimed_twice()`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.paths_claimed_twice)).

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
others: the path is [`CLOSED`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.CLOSED). The platform’s `/_admin` stays its own, and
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
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`AccessRule`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.AccessRule), [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]]

### enlace_auth.auth.middleware.said_twice(path, rule, apps)

A path of [`paths_claimed_twice()`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.paths_claimed_twice), for the log and for `enlace doctor`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.middleware.shared_cookie_name(app_id)

The cookie a `protected:shared` app’s password form sets.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.auth.oauth.html.md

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
  ([`enlace_auth.auth.identities`](_autosummary/enlace_auth.auth.identities.html.md#module-enlace_auth.auth.identities)); only an identity that no account is known to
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

| [`make_oauth_router`](_autosummary/enlace_auth.auth.oauth.html.md#enlace_auth.auth.oauth.make_oauth_router)(\*, providers, ...[, ...])   | Build an OAuth router or return None if no providers are configured.                                                           |
|-------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------|
| [`provider_label`](_autosummary/enlace_auth.auth.oauth.html.md#enlace_auth.auth.oauth.provider_label)(name)                           | The name of a provider as a person knows it.                                                                                   |
| [`ready_providers`](_autosummary/enlace_auth.auth.oauth.html.md#enlace_auth.auth.oauth.ready_providers)(providers)                     | Those of *providers* whose client id and secret are in the environment: the ones the routes know, and the sign-in page offers. |
| [`unset_keys`](_autosummary/enlace_auth.auth.oauth.html.md#enlace_auth.auth.oauth.unset_keys)(cfg)                                | The settings of *cfg* that name a variable which is not set.                                                                   |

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
same one to [`enlace_auth.auth.accounts.make_account_deleter()`](_autosummary/enlace_auth.auth.accounts.html.md#enlace_auth.auth.accounts.make_account_deleter).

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
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`OAuthProviderConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.OAuthProviderConfig)]

### enlace_auth.auth.oauth.unset_keys(cfg)

The settings of *cfg* that name a variable which is not set.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.auth.oauth_server.html.md

# enlace_auth.auth.oauth_server

OAuth 2.1 authorization server — issue tokens for MCP custom connectors.

The companion to [`enlace_auth.auth.oauth`](_autosummary/enlace_auth.auth.oauth.html.md#module-enlace_auth.auth.oauth) (which is a login *client*, “sign in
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
   browser authorization. See [`make_oauth_server_router()`](_autosummary/enlace_auth.auth.oauth_server.html.md#enlace_auth.auth.oauth_server.make_oauth_server_router) for the rotation and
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

| [`make_oauth_server_router`](_autosummary/enlace_auth.auth.oauth_server.html.md#enlace_auth.auth.oauth_server.make_oauth_server_router)(\*, session_store, ...)   | Build the OAuth 2.1 authorization-server router (see the module docstring).   |
|-----------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|

### Classes

| [`Identity`](_autosummary/enlace_auth.auth.oauth_server.html.md#enlace_auth.auth.oauth_server.Identity)(email[, binding])   | Who is signed in, as the authorization server sees it (#98).   |
|-------------------------------------------------------------------------------|----------------------------------------------------------------|
| [`OAuthKeys`](_autosummary/enlace_auth.auth.oauth_server.html.md#enlace_auth.auth.oauth_server.OAuthKeys)(key_dir)           | The server's RSA signing key — persisted, exposed as a JWKS.   |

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
See [`enlace_auth.resource_policy`](_autosummary/enlace_auth.resource_policy.html.md#module-enlace_auth.resource_policy). Secure to key on the resource: the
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
([`ConnectorConditions`](_autosummary/enlace_auth.conditions.connectors.html.md#enlace_auth.conditions.connectors.ConnectorConditions)): asked after the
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


# _autosummary/enlace_auth.auth.pages.html.md

# enlace_auth.auth.pages

HTML pages for the enlace_auth browser-facing flows.

Single source of truth for the auth UI: the sign-in page, the account page
(sign out, change your own password), the password-recovery pages, and a generic notice
page. Pages are returned as plain HTML strings — the
same inline-HTML, no-build-step pattern used elsewhere in enlace
(`enlace.frontend._NOT_FOUND_PAGE`). All pages share one dark, minimal
stylesheet so the platform feels consistent from the very first unauthenticated
screen.

`PlatformAuthMiddleware` 303-redirects a blocked browser navigation to
`/auth/login?login_required=1&next=<path>`; [`render_login_page()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page) is the
page that redirect lands on, and it threads `next` back through after sign-in.

### Module Attributes

| [`PRIVATE_PAGE_HEADERS`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.PRIVATE_PAGE_HEADERS)   | never framed (a click on it could be borrowed), never kept by the browser (Back after a sign-out must ask again).   |
|-------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|

### Functions

| [`account_url`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.account_url)([next_url])                            | The account page's own URL, keeping *next_url* (already [`safe_next()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next)).                                                                                     |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`fill_template`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.fill_template)(template, /, \*\*values)             | Fill `{name}` placeholders in *template* with HTML-escaped *values*.                                                                                                                                       |
| [`refused_notice`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.refused_notice)(\*, email, next_url, lang)          | For [`render_login_page()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page): *email* is signed in, and the page asked for sent them back all the same (it is not for them, or it reads an older cookie, say). |
| [`render_account_page`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_account_page)(\*, email[, error, ...])       | Render the signed-in user's account page: "Sign out" and "change my password".                                                                                                                             |
| [`render_forbidden_page`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_forbidden_page)(\*, email, switch_url)       | The 403 a signed-in user sees for a page their account may not open.                                                                                                                                       |
| [`render_forgot_page`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_forgot_page)(\*[, error, ...])               | Render the "request a password-reset link" form.                                                                                                                                                           |
| [`render_login_page`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page)(\*[, next_url, notice, ...])     | Render the sign-in form.                                                                                                                                                                                   |
| [`render_notice_page`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_notice_page)(\*, title, heading, ...[, ...]) | Render a centered notice card.                                                                                                                                                                             |
| [`render_reset_page`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_reset_page)(\*, token[, error, lang])        | Render the "set a new password" form for a reset `token`, in *lang*.                                                                                                                                       |
| [`render_shared_login_page`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_shared_login_page)(\*, app[, next_url, ...]) | Render the shared-password form for a `protected:shared` app.                                                                                                                                              |
| [`safe_next`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next)(raw, \*[, default, cookie_domain])       | Return a same-origin path safe to redirect to, or `default`.                                                                                                                                               |
| [`say_naming`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.say_naming)(lang, key, \*\*names)                   | The *key* sentence as markup, with what it names in bold.                                                                                                                                                  |
| [`several_accounts_notice`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.several_accounts_notice)(\*, lang)                  | For [`render_login_page()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page): this browser held several accounts.                                                                                              |

### enlace_auth.auth.pages.PRIVATE_PAGE_HEADERS *= {'Cache-Control': 'no-store', 'Content-Security-Policy': "frame-ancestors 'none'", 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY'}*

never framed (a click on it
could be borrowed), never kept by the browser (Back after a sign-out must ask again).

* **Type:**
  For a page that shows or acts on the signed-in account

### enlace_auth.auth.pages.account_url(next_url='/')

The account page’s own URL, keeping *next_url* (already [`safe_next()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next)).

```pycon
>>> account_url(), account_url("/app/?a=1&b=2")
('/auth/account', '/auth/account?next=%2Fapp%2F%3Fa%3D1%26b%3D2')
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.fill_template(template, `/`, \*\*values)

Fill `{name}` placeholders in *template* with HTML-escaped *values*.

The escaping boundary for any page that interpolates request- or
user-supplied data into HTML. Escaping happens **here**, once, rather than
at each interpolation site: a value cannot reach the markup without passing
through [`html.escape()`](https://docs.python.org/3/library/html.html#html.escape), so a placeholder added later is safe by
construction instead of by the author remembering. Note that `_page()`
escapes only the page *title* — the body it receives is inserted verbatim,
so a body built by string interpolation must come through this function.

`quote=True` covers both sinks used here: element text, and attribute
values in either quote style.

*template* is trusted, static markup and must contain no literal braces
other than its placeholders ([`str.format()`](https://docs.python.org/3/builtins/stdtypes.html#str.format) rules apply). Compose a
page from several `fill_template` results rather than leaving an
un-escaped hole in one big template.

```pycon
>>> fill_template('<input value="{v}">', v='" onx=1')
'<input value="&quot; onx=1">'
```

Only *values* are escaped; the template’s own markup passes through as-is:

```pycon
>>> fill_template("<p>{who} &amp; {what}</p>", who="a<b", what="c>d")
'<p>a&lt;b &amp; c&gt;d</p>'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.refused_notice(`*`, email, next_url, lang)

For [`render_login_page()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page): *email* is signed in, and the page asked for sent
them back all the same (it is not for them, or it reads an older cookie, say).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_account_page(`*`, email, error=None, extra_section='', username_url=None, next_url='/', lang='en')

Render the signed-in user’s account page: “Sign out” and “change my password”.

*lang* is its language ([`enlace_auth.signup.texts`](_autosummary/enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts)), and *extra_section*’s.

*next_url* is where “Sign out” leaves for, already sanitized by the caller
via [`safe_next()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next). The script replaces the page in the history; an earlier
visit further back is kept from showing the signed-out person’s account by the
[`PRIVATE_PAGE_HEADERS`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.PRIVATE_PAGE_HEADERS), and in a browser that restores the page anyway, by
the reload on `pageshow`.

*extra_section* is trusted markup appended as a second card (the account
deletion step from [`enlace_auth.signup.pages`](_autosummary/enlace_auth.signup.pages.html.md#module-enlace_auth.signup.pages)). *username_url* adds a
“Your username” link (the platform’s choose-your-username page, given without a
query: `?next=` is added to it) that comes back here.

Posts to `/auth/me/password`, which requires the *current* password —
so this page is safe to leave reachable on a shared machine: possession of
a live session alone doesn’t let someone change the password out from
under the owner.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_forbidden_page(`*`, email, switch_url, lang='en')

The 403 a signed-in user sees for a page their account may not open.

Says who they are signed in as (a redirect to sign-in would read as “you
are not signed in”, which is false) and offers to switch account.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_forgot_page(`*`, error=None, email_delivery_configured=True, lang='en')

Render the “request a password-reset link” form.

* **Parameters:**
  * **error** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – optional error banner.
  * **email_delivery_configured** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – whether the platform has a mail sender
    wired. When it does not, the page says so and points at the admin
    instead of inviting the user to watch an inbox nothing will arrive
    in. This is a property of the deployment, not of any account, so
    showing it leaks nothing about who is registered — the *submit*
    response stays identical either way.
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the page’s language.
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_login_page(`*`, next_url='/', notice='', error=None, show_register_hint=True, email_section='', password_summary=None, lang='en', passkey_section='', provider_section='', head='')

Render the sign-in form.

* **Parameters:**
  * **next_url** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – where to send the browser after a successful login. Already
    sanitized by the caller via [`safe_next()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next).
  * **notice** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown first: why somebody who is signed in sees this
    ([`refused_notice()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.refused_notice), [`several_accounts_notice()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.several_accounts_notice)).
  * **error** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – optional error banner (e.g. a stale-session note).
  * **show_register_hint** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – whether to show the “ask an admin” footnote.
  * **email_section** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown above the password form (the
    “continue with email” step from [`enlace_auth.signup.pages`](_autosummary/enlace_auth.signup.pages.html.md#module-enlace_auth.signup.pages)).
    When given, the password form folds under *password_summary* and
    the section carries its own sign-up note instead of the hint.
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the page’s language ([`enlace_auth.signup.texts`](_autosummary/enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts)).
  * **passkey_section** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown first (the passkey button and
    autofill from [`enlace_auth.passkeys.pages`](_autosummary/enlace_auth.passkeys.pages.html.md#module-enlace_auth.passkeys.pages)).
  * **provider_section** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown under the password form (the buttons
    of the outside providers, when no *email_section* holds them). It
    carries its own sign-up note too.
  * **head** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup for the `<head>` (the link preview of the page
    asked for, from [`enlace_auth.auth.link_previews`](_autosummary/enlace_auth.auth.link_previews.html.md#module-enlace_auth.auth.link_previews)).
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_notice_page(`*`, title, heading, message, links, wide=False, lang='en')

Render a centered notice card.

* **Parameters:**
  * **title** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – `<title>` text.
  * **heading** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the card’s `<h1>`.
  * **message** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – a sentence or two of explanation (HTML-escaped here).
  * **links** ([`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `(label, href, is_primary)` tuples rendered as a row of
    actions; primary links get the filled-button style.
  * **wide** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – use the wider card (for longer content).
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the language of these words.
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_reset_page(`*`, token, error=None, lang='en')

Render the “set a new password” form for a reset `token`, in *lang*.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_shared_login_page(`*`, app, next_url='/', error=None, lang='en')

Render the shared-password form for a `protected:shared` app.

Unlike [`render_login_page()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page) this asks for a single shared password
(no email) and posts to `/auth/shared-login` with the `app` id, so a
browser hitting a password-gated app with no frontend has something to
fill in.

* **Parameters:**
  * **app** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the app id whose shared password is being entered. Shown to the
    user and threaded into the POST body.
  * **next_url** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – where to send the browser after success. Already sanitized
    by the caller via [`safe_next()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next).
  * **error** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – optional error banner.
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the page’s language.
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.safe_next(raw, `*`, default='/', cookie_domain=None)

Return a same-origin path safe to redirect to, or `default`.

Guards against open-redirect: only local absolute paths are accepted —
no scheme, no `//host` form, no control characters. This is applied to
every `?next=` value before it reaches a page or a redirect.

With `cookie_domain` (`[auth] cookie_domain`, #94), an `https://` URL on
that host or one under it is accepted too, so sign-in on the parent host can
return to an app on a sibling subdomain. Nothing else absolute is.

```pycon
>>> safe_next("https://a.apps.example.com/x", cookie_domain="apps.example.com")
'https://a.apps.example.com/x'
>>> safe_next("https://a.apps.example.com/x")
'/'
>>> safe_next("https://evil.example.com/", cookie_domain="apps.example.com")
'/'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.say_naming(lang, key, \*\*names)

The *key* sentence as markup, with what it names in bold. Escapes both.

```pycon
>>> say_naming("en", "signed_in_as", email="a<b@example.com")
'Signed in as <strong>a&lt;b@example.com</strong>'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.several_accounts_notice(`*`, lang)

For [`render_login_page()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page): this browser held several accounts.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.auth.passwords.html.md

# enlace_auth.auth.passwords

Password hashing via argon2id.

argon2-cffi ships `PasswordHasher` which handles salting, tuning, and
constant-time verification. We surface only two helpers to keep callers away
from parameter tuning.

### Module Attributes

| [`MIN_PASSWORD_LEN`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.MIN_PASSWORD_LEN)   | self-service sign-up, the admin API, reset, change, and the `add-user` / `set-password` CLI.   |
|---------------------------------------------------------------------|------------------------------------------------------------------------------------------------|
| [`HIBP_RANGE_URL`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.HIBP_RANGE_URL)     | only the first five hex characters of the SHA-1 leave the server).                             |
| [`BreachCheck`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.BreachCheck)        | `breached(password) -> True` when the password is known to be breached.                        |

### Functions

| [`configure_breach_check`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.configure_breach_check)(check)                      | Install (or, with `None`, remove) the process-wide breach check.                                                                                                                   |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`hash_password`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.hash_password)(password)                            | Return an argon2id hash string for `password`.                                                                                                                                     |
| [`hibp_breach_check`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.hibp_breach_check)(\*[, fetch, timeout])            | A [`BreachCheck`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.BreachCheck) over the HIBP k-anonymity range API.                                                                                |
| [`in_password_thread`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.in_password_thread)(check, \*args)                  | Run a slow password *check* off the event loop, which every app answers from.                                                                                                      |
| [`password_length_problem`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.password_length_problem)(password, \*[, ...])       | Only the length rule: cheap, no network.                                                                                                                                           |
| [`password_problem`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.password_problem)(password, \*[, min_length, ...])  | Why *password* may not be set, or `None` if it may.                                                                                                                                |
| [`password_problem_async`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.password_problem_async)(password, \*[, min_length]) | [`password_problem()`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.password_problem) for async routes: the breach query (a blocking network call) runs in a worker thread, never on the event loop. |
| [`verify_password`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.verify_password)(hashed, password)                  | Return True iff `password` matches the stored `hashed` value.                                                                                                                      |

### enlace_auth.auth.passwords.BreachCheck

`breached(password) -> True` when the password is known to be breached.

alias of `Callable`[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### enlace_auth.auth.passwords.HIBP_RANGE_URL *= 'https://api.pwnedpasswords.com/range/'*

only the first five hex
characters of the SHA-1 leave the server).

* **Type:**
  The have-i-been-pwned range endpoint (k-anonymity

### enlace_auth.auth.passwords.MIN_PASSWORD_LEN *= 15*

self-service
sign-up, the admin API, reset, change, and the `add-user` /
`set-password` CLI. NIST SP 800-63B-4: a password that is the only factor
needs at least 15 characters. Existing, shorter passwords keep working; the
floor applies when a password is *set*.

* **Type:**
  Minimum password length, for every way a password is set

### enlace_auth.auth.passwords.configure_breach_check(check)

Install (or, with `None`, remove) the process-wide breach check.

Called by the plugin at compose time from `[auth] password_breach_check`.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.passwords.hash_password(password)

Return an argon2id hash string for `password`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.passwords.hibp_breach_check(`*`, fetch=None, timeout=3.0)

A [`BreachCheck`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.BreachCheck) over the HIBP k-anonymity range API.

Fails open: a network error means “not known breached”, so an outage of the
service never stops anyone from setting a password. *fetch* (prefix ->
response text) is the seam for tests and for a mirror.

```pycon
>>> import hashlib
>>> suffix = hashlib.sha1(b"hunter2").hexdigest().upper()[5:]
>>> check = hibp_breach_check(fetch=lambda prefix: f"ABC:1\r\n{suffix}:99")
>>> check("hunter2")
True
>>> hibp_breach_check(fetch=lambda prefix: "ABC:1")("hunter2")
False
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### *async* enlace_auth.auth.passwords.in_password_thread(check, \*args)

Run a slow password *check* off the event loop, which every app answers from.

* **Return type:**
  [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)

### enlace_auth.auth.passwords.password_length_problem(password, `*`, min_length=15)

Only the length rule: cheap, no network. Run it before anything costly.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.passwords.password_problem(password, `*`, min_length=15, breached=None)

Why *password* may not be set, or `None` if it may.

The one rule every way of setting a password applies (see
[`MIN_PASSWORD_LEN`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.MIN_PASSWORD_LEN)), so they cannot drift apart. *breached* defaults
to the check installed by [`configure_breach_check()`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.configure_breach_check) (none unless
`[auth] password_breach_check` is on).

```pycon
>>> password_problem("long-enough-password")
>>> password_problem("short")
'Password must be at least 15 characters.'
>>> password_problem("long-enough", min_length=8)
>>> password_problem("long-enough-password", breached=lambda pw: True)
'This password appears in a known data breach. Choose another.'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### *async* enlace_auth.auth.passwords.password_problem_async(password, `*`, min_length=15)

[`password_problem()`](_autosummary/enlace_auth.auth.passwords.html.md#enlace_auth.auth.passwords.password_problem) for async routes: the breach query (a blocking
network call) runs in a worker thread, never on the event loop.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.passwords.verify_password(hashed, password)

Return True iff `password` matches the stored `hashed` value.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.auth.reset_tokens.html.md

# enlace_auth.auth.reset_tokens

Password-reset tokens — minting, verification, and the link they live in.

Single source of truth for the reset-link format, shared by the three callers
that must agree on it byte-for-byte: the self-service
`/auth/password-reset/*` endpoints, the admin
`POST /_admin/api/users/{email}/reset-link` endpoint, and the
`enlace-auth reset-link` CLI.

The token is a *signed* (never encrypted) string carrying three fields:

```default
<password fingerprint> | <absolute expiry, epoch seconds> | <email>
```

Two properties fall out of that shape, and neither needs a server-side token
store:

- **Single use.** The fingerprint is a hash of the account’s *current* password
  hash, and of when the account was made. Consuming a link changes the password,
  which changes the hash, which invalidates that token — and every other link
  outstanding for the account.
- **Per-link lifetime.** The expiry lives *inside* the signed payload rather
  than being applied at verification time, so one verifier serves both the
  short-lived link sent by email and the longer-lived link an admin hands over
  out-of-band (chat, a phone call) when SMTP isn’t configured.

The signature covers the expiry, so a longer lifetime cannot be forged. A
second, independent ceiling ([`MAX_TTL_SECONDS`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.MAX_TTL_SECONDS)) is still applied at the
signature layer, so no token can outlive it even if the embedded expiry is
somehow mis-parsed.

### Module Attributes

| [`DEFAULT_EMAIL_TTL`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.DEFAULT_EMAIL_TTL)   | Lifetime of a link delivered by email — short, because the inbox is a hostile place to leave a credential lying around.             |
|----------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------|
| [`DEFAULT_HANDOFF_TTL`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.DEFAULT_HANDOFF_TTL) | Lifetime of a link an admin mints and delivers by hand.                                                                             |
| [`MAX_TTL_SECONDS`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.MAX_TTL_SECONDS)     | Absolute ceiling on any reset link, enforced at the signature layer as a second bound independent of the expiry inside the payload. |

### Functions

| [`mint_reset_token`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.mint_reset_token)(\*, record, email, signing_key)   | Return a signed reset token for `email`, valid for `ttl_seconds`.         |
|-----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------|
| [`password_fingerprint`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.password_fingerprint)(record)                       | Return a short, stable fingerprint of an account's current password hash. |
| [`reset_url`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.reset_url)(base_url, token)                         | Return the full `/auth/reset-password` link carrying `token`.             |
| [`verify_reset_token`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.verify_reset_token)(token, \*, signing_key, ...)    | Return `(email, record)` for a valid token, else `(None, None)`.          |

### enlace_auth.auth.reset_tokens.DEFAULT_EMAIL_TTL *= 1800*

Lifetime of a link delivered by email — short, because the inbox is a
hostile place to leave a credential lying around.

### enlace_auth.auth.reset_tokens.DEFAULT_HANDOFF_TTL *= 259200*

Lifetime of a link an admin mints and delivers by hand. Longer because the
round trip is human: the admin sends it, the recipient reads it later.

### enlace_auth.auth.reset_tokens.MAX_TTL_SECONDS *= 2592000*

Absolute ceiling on any reset link, enforced at the signature layer as a
second bound independent of the expiry inside the payload.

### enlace_auth.auth.reset_tokens.mint_reset_token(`*`, record, email, signing_key, ttl_seconds=1800)

Return a signed reset token for `email`, valid for `ttl_seconds`.

* **Parameters:**
  * **record** ([`Mapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Mapping)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]) – the user’s stored record (read for its `password_hash`).
  * **email** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the account the token authorizes a password change for.
  * **signing_key** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – platform HMAC key.
  * **ttl_seconds** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – how long the link stays usable. Clamped to
    [`MAX_TTL_SECONDS`](_autosummary/enlace_auth.auth.reset_tokens.html.md#enlace_auth.auth.reset_tokens.MAX_TTL_SECONDS).
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.reset_tokens.password_fingerprint(record)

Return a short, stable fingerprint of an account’s current password hash.

Embedded in reset tokens so a token stops working the moment the password
changes. That is what makes every link naturally single-use (using it
changes the hash) and what invalidates outstanding links after any other
password change. When the account was made is part of it: every account without a
password would otherwise share one, and a link would open the next account made
under the same address.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.reset_tokens.reset_url(base_url, token)

Return the full `/auth/reset-password` link carrying `token`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.reset_tokens.verify_reset_token(token, `*`, signing_key, user_store)

Return `(email, record)` for a valid token, else `(None, None)`.

Four independent checks must all pass: the signature, the signature-layer
age ceiling, the expiry embedded in the payload, and that the password
fingerprint still matches the stored hash (the single-use property).

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]]


# _autosummary/enlace_auth.auth.revocation.html.md

# enlace_auth.auth.revocation

Credential revocation: end everything an account holds when its credentials change.

An account’s access outlives a password change in three places, each with its own
lifetime: browser **sessions** (`session_max_age`), OAuth connector
**refresh-token families** (`refresh_family_max_lifetime`), and the per-app
**shared-password cookies** (which are not per account at all – see
[`shared_password_fingerprint()`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.shared_password_fingerprint)). This module is the one place that knows how
to end the first two, so every path that changes an account’s credentials
(admin delete, admin password set, self-service change, reset-link redemption,
the `set-password` CLI) calls a single [`make_on_credentials_changed()`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.make_on_credentials_changed) hook
instead of each remembering its own list.

Kept free of FastAPI/Authlib imports so the CLI can use it without the
`[oauth]` extra.

### Functions

| [`authorized_before_revocation`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.authorized_before_revocation)(refresh_store, ...)   | Whether the family of a refresh *record* was authorized before its account's credentials changed ([`subject_revoked_before()`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.subject_revoked_before)): such a family has ended.   |
|-----------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`make_on_credentials_changed`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.make_on_credentials_changed)(session_store, \*)     | Return the hook every credential-changing path calls.                                                                                                                                                    |
| [`refresh_tombstone_ttl`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.refresh_tombstone_ttl)(\*, refresh_token_ttl, ...)  | How long a family tombstone must live: past every token of the family.                                                                                                                                   |
| [`read_mark`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.read_mark)(refresh_store, key)                      | What is stored under *key*, or None when nothing is.                                                                                                                                                     |
| [`revoke_refresh_family`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.revoke_refresh_family)(refresh_store, family, ...)  | Revoke one refresh-token family; return how many token records went.                                                                                                                                     |
| [`revoke_refresh_subject`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.revoke_refresh_subject)(refresh_store, email, ...)  | Revoke every refresh family issued to *email*; return how many families.                                                                                                                                 |
| [`revoked_family_key`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.revoked_family_key)(family)                         | Store key of the tombstone that marks a whole refresh family revoked.                                                                                                                                    |
| [`subject_marker_key`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.subject_marker_key)(email)                          | Store key of the marker that says "nothing *email* authorized before T".                                                                                                                                 |
| [`subject_revoked_before`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.subject_revoked_before)(refresh_store, email)       | The time before which every authorization by *email* is revoked, if any.                                                                                                                                 |
| [`shared_cookie_valid`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.shared_cookie_valid)(value, password_hash, ...)     | True iff a verified shared-cookie *value* was minted under *password_hash*.                                                                                                                              |
| [`shared_password_fingerprint`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.shared_password_fingerprint)(password_hash, ...)    | A short keyed fingerprint of an app's CURRENT shared-password hash.                                                                                                                                      |

### Classes

| [`CredentialsChanged`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.CredentialsChanged)(\*args, \*\*kwargs)   | `on_credentials_changed(email, *, keep=None, exact=False) -> {what: count}`.   |
|-------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------|

### Exceptions

| [`RevocationUnknown`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.RevocationUnknown)(key, why)   | There is a mark that may end this session, but it cannot be read now.   |
|--------------------------------------------------------------------------------|-------------------------------------------------------------------------|

### *class* enlace_auth.auth.revocation.CredentialsChanged(\*args, \*\*kwargs)

Bases: [`Protocol`](https://docs.python.org/3/library/typing.html#typing.Protocol)

`on_credentials_changed(email, *, keep=None, exact=False) -> {what: count}`.

*keep* names one browser session id to spare (the browser that just changed
its own password stays signed in). *exact* ends only what is stored under *email*
letter for letter; it is given (as true) only by the deletion of an account whose
key reads, but for capitals or spaces, as another account’s. It returns how many of
each it ended, `None` for what could not be.

### *exception* enlace_auth.auth.revocation.RevocationUnknown(key, why)

Bases: [`Exception`](https://docs.python.org/3/builtins/exceptions.html#Exception)

There is a mark that may end this session, but it cannot be read now.

`key` is its key in the store (a hash, or a family’s name: no credential).

### enlace_auth.auth.revocation.authorized_before_revocation(refresh_store, record, `*`, family_max_lifetime)

Whether the family of a refresh *record* was authorized before its account’s
credentials changed ([`subject_revoked_before()`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.subject_revoked_before)): such a family has ended.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.revocation.make_on_credentials_changed(session_store, `*`, refresh_store=None, code_store=None, tombstone_ttl=0, marker_ttl=0, reason="the account's credentials changed")

Return the hook every credential-changing path calls.

Always revokes the account’s browser sessions (sparing *keep*); when a
*refresh_store* is given, also revokes the account’s connector refresh
families (and unredeemed codes in *code_store*). A failure to revoke
connector families is logged loudly, and `None` in what the hook returns, but does
not undo the password change, which has already been written by the caller.

* **Return type:**
  [`CredentialsChanged`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.CredentialsChanged)

### enlace_auth.auth.revocation.read_mark(refresh_store, key)

What is stored under *key*, or None when nothing is. [`RevocationUnknown`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.RevocationUnknown)
when something is that cannot be read, or that is damaged.

* **Return type:**
  [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)

### enlace_auth.auth.revocation.refresh_tombstone_ttl(`*`, refresh_token_ttl, refresh_reuse_detection)

How long a family tombstone must live: past every token of the family.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

### enlace_auth.auth.revocation.revoke_refresh_family(refresh_store, family, `*`, reason, tombstone_ttl, now=None)

Revoke one refresh-token family; return how many token records went.

The tombstone is written FIRST: revocation expressed only as the absence of
records loses to a worker concurrently rotating the family (its successor is
written after our scan). A positive marker cannot be raced – the refresh
grant refuses any record whose family carries one.

A record that cannot be read or removed does not stop the others from being
removed: the first `OSError` is raised at the end.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

### enlace_auth.auth.revocation.revoke_refresh_subject(refresh_store, email, `*`, reason, tombstone_ttl, code_store=None, marker_ttl=0, now=None, exact=False)

Revoke every refresh family issued to *email*; return how many families.

Matches the subject case-insensitively. First writes a subject marker (see
[`subject_revoked_before()`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.subject_revoked_before)) that lives *marker_ttl* seconds – give it
the family max lifetime – so authorizations racing this call are refused
too. Then tombstones each existing family and drops the subject’s
unredeemed authorization codes from *code_store* when given. Access JWTs
already issued are self-contained and live out their (short) TTL.

*exact* matches the subject letter for letter, and the marker is for that spelling
only: the address in lower case is then another account’s.

A record that cannot be read or removed does not keep the others: the `OSError`
is raised when all the rest is done.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

### enlace_auth.auth.revocation.revoked_family_key(family)

Store key of the tombstone that marks a whole refresh family revoked.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.revocation.shared_cookie_valid(value, password_hash, signing_key)

True iff a verified shared-cookie *value* was minted under *password_hash*.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.revocation.shared_password_fingerprint(password_hash, signing_key)

A short keyed fingerprint of an app’s CURRENT shared-password hash.

Signed into the `shared_auth_<app>` cookie and compared by the middleware,
so rotating the shared password invalidates every cookie minted under the
old one. Keyed with *signing_key* so the cookie (whose payload is readable,
only signed) reveals nothing about the hash.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.revocation.subject_marker_key(email)

Store key of the marker that says “nothing *email* authorized before T”.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.revocation.subject_revoked_before(refresh_store, email)

The time before which every authorization by *email* is revoked, if any.

A scan-and-delete revocation cannot see a family that another worker is
creating at that very moment (its code already consumed, its first refresh
record not yet written), nor a code issued from a session read just before
the change. The marker closes both: the code grant refuses codes issued at
or before it, and the refresh grant refuses families authorized at or
before it.

Raises [`RevocationUnknown`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.RevocationUnknown) for a marker that cannot be read (a command run as
another user wrote it, say): that is not “none”, and nothing else may say so.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`int`](https://docs.python.org/3/builtins/functions.html#int)]


# _autosummary/enlace_auth.auth.routes.html.md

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
flow) lives in [`enlace_auth.signup.routes`](_autosummary/enlace_auth.signup.routes.html.md#module-enlace_auth.signup.routes), which verifies an address before
it creates the account.

### Module Attributes

| [`Counts`](_autosummary/enlace_auth.auth.routes.html.md#enlace_auth.auth.routes.Counts)   | each limit, and the key it is counted under there.   |
|-----------------------------------------------------------|------------------------------------------------------|

### Functions

| [`make_auth_router`](_autosummary/enlace_auth.auth.routes.html.md#enlace_auth.auth.routes.make_auth_router)(\*, session_store, ...[, ...])   | Build a FastAPI router exposing `/auth/*` endpoints.   |
|----------------------------------------------------------------------------------------------------|--------------------------------------------------------|

### enlace_auth.auth.routes.Counts

each limit, and the key it is counted under there.

* **Type:**
  What a failed password adds to

alias of [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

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
  * **send_email** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`EmailSender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.EmailSender)]) – delivers password-reset emails. `None` means no delivery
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
  * **on_credentials_changed** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`CredentialsChanged`](_autosummary/enlace_auth.auth.revocation.html.md#enlace_auth.auth.revocation.CredentialsChanged)]) – `hook(email, *, keep=None, ...)` called after a
    password change or reset. Defaults to revoking the account’s
    browser sessions only; the plugin injects one that also revokes the
    account’s OAuth connector refresh families (see
    `enlace_auth.auth.revocation`).
  * **count_passkeys** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`int`](https://docs.python.org/3/builtins/functions.html#int)]) – `count(email) -> int`. A reset keeps the account’s
    passkeys (whoever reads its mail must not swap them for their own),
    so its answer says how many are still registered, as `passkeys_kept`.
  * **reset_allowed** ([`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), `Request`], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – `allowed(email, request)`, the rate limit on
    password-reset mail; False answers 429.
  * **shared_failures** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)]) – how many wrong passwords one client may
    send for one account, and for one `protected:shared` app; over it the
    answer is 429, whatever the password (default: 10, and 100, in 5 minutes,
    counted in memory).
  * **address_failures** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)]) – how many wrong passwords one client may send for all accounts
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
  * **link_previews** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`LinkPreviews`](_autosummary/enlace_auth.auth.link_previews.html.md#enlace_auth.auth.link_previews.LinkPreviews)]) – the gated pages whose title, line and picture the sign-in
    page may carry ([`enlace_auth.auth.link_previews`](_autosummary/enlace_auth.auth.link_previews.html.md#module-enlace_auth.auth.link_previews)). None: no page.
  * **features_of** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)]]) – `(app_id, principal, *, gate) -> frozenset`
    (`enlace_auth.plugin.features_resolver()`); `/auth/whoami?app=`
    returns its answer as `features`, for an app in its `declared`
    set only. `None`: never a `features` field.
* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.auth.sessions.html.md

# enlace_auth.auth.sessions

Session storage backed by a MutableMapping.

A session is `{"user_id": str, "email": str | None, "created_at": float}`,
plus `"method"` (how the account signed in) when the caller names it.
Session IDs are 32-byte urlsafe tokens. Revocation is a simple delete.

Records are otherwise only deleted by logout, so given a *max_age* the store
sweeps records older than it, a bounded batch at a time, when a session is
created (at most once per *sweep_interval* per process) – keeping the
store (and [`SessionStore.revoke_user()`](_autosummary/enlace_auth.auth.sessions.html.md#enlace_auth.auth.sessions.SessionStore.revoke_user)’s scan) from growing without bound.

### Classes

| [`SessionStore`](_autosummary/enlace_auth.auth.sessions.html.md#enlace_auth.auth.sessions.SessionStore)(store, \*[, max_age, ...])   | Thin adapter around a MutableMapping that speaks session semantics.   |
|--------------------------------------------------------------------------------------------|-----------------------------------------------------------------------|

### *class* enlace_auth.auth.sessions.SessionStore(store, `*`, max_age=None, sweep_batch=100, sweep_interval=3600.0, sign_ins=None, admit=None, usable=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Thin adapter around a MutableMapping that speaks session semantics.

#### create(user_id, email=None, `*`, method=None, admitted=True)

Make a session, and return its id.

`admitted=False` when the sign-in may still be refused: it is then for the
caller to [`note_sign_in()`](_autosummary/enlace_auth.auth.sessions.html.md#enlace_auth.auth.sessions.SessionStore.note_sign_in) once it is not.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### forget_sign_in(user)

Take back what [`note_sign_in()`](_autosummary/enlace_auth.auth.sessions.html.md#enlace_auth.auth.sessions.SessionStore.note_sign_in) wrote, for an account that is gone.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### last_sign_in(user)

When *user* last opened a session (epoch seconds), if recorded.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`float`](https://docs.python.org/3/builtins/functions.html#float)]

#### note_sign_in(user)

Remember that *user* signed in now ([`last_sign_in()`](_autosummary/enlace_auth.auth.sessions.html.md#enlace_auth.auth.sessions.SessionStore.last_sign_in)).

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


# _autosummary/enlace_auth.auth.share_links.html.md

# enlace_auth.auth.share_links

Time-limited share links: read-only access to some of an owner’s per-user data.

A **link** is a bearer token an owner hands to someone who needs a look, with no
account: it names an app, an owner and (optionally) key prefixes, is **read-only**
(a link never writes), and **always expires** (at most [`MAX_TTL`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.MAX_TTL)). Only the
token’s SHA-256 is stored, so a leaked store reveals no usable link; the token itself
is returned once, by [`ShareLinkStore.create()`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.ShareLinkStore.create). The store router takes it in the
`X-Share-Token` header (keep it in the link’s URL *fragment*, which browsers do not
send to servers or write to logs, and let the page copy it into the header).

Records, keyed by the token’s SHA-256 hex:

```default
{"id": str,               # the first 16 hex of the key: how an owner revokes it
 "app_id": str, "owner": str, "access": "ro",
 "prefixes": [str] | None,  # None = the owner's whole store in that app
 "label": str | None, "created_at": float, "expires_at": float}
```

Links die with the owner’s account ([`ShareLinkStore.remove_account()`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.ShareLinkStore.remove_account), called by
`ShareStore.remove_account`). See ADR 0001 (`misc/docs/decisions`), “Amendment:
prefix scopes and share links”.

### Module Attributes

| [`MAX_TTL`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.MAX_TTL)     | 30 days.                                           |
|--------------------------------------------------------------|----------------------------------------------------|
| [`MAX_LINKS`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.MAX_LINKS)   | The most live links one owner may hold in one app. |
| [`TOKEN_BYTES`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.TOKEN_BYTES) | Bytes of randomness in a token.                    |

### Functions

| [`hash_token`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.hash_token)(token)   | The key a token is stored under: its SHA-256 hex.   |
|----------------------------------------------------------------------|-----------------------------------------------------|

### Classes

| [`ShareLinkStore`](_autosummary/enlace_auth.auth.share_links.html.md#enlace_auth.auth.share_links.ShareLinkStore)(backend, \*[, account_exists])   | Share-link semantics over a `MutableMapping` (`backend`).   |
|--------------------------------------------------------------------------------------------------|-------------------------------------------------------------|

### enlace_auth.auth.share_links.MAX_LINKS *= 20*

The most live links one owner may hold in one app.

### enlace_auth.auth.share_links.MAX_TTL *= 2592000*

30 days.

* **Type:**
  A link is valid for at most this long (seconds)

### *class* enlace_auth.auth.share_links.ShareLinkStore(backend, `*`, account_exists=None)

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

### enlace_auth.auth.share_links.TOKEN_BYTES *= 32*

Bytes of randomness in a token.

### enlace_auth.auth.share_links.hash_token(token)

The key a token is stored under: its SHA-256 hex.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.auth.share_routes.html.md

# enlace_auth.auth.share_routes

`/auth/shares/*` — the signed-in user manages the shares of their own data.

The owner side of a share is always the signed-in user: there is no route by which
a grantee can grant onward, or anyone can share someone else’s data (an admin does
that through `/_admin/api/shares` or the CLI). These routes live under `/auth/`,
so the platform’s double-submit CSRF check covers every write.

- `GET    /auth/shares/{app_id}` → `{"owner", "granted": [...], "received": [...]}`
- `PUT    /auth/shares/{app_id}/{grantee}`
  (body `{"access"?, "label"?, "prefixes"?, "expires_at"?}`; another name is refused,
  unless it is one that a share has when it is read)
- `GET/POST /auth/shares/{app_id}/links`, `DELETE .../links/{id}` — time-limited
  read-only share links ([`enlace_auth.auth.share_links`](_autosummary/enlace_auth.auth.share_links.html.md#module-enlace_auth.auth.share_links)); the token is returned
  once, by the POST
- `DELETE /auth/shares/{app_id}/received/{owner}` — a grantee leaves a share
- `DELETE /auth/shares/{app_id}/{grantee}` — the owner revokes one
- `POST/DELETE /auth/shares/{app_id}/{grantee}/prefixes/{prefix}` — the owner shares
  one more prefix, or one less, and the rest of the share stays as it is. The POST’s
  body `{"access"?}` makes the share when there is none

See `misc/docs/decisions/0001-owner-granted-data-shares.md`.

### Functions

| [`make_share_router`](_autosummary/enlace_auth.auth.share_routes.html.md#enlace_auth.auth.share_routes.make_share_router)(\*, share_store, store_apps)   | Build the `/auth/shares` router.   |
|---------------------------------------------------------------------------------------------------|------------------------------------|

### enlace_auth.auth.share_routes.make_share_router(`*`, share_store, store_apps, signed_in=None)

Build the `/auth/shares` router.

`signed_in` says whether the request’s own session is still there. A change asks
it once the body has come, which can take a while: by then the account may be
deleted, and its address somebody else’s.

`store_apps` names the apps that have a per-user store (`protected:user`
apps and `user_store = true` apps); a share in any other app is refused,
since there would be nothing to share. A callable is re-read per request.

* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.auth.shares.html.md

# enlace_auth.auth.shares

Owner-granted data shares: let named users at one user’s per-user data in one app.

Grants ([`enlace_auth.auth.grants`](_autosummary/enlace_auth.auth.grants.html.md#module-enlace_auth.auth.grants)) answer *may this user open this app?* A
**share** answers a different question: *may this user act on that user’s data in
this app?* A share is `(app_id, owner, grantee)` plus an access level, and the
per-user store ([`enlace_auth.stores.middleware`](_autosummary/enlace_auth.stores.middleware.html.md#module-enlace_auth.stores.middleware)) honours it when a request
names an owner with `?owner=`. The design, and why it is shaped this way, is
`misc/docs/decisions/0001-owner-granted-data-shares.md`.

Storage mirrors [`GrantStore`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantStore): a thin adapter over a
`MutableMapping` whose keys are `"{app_id}/{owner}/{grantee}"` and whose values
are JSON records:

```default
{
    "app_id": str,
    "owner": str,              # normalized email
    "grantee": str,            # normalized email
    "access": "rw" | "ro",     # "ro" = read-only (GET)
    "label": str | None,       # how the grantee sees this space
    "prefixes": [str] | None,  # key prefixes the share reaches; None = whole store
    "granted_at": float,       # epoch seconds, UTC
    "granted_by": str | None,  # who created it (the owner, or an admin)
    "expires_at": float | None,  # epoch seconds, UTC; None = never
}
```

Two rules the store enforces, so no caller can forget them:

- **A share names existing accounts only** (when `account_exists` is given). A
  share to an address nobody holds would be claimed by whoever registers it next.
- **A share dies with either account**: [`ShareStore.remove_account()`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareStore.remove_account) deletes
  every share an email is part of, and account deletion calls it.

### Module Attributes

| [`KEEP`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.KEEP)          | keep the existing share's prefixes (None if new).                                |
|----------------------------------------------------------------|----------------------------------------------------------------------------------|
| [`ACCESS_LEVELS`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ACCESS_LEVELS) | read-write, or read-only (GET).                                                  |
| [`MAX_LABEL`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.MAX_LABEL)     | The longest `label` a share may carry (the grantee sees it as the space's name). |

### Functions

| [`shares_lock`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.shares_lock)(store_root)   | The lock every process that changes shares under *store_root* holds.   |
|----------------------------------------------------------------------------|------------------------------------------------------------------------|

### Classes

| [`ShareStore`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareStore)(backend, \*[, root, ...])   | Share semantics over a `MutableMapping`.   |
|-----------------------------------------------------------------------------------------|--------------------------------------------|

### Exceptions

| [`ShareError`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareError)(message, \*[, code])   | An invalid share.   |
|------------------------------------------------------------------------------------|---------------------|

### enlace_auth.auth.shares.ACCESS_LEVELS *= ('rw', 'ro')*

read-write, or read-only (GET).

* **Type:**
  The access levels a share may carry

### enlace_auth.auth.shares.KEEP *: [Any](https://docs.python.org/3/library/typing.html#typing.Any)* *= <object object>*

keep the existing share’s prefixes (None if new).

* **Type:**
  Default of `share(prefixes=)`

### enlace_auth.auth.shares.MAX_LABEL *= 80*

The longest `label` a share may carry (the grantee sees it as the space’s name).

### *exception* enlace_auth.auth.shares.ShareError(message, `*`, code='invalid')

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

An invalid share. `code` says which: `"no_account"`, `"no_share"`,
`"wider"` (it reaches more, or allows more, than was asked), `"expired"` or
`"invalid"`.

### *class* enlace_auth.auth.shares.ShareStore(backend, `*`, root=None, account_exists=None, links=None, lock=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Share semantics over a `MutableMapping`.

* **Parameters:**
  * **backend** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – the per-name store (e.g. `factory("shares")`).
  * **root** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Path`](https://docs.python.org/3/library/pathlib.html#pathlib.Path)]) – the filesystem directory backing `backend`, used only to list one
    app’s shares without scanning every key (as `GrantStore` does).
    `None` (a dict backend in tests) falls back to filtering all keys.
  * **account_exists** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `email -> bool`. When given, [`share()`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareStore.share) refuses an
    owner or grantee with no account. `None` skips the check (tests).
  * **lock** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]]) – held from the read to the write of every change. The default holds in this
    process only; the platform’s is [`shares_lock()`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.shares_lock).

#### access(app_id, owner, grantee, `*`, now=None)

`"rw"`, `"ro"` or `None`: what `grantee` may do with the data.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### add_prefix(app_id, owner, grantee, prefix, `*`, access=None, now=None)

Let the share reach one more prefix; its other fields stay as they are.

Two at once are both kept. A share of the whole store stays one. Where there is
no share, one of this prefix is made with *access*.

A [`ShareError`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareError) without *access* where there is no share (`"no_share"`),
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
[`share()`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareStore.share) that says no prefixes keeps those there are, and with no share to
keep them from, it would open the whole store.

A [`ShareError`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareError) when the grantee would reach *prefix* all the same
(`"wider"`), and when it is not one of the share’s (`"no_share"`).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### revoke(app_id, owner, grantee, `*`, widen_owner=False, widen_grantee=False, first_only=False)

Delete the share `owner` -> `grantee`; return the `(owner, grantee)`
pairs removed (empty, so falsy, when there was none).

A side that was *typed* (an admin’s pick, a URL segment) may be widened
to both canonical spellings of its address, as [`share()`](_autosummary/enlace_auth.auth.shares.html.md#enlace_auth.auth.shares.ShareStore.share) resolved it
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
with [`enlace_auth.auth.grants.parse_expires_at()`](_autosummary/enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.parse_expires_at) first.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

### enlace_auth.auth.shares.shares_lock(store_root)

The lock every process that changes shares under *store_root* holds.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]


# _autosummary/enlace_auth.auth.step_up.html.md

# enlace_auth.auth.step_up

Step-up proofs and step-up requests, independent of how the person confirmed.

A **proof** says “this account confirmed this action, for this audience, by this
method, just now”. It is a signed token, valid for `ttl` seconds and spendable
once. Today the passkey ceremony mints them (`method="passkey"`); a TOTP or an
emailed code could mint them beside it without changing a redeeming backend
(i2mint/enlace_auth#95).

An **audience** names who may redeem a proof (an app, a connector backend). A
proof minted for one audience never redeems at another, and a proof minted with
no audience never redeems at a backend that names one, so a backend that states
its audience accepts only proofs made for it.

A **request** is how a backend asks for a confirmation without letting any page
choose the words the proof is for. The backend signs `{email, action, audience,
return_url}` with its audience key ([`audience_key()`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.audience_key), which the operator
gives it: `enlace-auth step-up-key AUDIENCE`) and posts it to
`/auth/passkeys/step-up/request`; the platform answers with a request id, and
the browser opens the platform’s own confirmation page for it, which shows the
action and the audience. The proof binds the backend’s action and audience, and
is minted once per request. A request id is signed, not encrypted: its email and
action can be read from it (and from the confirmation URL, so from access logs
and browser history); never put a secret in an action.

What the person SEES is guaranteed only when the platform’s pages are on an
origin no app shares: on one origin, an app’s script can run the same calls as
the confirmation page, or script that page, so it can still show other words
while the person taps. Serve apps on their own hosts (`[auth] cookie_domain`)
and keep `/auth` on the parent, with passkey `origins` naming only it.

```pycon
>>> proofs = StepUpProofs("k" * 32, clock=lambda: 1000)
>>> act, who = "app: delete 7", "ann@x.io"
>>> minted = proofs.mint(who, act, method="passkey", audience="app")
>>> proofs.redeem(minted["proof"], act, email=who, audience="app")["method"]
'passkey'
>>> proofs.redeem(minted["proof"], act, email=who, audience="app")
Traceback (most recent call last):
  ...
enlace_auth.auth.step_up.StepUpError: This step-up proof was already used.
```

### Module Attributes

| [`MAX_ACTION_LEN`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.MAX_ACTION_LEN)   | Longest action description a step-up accepts (it is shown to the user).   |
|-------------------------------------------------------------------|---------------------------------------------------------------------------|
| [`MAX_AUDIENCE_LEN`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.MAX_AUDIENCE_LEN) | Longest audience name.                                                    |

### Functions

| [`audience_key`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.audience_key)(signing_key, audience)            | The secret a backend proves it speaks for *audience* with.                    |
|-------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| [`challenge_binding`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.challenge_binding)(action, audience[, purpose]) | The text a step-up challenge commits to: the action, audience and purpose.    |
| [`clean_action`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.clean_action)(action)                           | The action text of a step-up, checked: 1..300 printable characters.           |
| [`clean_audience`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.clean_audience)(audience)                       | An audience name (letters, digits, `._-`, at most 64), or None for none.      |
| [`purpose_problem`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.purpose_problem)(purpose, audience)             | Why a backend for *audience* may not ask for a passkey of *purpose*, or None. |
| [`same_account`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.same_account)(a, b)                             | Whether two written addresses name one account (either IDN spelling).         |

### Classes

| [`StepUpProofs`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.StepUpProofs)(signing_key, \*[, claim_once, ...])   | Mint and redeem step-up proofs; sign and read step-up requests.   |
|-----------------------------------------------------------------------------------------------------|-------------------------------------------------------------------|

### Exceptions

| [`StepUpError`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.StepUpError)   | A step-up proof or request is refused; the message is safe to show.   |
|----------------------------------------------------------------|-----------------------------------------------------------------------|

### enlace_auth.auth.step_up.MAX_ACTION_LEN *= 300*

Longest action description a step-up accepts (it is shown to the user).

### enlace_auth.auth.step_up.MAX_AUDIENCE_LEN *= 64*

Longest audience name.

### *exception* enlace_auth.auth.step_up.StepUpError

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A step-up proof or request is refused; the message is safe to show.

### *class* enlace_auth.auth.step_up.StepUpProofs(signing_key, \*, claim_once=None, ttl=120, request_ttl=300, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Mint and redeem step-up proofs; sign and read step-up requests.

* **Parameters:**
  * **signing_key** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the platform’s HMAC key.
  * **claim_once** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `claim(key) -> bool`, True the first time; spends proofs
    and requests (default: in-process, right for one worker and tests). With
    `claim.taken(key)`, a used request is refused before the passkey is asked.
  * **ttl** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – how long a proof is valid, in seconds.
  * **request_ttl** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – how long a step-up request is valid, in seconds.
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – `() -> epoch seconds`.

#### check_unspent(request_id)

Refuse a request that was confirmed already; any other is left as it is.

Only to say so early: [`spend_request()`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.StepUpProofs.spend_request) is what decides.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### create_request(`*`, email, action, audience, key, return_url=None, purpose=None)

A signed step-up request, for a backend holding *audience*’s key.

The request id carries the action, so the confirmation page shows what
the backend wrote and nothing a page chose.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### mint(email, action, `*`, method, audience=None, ref=None, purpose=None)

A proof that *email* confirmed *action* by *method*.

*purpose* records which purpose-bound credential confirmed it (#97):
such a proof redeems only where that purpose is named.

*ref* is the method’s own reference (a passkey’s key), returned on
redemption so the method can check it still stands.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### read_request(request_id)

`{email, action, audience, return_url}` of a valid, unexpired request.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### redeem(proof, action, `*`, email, audience=None, methods=None, still_valid=None, purpose=None)

Spend *proof* for *action* by *email*; return what it proves.

`{email, action, audience, verified_at, method, ref}`. Refused (raises
[`StepUpError`](_autosummary/enlace_auth.auth.step_up.html.md#enlace_auth.auth.step_up.StepUpError)): a forged, expired or spent proof; another action,
account or audience (a proof with an audience redeems only where that
audience is named, and one without only where none is); a method outside
*methods*; or what *still_valid(payload)* objects to (a removed passkey).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### spend_request(request_id)

Mark a request confirmed; a second confirmation of it is refused.

One request, one proof: a backend that acts once per redeemed proof must
not be handed two for one request.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.step_up.audience_key(signing_key, audience)

The secret a backend proves it speaks for *audience* with.

Derived from the platform’s signing key, so nothing is stored; rotating the
signing key rotates every audience key.

```pycon
>>> len(audience_key("k" * 32, "my_app"))
64
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.step_up.challenge_binding(action, audience, purpose=None)

The text a step-up challenge commits to: the action, audience and purpose.

NUL and SOH cannot occur in a clean action, audience or purpose, and each
has its own separator, so the triple is unambiguous; an audience-less,
purpose-less binding is the action alone (as before #95).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.step_up.clean_action(action)

The action text of a step-up, checked: 1..300 printable characters.

```pycon
>>> clean_action("  start job: repo, title ")
'start job: repo, title'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.step_up.clean_audience(audience)

An audience name (letters, digits, `._-`, at most 64), or None for none.

```pycon
>>> clean_audience("my_app"), clean_audience(None), clean_audience("")
('my_app', None, None)
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.step_up.purpose_problem(purpose, audience)

Why a backend for *audience* may not ask for a passkey of *purpose*, or None.

A purpose belongs to the audience whose name it starts with (`jobs` or
`jobs.confirm` for the audience `jobs`), so no backend can borrow another
app’s purpose passkey, and so its label, for its own action (#97).

```pycon
>>> purpose_problem("jobs.confirm", "jobs") is None
True
>>> purpose_problem("jobs.confirm", "billing")
"purpose 'jobs.confirm' is not one of audience 'billing' (...)"
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.step_up.same_account(a, b)

Whether two written addresses name one account (either IDN spelling).

```pycon
>>> same_account("Ann@XN--BCHER-KVA.example", "ann@bücher.example")
True
>>> same_account("ann@x.io", "bob@x.io")
False
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.conditions.html.md

# enlace_auth.conditions

Conditions to accept before an app opens: the gate’s third answer.

Off unless `[auth.conditions] enabled`. The gate says yes, no, or “yes, once you
accept these”. What a condition is, who accepted what and which are still to accept is
the `enlace_conditions` package (imported on first use, and only when this is on);
this package is what a platform adds: the settings, who is asking, and the pages.

- [`enlace_auth.conditions.service`](_autosummary/enlace_auth.conditions.service.html.md#module-enlace_auth.conditions.service): from `[auth.conditions]` to the check that
  the gate makes, and the signed question it sends a visitor to the page with;
- [`enlace_auth.conditions.routes`](_autosummary/enlace_auth.conditions.routes.html.md#module-enlace_auth.conditions.routes): `/auth/conditions` and what it posts to;
- [`enlace_auth.conditions.pages`](_autosummary/enlace_auth.conditions.pages.html.md#module-enlace_auth.conditions.pages): the two pages;
- [`enlace_auth.conditions.backend`](_autosummary/enlace_auth.conditions.backend.html.md#module-enlace_auth.conditions.backend): what an app’s own code asks,
  [`require_conditions()`](_autosummary/enlace_auth.conditions.html.md#enlace_auth.conditions.require_conditions), [`require_purposes()`](_autosummary/enlace_auth.conditions.html.md#enlace_auth.conditions.require_purposes) and [`require_use()`](_autosummary/enlace_auth.conditions.html.md#enlace_auth.conditions.require_use);
- [`enlace_auth.conditions.admin`](_autosummary/enlace_auth.conditions.admin.html.md#module-enlace_auth.conditions.admin): agreements signed on paper.

### Functions

| [`require_conditions`](_autosummary/enlace_auth.conditions.html.md#enlace_auth.conditions.require_conditions)(\*conditions)           | A FastAPI dependency: whoever asks has accepted all of *conditions*.                                                         |
|---------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------|
| [`require_purposes`](_autosummary/enlace_auth.conditions.html.md#enlace_auth.conditions.require_purposes)(\*purposes)               | A FastAPI dependency: whoever asks agrees, now, to these uses of their data.                                                 |
| [`require_use`](_autosummary/enlace_auth.conditions.html.md#enlace_auth.conditions.require_use)(request, \*conditions, action) | Go on only if whoever asks accepted all of *conditions* for this one *action*, and use that up (`HereAndNow.require_use()`). |

### enlace_auth.conditions.require_conditions(\*conditions)

A FastAPI dependency: whoever asks has accepted all of *conditions*.

```pycon
>>> require_conditions()
Traceback (most recent call last):
...
TypeError: require_conditions takes the ids of the conditions, at least one
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.require_purposes(\*purposes)

A FastAPI dependency: whoever asks agrees, now, to these uses of their data.

Like [`require_conditions()`](_autosummary/enlace_auth.conditions.html.md#enlace_auth.conditions.require_conditions), for conditions declared with `kind = "purpose"`
and no other: those can always be taken back, so the answer is looked up at each
request. Put it where the data is *used*, not only where it is collected.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.require_use(request, \*conditions, action)

Go on only if whoever asks accepted all of *conditions* for this one *action*,
and use that up (`HereAndNow.require_use()`).

A call and not a dependency: only the route knows what the act is about, and that
nothing else keeps it from being done. In an `async` route, call it in a thread
(`run_in_threadpool`): it waits its turn, and writes.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### Modules

| [`admin`](_autosummary/enlace_auth.conditions.admin.html.md#module-enlace_auth.conditions.admin)           | `/_admin/api/papers`: an agreement that was signed on paper, recorded by an admin.   |
|------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------|
| [`backend`](_autosummary/enlace_auth.conditions.backend.html.md#module-enlace_auth.conditions.backend)       | What an app's own backend asks about conditions: `request.state.conditions`.         |
| [`connectors`](_autosummary/enlace_auth.conditions.connectors.html.md#module-enlace_auth.conditions.connectors) | What must be accepted before a connector gets a token.                               |
| [`pages`](_autosummary/enlace_auth.conditions.pages.html.md#module-enlace_auth.conditions.pages)           | The two pages of conditions: what is asked before an app opens, and what was.        |
| [`routes`](_autosummary/enlace_auth.conditions.routes.html.md#module-enlace_auth.conditions.routes)         | `/auth/conditions`: read what is asked, accept it, see it again, take it back.       |
| [`service`](_autosummary/enlace_auth.conditions.service.html.md#module-enlace_auth.conditions.service)       | From `[auth.conditions]` to the check that the gate makes for each request.          |


# _autosummary/enlace_auth.conditions.admin.html.md

# enlace_auth.conditions.admin

`/_admin/api/papers`: an agreement that was signed on paper, recorded by an admin.

The file stays with the admin: the dashboard sends the hash of it, the day it was signed
and which agreement it is. The ledger keeps those, with who recorded it (as it names
everybody, never by an address) and when. Nothing here changes or removes a paper, since
a ledger is only added to.

Agreements alone, and only those that stay once accepted. What a person may take back is
theirs to give, a consent to a use of their data (`kind = "purpose"`) first of all: an
admin does not turn it on for them here.

### Functions

| [`make_papers_router`](_autosummary/enlace_auth.conditions.admin.html.md#enlace_auth.conditions.admin.make_papers_router)(conditions, \*, ...)   | The router over the papers of a platform whose *conditions* can be read.   |
|--------------------------------------------------------------------------------------------|----------------------------------------------------------------------------|

### enlace_auth.conditions.admin.make_papers_router(conditions, `*`, user_store, admin_emails)

The router over the papers of a platform whose *conditions* can be read.

A paper is recorded while the ledger’s lock is held, which a deletion takes to
forget an account once its record is gone: either the deletion finds the paper, or
the account is not there any more. One made since with the same address is told
apart by when it was made.

* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.conditions.backend.html.md

# enlace_auth.conditions.backend

What an app’s own backend asks about conditions: `request.state.conditions`.

The gate asks by path. Some things have no path of their own (an item that a person
made, a button that uses their data), and only the app knows what they need:

```default
from fastapi import Depends
from enlace_auth.conditions import require_conditions, require_purposes

@app.post("/summary", dependencies=[Depends(require_purposes("notes.ai"))])
def summarize(): ...
```

What is missing is answered as the gate answers it: a browser is sent to the page that
asks, anything else gets 403 `conditions_required` with the page’s address. The gate
writes that answer itself, in place of the app’s own 403 ([`HereAndNow.instead()`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.HereAndNow.instead)),
so an app never handles the signed question.

**Asked each time.** A condition declared with `mode = "per_use"` is accepted for one
act, and [`require_use()`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.require_use) lets that act through once:

```default
from enlace_auth.conditions import require_use

@app.post("/albums/{id}/publish")
def publish(id: int, request: Request):
    ...  # whatever may refuse for another reason comes first
    require_use(request, "notes.publish", action=f"publish:{id}")
    ...  # the right is used up: do it
```

The page that sent the request opens `accept_url` with `&next=` and its own address
added, and sends its request again when the person is back. The right lasts an hour, for
that person and that `action` alone. The action is an id (letters, digits and
`:._/-`). The person reads it on the page that asks, it is kept with the answer, and
it can be read in the address of that page: name nobody in it. A plain HTML form will
not do: it gets the refusal as JSON, and nothing sends it again.

An app without FastAPI calls `request.state.conditions.require("notes.ai")`, and
answers with the `status_code` and the `headers` of the
`HTTPException` it raises (Starlette’s too, which that one extends). By
those headers the gate knows the answer for the one to replace: an app that catches the
refusal and goes on, or refuses for a reason of its own, is left alone. So a handler of
`HTTPException` that an app writes must pass `exc.headers` on, or nobody is asked.

### Module Attributes

| [`STATUS`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.STATUS)   | What each kind of refusal is answered with.   |
|-----------------------------------------------------------|-----------------------------------------------|

### Functions

| [`require_conditions`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.require_conditions)(\*conditions)           | A FastAPI dependency: whoever asks has accepted all of *conditions*.                                                                                                        |
|---------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`require_purposes`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.require_purposes)(\*purposes)               | A FastAPI dependency: whoever asks agrees, now, to these uses of their data.                                                                                                |
| [`require_use`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.require_use)(request, \*conditions, action) | Go on only if whoever asks accepted all of *conditions* for this one *action*, and use that up ([`HereAndNow.require_use()`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.HereAndNow.require_use)). |
| [`without_mark`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.without_mark)(headers)                      | *headers* as they may leave the platform.                                                                                                                                   |

### Classes

| [`HereAndNow`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.HereAndNow)(conditions, \*, app, email[, method])   | The conditions of one app, for whoever made one request.   |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------|

### *class* enlace_auth.conditions.backend.HereAndNow(conditions, `*`, app, email, method=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The conditions of one app, for whoever made one request.

The account is the one the gate let in: a backend cannot ask about somebody else.

#### instead(headers)

What to answer in place of an answer of the app’s with these *headers*: the
refusal that [`require()`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.HereAndNow.require) raised, when that is what the app answers with.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### passed_over(status)

Whether *status* is that of a refusal here, so that an answer without the
mark may be one whose headers an app’s own handler left out.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### require(\*conditions, kind=None)

Raise, unless this person accepted all of *conditions*, as they stand now.

Each is one that the app’s rules name, or its own (`<app>.<name>`), and of
*kind* when that is given. Anything else is a mistake in the app: it is logged,
and the request is refused (503).

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### require_use(\*conditions, action)

Raise, unless this person accepted all of *conditions* for this one *action*
and has not done it yet. From here on they have: call it last, just before.

Each is the app’s own, and asked each time (`mode = "per_use"`). *action* is
the same whenever the same thing is asked for: `"publish:42"`, of letters,
digits and `:._/-`. The person reads it, and it is part of an address. Not in
answer to a GET, which a browser sends again as it likes: that is a mistake in
the app, logged and refused (503) like the others.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.conditions.backend.STATUS *= {'pending': 403, 'sign_in': 401, 'unavailable': 503}*

What each kind of refusal is answered with.

### enlace_auth.conditions.backend.require_conditions(\*conditions)

A FastAPI dependency: whoever asks has accepted all of *conditions*.

```pycon
>>> require_conditions()
Traceback (most recent call last):
...
TypeError: require_conditions takes the ids of the conditions, at least one
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.backend.require_purposes(\*purposes)

A FastAPI dependency: whoever asks agrees, now, to these uses of their data.

Like [`require_conditions()`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.require_conditions), for conditions declared with `kind = "purpose"`
and no other: those can always be taken back, so the answer is looked up at each
request. Put it where the data is *used*, not only where it is collected.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.backend.require_use(request, \*conditions, action)

Go on only if whoever asks accepted all of *conditions* for this one *action*,
and use that up ([`HereAndNow.require_use()`](_autosummary/enlace_auth.conditions.backend.html.md#enlace_auth.conditions.backend.HereAndNow.require_use)).

A call and not a dependency: only the route knows what the act is about, and that
nothing else keeps it from being done. In an `async` route, call it in a thread
(`run_in_threadpool`): it waits its turn, and writes.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.conditions.backend.without_mark(headers)

*headers* as they may leave the platform.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)


# _autosummary/enlace_auth.conditions.connectors.html.md

# enlace_auth.conditions.connectors

What must be accepted before a connector gets a token.

`[auth.oauth_server.resource_conditions]` names conditions for a connector’s resource
URL. The authorization server ([`enlace_auth.auth.oauth_server`](_autosummary/enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server)) asks
[`ConnectorConditions`](_autosummary/enlace_auth.conditions.connectors.html.md#enlace_auth.conditions.connectors.ConnectorConditions) before it shows its consent page, and again at each token
it gives. The browser is sent to the page that asks, and back; a program is told to
authorize again, which brings its person to that page.

The gate cannot do this: a connector’s requests carry a token and no session, so nobody
is there to accept anything.

### Classes

| [`ConnectorConditions`](_autosummary/enlace_auth.conditions.connectors.html.md#enlace_auth.conditions.connectors.ConnectorConditions)(conditions, resources)   | The conditions of a platform's connectors, by resource.   |
|-----------------------------------------------------------------------------------------------|-----------------------------------------------------------|

### *class* enlace_auth.conditions.connectors.ConnectorConditions(conditions, resources)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The conditions of a platform’s connectors, by resource.

A mistake in them (a condition that nobody declared, say) is logged at the start,
and shuts that connector and no other.

#### page(refusal, going, `*`, connector=None, not_now=None)

The address of the page that asks, and sends the person on to *going*.

It names the *connector*, and whoever would rather not is sent to *not_now*.
The page follows that address wherever it leads: give only one that is known to
be the client’s.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### refusal(email, resource)

`None` when *email* accepted what *resource* asks for, else why not.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### *property* resources *: [frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]*

The connectors that ask for something. Another resource, or one of these
written otherwise, asks for nothing, so the server authorizes listed ones only.


# _autosummary/enlace_auth.conditions.pages.html.md

# enlace_auth.conditions.pages

The two pages of conditions: what is asked before an app opens, and what was.

Every box starts empty, and each condition has its own. What is only offered stands
apart, and “Continue” works without it. A box carries the hashes of the words beside it,
so what is recorded is what was on the screen.

### Functions

| [`label_of`](_autosummary/enlace_auth.conditions.pages.html.md#enlace_auth.conditions.pages.label_of)(shown, \*, lang)                     | What the box of a condition says: its own label, or the one of its kind.             |
|------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------|
| [`render_ask_page`](_autosummary/enlace_auth.conditions.pages.html.md#enlace_auth.conditions.pages.render_ask_page)(\*, lang, ask, required, ...) | The page the gate sends to; `required` and `offered` pair what to show with "again". |
| [`render_mine_page`](_autosummary/enlace_auth.conditions.pages.html.md#enlace_auth.conditions.pages.render_mine_page)(\*, lang, mine)              | What the signed-in account accepted, with a button to take back what can be.         |
| [`screen_texts`](_autosummary/enlace_auth.conditions.pages.html.md#enlace_auth.conditions.pages.screen_texts)(lang, \*, action)                | The sentences around the boxes, for a page that shows them itself.                   |
| [`texts`](_autosummary/enlace_auth.conditions.pages.html.md#enlace_auth.conditions.pages.texts)(lang)                                   | The words of these pages in a language (English when there are none).                |

### enlace_auth.conditions.pages.label_of(shown, `*`, lang)

What the box of a condition says: its own label, or the one of its kind.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.conditions.pages.render_ask_page(`*`, lang, ask, required, offered, next_url, connector=None, not_now=None, action=None)

The page the gate sends to; `required` and `offered` pair what to show with
“again”.

On the way to a connector it says so, with the name of the *connector* if it has
one, and whoever would rather not goes to *not_now*, which tells the application.
What is asked for one *action* says which.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.conditions.pages.render_mine_page(`*`, lang, mine)

What the signed-in account accepted, with a button to take back what can be.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.conditions.pages.screen_texts(lang, `*`, action)

The sentences around the boxes, for a page that shows them itself. `once` says
for which *action* it is asked, when it is for one.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.conditions.pages.texts(lang)

The words of these pages in a language (English when there are none).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.conditions.routes.html.md

# enlace_auth.conditions.routes

`/auth/conditions`: read what is asked, accept it, see it again, take it back.

These routes speak of the signed-in account only, and of what the gate asked it: the
page and the acceptance need the signed question (`ask`) that the gate gave, so nobody
can list a platform’s conditions, or learn what a path would ask for.

The server names the person, the time and the method. The page names the words, by their
hash, and they must be the ones in force.

### Functions

| [`make_conditions_router`](_autosummary/enlace_auth.conditions.routes.html.md#enlace_auth.conditions.routes.make_conditions_router)(conditions, \*, signed_in)   | The router over a platform's conditions ([`load_conditions()`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.load_conditions)).   |
|------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------|

### enlace_auth.conditions.routes.make_conditions_router(conditions, `*`, signed_in, cookie_domain=None, rate_limiter=None, change_limit=60, change_window_seconds=3600)

The router over a platform’s conditions ([`load_conditions()`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.load_conditions)).

*signed_in* says whether the request’s own session is still there. It is asked right
before an answer is recorded, since the body or the turn can take a while: what a
deleted account accepted would be the next one’s with that address. Not whether the
account is there, which may by then be that next one. A deletion ends the sessions
before it forgets the answers: while the session is there, they will be forgotten.

*rate_limiter* (`allow(key, *, limit, window)`) bounds how often one account may
answer: each answer is kept for good. The default counts in memory, per process.

* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.conditions.service.html.md

# enlace_auth.conditions.service

From `[auth.conditions]` to the check that the gate makes for each request.

Conditions only ever narrow: [`AppConditions.check()`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.AppConditions.check) is asked once the gate has let
the request through, so nobody learns that an app has conditions who may not open it.
What cannot be read (the package missing, a broken file, no key) shuts the apps that
have rules, and no other.

There is no route that takes a path and says what it asks for. The gate signs what it
asks of this person, here and now (an [`Ask`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Ask)), and the page reads that.

### Module Attributes

| [`LONGEST_ASK`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.LONGEST_ASK)   | A signed question longer than this is asked without where a no is told, then without where they were going too.   |
|----------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------|

### Functions

| [`ledger_folder`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.ledger_folder)(store_root)                       | Where a platform whose stores are at *store_root* keeps what was accepted.   |
|--------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------|
| [`load_conditions`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.load_conditions)(cfg, \*, app_names, ...[, ...]) | What `[auth.conditions]` says, or `None` when it is off.                     |
| [`make_forgetter`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.make_forgetter)(cfg, \*, store_root[, lock])     | `forget(email)` for an account that is deleted: how many answers it had.     |

### Classes

| [`Accepted`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Accepted)(conditions)                             | The audience `accepted:<condition>` of an app's `[features]`.                 |
|---------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| [`AppConditions`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.AppConditions)(\*, tables[, make, registry, ...]) | The conditions of a platform's apps.                                          |
| [`Ask`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Ask)(who, app, require[, offer, next, ...])       | What the gate asked of one person: signed, so the page asks that and no more. |
| [`Refusal`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)(kind[, pending, ask])                    | Why conditions keep a request out.                                            |

### *class* enlace_auth.conditions.service.Accepted(conditions)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The audience `accepted:<condition>` of an app’s `[features]`.

It admits an account while what it accepted counts: asked at each request, so
taking it back turns the feature off from the next one on. Whatever cannot be read
admits nobody.

An app may name only what its own rules can show. Nobody could accept another one
there, and an app’s own file is not to learn what its visitors
accepted somewhere else: the rules are the platform’s to write.

#### once(principal)

This resolver for one request of *principal*: what they accepted is read
when it is first asked for, and once, however many features ask.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

#### problem(condition, key=())

Why *condition* could never admit anybody to the `(app, feature)` of *key*;
`None` when it could.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.conditions.service.AppConditions(`*`, tables, make=None, registry=None, ledger=None, subject_of=None, signing_key, ask_ttl=3600, problem=None, lock=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The conditions of a platform’s apps. Built by [`load_conditions()`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.load_conditions).

#### accept_for(subject, action, `*`, condition, \*\*shown)

Record that *subject* accepted *condition* for one *action*. Under the lock,
once [`rights()`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.AppConditions.rights) said that there is none yet.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### answers

To record and to ask about answers, whatever the app.

#### *property* apps *: [frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]*

The apps that have rules.

#### check(app, `*`, mounts, path, normalized, email)

`None` when the request may go on, else why not.

`path` is the request’s, `normalized` the one the gate matched. `mounts`
are all the prefixes the app may be served under: which one the router took is
not known here, so a rule holds when the path is under it from any of them.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### check_terms(condition, `*`, url)

Say at the start what is wrong with *condition* as the terms of sign-up,
which are read at *url*. Sign-up goes on: what an account keeps is a note.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### claim(app, conditions, `*`, action, email)

`None` when *email* accepted all of these *conditions* for this *action*,
and the right to it, which this uses up; else why not.

For the code of *app*, about conditions of its own that are asked each time. No
right is used up unless all of them are there: the act was not done. (Each has
its own hour: one that ends between the two takes the other with it.)

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### in_force(condition)

*condition* with its version in force now, as an account keeps the terms it
was made under: `platform.terms@3`.

Without a version that can be told, the name alone, and the log says why. The
account’s date still tells which one it was, once the condition can be read.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### *property* lists_papers *: [bool](https://docs.python.org/3/builtins/functions.html#bool)*

Whether the installed `enlace_conditions` can list what was signed on
paper. An older one cannot, and everything else goes on without.

#### lock

Held from reading what somebody answered to writing what follows.

#### missing(app, conditions, `*`, email, kind=None)

`None` when *email* accepted all of these *conditions*, else why not.

For the code of *app*, which may ask for what its rules name and for what it
owns, and learns nothing of any other condition.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### missing_of(asking, conditions, `*`, email)

[`missing()`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.AppConditions.missing), for what the platform itself asks in the name of *asking*:
any condition there is.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### named_by(app)

The conditions that *app*’s own rules ask for, or offer beside one they ask
for: an offer alone is never shown.

* **Return type:**
  [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### problem

Why nothing can be read (then `ledger` is `None`).

#### rights(subject, action=None)

What *subject* accepted for one act (this *action*, or any) and has not done,
by condition. Only what counts for the words in force now.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]

#### seal(ask)

The question as a signed text, for the page’s address.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### subject(email)

The name the ledger knows an account by: a keyed hash, never the address.

*email* is the account’s key exactly as it is stored: two accounts may have
addresses that read the same ([`enlace_auth.emails`](_autosummary/enlace_auth.emails.html.md#module-enlace_auth.emails)).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### unseal(token)

The question that was sealed; `None` for anything else, or too old.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Ask`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Ask)]

#### was_asked(ask, subject)

Whether *ask* was put to *subject*.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### why_not_asked(condition, `*`, mode='once')

Why nobody could be asked for *condition*, once for all or each time;
`None` when they can.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.conditions.service.Ask(who, app, require, offer=(), next=None, for_connector=False, connector=None, not_now=None, action=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

What the gate asked of one person: signed, so the page asks that and no more.

`who` tells whether it was asked of a given subject, and nothing else: the
question is part of an address, which ends up in logs and histories.

#### action *: [Optional](https://docs.python.org/3/library/typing.html#typing.Optional)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]* *= None*

The one act that what is asked each time is accepted for.

#### for_connector *: [bool](https://docs.python.org/3/builtins/functions.html#bool)* *= False*

that it is, its name, and where a no is told to the application.

* **Type:**
  For a connector

#### next *: [Optional](https://docs.python.org/3/library/typing.html#typing.Optional)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]* *= None*

Where they were going; `None` for a request that no person can be sent back to.

### enlace_auth.conditions.service.LONGEST_ASK *= 8000*

A signed question longer than this is asked without where a no is told, then
without where they were going too.

### *class* enlace_auth.conditions.service.Refusal(kind, pending=(), ask=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Why conditions keep a request out.

`kind` is `pending` (there is something to accept: `pending`, and `ask` to
do it with), `sign_in` (nobody is signed in to accept it), `unclear` (the path
can be read in two ways) or `unavailable` (what is asked cannot be worked out).

### enlace_auth.conditions.service.ledger_folder(store_root)

Where a platform whose stores are at *store_root* keeps what was accepted.

* **Return type:**
  [`Path`](https://docs.python.org/3/library/pathlib.html#pathlib.Path)

### enlace_auth.conditions.service.load_conditions(cfg, `*`, app_names, store_root, signing_key, read_only=False)

What `[auth.conditions]` says, or `None` when it is off.

It never stops the platform. When something is wrong, the error is logged and every
app with rules is shut (503) until it is put right. With `read_only` nothing is
written to the ledger’s folder, not even what reading it works out: a file made
there by another system user could shut the server out.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`AppConditions`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.AppConditions)]

### enlace_auth.conditions.service.make_forgetter(cfg, `*`, store_root, lock=None)

`forget(email)` for an account that is deleted: how many answers it had.

It works from the ledger that is there, whether or not conditions are on now: what
was accepted last month is erased all the same. When it cannot be (no key, no
package), it raises, and the deletion says so; `enlace-auth forget-conditions`
does it later. A record made with another key cannot be found.

It waits for an answer that is being recorded, and one that comes later finds its
session gone ([`make_conditions_router()`](_autosummary/enlace_auth.conditions.routes.html.md#enlace_auth.conditions.routes.make_conditions_router)): end the sessions first. It
goes by the address: somebody who makes the account again before this ran is asked
everything once more. *lock* is that of the [`AppConditions`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.AppConditions) in this process,
if there is one.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`int`](https://docs.python.org/3/builtins/functions.html#int)]


# _autosummary/enlace_auth.config.html.md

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

| [`SignupMode`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.SignupMode)                | nobody, the listed addresses, the invited addresses (an allowlisted address counts as invited), or anyone.   |
|----------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| [`PEOPLE_BEHIND_ONE_ADDRESS`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.PEOPLE_BEHIND_ONE_ADDRESS) | how many people a limit per client address leaves room for.                                                  |

### Functions

| [`coerce_auth_config`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.coerce_auth_config)(raw)   | Accept dict / AuthConfig / None and return an AuthConfig.      |
|----------------------------------------------------------------------------|----------------------------------------------------------------|
| [`coerce_stores_map`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.coerce_stores_map)(raw)    | Accept the loose `config.stores` dict and yield typed configs. |

### Classes

| [`AuthConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.AuthConfig)(\*[, enabled, ...])                     | Platform-wide authentication configuration.                                 |
|-----------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`ConditionsConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.ConditionsConfig)(\*[, enabled, sources, ...])      | `[auth.conditions]`: what must be accepted before an app opens.             |
| [`HandlesConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.HandlesConfig)(\*[, enabled, reserved, ...])        | `[auth.handles]`: usernames, the public name of each account.               |
| [`OAuthProviderConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.OAuthProviderConfig)(\*, client_id_env, ...[, ...]) | Configuration for a single OAuth2/OIDC provider.                            |
| [`OAuthServerConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.OAuthServerConfig)(\*[, enabled, issuer, ...])      | OAuth 2.1 authorization-server settings (for MCP connectors).               |
| [`PasskeysConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.PasskeysConfig)(\*[, enabled, rp_id, rp_name, ...]) | `[auth.passkeys]`: sign-in and step-up confirmation by passkey (WebAuthn).  |
| [`SigninLimitsConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.SigninLimitsConfig)(\*[, window_seconds, ...])      | How many wrong passwords one client may send (`[auth.signin_limits]`).      |
| [`SignupConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.SignupConfig)(\*[, default, apps, allowlist, ...])  | Self-service sign-up and email-code sign-in (`[auth.signup]`).              |
| [`SignupLimitsConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.SignupLimitsConfig)(\*[, window_seconds, ...])      | Rate limits on the endpoints that send mail or check a code.                |
| [`StoreBackendConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.StoreBackendConfig)(\*[, backend, path])            | Backend configuration for a MutableMapping-backed store.                    |
| [`UserStoreLimits`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.UserStoreLimits)(\*[, max_value_bytes, ...])        | Per user and app limits on `/api/{app}/store` (`[auth.user_store_limits]`). |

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
[`enlace_auth.conditions`](_autosummary/enlace_auth.conditions.html.md#module-enlace_auth.conditions).

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

### *class* enlace_auth.config.HandlesConfig(\*, enabled=True, reserved=<factory>, min_length=3, max_length=30, quarantine_days=90, rename_cooldown_days=30, display_name_max_length=50, check_per_minute=120, screen=True, screen_words=<factory>, screen_substrings=<factory>, screen_allow=<factory>)

Bases: `_StrictModel`

`[auth.handles]`: usernames, the public name of each account.

On by default: every account gets a private default handle (its email’s local
part, then `1`, `2` …), confirms or changes it once, and from then on apps
show it instead of the email. See [`enlace_auth.handles`](_autosummary/enlace_auth.handles.html.md#module-enlace_auth.handles).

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
session login. See [`enlace_auth.auth.oauth_server`](_autosummary/enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server).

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
[`enlace_auth.passkeys`](_autosummary/enlace_auth.passkeys.html.md#module-enlace_auth.passkeys).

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
  [`AuthConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.AuthConfig)

### enlace_auth.config.coerce_stores_map(raw)

Accept the loose `config.stores` dict and yield typed configs.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`StoreBackendConfig`](_autosummary/enlace_auth.config.html.md#enlace_auth.config.StoreBackendConfig)]


# _autosummary/enlace_auth.diagnostics.html.md

# enlace_auth.diagnostics

Auth-specific doctor checks that plug into `enlace.doctor.run_doctor`.

Usage:

```default
from enlace.doctor import run_doctor
from enlace_auth.diagnostics import static_checks, http_checks

report = run_doctor(
    config,
    base_url="http://localhost:8000",
    extra_static_checks=static_checks,
    extra_http_checks=http_checks,
)
```

These checks were previously hard-wired into `enlace.doctor` itself; they
moved here when auth was extracted from enlace.

### Functions

| [`check_admin_accounts`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_admin_accounts)(config)                   | Every configured admin address should already have an account.             |
|-------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------|
| [`check_auth_config`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_auth_config)(config)                      | Report an `[auth]` table the plugin would refuse at startup.               |
| [`check_connector_session_longevity`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_connector_session_longevity)(config)      | Can a connector survive its own access-token expiry unattended?            |
| [`check_cookie_domain_covers_public_host`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_cookie_domain_covers_public_host)(config) | Does `cookie_domain` contain the host the platform is served from?         |
| [`check_csrf`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_csrf)(config, base_url, timeout)          | GET /auth/csrf must return JSON with a 'csrf' key.                         |
| `check_oauth_importable`(config)                                                                |                                                                            |
| [`check_oauth_server_advertises_refresh`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_oauth_server_advertises_refresh)(...)     | The live server must offer refresh_token in its discovery metadata.        |
| [`check_open_to_every_account`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_open_to_every_account)(config)            | Warn about every `protected:user` app whose `allowed_users` is empty.      |
| [`check_paths_claimed_twice`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_paths_claimed_twice)(config)              | Report every path that several apps claim, by a name or a route.           |
| `check_shared_passwords`(config)                                                                |                                                                            |
| `check_signing_key`(config)                                                                     |                                                                            |
| [`check_signup`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_signup)(config)                           | Report a sign-up policy that is unsafe or cannot work.                     |
| [`check_widened_spellings`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.check_widened_spellings)(config)                | Warn about accounts a written list admits only through the other spelling. |
| [`open_to_every_account`](_autosummary/enlace_auth.diagnostics.html.md#enlace_auth.diagnostics.open_to_every_account)(config)                  | The `protected:user` apps with no `allowed_users`: any account opens them. |

### enlace_auth.diagnostics.check_admin_accounts(config)

Every configured admin address should already have an account.

Self-registration cannot prove who owns an address, so an admin address
with no account is one anyone could claim the moment registration admits it
(open registration, or an allowlist that lists it), and that account would
pass every `@admins` gate (i2mint/enlace_auth#35).

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_auth_config(config)

Report an `[auth]` table the plugin would refuse at startup.

Unknown keys and a malformed or missing OAuth resource allowlist are errors
(see [`enlace_auth.resource_policy`](_autosummary/enlace_auth.resource_policy.html.md#module-enlace_auth.resource_policy)), so this is the one check that says
why; every other check skips a config that does not load.

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_connector_session_longevity(config)

Can a connector survive its own access-token expiry unattended?

THE check for the failure this exists to prevent: an authorization server
that issues short access tokens and no refresh token strands every MCP
connector the moment the first token expires. Nothing errors — the connector
process stays healthy and the endpoint keeps answering — it just returns 401
forever until a human re-runs the browser authorization. In production that
read as “the connector has been down all day” and took a user complaint to
surface, because expiry is logged at INFO on the connector, not here.

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_cookie_domain_covers_public_host(config)

Does `cookie_domain` contain the host the platform is served from?

A mismatch makes the sign-in cookie (`Domain=<cookie_domain>`) one the
browser will not send back to the platform host, and a host-only cookie left
over from before the setting can shadow it: users are locked out with no
error on either side (#102).

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_csrf(config, base_url, timeout)

GET /auth/csrf must return JSON with a ‘csrf’ key.

This is THE check that catches the i2mint/enlace#11 regression: when auth
is silently disabled, the SPA catch-all returns `<!doctype html>`
instead of JSON.

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_oauth_server_advertises_refresh(config, base_url, timeout)

The live server must offer refresh_token in its discovery metadata.

Static config can be right while the deployed build is an older release that
has no refresh support at all — exactly the drift that caused the outage
(config and code were fine locally; the installed wheel was what served
requests). This asks the running server what it actually advertises.

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_open_to_every_account(config)

Warn about every `protected:user` app whose `allowed_users` is empty.

The empty list means “every signed-in account” (documented, and relied on by
existing deployments, so it is not changed), but it is also what a half-filled
private-app scaffold looks like (i2mint/enlace_auth#88). `check_signup` only
speaks up when sign-up is open; this one does not depend on the sign-up policy.

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_paths_claimed_twice(config)

Report every path that several apps claim, by a name or a route.

`FAIL` where the gate closes the path, `WARN` where one app’s access holds for
all ([`enlace_auth.auth.middleware.paths_claimed_twice()`](_autosummary/enlace_auth.auth.middleware.html.md#enlace_auth.auth.middleware.paths_claimed_twice)).

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_signup(config)

Report a sign-up policy that is unsafe or cannot work.

- an `[auth.signup] apps` entry naming no app (a typo leaves that app on
  the default): FAIL;
- an `open` policy anywhere while a `protected:user` app has no
  `allowed_users` (anyone could sign up and open it): FAIL; under an
  `invite` or a non-empty `allowlist` policy the same app opens to
  every invited address: WARN;
- an `open` policy with no SMTP sender (codes would reach only the log):
  FAIL; and with no `privacy_url`: WARN.

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.check_widened_spellings(config)

Warn about accounts a written list admits only through the other spelling.

Written lists (an app’s `allowed_users`, grants, explicit `app_meta`
editors, a connector’s `resource_allowlist`) admit both canonical spellings
of an entry (#45), but `/auth/register` proves nothing about who owns an
address. Two cases follow (#52):

- an entry whose other spelling has an account that was self-registered (or
  whose origin is not recorded), whether or not the written spelling has one
  too: possibly a squatter, registered before registration refused the other
  spelling of an existing account;
- with `registration_open`, an entry written in punycode with no account in
  either spelling: anyone can register its Unicode spelling (which is how
  registration keys it) and be admitted.

The admin list compares as written, and the registration allowlist admits
an entry’s mailbox only through a verified sign-up, so neither is read here.

* **Return type:**
  [`Iterable`](https://docs.python.org/3/library/typing.html#typing.Iterable)[`Check`]

### enlace_auth.diagnostics.open_to_every_account(config)

The `protected:user` apps with no `allowed_users`: any account opens them.

`enlace.access.is_user_allowed` treats an empty allowlist as “every signed-in
user”, so once anyone can create an account, anyone can open these.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.emails.html.md

# enlace_auth.emails

One normal form for an email address, wherever one is compared.

Accounts are keyed by the address the HTTP routes accept (pydantic `EmailStr`,
then lowercased): `EmailStr` decodes a punycode domain to Unicode, so
`admin@xn--bcher-kva.example` is stored as `admin@bücher.example`. Every list
an address is compared against (the admin list, the registration allowlist, a
connector’s resource allowlist) must be put in the same form, or an entry
spelled the other way silently never matches.

One fold is refused rather than applied: `EmailStr` NFC-composes the local
part, but a mail system may deliver a composed and a decomposed local part to two
mailboxes, which one key would merge (#51). [`normalize_email()`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.normalize_email) refuses a
local part that composing would change. So is one that lowercasing would
change by more than case (`İ` -> `i̇`, `ẞ` -> `ß`, #57).

Two rules keep that safe. A written list entry is widened to both canonical
spellings of its address ([`account_spellings()`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.account_spellings)); the address an account is
keyed under, which may come from an untrusted party (an OAuth provider), is
compared exactly as stored and never normalized.

### Functions

| [`account_spellings`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.account_spellings)(email)       | The keys an account for a written *email* may be stored under, as written first.   |
|---------------------------------------------------------------------------------|------------------------------------------------------------------------------------|
| [`bare_address_problem`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.bare_address_problem)(email)    | Why *email* is not a bare `local@domain` address, or `None`.                       |
| [`local_part_problem`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.local_part_problem)(email)      | Why keying *email* would change its local part's characters, or `None`.            |
| [`lowercase_changes_letter`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.lowercase_changes_letter)(text) | The first character of *text* that lowercasing changes by more than case.          |
| [`normalize_email`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.normalize_email)(email)         | The key an account for *email* is stored under; `ValueError` if invalid.           |
| [`resolve_account`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.resolve_account)(email, exists) | The existing account key a written *email* names, or `None`.                       |

### enlace_auth.emails.account_spellings(email)

The keys an account for a written *email* may be stored under, as written first.

A punycode domain and its Unicode form are one DNS name, so they name one
mailbox, but an account is keyed in whichever spelling made it: `add-user`
and `/auth/register` store the Unicode form, an OAuth sign-in stores the
provider’s spelling, lowercased. A list entry written in either canonical
spelling therefore admits both.

```pycon
>>> account_spellings("Ann@XN--BCHER-KVA.example")
('ann@xn--bcher-kva.example', 'ann@bücher.example')
>>> account_spellings("ann@bücher.example")
('ann@bücher.example', 'ann@xn--bcher-kva.example')
>>> account_spellings("ann@corp.local")  # a domain EmailStr refuses
('ann@corp.local',)
```

Only an entry already in one of the two canonical spellings gets the other.
Normalizing also folds look-alikes (fullwidth letters, the Kelvin sign) onto
plain ASCII, so an entry that only becomes canonical by normalizing stays as
written: it must not name someone else’s account. That makes this safe to
apply to any written list, an untrusted user’s included. It is never applied
to the address an account is keyed under.

```pycon
>>> account_spellings("ann@ｂücher.example")  # fullwidth b
('ann@ｂücher.example',)
```

Lowercasing alone folds a few letters (U+212A KELVIN SIGN -> `k`); such an
entry is not widened either. Over-long strings are not looked at (nor cached).

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]

### enlace_auth.emails.bare_address_problem(email)

Why *email* is not a bare `local@domain` address, or `None`.

Deliberately lenient about the domain (`.local`, `localhost`): it only
refuses what is not one plain address, such as the display-name form.

```pycon
>>> bare_address_problem("ann@corp.local") is None
True
>>> bare_address_problem("ann <mallory@evil.com>")
'not a bare email address'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.emails.local_part_problem(email)

Why keying *email* would change its local part’s characters, or `None`.

`EmailStr` NFC-composes the local part. Mail systems that compare local
parts as bytes (a Postfix/Dovecot host with `SMTPUTF8`, for one) deliver
`josé` composed and `josé` decomposed to two mailboxes, so composing
would map both onto one account (#51). A decomposed local part is refused,
not folded, as an OAuth callback’s address is never folded.

```pycon
>>> local_part_problem("josé@example.com") is None
True
>>> local_part_problem("josé@example.com")
'the part before @ is not in composed (NFC) form (U+0301); retype the address'
```

The two spellings look identical, so the message names the first character
to blame.

Keys are also lowercased, and for a few letters that changes the letter, not
only its case (#57): `İ` becomes `i` plus a combining dot, `ẞ` becomes
`ß`. A host that compares local parts as bytes reads another mailbox, and a
password reset is mailed to the key. Such a local part is refused too.

```pycon
>>> local_part_problem("Ann@example.com") is None
True
>>> local_part_problem("İstanbul@example.com")
'the part before @ changes letters when lowercased (U+0130); retype the address'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.emails.lowercase_changes_letter(text)

The first character of *text* that lowercasing changes by more than case.

A case map is one character for one, and goes back: `"A".lower().upper()`
is `"A"` (`.title()` for a titlecase digraph such as `ǅ`). `İ`
lowercases to two characters, `ẞ` to `ß` (which uppercases to `SS`),
the Kelvin sign to `k` (which uppercases to `K`).

```pycon
>>> lowercase_changes_letter("Ann-Marie") is None
True
>>> [hex(ord(lowercase_changes_letter(s))) for s in ("İ", "ẞ", "K")]
['0x130', '0x1e9e', '0x212a']
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.emails.normalize_email(email)

The key an account for *email* is stored under; `ValueError` if invalid.

```pycon
>>> normalize_email("  Admin@XN--BCHER-KVA.example ")
'admin@bücher.example'
>>> normalize_email("A@Example.COM")
'a@example.com'
```

Only a bare address is accepted. `EmailStr` also parses the display-name
form, so `ann <mallory@evil.com>` would otherwise normalize to an address
the text does not appear to name; in a list that grants access, that is a
grant to someone other than the one written down.

```pycon
>>> normalize_email("ann <mallory@evil.com>")
Traceback (most recent call last):
...
ValueError: not a bare email address: 'ann <mallory@evil.com>'
```

Nor is a local part that composing would change (see
[`local_part_problem()`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.local_part_problem)): the key would name another mailbox’s spelling.

```pycon
>>> normalize_email("josé@example.com")
Traceback (most recent call last):
...
ValueError: the part before @ is not in composed (NFC) form...
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.emails.resolve_account(email, exists)

The existing account key a written *email* names, or `None`.

Tries [`account_spellings()`](_autosummary/enlace_auth.emails.html.md#enlace_auth.emails.account_spellings) in order, so an exact match wins over the
other spelling. *exists* is `key -> bool` (e.g. `users.__contains__`).

```pycon
>>> users = {"ann@bücher.example"}
>>> resolve_account("Ann@XN--BCHER-KVA.example", users.__contains__)
'ann@bücher.example'
>>> resolve_account("bob@example.com", set().__contains__) is None
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str) | [`None`](https://docs.python.org/3/builtins/constants.html#None)


# _autosummary/enlace_auth.features.html.md

# enlace_auth.features

Per-user features and release rings: “feature X is for ring R”.

An app names its features and who gets each, in its `app.toml`:

```default
[features]
camera_describe = "family"              # a ring
studio_daw = ["family", "@alpha_crew"]  # an audience: rings, @groups, emails, "*"
experiment = true                       # the platform's default ring
retired = false                         # nobody (a kill switch)
```

and the platform names its rings once, innermost first, in `platform.toml`:

```default
[auth]
default_ring = "family"
[auth.rings]
owner = ["@admins"]
family = ["@family"]
alpha = []            # inner rings only, until members are named
beta = []
everyone = ["*"]      # every signed-in account
```

A ring contains every ring above it, so `"alpha"` admits owner, family and alpha.
Membership has one source: rings are written in terms of `[auth.groups]`
([`enlace_auth.groups`](_autosummary/enlace_auth.groups.html.md#module-enlace_auth.groups)) and emails, so moving a person is one edit and moving a
feature outward is one word.

Semantics, chosen to fail closed:

- a feature an app does not declare is off;
- an empty audience (`[]`, `false`) admits nobody (unlike `allowed_users`,
  where an empty list admits every account);
- an unknown ring or group in an `app.toml` matches nobody and is reported
  ([`parse_features()`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.parse_features) returns the problems); in `platform.toml` it is an error
  ([`parse_rings()`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.parse_rings) raises), as every malformed group is;
- a visitor with no account (anonymous, shared password) has no features.

**The seam for later audiences** (a canary percentage, a paid tier, a per-feature
grant): an entry `kind:value` (`pct:10`, `tier:pro`) is decided by
`resolvers[kind](value, principal, key)`, where `key` is `(app, feature)` so a
canary can hash per feature (each experiment gets its own slice, not the same users
every time). An entry with no resolver matches nobody, and [`parse_features()`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.parse_features)
reports it. An entry that the resolver’s own `problem(value, key)`, if it has one,
says anything against is reported and left out. When `problem` itself fails, that is
reported and the resolver is asked all the same. One that reads something for each
answer can have `once(principal)` too: the resolver for one request, which may
remember what it read.
The platform’s resolvers are assembled in one place,
`enlace_auth.plugin.feature_resolvers()`, which the gate and the CLI share. One
ships: `accepted:<condition>`, for who accepted it and has not taken it back
([`enlace_auth.conditions.service.Accepted`](_autosummary/enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Accepted), with `[auth.conditions]` on). The
others are named in `platform.toml`, never in an `app.toml`, since they are code
that runs in the gate’s own process and is told who asks:

```default
[auth.feature_resolvers]
tier = "acme_billing.features:has_tier"     # module:object, installed there
```

They are imported once, at start ([`load_resolvers()`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.load_resolvers)). One that cannot be used
admits nobody, and the log says why. A resolver answers `True` or it admits nobody:
anything else (a coroutine, a count) is no answer. It is asked in the event loop, at
each request to an app with such a feature and at each `/auth/whoami?app=` about one:
it must be quick, and keep what it reads. What it keeps under an address is its own
package’s to erase: the deletion of an account does not reach it.

Any app may write its kind, and so learn its answer about whoever visits; so may any
page of the same origin, through `/auth/whoami?app=`. `key[0]` is the app asked
about, not the page that asks: one meant for some apps only looks at it.

The entries of an audience are alternatives: `["family", "accepted:notes.ai"]` is on
for the family, and for whoever accepted `notes.ai`.

Pure functions and one dataclass, no web imports, so the config model, the
middleware, the CLI and the tests read features the same way.

### Module Attributes

| [`ANY_ACCOUNT`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.ANY_ACCOUNT)   | every signed-in account                                                 |
|----------------------------------------------------------------|-------------------------------------------------------------------------|
| [`DEFAULT_RINGS`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.DEFAULT_RINGS) | the admins, then everyone                                               |
| [`Resolver`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.Resolver)      | `(value, principal, (app, feature)) -> bool`, for an entry `kind:value` |

### Functions

| [`admits`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.admits)(audience, principal, \*[, key, resolvers])   | Whether *audience* (a parsed one: no ring names left) admits *principal*.                                                                          |
|------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------|
| [`enabled_features`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.enabled_features)(features, principal, \*[, ...])    | The names of *features* (`{feature: audience}`) that admit *principal*.                                                                            |
| [`load_resolvers`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.load_resolvers)(names)                               | The resolvers of `[auth.feature_resolvers]`, imported: `{kind: resolver}`.                                                                         |
| [`parse_features`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.parse_features)(raw, \*, rings[, ...])               | An app's `[features]` as `{feature: audience}`, plus the problems found.                                                                           |
| [`parse_resolver_names`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.parse_resolver_names)(raw)                           | Validate `[auth.feature_resolvers]` (`{kind: "module:object"}`), or `ValueError` naming the entry.                                                 |
| [`parse_rings`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.parse_rings)(raw, \*[, groups])                      | Validate `[auth.rings]` into `{ring: audience}`, each audience containing every ring above it (innermost first), or `ValueError` naming the entry. |

### Classes

| [`Principal`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.Principal)([email, groups])   | Who is asking: an email (`None` for no account) and its group names.   |
|-------------------------------------------------------------------------------|------------------------------------------------------------------------|

### enlace_auth.features.ANY_ACCOUNT *= '\*'*

every signed-in account

### enlace_auth.features.DEFAULT_RINGS *: [Mapping](https://docs.python.org/3/library/collections.abc.html#collections.abc.Mapping)[[str](https://docs.python.org/3/builtins/stdtypes.html#str), [tuple](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[str](https://docs.python.org/3/builtins/stdtypes.html#str), ...]]* *= {'everyone': ('\*',), 'owner': ('@admins',)}*

the admins, then everyone

* **Type:**
  the rings a platform has when `[auth.rings]` is absent

### *class* enlace_auth.features.Principal(email=None, groups=frozenset())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Who is asking: an email (`None` for no account) and its group names.

`groups` is exactly `request.state.user_groups` (`[auth.groups]` names
plus `"admins"`), so `@x` in an audience matches exactly when
`allowed_users = ["@x"]` would.

#### *classmethod* from_state(state)

From a request’s `state` (a dict or an object with attributes).

* **Return type:**
  [`Principal`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.Principal)

### enlace_auth.features.Resolver

`(value, principal, (app, feature)) -> bool`, for an entry `kind:value`

alias of [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Principal`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.Principal), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### enlace_auth.features.admits(audience, principal, `*`, key=(), resolvers={})

Whether *audience* (a parsed one: no ring names left) admits *principal*.

No email (no account) is admitted by nothing. `@x` is a group of the
principal, `*` any account, an email compares in every spelling
(case, Unicode and punycode domain), `kind:value` asks `resolvers[kind]`
(absent: no). Only `True` is a yes. A resolver that raises admits nobody (fail
closed), and the log names its kind and the error’s type.

```pycon
>>> ann = Principal("Ann@x.io", frozenset({"family"}))
>>> admits(("@family",), ann), admits(("ann@x.io",), ann)
(True, True)
>>> admits(("*",), Principal())
False
>>> yes = {"pct": lambda value, principal, key: True}
>>> admits(("pct:10",), ann), admits(("pct:10",), ann, resolvers=yes)
(False, True)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.features.enabled_features(features, principal, `*`, app='', resolvers={})

The names of *features* (`{feature: audience}`) that admit *principal*.

```pycon
>>> feats = {"cam": ("@family",), "daw": ("@admins",)}
>>> sorted(enabled_features(feats, Principal("a@x.io", frozenset({"family"}))))
['cam']
```

* **Return type:**
  [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)

### enlace_auth.features.load_resolvers(names)

The resolvers of `[auth.feature_resolvers]`, imported: `{kind: resolver}`.

`ValueError` for a table that [`parse_resolver_names()`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.parse_resolver_names) refuses, and never for
what a module does: one that is missing, breaks while it is imported, or could give
no answer is logged and admits nobody.

```pycon
>>> tier = load_resolvers({"tier": "no_such_package:has_tier"})["tier"]
>>> tier("pro", Principal("ann@x.io"), ("notes", "studio"))
False
>>> tier.problem("pro")
'its resolver no_such_package:has_tier cannot be imported (ModuleNotFoundError)'
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Principal`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.Principal), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]

### enlace_auth.features.parse_features(raw, `*`, rings, default_ring=None, where='[features]', kinds=(), app='')

An app’s `[features]` as `{feature: audience}`, plus the problems found.

A value is a ring name, a list of entries (ring names, `@group`, emails,
`"*"`, `kind:value`), `true` (the default ring) or `false` (nobody).
A `kind:value` whose kind is not in *kinds* is reported. Given as the resolvers
wired (`{kind: resolver}`), so is a value its resolver has a `problem` with,
for *app*.
Never raises on an app’s own table: a bad value admits nobody and is reported,
so one app’s typo cannot stop the platform (the `allowed_users` rule).

```pycon
>>> rings = parse_rings({"owner": ["@admins"], "family": ["@family"]},
...                     groups={"family": ["ann@x.io"]})
>>> feats, problems = parse_features(
...     {"cam": "family", "daw": ["owner", "bob@x.io"], "x": "nope"}, rings=rings)
>>> feats["cam"], feats["daw"], feats["x"]
(('@admins', '@family'), ('@admins', 'bob@x.io'), ())
>>> print(problems[0])
[features] 'x': 'nope' names no ring in [auth.rings] (known: owner, family);
it admits nobody
```

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]], [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.features.parse_resolver_names(raw)

Validate `[auth.feature_resolvers]` (`{kind: "module:object"}`), or
`ValueError` naming the entry. Nothing is imported.

```pycon
>>> parse_resolver_names({"tier": "acme_billing.features:has_tier"})
{'tier': 'acme_billing.features:has_tier'}
>>> parse_resolver_names({"accepted": "acme:yes"})
Traceback (most recent call last):
...
ValueError: [auth.feature_resolvers] 'accepted' is built in: choose another name
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.features.parse_rings(raw, `*`, groups={})

Validate `[auth.rings]` into `{ring: audience}`, each audience containing
every ring above it (innermost first), or `ValueError` naming the entry.

`None` (the table absent) gives [`DEFAULT_RINGS`](_autosummary/enlace_auth.features.html.md#enlace_auth.features.DEFAULT_RINGS).

```pycon
>>> raw = {"owner": ["@admins"], "family": ["@family"], "alpha": []}
>>> rings = parse_rings({**raw, "everyone": ["*"]}, groups={"family": ["a@x.io"]})
>>> rings["alpha"]
('@admins', '@family')
>>> rings["everyone"]
('@admins', '@family', '*')
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]]


# _autosummary/enlace_auth.groups.html.md

# enlace_auth.groups

Named groups of accounts: one list of emails, referenced as `@name` wherever an
email list is.

`[auth.groups]` in `platform.toml` names lists of emails:

```default
[auth.groups]
acme = ["ann@acme.com", "bob@acme.com"]
```

and `@acme` then stands for that list in an app’s `allowed_users` and in a
connector’s `[auth.oauth_server.resource_allowlist]` entry. A client team that may
reach two connectors and a document room is listed once; adding or removing a person
is one edit.

`@admins` is the built-in group (the platform admins, see
`enlace_auth.plugin.ADMINS_ALIAS`), so `admins` cannot be declared here.

Unknown references fail closed in both places, differently because the cost differs:
in a connector allowlist (validated when the config loads) an unknown `@name` is an
error, as every malformed allowlist entry is; in an app’s `allowed_users` it is kept
as written, so it matches no account and the app admits nobody, since refusing to
start would take every other app down with it (the same rule as `@admins` with no
admins configured).

Pure functions, no web imports, so the config model can use them.

### Module Attributes

| [`GROUP_PREFIX`](_autosummary/enlace_auth.groups.html.md#enlace_auth.groups.GROUP_PREFIX)    | `@name`                                                                        |
|------------------------------------------------------------------|--------------------------------------------------------------------------------|
| [`RESERVED_GROUPS`](_autosummary/enlace_auth.groups.html.md#enlace_auth.groups.RESERVED_GROUPS) | names enlace_auth defines itself (`@admins`), not redefinable in [auth.groups] |

### Functions

| [`expand_groups`](_autosummary/enlace_auth.groups.html.md#enlace_auth.groups.expand_groups)(entries, groups, \*[, where, ...])   | *entries* with every `@name` of *groups* replaced by its emails, in order, deduplicated.   |
|-----------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------|
| [`is_group_ref`](_autosummary/enlace_auth.groups.html.md#enlace_auth.groups.is_group_ref)(entry)                                | Whether *entry* names a group (`@name`) rather than an email.                              |
| [`parse_groups`](_autosummary/enlace_auth.groups.html.md#enlace_auth.groups.parse_groups)(raw)                                  | Validate `[auth.groups]`: `{name: (email, ...)}`, or `ValueError` naming the entry.        |

### enlace_auth.groups.GROUP_PREFIX *= '@'*

`@name`

* **Type:**
  how an email list refers to a group

### enlace_auth.groups.RESERVED_GROUPS *= frozenset({'admins'})*

names enlace_auth defines itself (`@admins`), not redefinable in [auth.groups]

### enlace_auth.groups.expand_groups(entries, groups, `*`, where='', unknown='raise')

*entries* with every `@name` of *groups* replaced by its emails, in order,
deduplicated.

Entries that are not group references pass through (emails, `*`, and the built-in
`@admins`, which its own expansion handles). An unknown `@name` raises
`ValueError` (`unknown="raise"`) or is kept as written (`unknown="keep"`),
where it matches no account.

```pycon
>>> acme = {"acme": ["ann@acme.com", "bob@acme.com"]}
>>> expand_groups(["@acme", "cy@x.com", "ann@acme.com"], acme)
['ann@acme.com', 'bob@acme.com', 'cy@x.com']
```

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

### enlace_auth.groups.is_group_ref(entry)

Whether *entry* names a group (`@name`) rather than an email.

```pycon
>>> is_group_ref("@acme"), is_group_ref("ann@acme.com"), is_group_ref("*")
(True, False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.groups.parse_groups(raw)

Validate `[auth.groups]`: `{name: (email, ...)}`, or `ValueError` naming
the entry.

A name is lowercase letters, digits, `-` and `_`; `admins` is reserved; each
member is one bare address (no `@group` inside a group, no `*`); a group is
never empty, since an `allowed_users` that expanded to nothing admits everyone.

```pycon
>>> parse_groups({"acme": ["Ann@acme.com"]})
{'acme': ('Ann@acme.com',)}
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]]


# _autosummary/enlace_auth.handles.html.md

# enlace_auth.handles

Handles (usernames): the public, unique, case-insensitive name of an account.

The email stays the account’s private key; the handle is what other people and
apps see (“by @thorwhalen”). Three layers, imported one way:

- [`core`](_autosummary/enlace_auth.handles.core.html.md#module-enlace_auth.handles.core): the rules (normal form, validity, reserved
  names, the default from an email, suggestions). Pure; no web or storage imports.
- [`registry`](_autosummary/enlace_auth.handles.registry.html.md#module-enlace_auth.handles.registry): [`HandleRegistry`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry), which account holds
  which handle, over two `MutableMapping` s, unique under a lock.
- [`screen`](_autosummary/enlace_auth.handles.screen.html.md#module-enlace_auth.handles.screen): [`default_screen()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.default_screen), which flags a
  chosen name for an admin’s review (offensive words as whole tokens, names that
  read as the platform speaking). Pure.
- [`display`](_autosummary/enlace_auth.handles.display.html.md#module-enlace_auth.handles.display): [`DisplayNames`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.DisplayNames), the free-form,
  non-unique name shown beside a handle, and its rules.
- [`directory`](_autosummary/enlace_auth.handles.directory.html.md#module-enlace_auth.handles.directory): [`HandleDirectory`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleDirectory), the read-only
  view every app gets at `request.state.handles` (set by
  [`HandleDirectoryMiddleware`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleDirectoryMiddleware)).
- [`routes`](_autosummary/enlace_auth.handles.routes.html.md#module-enlace_auth.handles.routes): `/auth/handles/*` for the browser.

An app’s server shows “by <handle>” with `request.state.handles.handle_of(owner)`,
where *owner* is the `request.state.user_id` it stored; it never sends emails to
the browser. See `misc/docs/research/general/usernames.md` for the rules’ sources.

### Functions

| [`base_from_email`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.base_from_email)(email, \*[, policy, ...])          | The base of a default handle: the email's local part, made into a handle.                                                                 |
|-----------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------|
| [`candidates`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.candidates)(base, \*[, policy, limit, rng, tries])  | Valid handles to try, in order: *base*, `base1` .                                                                                         |
| [`default_screen`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.default_screen)(\*[, languages, extra_words, ...])  | The platform's screen: the shipped lists plus what config adds.                                                                           |
| [`display_name_problem`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.display_name_problem)(name, \*[, max_length])       | Why *name* (already normalised) cannot be a display name, or `None`.                                                                      |
| [`file_lock`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.file_lock)(path, \*[, folder])                      | A lock factory over `flock` on *path*: exclusive across processes on a host.                                                              |
| [`handle_problem`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.handle_problem)(handle, \*[, policy])               | Why *handle* (already normalised) cannot be a handle, or `None` if it can.                                                                |
| [`make_handle_registry`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.make_handle_registry)(handles_cfg, \*, ...[, ...])  | The platform's registry, from `[auth.handles]` (a `HandlesConfig`).                                                                       |
| [`normalize`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.normalize)(text)                                    | The stored form of what a person typed: NFKC, case-folded, trimmed, no `@`.                                                               |
| [`normalize_display_name`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.normalize_display_name)(text)                       | Invisible characters dropped, spaces collapsed and trimmed, then NFC.                                                                     |
| [`suggestions`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.suggestions)(wanted, is_free, \*[, policy, n, ...]) | Up to *n* free handles close to *wanted*, for a name that is taken or invalid.                                                            |
| [`uniqueness_key`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.uniqueness_key)(handle)                             | The form two handles are compared by: normalised, without separators, with look-alike characters folded (`0` as `o`; `1` and `i` as `l`). |

### Classes

| [`DisplayNames`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.DisplayNames)(names, \*, registry[, ...])           | Account -> display name, over one mapping, shown only beside a public handle.   |
|-----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`HandleDirectory`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleDirectory)(registry, \*[, display_names])     | Look handles up by account and accounts up by handle; nothing else.             |
| [`HandleDirectoryMiddleware`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleDirectoryMiddleware)(app, \*, directory)      | Pure-ASGI middleware that sets `request.state.handles` on every request.        |
| [`HandlePolicy`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandlePolicy)([min_length, max_length, ...])        | The knobs of the handle rules.                                                  |
| [`HandleRegistry`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry)(handles, owners, \*[, policy, ...]) | Handles of accounts: assign defaults, claim, rename, release, look up.          |
| [`Screen`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.Screen)([words, substrings, allow])                 | A callable that says why a handle should be reviewed, or `None`.                |

### Exceptions

| [`DisplayNameError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.DisplayNameError)(message)                     | A display name was refused; `message` is for the person.   |
|------------------------------------------------------------------------------------------------|------------------------------------------------------------|
| [`HandleError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleError)(code, message, \*[, suggestions]) | A handle could not be set.                                 |

### *exception* enlace_auth.handles.DisplayNameError(message)

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A display name was refused; `message` is for the person.

### *class* enlace_auth.handles.DisplayNames(names, \*, registry, account_exists=<function DisplayNames.<lambda>>, max_length=50, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Account -> display name, over one mapping, shown only beside a public handle.

* **Parameters:**
  * **names** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – account -> `{"name", "at"}` (accounts lowercased)
  * **registry** – the [`HandleRegistry`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry)
    whose public handles decide who shows a name and which names would pose
    as someone else
  * **account_exists** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – whether an account exists; a name is never stored for
    one that does not (a request racing the account’s deletion)
  * **max_length** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – the longest name, in code points
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – the time, in epoch seconds

```pycon
>>> from enlace_auth.handles.registry import HandleRegistry
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("thor@example.com", "thorwhalen")
>>> names = DisplayNames({}, registry=reg)
>>> names.set("thor@example.com", " Thor  Whalen ")
'Thor Whalen'
>>> names.display_name_of("Thor@Example.com")
'Thor Whalen'
>>> _ = reg.ensure("ann@example.com")
>>> names.set("ann@example.com", "ThorWhalen")   # exactly @thorwhalen
Traceback (most recent call last):
...
enlace_auth.handles.display.DisplayNameError: That name is someone else's username.
>>> names.set("ann@example.com", "Thor Whalen")  # a shared real name is fine
'Thor Whalen'
```

#### display_name_of(account)

The display name others see: `None` unless the handle is public, or
if the name has since become someone else’s handle (checked when shown
too, since that account may have confirmed it after this name was set).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_names_of(accounts)

`{account: name}` for each of *accounts* that shows one.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### own(account)

*account*’s display name, for the account itself (public or not).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### problem(account, text)

Why *account* cannot use *text* (normalised first), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### release_account(account, `*`, exact=False)

Forget *account*’s display name (it is being deleted); return 1 or 0.

Names are kept under the account in lower case; with *exact*, that is another
account’s name, and only one under *account* letter for letter goes.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### set(account, text, `*`, still=None)

Set (or, with an empty *text*, clear) *account*’s display name.

Returns the stored form. Raises [`DisplayNameError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.DisplayNameError), also when the account
is not there, or *still* (whether who asks is still signed in, say) is false:
both are asked under the registry’s lock, which a deletion waits for to remove
the name.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### *class* enlace_auth.handles.HandleDirectory(registry, `*`, display_names=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Look handles up by account and accounts up by handle; nothing else.

Only confirmed handles: an account that has not yet confirmed its default (made
from its email) has none to show, and `handle_of` returns `None`. An app
then shows no name, or sends its user to its “choose your username” step.

This is a convenience for trusted server code, not a boundary between apps:
every app server on the platform runs in the platform’s process and already
sees its own users’ emails. What must never happen is an email reaching a
browser; that is the app’s duty, and this view makes it easy by dealing in
handles.

#### account_of(handle)

The account holding *handle* (any spelling, `@` or not), or `None`.

For server code only (filtering “everything by @x”); never send it on.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_name_of(account)

The display name of *account* (“Thor Whalen”), or `None`.

Only beside a public handle; show both (“Thor Whalen @thorwhalen”), since
display names are not unique.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_names_of(accounts)

`{account: display name}` for many accounts at once.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### handle_of(account)

The public handle of *account* (a `request.state.user_id`), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### handles_of(accounts)

`{account: handle}` for many accounts at once (a list page).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### resolve(handle)

`{"handle"}`, or `{"handle", "renamed_from"}` after a recent rename.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

### *class* enlace_auth.handles.HandleDirectoryMiddleware(app, `*`, directory)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Pure-ASGI middleware that sets `request.state.handles` on every request.

### *exception* enlace_auth.handles.HandleError(code, message, `*`, suggestions=())

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A handle could not be set. *code* says why, *message* says it to a person.

Codes: `invalid`, `reserved`, `taken`, `cooldown`, `no-account`,
`exhausted`.

### *class* enlace_auth.handles.HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'about', 'abuse', 'account', 'accounts', 'admin', 'administrator', 'admins', 'all', 'anonymous', 'api', 'app', 'apps', 'auth', 'autoconfig', 'autodiscover', 'blog', 'callback', 'check', 'choose', 'contact', 'csrf', 'dashboard', 'deleted', 'docs', 'everyone', 'false', 'favicon', 'guest', 'help', 'here', 'home', 'hostmaster', 'info', 'localhost', 'login', 'logout', 'mail', 'mailer-daemon', 'me', 'mod', 'moderator', 'mods', 'new', 'no-reply', 'nobody', 'noc', 'none', 'noreply', 'null', 'oauth', 'official', 'operator', 'owner', 'postmaster', 'privacy', 'register', 'removed', 'robots', 'root', 'search', 'security', 'settings', 'signin', 'signout', 'signup', 'staff', 'static', 'status', 'store', 'superuser', 'support', 'sysadmin', 'system', 'team', 'terms', 'test', 'true', 'undefined', 'unknown', 'user', 'users', 'webmaster', 'well-known', 'wpad', 'www', 'xrpc', 'you'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The knobs of the handle rules. The defaults are the platform’s.

*reserved* is compared by [`uniqueness_key()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.uniqueness_key), so reserving `no-reply` also
reserves `noreply` and `no.reply`.

#### fallback_base *: [str](https://docs.python.org/3/builtins/stdtypes.html#str)* *= 'user'*

the base of a default handle when the email gives nothing usable

#### max_sequential *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 99*

sequential suffixes tried (`name1` .. `name<N>`) before random ones

#### random_suffix_digits *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 6*

digits of the random suffix used once the sequential ones are spent

#### random_tries *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 1000*

random suffixes tried before giving up (a crowded base, a tiny max_length)

#### *property* reserved_keys *: [frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)*

The uniqueness keys of the reserved names.

#### with_reserved(extra)

This policy with *extra* names reserved too (a host’s group names).

```pycon
>>> "acme" in DEFAULT_POLICY.with_reserved(["Acme"]).reserved_keys
True
```

* **Return type:**
  [`HandlePolicy`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy)

### *class* enlace_auth.handles.HandleRegistry(handles, owners, \*, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), lock=None, account_exists=<function HandleRegistry.<lambda>>, quarantine_seconds=7776000.0, rename_cooldown_seconds=2592000.0, stale_grace_seconds=86400.0, screen=None, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Handles of accounts: assign defaults, claim, rename, release, look up.

A default handle (made from the email) is *private* until its account confirms
or changes it: it lives only in the account’s own `owners` record, never in
`handles`. So lookups, the availability check, timings and other accounts’
defaults are all unaffected by it, two accounts may hold the same private
default, and confirming one is an ordinary claim that can find the name taken.
A handle made from an email gives part of the address away, so it is published
only by its owner’s own action (GDPR Art. 25(2); see
`misc/docs/research/general/usernames.md`).

* **Parameters:**
  * **handles** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – uniqueness key -> public name entry (see the module docstring)
  * **owners** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – account -> its handle record
  * **policy** ([`HandlePolicy`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy)) – the rules ([`HandlePolicy`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy))
  * **lock** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]]) – a zero-argument factory of a context manager held around writes
  * **account_exists** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – whether an account exists; checked under the lock, so
    nothing is written for an account deleted meanwhile
  * **quarantine_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – how long a released public name stays out of others’
    reach (a renamed one redirects meanwhile)
  * **rename_cooldown_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – the least time between two public names (the
    first choice is free)
  * **stale_grace_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – how long after first seeing it [`sweep()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry.sweep)
    leaves an entry an interrupted claim left behind (so a retry, or a
    repair of a damaged record, still finds it)
  * **screen** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]]) – `handle -> reason or None`; a claim the screen flags is held
    for an admin’s review instead of published (see
    [`screen`](_autosummary/enlace_auth.handles.screen.html.md#module-enlace_auth.handles.screen)). `None` screens nothing.
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – the time, in epoch seconds

#### account_of(handle)

The account holding *handle* publicly (any spelling of it), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### admin_release(account, `*`, block=False, reason='')

An admin takes *account*’s public handle away: the account goes back to
a private default (which it can confirm, or replace, as on its first
visit; the cooldown does not apply to that choice).

The released name is held from everyone, the account included, for the
quarantine (it does not redirect), or with *block* until [`unblock()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry.unblock).
The account sees a `released` notice. Returns the account’s new record,
or `None` if it has no public handle. Raises [`HandleError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleError).

Order: the name stops being the account’s first (alone, the account looks
unconfirmed and gets a new default on its next visit), then the record.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### admin_rename(account, wanted, `*`, skip_reserved=False, take_quarantined=False, block_old=False, reason='')

An admin gives *account* the public handle *wanted*.

Never subject to the cooldown, and it does not start one: the account can
still change the name itself as if the admin had not. Never takes a name
another account holds publicly. The account sees a notice (see
[`notice_of()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry.notice_of)) naming the old and new names and *reason*.

* **Parameters:**
  * **skip_reserved** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a reserved name (`admin`, a group’s name)
  * **take_quarantined** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a name another account renamed away from,
    or a deleted account’s, while it is still in quarantine
  * **block_old** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – a moderation rename: the old public name is blocked for
    everyone (it neither redirects nor frees) until [`unblock()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry.unblock)
  * **reason** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – shown to the account in the notice
* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("a@example.com", "rude")
>>> reg.admin_rename("a@example.com", "polite", block_old=True)
{'handle': 'polite', 'chosen': True}
>>> reg.is_free("rude"), reg.resolve("rude")
(False, None)
>>> reg.notice_of("a@example.com")["kind"]
'renamed'
```

#### approve(account)

Publish the name *account* chose and the screen held. The cooldown was
checked when it was chosen, so it is not checked again; the approval
counts as the account’s own change. The account sees an `approved`
notice. Raises [`HandleError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleError) `no-review`.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### block(handle, `*`, reason='')

Block *handle* for everyone (no one can claim it, and it never frees)
until [`unblock()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry.unblock); return whether it was newly blocked.

For a name nobody holds publicly: a free one, one in quarantine (its
account loses it), or one an interrupted moderation rename left
unblocked. A name someone holds publicly is refused: rename that
account first ([`admin_rename()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry.admin_rename) with *block_old*).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### blocked()

`[{"handle", "at", "reason"?}]`: the names an admin blocked.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### check(wanted, `*`, account=None)

What a “choose your username” field shows while the person types.

`{"handle", "available", "problem", "code", "suggestions"}`: *handle* is
the normalised form (show it as the preview), *problem* a sentence or
`None`, *code* one of [`HandleError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleError)’s codes or `None`.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("thorwhalen@example.com", "thorwhalen")
>>> reg.check("Thor.Whalen")["suggestions"]
['thor.whalen1', 'thor.whalen2', 'thor.whalen3']
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### claim(account, wanted, `*`, force=False, still=None)

Publish *wanted* as *account*’s handle (also: confirm its default).

The first public name is free; changing it waits
*rename_cooldown_seconds* after the last change, and the old name stays
with the account for the quarantine (it redirects). Raises
[`HandleError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleError); a `taken` one carries suggestions.

*force* is [`admin_rename()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleRegistry.admin_rename) with every override (reserved names,
quarantined names), kept for existing callers; an admin should name the
overrides it means.

*still* is asked under the lock, beside whether the account is there: whether
who asks is still signed in, say. The address may be somebody else’s by now.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### dismiss_notice(account)

Forget *account*’s notice (it has read it); return whether there was one.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### ensure(account, `*`, missing_ok=False)

The handle record of *account*, giving it a private default if needed.

The default is the email’s local part, then `1`, `2` … until a name no
one holds publicly ([`candidates()`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.candidates)). A private
default that someone has since published is replaced by the next one. An
account that does not exist gets nothing: `None` with *missing_ok*, else
[`HandleError`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.HandleError) `no-account`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### handle_of(account)

The public handle of *account*: `None` until it has confirmed one.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### handles_of(accounts)

`{account: handle}` for each of *accounts* with a public handle.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### is_free(handle, `*`, account=None)

Whether *handle* could be claimed by *account* (by anyone, if `None`).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### notice_of(account)

The last admin change to *account*’s handle, until the account
dismisses it: `{"kind": "renamed" | "released", "from", "to", "at",
"reason"?}`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### pending_of(account)

The name *account* chose that waits for an admin’s review:
`{"handle", "at"}`, or `None`. (The screen’s reason is for admins.)

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### pending_reviews()

`[{"account", "handle", "at", "reason", "current"}]`: every name held
for review, oldest first.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### record_of(account)

`{"handle", "chosen"}` of *account*, for the account itself.

`chosen` is true only while the name is really published (so a write
interrupted half-way shows as not chosen, and the account confirms again).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### reject(account, `*`, reason='', block=False)

Refuse the name *account* chose and the screen held; return whether
there was one. It does not count against the account’s cooldown. The
account sees a `rejected` notice; with *block* the name is blocked for
everyone, else it is free again.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### release_account(account)

Forget *account*’s handles (the account is being deleted); return 1 or 0.

Its public name, and the names it renamed away from, stay out of others’
reach for the quarantine with no account attached (the email is erased);
then they are free. An entry an interrupted claim left behind (which never
made a name public) is deleted, so no entry keeps the email. Only entries
that name this account are touched, and the record goes last, so an
interrupted release never frees a name early.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### resolve(handle)

`{"handle": current}` for *handle*, following a recent rename.

A name its account renamed away from, still in quarantine, resolves to that
account’s current handle with `"renamed_from"`; a deleted account’s name,
a private default, or an unknown one resolves to `None`.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("a@example.com", "first")
>>> _ = reg.claim("a@example.com", "second", force=True)
>>> reg.resolve("FIRST")
{'handle': 'second', 'renamed_from': 'first'}
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### sweep()

Remove released entries whose quarantine is over, and entries an
interrupted claim left behind (which name an account but were never
public) *stale_grace_seconds* after a sweep first saw them; return how
many were removed.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### unblock(handle)

Lift an admin’s block on *handle* (it becomes free); return whether it
was blocked.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### writing()

Held for a change of what goes with the handles. Not reentrant.

* **Return type:**
  [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)

### *class* enlace_auth.handles.Screen(words=frozenset(), substrings=frozenset(), allow=frozenset())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

A callable that says why a handle should be reviewed, or `None`.

* **Parameters:**
  * **words** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – list entries, matched as whole tokens or runs of adjacent
    tokens (folded on build); entries shorter than `MIN_TOKEN_LENGTH`
    match only the whole name
  * **substrings** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – matched as a whole token, or at the start or end of the
    name without separators (`officialthor`; `badminton` passes)
  * **allow** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – never flagged, as a list entry or as the whole name (folded)

### enlace_auth.handles.base_from_email(email, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), transliterate=None)

The base of a default handle: the email’s local part, made into a handle.

The `+tag` of plus-addressing is dropped (it is private routing, and often
names the site), accents are folded, other characters removed, separator runs
collapsed, and the result cut so a suffix still fits. When nothing usable is
left, or the local part is a reserved word (`info@`, `admin@`: role
mailboxes), *policy.fallback_base*. The base may still be too short:
[`candidates()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.candidates) then starts at the first suffix.

```pycon
>>> base_from_email("José.Ñúñez@example.com")
'jose.nunez'
>>> base_from_email("o'brien@example.com")
'obrien'
>>> base_from_email("--@example.com"), base_from_email("info@example.com")
('user', 'user')
```

*transliterate* (text -> text, default `default_transliterate()`) turns
other scripts into Latin before the fold:

```pycon
>>> base_from_email("иван@example.com", transliterate=lambda t: "ivan")
'ivan'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.candidates(base, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), limit=None, rng=None, tries=None)

Valid handles to try, in order: *base*, `base1` .. `base<max_sequential>`,
then `base` plus a random number of *policy.random_suffix_digits* digits.
Endless unless *tries* bounds the names generated (valid or not): a caller
that must terminate passes it.

Invalid ones (too short, reserved) are skipped, so `bo` starts at `bo1`. The
base is cut so the suffix fits. Sequential suffixes are what people expect (the
first `john` is `john`, the next `john1`); the random tail keeps a crowded
base from costing a hundred lookups.

```pycon
>>> list(candidates("thorwhalen", limit=3))
['thorwhalen', 'thorwhalen1', 'thorwhalen2']
>>> list(candidates("agent007", limit=2))
['agent007', 'agent007_1']
>>> no_sequence = HandlePolicy(max_sequential=0)
>>> list(candidates("xyz", policy=no_sequence, rng=lambda a, b: 424242, limit=2))
['xyz', 'xyz424242']
```

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.default_screen(`*`, languages=('en', 'es', 'fr', 'de', 'it', 'pt', 'nl'), extra_words=(), substrings=frozenset({'admin', 'moderator', 'official', 'security', 'staff', 'support'}), extra_substrings=(), allow=frozenset({'con', 'cu', 'del', 'gat', 'hol', 'pau', 'pis', 'pot'}), extra_allow=())

The platform’s screen: the shipped lists plus what config adds.

```pycon
>>> s = default_screen(extra_substrings=["acme"], extra_allow=["sh1t"])
>>> s("acme.helpdesk"), s("sh1t")
('it reads as the platform speaking', None)
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.handles.display_name_problem(name, `*`, max_length=50)

Why *name* (already normalised) cannot be a display name, or `None`.

The empty name is fine: it means none.

```pycon
>>> display_name_problem("a" * 51)
'A display name has at most 50 characters.'
>>> display_name_problem("e" + "́" * 5)
'Too many accents on one letter.'
>>> display_name_problem("Ann\nLee")
'A display name cannot contain line breaks or control characters.'
>>> display_name_problem("Official")
'That name is reserved.'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.file_lock(path, `*`, folder=False)

A lock factory over `flock` on *path*: exclusive across processes on a host.

*path* is a file, or with *folder* a directory (one there is anyway): then a command
an operator runs as another user leaves no lock file that the platform may not open.
Either is made when missing. For a local filesystem: Linux over NFS cannot lock a
directory, and other network filesystems lock on one host only.

Each call returns a fresh context manager. Without `fcntl` (Windows) it falls
back to a process-local lock. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.handles.handle_problem(handle, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000))

Why *handle* (already normalised) cannot be a handle, or `None` if it can.

The message is written for the person choosing the name.

```pycon
>>> handle_problem("ab")
'Use at least 3 characters.'
>>> handle_problem("josé")
'Use only letters a-z, digits, and . _ -'
>>> handle_problem("12345")
'Use at least one letter.'
>>> handle_problem("admin")
'This name is reserved.'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.make_handle_registry(handles_cfg, `*`, store_factory, store_root, account_exists, groups=(), lock=None)

The platform’s registry, from `[auth.handles]` (a `HandlesConfig`).

The two mappings are the platform store’s `handles` and `handle_owners`, and
the lock is a `flock` on `<store_root>/handles.lock`, so the gunicorn
workers of one host agree (pass *lock* for stores shared across hosts). The
names of *groups* (`[auth.groups]`) are reserved too, so no account can be
called `@family`.

* **Return type:**
  [`HandleRegistry`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry)

### enlace_auth.handles.normalize(text)

The stored form of what a person typed: NFKC, case-folded, trimmed, no `@`.

It does not validate: [`handle_problem()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.handle_problem) does, on this form.

```pycon
>>> normalize("  @Ｔhor_Whalen")
'thor_whalen'
>>> normalize("Straße")
'strasse'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.normalize_display_name(text)

Invisible characters dropped, spaces collapsed and trimmed, then NFC.

It does not validate: [`display_name_problem()`](_autosummary/enlace_auth.handles.html.md#enlace_auth.handles.display_name_problem) does, on this form. It is
idempotent, and linear in the length of *text*.

```pycon
>>> normalize_display_name("Ann‮Lee​")   # bidi override, zero width
'AnnLee'
>>> normalize_display_name("a‍b") == "a‍b"   # a joiner between two
True
>>> normalize_display_name("e​́") == "é"   # NFC after the strip
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.suggestions(wanted, is_free, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), n=3, max_tries=200)

Up to *n* free handles close to *wanted*, for a name that is taken or invalid.

*wanted* is first made into a base the way an email’s local part is, so
`Thor Whalen!` suggests `thorwhalen1` and so on.

```pycon
>>> taken = {"thorwhalen", "thorwhalen1"}
>>> suggestions("ThorWhalen", lambda h: h not in taken)
['thorwhalen2', 'thorwhalen3', 'thorwhalen4']
```

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.uniqueness_key(handle)

The form two handles are compared by: normalised, without separators, with
look-alike characters folded (`0` as `o`; `1` and `i` as `l`).

So `th0r.whalen` cannot pose as `thorwhalen`. It is a key, never shown.

```pycon
>>> uniqueness_key("@Thor.Whalen") == uniqueness_key("th0r-whalen")
True
>>> uniqueness_key("bill") == uniqueness_key("b1ll")
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### Modules

| [`core`](_autosummary/enlace_auth.handles.core.html.md#module-enlace_auth.handles.core)           | What a handle is: its normal form, its rules, and the default made from an email.   |
|-------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|
| [`directory`](_autosummary/enlace_auth.handles.directory.html.md#module-enlace_auth.handles.directory) | The read-only view of handles every app gets at `request.state.handles`.            |
| [`display`](_autosummary/enlace_auth.handles.display.html.md#module-enlace_auth.handles.display)     | Display names: the free-form, non-unique name shown beside a handle.                |
| [`page`](_autosummary/enlace_auth.handles.page.html.md#module-enlace_auth.handles.page)           | The platform's "choose your username" page, for apps without their own step.        |
| [`registry`](_autosummary/enlace_auth.handles.registry.html.md#module-enlace_auth.handles.registry)   | The handle registry: which account holds which handle, kept unique under a lock.    |
| [`routes`](_autosummary/enlace_auth.handles.routes.html.md#module-enlace_auth.handles.routes)       | `/auth/handles/*`: the signed-in user's handle, the availability check, lookups.    |
| [`screen`](_autosummary/enlace_auth.handles.screen.html.md#module-enlace_auth.handles.screen)       | Screening handles for offensive or misleading names: flag, never refuse.            |
| [`texts`](_autosummary/enlace_auth.handles.texts.html.md#module-enlace_auth.handles.texts)         | What the "choose your username" page says, in English and French.                   |


# _autosummary/enlace_auth.handles.core.html.md

# enlace_auth.handles.core

What a handle is: its normal form, its rules, and the default made from an email.

A *handle* (a username) is the public name of an account: unique, case-insensitive,
shown as `@name`. The account itself stays keyed by its email, which no other user
and no browser of another user ever sees. This module is pure (no web, no storage
imports), so the rules can move unchanged; `registry.py` holds the state.

The rules, and why (the research behind each is in
`misc/docs/research/general/usernames.md`):

- **ASCII only**: lowercase `a-z`, digits, and the separators `.`, `_`, `-`.
  Input is NFKC-normalised and case-folded first, so `ThorWhalen` and fullwidth
  `ｔｈｏｒ` are accepted and stored as `thorwhalen` / `thor`. Restricting the
  stored form to ASCII removes the Unicode confusables problem (UTS #39) instead of
  detecting it.
- **Case-insensitive by construction**: the stored form is lowercase, so the
  display form and the comparison form are the same string.
- **Separators and look-alikes do not distinguish**: `john.smith`, `john_smith`,
  `johnsmith` and `j0hnsmith` have one [`uniqueness_key()`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.uniqueness_key), so a name cannot
  be impersonated by moving a dot or swapping `o` for `0`.
  A separator may not start or end a handle, nor follow another one (so a trailing
  dot is never swallowed as punctuation after `@name.`).
- **Not all digits**: an all-digit handle reads as an id.
- **Reserved words** (`RESERVED`): routes, roles and system words that would
  let an account pass for the platform. A host adds its own (its group names).

```pycon
>>> normalize("@ThorWhalen ")
'thorwhalen'
>>> handle_problem("thorwhalen") is None
True
>>> handle_problem("thor..whalen")
'A dot, dash or underscore cannot follow another one.'
>>> {uniqueness_key(h) for h in ("john.smith", "john_smith", "j0hnsmith")}
{'johnsmlth'}
>>> base_from_email("John.Smith+news@example.com")
'john.smith'
>>> list(candidates("bo", limit=3))
['bo1', 'bo2', 'bo3']
```

### Functions

| [`base_from_email`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.base_from_email)(email, \*[, policy, ...])          | The base of a default handle: the email's local part, made into a handle.                                                                 |
|-----------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------|
| [`candidates`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.candidates)(base, \*[, policy, limit, rng, tries])  | Valid handles to try, in order: *base*, `base1` .                                                                                         |
| [`handle_problem`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.handle_problem)(handle, \*[, policy])               | Why *handle* (already normalised) cannot be a handle, or `None` if it can.                                                                |
| [`normalize`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.normalize)(text)                                    | The stored form of what a person typed: NFKC, case-folded, trimmed, no `@`.                                                               |
| [`suggestions`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.suggestions)(wanted, is_free, \*[, policy, n, ...]) | Up to *n* free handles close to *wanted*, for a name that is taken or invalid.                                                            |
| [`uniqueness_key`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.uniqueness_key)(handle)                             | The form two handles are compared by: normalised, without separators, with look-alike characters folded (`0` as `o`; `1` and `i` as `l`). |

### Classes

| [`HandlePolicy`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy)([min_length, max_length, ...])   | The knobs of the handle rules.   |
|------------------------------------------------------------------------------------------------|----------------------------------|

### *class* enlace_auth.handles.core.HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'about', 'abuse', 'account', 'accounts', 'admin', 'administrator', 'admins', 'all', 'anonymous', 'api', 'app', 'apps', 'auth', 'autoconfig', 'autodiscover', 'blog', 'callback', 'check', 'choose', 'contact', 'csrf', 'dashboard', 'deleted', 'docs', 'everyone', 'false', 'favicon', 'guest', 'help', 'here', 'home', 'hostmaster', 'info', 'localhost', 'login', 'logout', 'mail', 'mailer-daemon', 'me', 'mod', 'moderator', 'mods', 'new', 'no-reply', 'nobody', 'noc', 'none', 'noreply', 'null', 'oauth', 'official', 'operator', 'owner', 'postmaster', 'privacy', 'register', 'removed', 'robots', 'root', 'search', 'security', 'settings', 'signin', 'signout', 'signup', 'staff', 'static', 'status', 'store', 'superuser', 'support', 'sysadmin', 'system', 'team', 'terms', 'test', 'true', 'undefined', 'unknown', 'user', 'users', 'webmaster', 'well-known', 'wpad', 'www', 'xrpc', 'you'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The knobs of the handle rules. The defaults are the platform’s.

*reserved* is compared by [`uniqueness_key()`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.uniqueness_key), so reserving `no-reply` also
reserves `noreply` and `no.reply`.

#### fallback_base *: [str](https://docs.python.org/3/builtins/stdtypes.html#str)* *= 'user'*

the base of a default handle when the email gives nothing usable

#### max_sequential *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 99*

sequential suffixes tried (`name1` .. `name<N>`) before random ones

#### random_suffix_digits *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 6*

digits of the random suffix used once the sequential ones are spent

#### random_tries *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 1000*

random suffixes tried before giving up (a crowded base, a tiny max_length)

#### *property* reserved_keys *: [frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)*

The uniqueness keys of the reserved names.

#### with_reserved(extra)

This policy with *extra* names reserved too (a host’s group names).

```pycon
>>> "acme" in DEFAULT_POLICY.with_reserved(["Acme"]).reserved_keys
True
```

* **Return type:**
  [`HandlePolicy`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy)

### enlace_auth.handles.core.base_from_email(email, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), transliterate=None)

The base of a default handle: the email’s local part, made into a handle.

The `+tag` of plus-addressing is dropped (it is private routing, and often
names the site), accents are folded, other characters removed, separator runs
collapsed, and the result cut so a suffix still fits. When nothing usable is
left, or the local part is a reserved word (`info@`, `admin@`: role
mailboxes), *policy.fallback_base*. The base may still be too short:
[`candidates()`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.candidates) then starts at the first suffix.

```pycon
>>> base_from_email("José.Ñúñez@example.com")
'jose.nunez'
>>> base_from_email("o'brien@example.com")
'obrien'
>>> base_from_email("--@example.com"), base_from_email("info@example.com")
('user', 'user')
```

*transliterate* (text -> text, default `default_transliterate()`) turns
other scripts into Latin before the fold:

```pycon
>>> base_from_email("иван@example.com", transliterate=lambda t: "ivan")
'ivan'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.core.candidates(base, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), limit=None, rng=None, tries=None)

Valid handles to try, in order: *base*, `base1` .. `base<max_sequential>`,
then `base` plus a random number of *policy.random_suffix_digits* digits.
Endless unless *tries* bounds the names generated (valid or not): a caller
that must terminate passes it.

Invalid ones (too short, reserved) are skipped, so `bo` starts at `bo1`. The
base is cut so the suffix fits. Sequential suffixes are what people expect (the
first `john` is `john`, the next `john1`); the random tail keeps a crowded
base from costing a hundred lookups.

```pycon
>>> list(candidates("thorwhalen", limit=3))
['thorwhalen', 'thorwhalen1', 'thorwhalen2']
>>> list(candidates("agent007", limit=2))
['agent007', 'agent007_1']
>>> no_sequence = HandlePolicy(max_sequential=0)
>>> list(candidates("xyz", policy=no_sequence, rng=lambda a, b: 424242, limit=2))
['xyz', 'xyz424242']
```

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.core.handle_problem(handle, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000))

Why *handle* (already normalised) cannot be a handle, or `None` if it can.

The message is written for the person choosing the name.

```pycon
>>> handle_problem("ab")
'Use at least 3 characters.'
>>> handle_problem("josé")
'Use only letters a-z, digits, and . _ -'
>>> handle_problem("12345")
'Use at least one letter.'
>>> handle_problem("admin")
'This name is reserved.'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.core.normalize(text)

The stored form of what a person typed: NFKC, case-folded, trimmed, no `@`.

It does not validate: [`handle_problem()`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.handle_problem) does, on this form.

```pycon
>>> normalize("  @Ｔhor_Whalen")
'thor_whalen'
>>> normalize("Straße")
'strasse'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.core.suggestions(wanted, is_free, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), n=3, max_tries=200)

Up to *n* free handles close to *wanted*, for a name that is taken or invalid.

*wanted* is first made into a base the way an email’s local part is, so
`Thor Whalen!` suggests `thorwhalen1` and so on.

```pycon
>>> taken = {"thorwhalen", "thorwhalen1"}
>>> suggestions("ThorWhalen", lambda h: h not in taken)
['thorwhalen2', 'thorwhalen3', 'thorwhalen4']
```

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.core.uniqueness_key(handle)

The form two handles are compared by: normalised, without separators, with
look-alike characters folded (`0` as `o`; `1` and `i` as `l`).

So `th0r.whalen` cannot pose as `thorwhalen`. It is a key, never shown.

```pycon
>>> uniqueness_key("@Thor.Whalen") == uniqueness_key("th0r-whalen")
True
>>> uniqueness_key("bill") == uniqueness_key("b1ll")
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.handles.directory.html.md

# enlace_auth.handles.directory

The read-only view of handles every app gets at `request.state.handles`.

An app’s server stores the account of whoever made something (its
`request.state.user_id`) and shows their handle with
`request.state.handles.handle_of(account)`. Accounts go in; only handles go out
to the browser. Renames need nothing from the app: it looks the handle up when it
shows it, so it never stores a stale one.

```pycon
>>> from enlace_auth.handles.registry import HandleRegistry
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("thorwhalen@example.com", "thorwhalen")
>>> _ = reg.ensure("ann@example.com")            # a default, not confirmed yet
>>> d = HandleDirectory(reg)
>>> d.handles_of(["thorwhalen@example.com", "ann@example.com"])
{'thorwhalen@example.com': 'thorwhalen'}
>>> d.account_of("@ThorWhalen")
'thorwhalen@example.com'
>>> hasattr(d, "claim")   # read-only: apps cannot rename anyone
False
```

### Classes

| [`HandleDirectory`](_autosummary/enlace_auth.handles.directory.html.md#enlace_auth.handles.directory.HandleDirectory)(registry, \*[, display_names])   | Look handles up by account and accounts up by handle; nothing else.      |
|---------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------|
| [`HandleDirectoryMiddleware`](_autosummary/enlace_auth.handles.directory.html.md#enlace_auth.handles.directory.HandleDirectoryMiddleware)(app, \*, directory)    | Pure-ASGI middleware that sets `request.state.handles` on every request. |

### *class* enlace_auth.handles.directory.HandleDirectory(registry, `*`, display_names=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Look handles up by account and accounts up by handle; nothing else.

Only confirmed handles: an account that has not yet confirmed its default (made
from its email) has none to show, and `handle_of` returns `None`. An app
then shows no name, or sends its user to its “choose your username” step.

This is a convenience for trusted server code, not a boundary between apps:
every app server on the platform runs in the platform’s process and already
sees its own users’ emails. What must never happen is an email reaching a
browser; that is the app’s duty, and this view makes it easy by dealing in
handles.

#### account_of(handle)

The account holding *handle* (any spelling, `@` or not), or `None`.

For server code only (filtering “everything by @x”); never send it on.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_name_of(account)

The display name of *account* (“Thor Whalen”), or `None`.

Only beside a public handle; show both (“Thor Whalen @thorwhalen”), since
display names are not unique.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_names_of(accounts)

`{account: display name}` for many accounts at once.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### handle_of(account)

The public handle of *account* (a `request.state.user_id`), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### handles_of(accounts)

`{account: handle}` for many accounts at once (a list page).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### resolve(handle)

`{"handle"}`, or `{"handle", "renamed_from"}` after a recent rename.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

### *class* enlace_auth.handles.directory.HandleDirectoryMiddleware(app, `*`, directory)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Pure-ASGI middleware that sets `request.state.handles` on every request.


# _autosummary/enlace_auth.handles.display.html.md

# enlace_auth.handles.display

Display names: the free-form, non-unique name shown beside a handle.

The handle is ASCII, unique and a lookup key; the display name is what a person
calls themselves (“Thor Whalen”, “Zoë”, “李雷”), in any script, shared by anyone
who likes. Two layers, as for handles:

- [`normalize_display_name()`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.normalize_display_name) and [`display_name_problem()`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.display_name_problem): the rules. Pure.
- [`DisplayNames`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.DisplayNames): account -> name over one `MutableMapping`. A name is
  shown only while its account’s handle is public (an account that has not
  confirmed a handle shows nothing), never prefilled from the email or an
  identity provider’s name claim (GDPR Art. 25(2), as for the default handle).

What the rules refuse, and why (see `misc/docs/research/general/usernames.md`):

- invisible and direction-changing characters (Unicode’s default-ignorable code
  points: bidi controls, zero-width characters, the blank “letters” used for empty
  names) are dropped, except a zero-width joiner or non-joiner between two visible
  characters (Persian, Indic scripts, emoji), a variation selector after a base
  that uses it, and the tags of the three standard subdivision flags; any other format
  character is refused;
- control, private-use, surrogate and unassigned characters, and line breaks;
- a flood of combining marks on one character (Vietnamese needs two), and a name
  that starts with one;
- an `@` anywhere (in any width), so a display name never reads as a handle
  reference;
- a name whose visible characters spell another account’s public handle
  (separators aside), or a staff word (`admin`, `support`, `official`
  …). Look-alikes are not folded: display names
  are not unique, so a second “John Smith” beside `@johnsmith` is fine, and
  “Ali” is not `all`. Show the handle beside the name wherever it appears;
  that, not this check, is what tells two people apart.

```pycon
>>> normalize_display_name("  Thor  Whalen ")
'Thor Whalen'
>>> display_name_problem("Zoë")
>>> display_name_problem("@thorwhalen")
'A display name cannot contain @.'
```

### Module Attributes

| [`DEFAULT_MAX_LENGTH`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.DEFAULT_MAX_LENGTH)   | Longest display name, in code points after normalising.                     |
|-----------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`STAFF_WORDS`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.STAFF_WORDS)          | Display names that would read as the platform speaking (exact, case-blind). |

### Functions

| [`display_name_problem`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.display_name_problem)(name, \*[, max_length])   | Why *name* (already normalised) cannot be a display name, or `None`.   |
|-------------------------------------------------------------------------------------------------|------------------------------------------------------------------------|
| [`normalize_display_name`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.normalize_display_name)(text)                   | Invisible characters dropped, spaces collapsed and trimmed, then NFC.  |

### Classes

| [`DisplayNames`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.DisplayNames)(names, \*, registry[, ...])   | Account -> display name, over one mapping, shown only beside a public handle.   |
|---------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|

### Exceptions

| [`DisplayNameError`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.DisplayNameError)(message)   | A display name was refused; `message` is for the person.   |
|------------------------------------------------------------------------------|------------------------------------------------------------|

### enlace_auth.handles.display.DEFAULT_MAX_LENGTH *= 50*

Longest display name, in code points after normalising.

### *exception* enlace_auth.handles.display.DisplayNameError(message)

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A display name was refused; `message` is for the person.

### *class* enlace_auth.handles.display.DisplayNames(names, \*, registry, account_exists=<function DisplayNames.<lambda>>, max_length=50, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Account -> display name, over one mapping, shown only beside a public handle.

* **Parameters:**
  * **names** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – account -> `{"name", "at"}` (accounts lowercased)
  * **registry** – the [`HandleRegistry`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry)
    whose public handles decide who shows a name and which names would pose
    as someone else
  * **account_exists** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – whether an account exists; a name is never stored for
    one that does not (a request racing the account’s deletion)
  * **max_length** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – the longest name, in code points
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – the time, in epoch seconds

```pycon
>>> from enlace_auth.handles.registry import HandleRegistry
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("thor@example.com", "thorwhalen")
>>> names = DisplayNames({}, registry=reg)
>>> names.set("thor@example.com", " Thor  Whalen ")
'Thor Whalen'
>>> names.display_name_of("Thor@Example.com")
'Thor Whalen'
>>> _ = reg.ensure("ann@example.com")
>>> names.set("ann@example.com", "ThorWhalen")   # exactly @thorwhalen
Traceback (most recent call last):
...
enlace_auth.handles.display.DisplayNameError: That name is someone else's username.
>>> names.set("ann@example.com", "Thor Whalen")  # a shared real name is fine
'Thor Whalen'
```

#### display_name_of(account)

The display name others see: `None` unless the handle is public, or
if the name has since become someone else’s handle (checked when shown
too, since that account may have confirmed it after this name was set).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_names_of(accounts)

`{account: name}` for each of *accounts* that shows one.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### own(account)

*account*’s display name, for the account itself (public or not).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### problem(account, text)

Why *account* cannot use *text* (normalised first), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### release_account(account, `*`, exact=False)

Forget *account*’s display name (it is being deleted); return 1 or 0.

Names are kept under the account in lower case; with *exact*, that is another
account’s name, and only one under *account* letter for letter goes.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### set(account, text, `*`, still=None)

Set (or, with an empty *text*, clear) *account*’s display name.

Returns the stored form. Raises [`DisplayNameError`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.DisplayNameError), also when the account
is not there, or *still* (whether who asks is still signed in, say) is false:
both are asked under the registry’s lock, which a deletion waits for to remove
the name.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.display.STAFF_WORDS *= frozenset({'admin', 'administrator', 'help desk', 'helpdesk', 'mod', 'moderator', 'official', 'root', 'security', 'staff', 'support', 'system'})*

Display names that would read as the platform speaking (exact, case-blind).

### enlace_auth.handles.display.display_name_problem(name, `*`, max_length=50)

Why *name* (already normalised) cannot be a display name, or `None`.

The empty name is fine: it means none.

```pycon
>>> display_name_problem("a" * 51)
'A display name has at most 50 characters.'
>>> display_name_problem("e" + "́" * 5)
'Too many accents on one letter.'
>>> display_name_problem("Ann\nLee")
'A display name cannot contain line breaks or control characters.'
>>> display_name_problem("Official")
'That name is reserved.'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.display.normalize_display_name(text)

Invisible characters dropped, spaces collapsed and trimmed, then NFC.

It does not validate: [`display_name_problem()`](_autosummary/enlace_auth.handles.display.html.md#enlace_auth.handles.display.display_name_problem) does, on this form. It is
idempotent, and linear in the length of *text*.

```pycon
>>> normalize_display_name("Ann‮Lee​")   # bidi override, zero width
'AnnLee'
>>> normalize_display_name("a‍b") == "a‍b"   # a joiner between two
True
>>> normalize_display_name("e​́") == "é"   # NFC after the strip
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.handles.page.html.md

# enlace_auth.handles.page

The platform’s “choose your username” page, for apps without their own step.

`GET /auth/handles/choose?next=<path>` serves it (see
[`make_handle_router()`](_autosummary/enlace_auth.handles.routes.html.md#enlace_auth.handles.routes.make_handle_router)); an app sends a signed-in
person there while `GET /auth/handles/me` says `chosen: false`, and gets them
back at *next*. `/auth/account` links to it (“Your username”) for renames.

It follows the username-ux pattern: the default prefilled with where it came from,
an `@` preview, the availability check as you type (debounced, stale replies
dropped, one `role="status"` line tied to the field), up to three suggestions as
buttons, and one primary button that says what it does (“Continue as @name”).
The rules live on the server: the page prints the server’s words. Same shell and
stylesheet as the other auth pages ([`enlace_auth.auth.pages`](_autosummary/enlace_auth.auth.pages.html.md#module-enlace_auth.auth.pages)), no build step.

### Module Attributes

| [`CHECK_DEBOUNCE_MS`](_autosummary/enlace_auth.handles.page.html.md#enlace_auth.handles.page.CHECK_DEBOUNCE_MS)   | Milliseconds after the last keystroke before the availability check runs.   |
|----------------------------------------------------------------------|-----------------------------------------------------------------------------|

### Functions

| [`render_choose_page`](_autosummary/enlace_auth.handles.page.html.md#enlace_auth.handles.page.render_choose_page)(\*[, next_url, ...])   | The "choose your username" page; *next_url* (already made safe with [`safe_next()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next)) is where it returns to; *cooldown_days* is said on the rename view; *whose* tells the account from any other of the platform without naming it, so a name left unsaved is shown again to the account that typed it only.   |
|--------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|

### enlace_auth.handles.page.CHECK_DEBOUNCE_MS *= 350*

Milliseconds after the last keystroke before the availability check runs.

### enlace_auth.handles.page.render_choose_page(`*`, next_url='/', cooldown_days=30, whose='', lang='en')

The “choose your username” page; *next_url* (already made safe with
[`safe_next()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next)) is where it returns to;
*cooldown_days* is said on the rename view; *whose* tells the account from any
other of the platform without naming it, so a name left unsaved is shown again to
the account that typed it only. *lang* is the page’s language.

```pycon
>>> html = render_choose_page(next_url="/app/?a=1&b=2")
>>> '"/app/?a=1\\u0026b=2"' in html and 'role="status"' in html
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.handles.registry.html.md

# enlace_auth.handles.registry

The handle registry: which account holds which handle, kept unique under a lock.

Two mappings, each a plain `MutableMapping` (a `dict` in tests, the platform’s
file store in production):

- `handles`: uniqueness key -> `{"handle", "account", "at", "released_at"}`,
  public names only. A live entry has `released_at` `None`. A released one keeps
  the name out of reach for *quarantine_seconds*: after a rename it still names its
  old account (who may take it back, and whose old links resolve to the new name);
  after an account deletion its `account` is `None` (the email is erased).
- `owners`: account -> `{"handle", "chosen", "at", "changed_at", "previous"}`.
  `chosen` is `False` for a private default the account has not confirmed: a
  frontend shows its “choose your username” step, and nobody else can see it.

A name is public only while both halves agree: a live `handles` entry naming the
account, and the account’s chosen record naming that key. Writes are ordered so
that an interrupted one leaves at most one half, which every read ignores: never
two owners, never a name freed before its quarantine.

Uniqueness: every write runs under *lock* (a context manager). The default is a
process-local `threading.Lock`; the platform passes [`file_lock()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.file_lock), which holds
across worker processes on one host. A store with a conditional write (S3
`If-None-Match`, a database unique index) is the replacement for a multi-host
deployment.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True, clock=lambda: 0.0)
>>> reg.ensure("ann.lee@example.com")
{'handle': 'ann.lee', 'chosen': False}
>>> reg.ensure("annlee@example.org")["handle"]   # private defaults do not collide
'annlee'
>>> reg.claim("annlee@example.org", "Ann_Music")
{'handle': 'ann_music', 'chosen': True}
>>> reg.account_of("@annmusic")
'annlee@example.org'
>>> reg.handle_of("ann.lee@example.com") is None   # an unconfirmed default is private
True
```

### Functions

| [`file_lock`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.file_lock)(path, \*[, folder])                     | A lock factory over `flock` on *path*: exclusive across processes on a host.   |
|----------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------|
| [`make_handle_registry`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.make_handle_registry)(handles_cfg, \*, ...[, ...]) | The platform's registry, from `[auth.handles]` (a `HandlesConfig`).            |

### Classes

| [`HandleRegistry`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry)(handles, owners, \*[, policy, ...])   | Handles of accounts: assign defaults, claim, rename, release, look up.   |
|-------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------|

### Exceptions

| [`HandleError`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleError)(code, message, \*[, suggestions])   | A handle could not be set.   |
|--------------------------------------------------------------------------------------------------|------------------------------|

### *exception* enlace_auth.handles.registry.HandleError(code, message, `*`, suggestions=())

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A handle could not be set. *code* says why, *message* says it to a person.

Codes: `invalid`, `reserved`, `taken`, `cooldown`, `no-account`,
`exhausted`.

### *class* enlace_auth.handles.registry.HandleRegistry(handles, owners, \*, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'new', 'undefined', 'favicon', 'team', 'home', 'xrpc', 'register', 'guest', 'false', 'abuse', 'auth', 'signin', 'well-known', 'administrator', 'robots', 'contact', 'hostmaster', 'autoconfig', 'webmaster', 'callback', 'login', 'all', 'nobody', 'signout', 'privacy', 'mail', 'www', 'mods', 'check', 'account', 'users', 'accounts', 'superuser', 'static', 'staff', 'admin', 'logout', 'wpad', 'info', 'user', 'system', 'about', 'choose', 'support', 'owner', 'everyone', 'anonymous', 'official', 'search', 'here', 'signup', 'deleted', 'help', 'true', 'admins', 'settings', 'store', 'csrf', 'oauth', 'moderator', 'noreply', 'terms', 'noc', 'you', 'operator', 'apps', 'unknown', 'autodiscover', 'test', 'api', 'null', 'postmaster', 'none', 'security', 'status', 'localhost', 'me', 'docs', 'mailer-daemon', 'removed', 'app', 'root', 'dashboard', 'sysadmin', 'blog', 'mod', 'no-reply'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), lock=None, account_exists=<function HandleRegistry.<lambda>>, quarantine_seconds=7776000.0, rename_cooldown_seconds=2592000.0, stale_grace_seconds=86400.0, screen=None, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Handles of accounts: assign defaults, claim, rename, release, look up.

A default handle (made from the email) is *private* until its account confirms
or changes it: it lives only in the account’s own `owners` record, never in
`handles`. So lookups, the availability check, timings and other accounts’
defaults are all unaffected by it, two accounts may hold the same private
default, and confirming one is an ordinary claim that can find the name taken.
A handle made from an email gives part of the address away, so it is published
only by its owner’s own action (GDPR Art. 25(2); see
`misc/docs/research/general/usernames.md`).

* **Parameters:**
  * **handles** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – uniqueness key -> public name entry (see the module docstring)
  * **owners** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – account -> its handle record
  * **policy** ([`HandlePolicy`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy)) – the rules ([`HandlePolicy`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy))
  * **lock** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]]) – a zero-argument factory of a context manager held around writes
  * **account_exists** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – whether an account exists; checked under the lock, so
    nothing is written for an account deleted meanwhile
  * **quarantine_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – how long a released public name stays out of others’
    reach (a renamed one redirects meanwhile)
  * **rename_cooldown_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – the least time between two public names (the
    first choice is free)
  * **stale_grace_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – how long after first seeing it [`sweep()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.sweep)
    leaves an entry an interrupted claim left behind (so a retry, or a
    repair of a damaged record, still finds it)
  * **screen** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]]) – `handle -> reason or None`; a claim the screen flags is held
    for an admin’s review instead of published (see
    [`screen`](_autosummary/enlace_auth.handles.screen.html.md#module-enlace_auth.handles.screen)). `None` screens nothing.
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – the time, in epoch seconds

#### account_of(handle)

The account holding *handle* publicly (any spelling of it), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### admin_release(account, `*`, block=False, reason='')

An admin takes *account*’s public handle away: the account goes back to
a private default (which it can confirm, or replace, as on its first
visit; the cooldown does not apply to that choice).

The released name is held from everyone, the account included, for the
quarantine (it does not redirect), or with *block* until [`unblock()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.unblock).
The account sees a `released` notice. Returns the account’s new record,
or `None` if it has no public handle. Raises [`HandleError`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleError).

Order: the name stops being the account’s first (alone, the account looks
unconfirmed and gets a new default on its next visit), then the record.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### admin_rename(account, wanted, `*`, skip_reserved=False, take_quarantined=False, block_old=False, reason='')

An admin gives *account* the public handle *wanted*.

Never subject to the cooldown, and it does not start one: the account can
still change the name itself as if the admin had not. Never takes a name
another account holds publicly. The account sees a notice (see
[`notice_of()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.notice_of)) naming the old and new names and *reason*.

* **Parameters:**
  * **skip_reserved** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a reserved name (`admin`, a group’s name)
  * **take_quarantined** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a name another account renamed away from,
    or a deleted account’s, while it is still in quarantine
  * **block_old** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – a moderation rename: the old public name is blocked for
    everyone (it neither redirects nor frees) until [`unblock()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.unblock)
  * **reason** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – shown to the account in the notice
* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("a@example.com", "rude")
>>> reg.admin_rename("a@example.com", "polite", block_old=True)
{'handle': 'polite', 'chosen': True}
>>> reg.is_free("rude"), reg.resolve("rude")
(False, None)
>>> reg.notice_of("a@example.com")["kind"]
'renamed'
```

#### approve(account)

Publish the name *account* chose and the screen held. The cooldown was
checked when it was chosen, so it is not checked again; the approval
counts as the account’s own change. The account sees an `approved`
notice. Raises [`HandleError`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleError) `no-review`.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### block(handle, `*`, reason='')

Block *handle* for everyone (no one can claim it, and it never frees)
until [`unblock()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.unblock); return whether it was newly blocked.

For a name nobody holds publicly: a free one, one in quarantine (its
account loses it), or one an interrupted moderation rename left
unblocked. A name someone holds publicly is refused: rename that
account first ([`admin_rename()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.admin_rename) with *block_old*).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### blocked()

`[{"handle", "at", "reason"?}]`: the names an admin blocked.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### check(wanted, `*`, account=None)

What a “choose your username” field shows while the person types.

`{"handle", "available", "problem", "code", "suggestions"}`: *handle* is
the normalised form (show it as the preview), *problem* a sentence or
`None`, *code* one of [`HandleError`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleError)’s codes or `None`.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("thorwhalen@example.com", "thorwhalen")
>>> reg.check("Thor.Whalen")["suggestions"]
['thor.whalen1', 'thor.whalen2', 'thor.whalen3']
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### claim(account, wanted, `*`, force=False, still=None)

Publish *wanted* as *account*’s handle (also: confirm its default).

The first public name is free; changing it waits
*rename_cooldown_seconds* after the last change, and the old name stays
with the account for the quarantine (it redirects). Raises
[`HandleError`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleError); a `taken` one carries suggestions.

*force* is [`admin_rename()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.admin_rename) with every override (reserved names,
quarantined names), kept for existing callers; an admin should name the
overrides it means.

*still* is asked under the lock, beside whether the account is there: whether
who asks is still signed in, say. The address may be somebody else’s by now.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### dismiss_notice(account)

Forget *account*’s notice (it has read it); return whether there was one.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### ensure(account, `*`, missing_ok=False)

The handle record of *account*, giving it a private default if needed.

The default is the email’s local part, then `1`, `2` … until a name no
one holds publicly ([`candidates()`](_autosummary/enlace_auth.handles.core.html.md#enlace_auth.handles.core.candidates)). A private
default that someone has since published is replaced by the next one. An
account that does not exist gets nothing: `None` with *missing_ok*, else
[`HandleError`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleError) `no-account`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### handle_of(account)

The public handle of *account*: `None` until it has confirmed one.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### handles_of(accounts)

`{account: handle}` for each of *accounts* with a public handle.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### is_free(handle, `*`, account=None)

Whether *handle* could be claimed by *account* (by anyone, if `None`).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### notice_of(account)

The last admin change to *account*’s handle, until the account
dismisses it: `{"kind": "renamed" | "released", "from", "to", "at",
"reason"?}`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### pending_of(account)

The name *account* chose that waits for an admin’s review:
`{"handle", "at"}`, or `None`. (The screen’s reason is for admins.)

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### pending_reviews()

`[{"account", "handle", "at", "reason", "current"}]`: every name held
for review, oldest first.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### record_of(account)

`{"handle", "chosen"}` of *account*, for the account itself.

`chosen` is true only while the name is really published (so a write
interrupted half-way shows as not chosen, and the account confirms again).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### reject(account, `*`, reason='', block=False)

Refuse the name *account* chose and the screen held; return whether
there was one. It does not count against the account’s cooldown. The
account sees a `rejected` notice; with *block* the name is blocked for
everyone, else it is free again.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### release_account(account)

Forget *account*’s handles (the account is being deleted); return 1 or 0.

Its public name, and the names it renamed away from, stay out of others’
reach for the quarantine with no account attached (the email is erased);
then they are free. An entry an interrupted claim left behind (which never
made a name public) is deleted, so no entry keeps the email. Only entries
that name this account are touched, and the record goes last, so an
interrupted release never frees a name early.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### resolve(handle)

`{"handle": current}` for *handle*, following a recent rename.

A name its account renamed away from, still in quarantine, resolves to that
account’s current handle with `"renamed_from"`; a deleted account’s name,
a private default, or an unknown one resolves to `None`.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("a@example.com", "first")
>>> _ = reg.claim("a@example.com", "second", force=True)
>>> reg.resolve("FIRST")
{'handle': 'second', 'renamed_from': 'first'}
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### sweep()

Remove released entries whose quarantine is over, and entries an
interrupted claim left behind (which name an account but were never
public) *stale_grace_seconds* after a sweep first saw them; return how
many were removed.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### unblock(handle)

Lift an admin’s block on *handle* (it becomes free); return whether it
was blocked.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### writing()

Held for a change of what goes with the handles. Not reentrant.

* **Return type:**
  [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)

### enlace_auth.handles.registry.file_lock(path, `*`, folder=False)

A lock factory over `flock` on *path*: exclusive across processes on a host.

*path* is a file, or with *folder* a directory (one there is anyway): then a command
an operator runs as another user leaves no lock file that the platform may not open.
Either is made when missing. For a local filesystem: Linux over NFS cannot lock a
directory, and other network filesystems lock on one host only.

Each call returns a fresh context manager. Without `fcntl` (Windows) it falls
back to a process-local lock. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.handles.registry.make_handle_registry(handles_cfg, `*`, store_factory, store_root, account_exists, groups=(), lock=None)

The platform’s registry, from `[auth.handles]` (a `HandlesConfig`).

The two mappings are the platform store’s `handles` and `handle_owners`, and
the lock is a `flock` on `<store_root>/handles.lock`, so the gunicorn
workers of one host agree (pass *lock* for stores shared across hosts). The
names of *groups* (`[auth.groups]`) are reserved too, so no account can be
called `@family`.

* **Return type:**
  [`HandleRegistry`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry)


# _autosummary/enlace_auth.handles.routes.html.md

# enlace_auth.handles.routes

`/auth/handles/*`: the signed-in user’s handle, the availability check, lookups.

Every route needs a signed-in account (a handle is public to the platform’s users,
not to the open web) and none of them ever returns an email.

- `GET  /auth/handles/me` -> `{"handle", "chosen"}`; assigns the default on
  first call. While `chosen` is false, a frontend offers its “choose your
  username” step.
- `GET  /auth/handles/choose?next=<path>` -> the platform’s “choose your
  username” page ([`page`](_autosummary/enlace_auth.handles.page.html.md#module-enlace_auth.handles.page)), for apps without their own
  step; a signed-out visitor is sent to sign in first.
- `GET  /auth/handles/check?handle=<typed>` -> `{"handle", "available",
  "problem", "code", "suggestions"}`. Called as the person types.
- `POST /auth/handles/me` body `{"handle"}` -> `{"handle", "chosen"}`; posting
  the current handle confirms it. Errors are `{"detail": {"code", "message",
  "suggestions"}}` with 409 (taken), 429 (cooldown) or 422 (invalid, reserved).
  Under `/auth/`, so the platform’s double-submit CSRF check covers it.
- `GET  /auth/handles/{handle}` -> `{"handle"}` or `{"handle",
  "renamed_from"}` (a recent rename), plus `"display_name"` when the account
  has one; 404 when no account holds it publicly.
- `PUT  /auth/handles/me/display-name` body `{"display_name"}` ->
  `{"display_name"}` (the stored form; empty clears it), 422 with
  `{"detail": {"code": "invalid", "message"}}` when refused. `GET /me` also
  returns `"display_name"` once the account has one (its own; others see it
  only once its handle is public).
- `POST /me` answers **409** `{"detail": {"code": "review", "message",
  "suggestions": [], "pending": {"handle", "at"}}}` when the name is held for an
  admin’s review (it matched the offensive-words lists, or reads as the platform
  speaking): an error status, so a client unaware of the code shows the message.
  The account keeps its current name, nobody else can take the held one, and
  `GET /me` carries `"pending": {"handle", "at"}` until an admin decides
  (then a `notice` of kind `approved` or `rejected`). The check answers
  `available: true, code: "review"` and a `note` (`problem` stays null).
- `GET /me` also carries `"notice"` after an admin renamed the account or
  took its name away: `{"kind": "renamed" | "released", "from", "to", "at",
  "reason"?}`; show it once, then `DELETE /auth/handles/me/notice`.

Every route but `GET /me` is rate-limited per account (429): the check and the
lookup at *check_limit* per *check_window_seconds*, a claim at *claim_limit*.

### Functions

| [`make_handle_router`](_autosummary/enlace_auth.handles.routes.html.md#enlace_auth.handles.routes.make_handle_router)(\*, registry, signing_key)   | Build the `/auth/handles` router over *registry*.   |
|--------------------------------------------------------------------------------------------------|-----------------------------------------------------|

### enlace_auth.handles.routes.make_handle_router(`*`, registry, signing_key, display_names=None, rate_limiter=None, check_limit=120, check_window_seconds=60.0, claim_limit=20, cookie_domain=None, signed_in=None)

Build the `/auth/handles` router over *registry*.

*rate_limiter* (`allow(key, *, limit, window)`) bounds the availability
check and the lookup to *check_limit* calls per account per
*check_window_seconds*, and claims, and display-name changes, each to
*claim_limit*; the default counts in memory, per process. Without
*display_names* there is no display-name route and `/me` carries none.
*cookie_domain* (`[auth] cookie_domain`) lets the choose page return to an
app on a sibling subdomain, as the other auth pages do. *signing_key* makes the
mark by which the choose page knows whose an unsaved name is.

*signed_in* says whether the request’s own session is still there. A change asks it
once the body has come, and again under the registry’s lock: by then the account may
be deleted, and its address somebody else’s.

* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.handles.screen.html.md

# enlace_auth.handles.screen

Screening handles for offensive or misleading names: flag, never refuse.

A name the screen flags is **held for a moderator’s review** instead of being
refused (see [`claim()`](_autosummary/enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.claim)): word
lists over-match (the Scunthorpe problem), and a refusal would teach people to
spell around the list. The match is narrow on purpose:

- **whole tokens** after removing accents and the look-alike fold, never
  substrings: the name is split on `._-` and, separately, on digit runs, and
  each piece, each run of adjacent pieces (for multi-word entries) and the whole
  name are compared to the word lists. So `sussex` and `scunthorpe` pass,
  while `sh1t` and `big.shit` are flagged. Entries shorter than three letters
  match only a whole name;
- **a few words that read as the platform speaking** (`admin`, `official`
  …), plus any the platform adds (its brand), as a token or at the start or end
  of the name (`officialthor`; `badminton` passes);
- **an allowlist** for false positives (`pau`, `del`: names in some language).

The word lists are LDNOOBW’s Latin-script lists (CC-BY-4.0, see
`data/offensive/NOTICE`), pinned in the package. Non-Latin lists are left out:
handles are ASCII. A private default made from an email is never screened (it is
seen by nobody); confirming it is a claim, and is. Only `0`, `1` and `i`
are folded as look-alikes, as in the uniqueness key: `fvck` passes. The screen
is a first filter for admins, not a guarantee.

```pycon
>>> screen = default_screen()
>>> screen("thorwhalen") is None
True
>>> screen("scunthorpe") is None   # a substring is not a token
True
>>> screen("sh1t")
'a word on the offensive-words list'
>>> screen("official.thor")
'it reads as the platform speaking'
```

### Module Attributes

| [`DEFAULT_LANGUAGES`](_autosummary/enlace_auth.handles.screen.html.md#enlace_auth.handles.screen.DEFAULT_LANGUAGES)   | handles are ASCII).                                                        |
|----------------------------------------------------------------------|----------------------------------------------------------------------------|
| [`DEFAULT_SUBSTRINGS`](_autosummary/enlace_auth.handles.screen.html.md#enlace_auth.handles.screen.DEFAULT_SUBSTRINGS)  | Substrings that read as the platform speaking, flagged anywhere in a name. |
| [`DEFAULT_ALLOW`](_autosummary/enlace_auth.handles.screen.html.md#enlace_auth.handles.screen.DEFAULT_ALLOW)       | List entries that are also ordinary name parts in some language.           |

### Functions

| [`default_screen`](_autosummary/enlace_auth.handles.screen.html.md#enlace_auth.handles.screen.default_screen)(\*[, languages, extra_words, ...])   | The platform's screen: the shipped lists plus what config adds.       |
|------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| [`load_words`](_autosummary/enlace_auth.handles.screen.html.md#enlace_auth.handles.screen.load_words)([languages])                             | The shipped list entries of *languages* (one per line, as published). |

### Classes

| [`Screen`](_autosummary/enlace_auth.handles.screen.html.md#enlace_auth.handles.screen.Screen)([words, substrings, allow])   | A callable that says why a handle should be reviewed, or `None`.   |
|---------------------------------------------------------------------------------------|--------------------------------------------------------------------|

### enlace_auth.handles.screen.DEFAULT_ALLOW *= frozenset({'con', 'cu', 'del', 'gat', 'hol', 'pau', 'pis', 'pot'})*

List entries that are also ordinary name parts in some language.

### enlace_auth.handles.screen.DEFAULT_LANGUAGES *= ('en', 'es', 'fr', 'de', 'it', 'pt', 'nl')*

handles are ASCII).

* **Type:**
  The LDNOOBW lists shipped (Latin script

### enlace_auth.handles.screen.DEFAULT_SUBSTRINGS *= frozenset({'admin', 'moderator', 'official', 'security', 'staff', 'support'})*

Substrings that read as the platform speaking, flagged anywhere in a name.

### *class* enlace_auth.handles.screen.Screen(words=frozenset(), substrings=frozenset(), allow=frozenset())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

A callable that says why a handle should be reviewed, or `None`.

* **Parameters:**
  * **words** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – list entries, matched as whole tokens or runs of adjacent
    tokens (folded on build); entries shorter than `MIN_TOKEN_LENGTH`
    match only the whole name
  * **substrings** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – matched as a whole token, or at the start or end of the
    name without separators (`officialthor`; `badminton` passes)
  * **allow** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – never flagged, as a list entry or as the whole name (folded)

### enlace_auth.handles.screen.default_screen(`*`, languages=('en', 'es', 'fr', 'de', 'it', 'pt', 'nl'), extra_words=(), substrings=frozenset({'admin', 'moderator', 'official', 'security', 'staff', 'support'}), extra_substrings=(), allow=frozenset({'con', 'cu', 'del', 'gat', 'hol', 'pau', 'pis', 'pot'}), extra_allow=())

The platform’s screen: the shipped lists plus what config adds.

```pycon
>>> s = default_screen(extra_substrings=["acme"], extra_allow=["sh1t"])
>>> s("acme.helpdesk"), s("sh1t")
('it reads as the platform speaking', None)
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.handles.screen.load_words(languages=('en', 'es', 'fr', 'de', 'it', 'pt', 'nl'))

The shipped list entries of *languages* (one per line, as published).

* **Return type:**
  [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)


# _autosummary/enlace_auth.handles.texts.html.md

# enlace_auth.handles.texts

What the “choose your username” page says, in English and French.

Same shape as [`enlace_auth.passkeys.texts`](_autosummary/enlace_auth.passkeys.texts.html.md#module-enlace_auth.passkeys.texts): one dictionary per language, and
English where a text is missing. The page’s script fills in `{name}`, `{note}` and
the like. What the server refuses a name with is in [`enlace_auth.signup.texts`](_autosummary/enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts).

### Functions

| [`texts_for`](_autosummary/enlace_auth.handles.texts.html.md#enlace_auth.handles.texts.texts_for)(lang)   | Every text of the page in *lang*.   |
|--------------------------------------------------------------------|-------------------------------------|

### enlace_auth.handles.texts.texts_for(lang)

Every text of the page in *lang*.

```pycon
>>> texts_for("fr")["cancel"], texts_for("de")["cancel"]
('Annuler', 'Cancel')
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.locks.html.md

# enlace_auth.locks

One lock for a “read, check, write back” that several processes may do at once.

The file stores have no compare-and-set, so whoever rewrites a record from a copy
holds a lock from the read to the write. Imports nothing from enlace_auth.

### Functions

| [`file_lock`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.file_lock)(path, \*[, folder])             | A lock factory over `flock` on *path*: exclusive across processes on a host.                                            |
|--------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------|
| [`striped_file_locks`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.striped_file_locks)(folder, \*[, stripes]) | `lock(name)`, a [`file_lock()`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.file_lock) for *name* out of a fixed set in *folder*. |
| [`thread_lock`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.thread_lock)()                             | A lock factory that holds within this process only.                                                                     |

### enlace_auth.locks.file_lock(path, `*`, folder=False)

A lock factory over `flock` on *path*: exclusive across processes on a host.

*path* is a file, or with *folder* a directory (one there is anyway): then a command
an operator runs as another user leaves no lock file that the platform may not open.
Either is made when missing. For a local filesystem: Linux over NFS cannot lock a
directory, and other network filesystems lock on one host only.

Each call returns a fresh context manager. Without `fcntl` (Windows) it falls
back to a process-local lock. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.locks.striped_file_locks(folder, `*`, stripes=64)

`lock(name)`, a [`file_lock()`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.file_lock) for *name* out of a fixed set in *folder*.

Two names may share one, so never hold two at once.

```pycon
>>> import tempfile
>>> lock = striped_file_locks(tempfile.mkdtemp())
>>> with lock("ann@example.com/notes/"):
...     pass
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.locks.thread_lock()

A lock factory that holds within this process only. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]


# _autosummary/enlace_auth.oauth_rules.html.md

# enlace_auth.oauth_rules

The stateless rules of the OAuth 2.1 authorization server, importable alone.

PKCE S256 verification, redirect-URI vetting, refresh-token hashing and the RS256
signing key: the security-critical checks a second gateway would otherwise copy
and let drift (i2mint/enlace_auth#98). No web framework is imported here;
`OAuthKeys` needs `cryptography` and `joserfc` (the `oauth` extra), on
first use. [`enlace_auth.auth.oauth_server`](_autosummary/enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server) uses these same functions.

```pycon
>>> import base64, hashlib
>>> verifier = "a" * 43
>>> challenge = b64url(hashlib.sha256(verifier.encode()).digest())
>>> verify_pkce_s256(verifier, challenge), verify_pkce_s256("b" * 43, challenge)
(True, False)
>>> len(hash_refresh("token")), hash_refresh("token") == hash_refresh("token")
(64, True)
```

### Functions

| [`b64url`](_autosummary/enlace_auth.oauth_rules.html.md#enlace_auth.oauth_rules.b64url)(raw)                                       | URL-safe base64 without padding (the PKCE / JOSE encoding).                |
|----------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------|
| [`hash_refresh`](_autosummary/enlace_auth.oauth_rules.html.md#enlace_auth.oauth_rules.hash_refresh)(token)                               | Storage key for a refresh token — the token itself is never persisted.     |
| [`redirect_uri_problem`](_autosummary/enlace_auth.oauth_rules.html.md#enlace_auth.oauth_rules.redirect_uri_problem)(uri, \*[, https_hosts, ...]) | Why *uri* is not an acceptable registered redirect URI, or `None`.         |
| [`verify_pkce_s256`](_autosummary/enlace_auth.oauth_rules.html.md#enlace_auth.oauth_rules.verify_pkce_s256)(verifier, challenge)             | True iff `BASE64URL(SHA256(verifier)) == challenge` (PKCE S256, RFC 7636). |

### Classes

| [`OAuthKeys`](_autosummary/enlace_auth.oauth_rules.html.md#enlace_auth.oauth_rules.OAuthKeys)(key_dir)   | The server's RSA signing key — persisted, exposed as a JWKS.   |
|-----------------------------------------------------------------------|----------------------------------------------------------------|

### *class* enlace_auth.oauth_rules.OAuthKeys(key_dir)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The server’s RSA signing key — persisted, exposed as a JWKS.

Generates a 2048-bit RSA key on first use under *key_dir* (`private_key.pem`,
mode 0600) and reuses it thereafter, so tokens stay verifiable across restarts.
Signs JWTs (RS256) and publishes the public half as a one-key JWKS for the
connector’s verifier to fetch.

### enlace_auth.oauth_rules.b64url(raw)

URL-safe base64 without padding (the PKCE / JOSE encoding).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.oauth_rules.hash_refresh(token)

Storage key for a refresh token — the token itself is never persisted.

Refresh tokens are long-lived credentials. Storing them verbatim would make a
read of the store (a backup, a stray `cat`, a misconfigured store API) a
credential dump. Hashing means the store holds only something that can
*recognise* a token presented back to us, never mint one.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.oauth_rules.redirect_uri_problem(uri, `*`, https_hosts=None, allow_loopback=True, allow_private_schemes=True)

Why *uri* is not an acceptable registered redirect URI, or `None`.

Follows OAuth 2.1 / RFC 8252 for public clients: an absolute URI with no
fragment; `https` for web clients; plain `http` only on a loopback host
(native apps on a local port); private-use schemes (`cursor://...`) are
allowed for native apps; script- and local-content schemes never are.
Registration is anonymous, so this is the only gate on where an
authorization code can be sent.

*https_hosts*, when given, narrows `https` redirects to those hosts (a
gateway whose clients are known); it does not touch the other kinds, so a
server that wants only those hosts also passes *allow_loopback* False (no
loopback `http`) and *allow_private_schemes* False (no `cursor://`).

```pycon
>>> redirect_uri_problem("cursor://cb", allow_private_schemes=False)
"redirect_uri scheme 'cursor' is not allowed here"
```

```pycon
>>> redirect_uri_problem("https://claude.ai/api/mcp/auth_callback") is None
True
>>> redirect_uri_problem("http://127.0.0.1:8765/cb", allow_loopback=False)
'plain-http redirect_uri is only allowed on a loopback host'
>>> redirect_uri_problem("https://evil.example/cb", https_hosts=["claude.ai"])
"redirect_uri host 'evil.example' is not one this server accepts"
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.oauth_rules.verify_pkce_s256(verifier, challenge)

True iff `BASE64URL(SHA256(verifier)) == challenge` (PKCE S256, RFC 7636).

Either comes from the client: one with a character outside ASCII matches nothing.

```pycon
>>> verify_pkce_s256("é" * 43, "x"), verify_pkce_s256("a" * 43, "é")
(False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.passkeys.html.md

# enlace_auth.passkeys

Passkeys (WebAuthn): sign-in, a step-up confirmation, and a per-account requirement.

Turned on by `[auth.passkeys] enabled = true` (py_webauthn does the WebAuthn
checks). Four pieces, one boundary:

1. **Add passkeys to any account** from `/auth/account`: several per account,
   each named and removable, a notice mailed on each change
   (`/auth/passkeys/register/*`, `DELETE /auth/passkeys/{id}`).
2. **Sign in with a passkey**, including autofill on the sign-in page’s email
   field (`/auth/passkeys/login/*`). The email code stays the way back in.
3. **Step-up**: an app asks the signed-in user to confirm one described action
   with a passkey and gets a single-use, short-lived proof that its backend (or
   a connector’s) redeems before acting (`/auth/passkeys/step-up/*`).
4. **Policy**: `[auth.passkeys] required` lists accounts (emails, `@group`,
   `@admins`) that must sign in with a passkey once they have
   `enforce_from` of them. Enforced in `open_session`, which every sign-in
   path goes through.

The logic is in [`enlace_auth.passkeys.core`](_autosummary/enlace_auth.passkeys.core.html.md#module-enlace_auth.passkeys.core) (no web framework), the HTTP
surface in [`enlace_auth.passkeys.routes`](_autosummary/enlace_auth.passkeys.routes.html.md#module-enlace_auth.passkeys.routes), the browser side in
`passkeys.js` (served at `/auth/passkeys/passkeys.js`).

### Classes

| [`PasskeyPolicy`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyPolicy)(required, count[, ...])        | Which accounts must sign in with a passkey.                                |
|-----------------------------------------------------------------------------------------------|----------------------------------------------------------------------------|
| [`PasskeyService`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyService)(credentials, \*, signing_key) | Register, sign in, step up, redeem and remove passkeys.                    |
| [`RelyingParty`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.RelyingParty)(id, name[, origins])            | Who the passkeys belong to: the RP ID, its display name, accepted origins. |

### Exceptions

| [`PasskeyError`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyError)   | A passkey request that cannot be honoured; the message is safe to show.   |
|-----------------------------------------------------------------|---------------------------------------------------------------------------|

### *exception* enlace_auth.passkeys.PasskeyError

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A passkey request that cannot be honoured; the message is safe to show.

### *class* enlace_auth.passkeys.PasskeyPolicy(required, count, enforce_from=2, synced=<function PasskeyPolicy.<lambda>>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Which accounts must sign in with a passkey.

*required* holds account keys (lower-case, every spelling already listed).
The rule applies to an account once it has *enforce_from* passkeys, or one
synced passkey (*synced*: it is on every device of its keychain); below
that it may still sign in by its other methods, so it can enrol (a lockout
guard: one lost device must not lock an account out).

```pycon
>>> p = PasskeyPolicy(frozenset({"a@x.io"}), count=lambda e: 2, enforce_from=2)
>>> p.refusal("a@x.io", "password") is not None, p.refusal("a@x.io", "passkey")
(True, None)
>>> one = PasskeyPolicy(frozenset({"a@x.io"}), count=lambda e: 1)
>>> one.refusal("a@x.io", "password")  # below enforce_from: not yet
>>> p.refusal("b@x.io", "password")
```

#### enforced(email)

True when *email* is required to use a passkey right now.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### refusal(email, method)

`None` to admit a sign-in by *method*, else the reason to refuse.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.passkeys.PasskeyService(credentials, \*, signing_key, usage=None, claim_once=None, challenge_ttl=300, proof_ttl=120, request_ttl=900, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Register, sign in, step up, redeem and remove passkeys.

* **Parameters:**
  * **credentials** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – credential records, `sha256(id) hex -> dict`.
  * **signing_key** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the platform’s HMAC key (challenges, proofs, user handles).
  * **usage** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)]) – `sha256(id) hex -> {sign_count, last_used_at}` (default: a dict).
  * **claim_once** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `claim(sha256 hex) -> bool`, True once per key; spends
    challenges and proofs (default: `memory_claim()`).
  * **request_ttl** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – lifetimes in seconds (a
    backend’s step-up request must outlive a sign-in on the way).
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – `() -> epoch seconds`; tests pass a fake.

#### count(email, `*`, rp_id=None, purpose=None)

How many general passkeys *email* has (for *rp_id*, if given).

A purpose-bound one cannot sign in, so it does not count toward the
passkey-required policy; pass *purpose* to count those instead.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### describe(key, record)

The public view of one passkey (no key material).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### list(email, \*, purpose=<object object>)

The passkeys of *email*, oldest first (of one *purpose*, if given).

Listing one purpose adds each credential’s id and COSE public key
(base64url), so a verifier that checks assertions itself can pin them.

* **Return type:**
  [`list`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyService.list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### login(credential, rp)

Verify a sign-in assertion; return the account it signs in.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### login_options(rp)

`PublicKeyCredentialRequestOptionsJSON` for a sign-in by any passkey.

No `allowCredentials`: the authenticator offers the account’s passkey
(and the browser can show it in the email field’s autofill).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### login_with(credential, rp)

[`login()`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyService.login), and the key in `credentials` of the passkey that did it.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### proofs

Proofs and requests, shared with any other step-up method.

#### records(email=None, \*, rp_id=None, purpose=<object object>)

`(key, record)` of every readable credential (of *email*, if given).

With *rp_id*, only the credentials made for that relying party: a passkey
made for another RP ID can no longer sign in, so it must not count.
With *purpose*, only those of that purpose (`None`: the general ones).
A damaged record is skipped, never raised: the store is hand-editable.

* **Return type:**
  [`list`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyService.list)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]]

#### redeem(proof, action, `*`, email, audience=None, methods=None, purpose=None)

Spend a step-up proof for *action* by *email*; return what it proves.

`{email, action, audience, verified_at, method, passkey}`. Raises
[`PasskeyError`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyError) for a forged, expired, spent, other-action,
other-account or other-audience proof, one confirmed by a method outside
*methods*, or one whose passkey has since been removed. The caller names
the account it expects, so “someone confirmed” can never pass for “the
owner confirmed”.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### register(email, credential, rp, `*`, name='', purpose=None, not_before=0)

Verify a registration answer and store the passkey; return its view.

*purpose* must be the one the options were made for (the challenge
commits to it). *not_before* is when the account was made: its passkeys are
never dated earlier, whatever the clock did since (`made_at()`).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### registration_options(email, rp, `*`, purpose=None, label='')

`PublicKeyCredentialCreationOptionsJSON` for adding a passkey to *email*.

A discoverable credential with user verification (a passkey proper),
excluding the account’s existing ones of the same purpose so a device is
not enrolled twice. With *purpose* (#97) the credential gets a user
handle of its own and the system sheet’s name is *label* (“Start a job
on my Mac”), so the person recognises it at the tap.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### remove(email, key)

Remove the passkey *key* of *email*; return its view, or None.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### remove_account(email)

Remove every passkey of *email*; return how many went.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### step_up(email, action, credential, rp, `*`, audience=None, purpose=None)

Verify a step-up for *action*; return `{proof, action, expires_in}`.

With *audience* (a step-up a backend requested), the challenge must have
committed to it and the proof redeems only where it is named. The passkey
used must be of *purpose* (`None`: a general one).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### step_up_options(email, action, rp, `*`, audience=None, purpose=None)

Request options for confirming *action* with one of *email*’s passkeys.

The challenge commits to the action and the audience. Only passkeys of
*purpose* are offered (`None`: the general ones, never a purpose-bound
one). Raises [`PasskeyError`](_autosummary/enlace_auth.passkeys.html.md#enlace_auth.passkeys.PasskeyError) when the account has none.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### synced(email, `*`, rp_id=None)

Whether one of *email*’s passkeys is synced (backed up by its provider).

A synced passkey lives on every device of its keychain (iCloud Keychain,
Google Password Manager), so losing one device does not lose it.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### user_handle(email, purpose=None)

The WebAuthn user handle of an account: opaque, stable, 32 bytes.

A purpose-bound passkey gets a handle of its own, so an authenticator
keeps it beside the account’s sign-in passkey instead of replacing it.

* **Return type:**
  [`bytes`](https://docs.python.org/3/builtins/stdtypes.html#bytes)

### *class* enlace_auth.passkeys.RelyingParty(id, name, origins=tuple())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Who the passkeys belong to: the RP ID, its display name, accepted origins.

The RP ID is a host name every accepted origin is on or under, so one
passkey covers every app served from those origins.

```pycon
>>> rp = RelyingParty("example.com", "Example", ("https://apps.example.com",))
>>> RelyingParty("example.com", "x", ("https://evil.com",))
Traceback (most recent call last):
  ...
ValueError: origin 'https://evil.com' is not on 'example.com' or a subdomain of it
```

#### *classmethod* for_origin(origin, `*`, rp_id=None, name=None)

The relying party of one origin (RP ID: its host, unless given).

```pycon
>>> RelyingParty.for_origin("https://apps.example.com/").id
'apps.example.com'
```

### Modules

| [`core`](_autosummary/enlace_auth.passkeys.core.html.md#module-enlace_auth.passkeys.core)     | Passkey ceremonies, the step-up proof, and the passkey-required policy.      |
|--------------------------------------------------------------------------------------------|------------------------------------------------------------------------------|
| [`pages`](_autosummary/enlace_auth.passkeys.pages.html.md#module-enlace_auth.passkeys.pages)   | The passkey markup on the sign-in and account pages.                         |
| [`routes`](_autosummary/enlace_auth.passkeys.routes.html.md#module-enlace_auth.passkeys.routes) | `/auth/passkeys/*`: add, list and remove passkeys; sign in; step up; redeem. |
| [`texts`](_autosummary/enlace_auth.passkeys.texts.html.md#module-enlace_auth.passkeys.texts)   | The passkey screens' copy and notification mails, in English and French.     |


# _autosummary/enlace_auth.passkeys.core.html.md

# enlace_auth.passkeys.core

Passkey ceremonies, the step-up proof, and the passkey-required policy.

No web framework here: [`PasskeyService`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyService) takes and returns JSON-ready
values, so the HTTP router, the CLI and a test drive the same code. The WebAuthn
checks themselves are py_webauthn’s (BSD-3-Clause, a dependency), imported on
first use so a platform that never turns passkeys on never loads it.

Three ceremonies, one challenge format. A challenge is 40 bytes:
`nonce(16) | expiry(8) | mac(16)`, the mac an HMAC of the purpose, the account
and (for a step-up) the action, under the platform’s signing key. Nothing is
stored when a challenge is issued (the sign-in page asks for one on every view);
the answer carries it back inside `clientDataJSON`, the server recomputes the
mac from what it expects, and spends the challenge once through *claim_once*.
So a step-up challenge commits to the action: an answer signed for one action
cannot be presented for another.

A verified step-up returns a **proof**: a signed token, valid for
`proof_ttl` seconds, that names the account, the action and (for a step-up a
backend requested) the audience. An app or a connector backend redeems it once
([`PasskeyService.redeem()`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyService.redeem)), stating the action it is about to perform; a
proof for another action or audience, an expired one or a spent one is refused.
Proofs and requests are method-agnostic ([`enlace_auth.auth.step_up`](_autosummary/enlace_auth.auth.step_up.html.md#module-enlace_auth.auth.step_up)); the
passkey is one method that mints them.

Records. A credential is stored under `sha256(credential id)` (hex, a safe
file name) as `{email, credential_id, public_key, user_handle, name,
created_at, device_type, backed_up, transports}`. Its use (`sign_count`,
`last_used_at`) is kept in a second mapping, so a sign-in that races a removal
writes an orphan usage record, never a resurrected credential. The WebAuthn user
handle is `HMAC(signing key, email)`: opaque, stable, and kept on each
credential so a sign-in compares against what was registered.

### Functions

| [`b64url`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.b64url)(data)                     | Unpadded base64url, the encoding WebAuthn JSON uses.                                                                                                   |
|-----------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`clean_action`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.clean_action)(action)             | The action text of a step-up, checked: 1..300 printable characters.                                                                                    |
| [`clean_name`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.clean_name)(name)                 | A passkey's display name: printable, at most 60 characters, never empty.                                                                               |
| [`memory_claim`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.memory_claim)(\*[, keep_seconds]) | `claim(key) -> bool`: True the first time a key is claimed, then False.                                                                                |
| [`passkey_key`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.passkey_key)(credential_id)       | The store key (and public id) of a credential: sha256 of its raw id, hex.                                                                              |
| [`required_accounts`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.required_accounts)(entries)       | Lower-cased account keys from already-expanded entries.                                                                                                |
| [`unb64url`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.unb64url)(text)                   | Inverse of [`b64url()`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.b64url); raises [`PasskeyError`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyError) on garbage. |

### Classes

| [`PasskeyPolicy`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyPolicy)(required, count[, ...])        | Which accounts must sign in with a passkey.                                |
|-----------------------------------------------------------------------------------------------|----------------------------------------------------------------------------|
| [`PasskeyService`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyService)(credentials, \*, signing_key) | Register, sign in, step up, redeem and remove passkeys.                    |
| [`RelyingParty`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.RelyingParty)(id, name[, origins])            | Who the passkeys belong to: the RP ID, its display name, accepted origins. |

### Exceptions

| [`PasskeyError`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyError)   | A passkey request that cannot be honoured; the message is safe to show.   |
|-----------------------------------------------------------------|---------------------------------------------------------------------------|

### *exception* enlace_auth.passkeys.core.PasskeyError

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A passkey request that cannot be honoured; the message is safe to show.

### *class* enlace_auth.passkeys.core.PasskeyPolicy(required, count, enforce_from=2, synced=<function PasskeyPolicy.<lambda>>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Which accounts must sign in with a passkey.

*required* holds account keys (lower-case, every spelling already listed).
The rule applies to an account once it has *enforce_from* passkeys, or one
synced passkey (*synced*: it is on every device of its keychain); below
that it may still sign in by its other methods, so it can enrol (a lockout
guard: one lost device must not lock an account out).

```pycon
>>> p = PasskeyPolicy(frozenset({"a@x.io"}), count=lambda e: 2, enforce_from=2)
>>> p.refusal("a@x.io", "password") is not None, p.refusal("a@x.io", "passkey")
(True, None)
>>> one = PasskeyPolicy(frozenset({"a@x.io"}), count=lambda e: 1)
>>> one.refusal("a@x.io", "password")  # below enforce_from: not yet
>>> p.refusal("b@x.io", "password")
```

#### enforced(email)

True when *email* is required to use a passkey right now.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### refusal(email, method)

`None` to admit a sign-in by *method*, else the reason to refuse.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.passkeys.core.PasskeyService(credentials, \*, signing_key, usage=None, claim_once=None, challenge_ttl=300, proof_ttl=120, request_ttl=900, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Register, sign in, step up, redeem and remove passkeys.

* **Parameters:**
  * **credentials** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – credential records, `sha256(id) hex -> dict`.
  * **signing_key** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the platform’s HMAC key (challenges, proofs, user handles).
  * **usage** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)]) – `sha256(id) hex -> {sign_count, last_used_at}` (default: a dict).
  * **claim_once** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `claim(sha256 hex) -> bool`, True once per key; spends
    challenges and proofs (default: [`memory_claim()`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.memory_claim)).
  * **request_ttl** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – lifetimes in seconds (a
    backend’s step-up request must outlive a sign-in on the way).
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – `() -> epoch seconds`; tests pass a fake.

#### count(email, `*`, rp_id=None, purpose=None)

How many general passkeys *email* has (for *rp_id*, if given).

A purpose-bound one cannot sign in, so it does not count toward the
passkey-required policy; pass *purpose* to count those instead.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### describe(key, record)

The public view of one passkey (no key material).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### list(email, \*, purpose=<object object>)

The passkeys of *email*, oldest first (of one *purpose*, if given).

Listing one purpose adds each credential’s id and COSE public key
(base64url), so a verifier that checks assertions itself can pin them.

* **Return type:**
  [`list`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyService.list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### login(credential, rp)

Verify a sign-in assertion; return the account it signs in.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### login_options(rp)

`PublicKeyCredentialRequestOptionsJSON` for a sign-in by any passkey.

No `allowCredentials`: the authenticator offers the account’s passkey
(and the browser can show it in the email field’s autofill).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### login_with(credential, rp)

[`login()`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyService.login), and the key in `credentials` of the passkey that did it.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### proofs

Proofs and requests, shared with any other step-up method.

#### records(email=None, \*, rp_id=None, purpose=<object object>)

`(key, record)` of every readable credential (of *email*, if given).

With *rp_id*, only the credentials made for that relying party: a passkey
made for another RP ID can no longer sign in, so it must not count.
With *purpose*, only those of that purpose (`None`: the general ones).
A damaged record is skipped, never raised: the store is hand-editable.

* **Return type:**
  [`list`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyService.list)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]]

#### redeem(proof, action, `*`, email, audience=None, methods=None, purpose=None)

Spend a step-up proof for *action* by *email*; return what it proves.

`{email, action, audience, verified_at, method, passkey}`. Raises
[`PasskeyError`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyError) for a forged, expired, spent, other-action,
other-account or other-audience proof, one confirmed by a method outside
*methods*, or one whose passkey has since been removed. The caller names
the account it expects, so “someone confirmed” can never pass for “the
owner confirmed”.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### register(email, credential, rp, `*`, name='', purpose=None, not_before=0)

Verify a registration answer and store the passkey; return its view.

*purpose* must be the one the options were made for (the challenge
commits to it). *not_before* is when the account was made: its passkeys are
never dated earlier, whatever the clock did since (`made_at()`).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### registration_options(email, rp, `*`, purpose=None, label='')

`PublicKeyCredentialCreationOptionsJSON` for adding a passkey to *email*.

A discoverable credential with user verification (a passkey proper),
excluding the account’s existing ones of the same purpose so a device is
not enrolled twice. With *purpose* (#97) the credential gets a user
handle of its own and the system sheet’s name is *label* (“Start a job
on my Mac”), so the person recognises it at the tap.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### remove(email, key)

Remove the passkey *key* of *email*; return its view, or None.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### remove_account(email)

Remove every passkey of *email*; return how many went.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### step_up(email, action, credential, rp, `*`, audience=None, purpose=None)

Verify a step-up for *action*; return `{proof, action, expires_in}`.

With *audience* (a step-up a backend requested), the challenge must have
committed to it and the proof redeems only where it is named. The passkey
used must be of *purpose* (`None`: a general one).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### step_up_options(email, action, rp, `*`, audience=None, purpose=None)

Request options for confirming *action* with one of *email*’s passkeys.

The challenge commits to the action and the audience. Only passkeys of
*purpose* are offered (`None`: the general ones, never a purpose-bound
one). Raises [`PasskeyError`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyError) when the account has none.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### synced(email, `*`, rp_id=None)

Whether one of *email*’s passkeys is synced (backed up by its provider).

A synced passkey lives on every device of its keychain (iCloud Keychain,
Google Password Manager), so losing one device does not lose it.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### user_handle(email, purpose=None)

The WebAuthn user handle of an account: opaque, stable, 32 bytes.

A purpose-bound passkey gets a handle of its own, so an authenticator
keeps it beside the account’s sign-in passkey instead of replacing it.

* **Return type:**
  [`bytes`](https://docs.python.org/3/builtins/stdtypes.html#bytes)

### *class* enlace_auth.passkeys.core.RelyingParty(id, name, origins=tuple())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Who the passkeys belong to: the RP ID, its display name, accepted origins.

The RP ID is a host name every accepted origin is on or under, so one
passkey covers every app served from those origins.

```pycon
>>> rp = RelyingParty("example.com", "Example", ("https://apps.example.com",))
>>> RelyingParty("example.com", "x", ("https://evil.com",))
Traceback (most recent call last):
  ...
ValueError: origin 'https://evil.com' is not on 'example.com' or a subdomain of it
```

#### *classmethod* for_origin(origin, `*`, rp_id=None, name=None)

The relying party of one origin (RP ID: its host, unless given).

```pycon
>>> RelyingParty.for_origin("https://apps.example.com/").id
'apps.example.com'
```

### enlace_auth.passkeys.core.b64url(data)

Unpadded base64url, the encoding WebAuthn JSON uses.

```pycon
>>> b64url(b"\xfb\xff")
'-_8'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.passkeys.core.clean_action(action)

The action text of a step-up, checked: 1..300 printable characters.

```pycon
>>> clean_action("  start job: repo, title ")
'start job: repo, title'
>>> clean_action("two\nlines")
Traceback (most recent call last):
  ...
enlace_auth.passkeys.core.PasskeyError: An action is one line of at most 300 ...
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.passkeys.core.clean_name(name)

A passkey’s display name: printable, at most 60 characters, never empty.

```pycon
>>> clean_name(""), clean_name("  Touch ID on the Mac ")
('Passkey', 'Touch ID on the Mac')
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.passkeys.core.memory_claim(`*`, keep_seconds=3600.0)

`claim(key) -> bool`: True the first time a key is claimed, then False.

In-process only: right for one worker and for tests. A platform running
several worker processes injects a cross-process claim instead (the plugin
uses the same `O_EXCL` file claim as the OAuth server). Claims older than
*keep_seconds* are forgotten, which is safe because every claimed thing
(a challenge, a proof) expires well before. `claim.taken(key)` says whether a key
is claimed, and does not claim it.

```pycon
>>> claim = memory_claim()
>>> claim("a"), claim("a"), claim("b")
(True, False, True)
>>> claim.taken("a"), claim.taken("c"), claim("c")
(True, False, True)
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### enlace_auth.passkeys.core.passkey_key(credential_id)

The store key (and public id) of a credential: sha256 of its raw id, hex.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.passkeys.core.required_accounts(entries)

Lower-cased account keys from already-expanded entries.

```pycon
>>> sorted(required_accounts(["A@x.io", "b@x.io", ""]))
['a@x.io', 'b@x.io']
```

* **Return type:**
  [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)

### enlace_auth.passkeys.core.unb64url(text)

Inverse of [`b64url()`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.b64url); raises [`PasskeyError`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyError) on garbage.

```pycon
>>> unb64url("-_8")
b'\xfb\xff'
```

* **Return type:**
  [`bytes`](https://docs.python.org/3/builtins/stdtypes.html#bytes)


# _autosummary/enlace_auth.passkeys.pages.html.md

# enlace_auth.passkeys.pages

The passkey markup on the sign-in and account pages.

Both are trusted fragments the auth pages embed (`passkey_section` on the
sign-in page, a card in `extra_section` on the account page). The ceremonies
run in `/auth/passkeys/passkeys.js`; these fragments only wire buttons to it.

### Module Attributes

| [`PROOF_FRAGMENT`](_autosummary/enlace_auth.passkeys.pages.html.md#enlace_auth.passkeys.pages.PROOF_FRAGMENT)   | The fragment key the confirmation page hands a proof back under.   |
|-------------------------------------------------------------------|--------------------------------------------------------------------|

### Functions

| [`render_account_section`](_autosummary/enlace_auth.passkeys.pages.html.md#enlace_auth.passkeys.pages.render_account_section)(\*, lang)                  | The account page's passkey card: the list, add, remove, sign in again.        |
|----------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| [`render_confirm_section`](_autosummary/enlace_auth.passkeys.pages.html.md#enlace_auth.passkeys.pages.render_confirm_section)(\*, lang, request_id, ...) | The platform's confirmation page body: the action, as the backend wrote it.   |
| [`render_signin_section`](_autosummary/enlace_auth.passkeys.pages.html.md#enlace_auth.passkeys.pages.render_signin_section)(\*, lang, next_url)         | The sign-in page's passkey button, plus passkey autofill on its email fields. |

### enlace_auth.passkeys.pages.PROOF_FRAGMENT *= 'enlace_step_up'*

The fragment key the confirmation page hands a proof back under.

### enlace_auth.passkeys.pages.render_account_section(`*`, lang)

The account page’s passkey card: the list, add, remove, sign in again.

The add request is prepared when the page loads (and again after each use),
so the system prompt opens straight from the tap, as Safari requires; a
refusal there (an old or password sign-in) shows “sign in again” at once.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.passkeys.pages.render_confirm_section(`*`, lang, request_id, action, audience, return_url)

The platform’s confirmation page body: the action, as the backend wrote it.

The text comes from the signed request, never from a page, and the proof is
minted for that request only. On success the browser goes to *return_url*
(already checked with `safe_next`) with the proof in its fragment, which
never reaches a server log; with no *return_url* the page says it is done.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.passkeys.pages.render_signin_section(`*`, lang, next_url)

The sign-in page’s passkey button, plus passkey autofill on its email fields.

Hidden until the script finds a browser that can use passkeys. Autofill
(conditional mediation) is armed on load; the button aborts it and opens
the system prompt instead. The button’s request is prepared on load, so the
prompt opens straight from the tap (Safari refuses it after a round trip).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.passkeys.routes.html.md

# enlace_auth.passkeys.routes

`/auth/passkeys/*`: add, list and remove passkeys; sign in; step up; redeem.

Endpoints (every POST and DELETE is CSRF-checked like the rest of `/auth`,
except `step-up/redeem`, see below):

- `GET    /auth/passkeys`                   the account’s passkeys and policy
- `POST   /auth/passkeys/register/options`  creation options (fresh sign-in needed)
- `POST   /auth/passkeys/register/verify`   `{credential, name}`: stores the passkey
- `DELETE /auth/passkeys/{id}`              removes one (fresh sign-in needed)
- `POST   /auth/passkeys/login/options`     request options for a sign-in by passkey
- `POST   /auth/passkeys/login/verify`      `{credential, next?}`: opens a session
- `POST   /auth/passkeys/step-up/request`   a backend’s `{email, action, audience,
  return_url?}` with `Authorization: Bearer <audience key>`: `{request,
  confirm_url, expires_in}`
- `GET    /auth/passkeys/confirm?r=<request>` the platform’s confirmation page
- `POST   /auth/passkeys/step-up/options`   `{action}` or `{request}`: options
  bound to the action (and the request’s audience)
- `POST   /auth/passkeys/step-up/verify`    `{action | request, credential}`:
  `{proof, ...}`
- `POST   /auth/passkeys/step-up/redeem`    `{proof, action, email, audience?,
  methods?}`: spends it
- `GET    /auth/passkeys/passkeys.js`       the browser helper, `enlacePasskeys`

Adding or removing a passkey needs a session opened within `fresh_seconds`:
a stolen session cookie should not be enough to plant a passkey or delete the
owner’s. The refusal then carries an `X-Enlace-Reauth: 1` header so a page
can offer to sign in again. Both mail the account a notice; a removal also ends
the account’s other sessions and connector refresh families
(`on_credentials_changed`).

`step-up/redeem` is called by a backend, not a browser: no cookie
authenticates it, the proof in the body is the credential, so it is exempt from
the CSRF double-submit (the plugin lists it). The caller names the action AND the
account it expects; the answer (`{email, action, audience, verified_at, method,
passkey}`) comes once.

Two ways to ask for a step-up (i2mint/enlace_auth#95). A page may still call
`step-up/options {action}` itself; such a proof carries no audience, so a
backend that names its audience refuses it. The strong way: the backend creates
the request (`step-up/request`, CSRF-exempt, authenticated by the audience key
`enlace-auth step-up-key AUDIENCE` prints), and the browser opens the
platform’s `/auth/passkeys/confirm` page, which shows the backend’s action and
audience and mints one proof that only that audience redeems. No page chooses
the action a proof is for, and the page refuses to be framed. What the person
sees is guaranteed only when `/auth` is on an origin no app shares (see
[`enlace_auth.auth.step_up`](_autosummary/enlace_auth.auth.step_up.html.md#module-enlace_auth.auth.step_up)).

### Module Attributes

| [`REDEEM_PATH`](_autosummary/enlace_auth.passkeys.routes.html.md#enlace_auth.passkeys.routes.REDEEM_PATH)   | The redeem endpoint, which the plugin exempts from the CSRF check.         |
|----------------------------------------------------------------|----------------------------------------------------------------------------|
| [`REQUEST_PATH`](_autosummary/enlace_auth.passkeys.routes.html.md#enlace_auth.passkeys.routes.REQUEST_PATH)  | The backend's request endpoint, exempt likewise (a bearer key, no cookie). |
| [`REAUTH_HEADER`](_autosummary/enlace_auth.passkeys.routes.html.md#enlace_auth.passkeys.routes.REAUTH_HEADER) | Set on a 403 that a fresh sign-in would turn into a success.               |

### Functions

| [`make_passkey_router`](_autosummary/enlace_auth.passkeys.routes.html.md#enlace_auth.passkeys.routes.make_passkey_router)(\*, service, ...[, ...])   | Build the passkey router.   |
|-------------------------------------------------------------------------------------------------|-----------------------------|

### enlace_auth.passkeys.routes.REAUTH_HEADER *= 'X-Enlace-Reauth'*

Set on a 403 that a fresh sign-in would turn into a success.

### enlace_auth.passkeys.routes.REDEEM_PATH *= '/auth/passkeys/step-up/redeem'*

The redeem endpoint, which the plugin exempts from the CSRF check.

### enlace_auth.passkeys.routes.REQUEST_PATH *= '/auth/passkeys/step-up/request'*

The backend’s request endpoint, exempt likewise (a bearer key, no cookie).

### enlace_auth.passkeys.routes.make_passkey_router(\*, service, session_store, user_store, signing_key, relying_party, policy=None, send_email=None, on_credentials_changed=None, cookie_name='enlace_session', session_max_age=86400, secure_cookies=True, cookie_domain=None, former_cookie_domains=(), fresh_seconds=900, public_base_url=None, pick_lang=<function <lambda>>)

Build the passkey router. See the module docstring for the endpoints.

* **Parameters:**
  * **service** ([`PasskeyService`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyService)) – the ceremonies and records (`PasskeyService`).
  * **user_store** (*session_store /*) – the platform’s sessions and accounts.
  * **relying_party** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[`Request`], [`RelyingParty`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.RelyingParty)]) – `(request) -> RelyingParty`; the plugin pins it to the
    platform’s public origin, a test may derive it from the request.
  * **policy** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`PasskeyPolicy`](_autosummary/enlace_auth.passkeys.core.html.md#enlace_auth.passkeys.core.PasskeyPolicy)]) – who must sign in by passkey (default: nobody).
  * **send_email** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]]) – `send(to=, subject=, body=)` for add/remove notices
    (`None`: no notice).
  * **on_credentials_changed** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]]) – `hook(email, *, keep=None, ...)` run after a
    removal (default: none; the plugin passes the platform’s).
  * **cookie_domain** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – `[auth] cookie_domain` (#94), for the session cookie a
    passkey sign-in sets and the `next` it may return to.
  * **former_cookie_domains** ([`Sequence`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Sequence)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – what it was before; a sign-in ends the session
    cookies left there.
  * **fresh_seconds** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – how recent a sign-in must be to add or remove a passkey.
  * **public_base_url** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – the site named in notices (else the request’s base URL).
  * **pick_lang** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]], [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – `(accept-language header) -> lang` for the notices.
* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.passkeys.texts.html.md

# enlace_auth.passkeys.texts

The passkey screens’ copy and notification mails, in English and French.

Same shape as [`enlace_auth.signup.texts`](_autosummary/enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts): `t(lang, key, **fields)`, with
English as the fallback for a missing language or key.

### Functions

| [`t`](_autosummary/enlace_auth.passkeys.texts.html.md#enlace_auth.passkeys.texts.t)(lang, key, \*\*fields)   | The text *key* in *lang* (English when missing), with *fields* filled in.   |
|-----------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`texts_for`](_autosummary/enlace_auth.passkeys.texts.html.md#enlace_auth.passkeys.texts.texts_for)(lang, keys)      | `{key: text}` for the client script of a page.                              |

### enlace_auth.passkeys.texts.t(lang, key, \*\*fields)

The text *key* in *lang* (English when missing), with *fields* filled in.

```pycon
>>> t("fr", "remove"), t("de", "remove")
('Supprimer', 'Remove')
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.passkeys.texts.texts_for(lang, keys)

`{key: text}` for the client script of a page.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.ratelimit.html.md

# enlace_auth.ratelimit

Rate limits over any `MutableMapping`, in enlace_auth’s per-call shape.

The counting lives in enlace: `enlace.ratelimit.MappingSlidingWindowLimiter`
(moved there from this module, i2mint/enlace#111), a sliding window kept in a
store so worker processes sharing a file store share one count. What stays here
is the call shape enlace_auth’s routes use, `allow(key, *, limit, window) ->
bool`: [`SlidingWindowLimiter`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.SlidingWindowLimiter) keeps one enlace limiter per rate over one
store. Each rate’s keys carry their own prefix, so one rate’s sweep never deletes
another’s live entries (a short handle-check window used to sweep the hour-long
sign-up budgets away).

A refused hit is still recorded, so a client that keeps hammering stays refused.
With a file store the read-modify-write is not atomic, so concurrent hits can each
see the same count: the limit is approximate by a few hits, which is what a rate
limit needs, and why a hard cap (an attempt counter) must not be built from this.

[`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit) counts only what failed, for passwords. [`RateLimits`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits) is
what a platform uses: every limit it has, in one store, under names that hashing
addresses does not find.

```pycon
>>> now = [0.0]
>>> allow = SlidingWindowLimiter({}, clock=lambda: now[0])
>>> [allow("ip:1", limit=2, window=60) for _ in range(3)]
[True, True, False]
>>> now[0] = 120.0
>>> allow("ip:1", limit=2, window=60)
True
```

### Module Attributes

| [`SWEEP_AT_MOST`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.SWEEP_AT_MOST)   | Entries that one start reads, and that it removes by their name alone, so that a large store does not hold it up.   |
|------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|

### Classes

| [`AccountKey`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.AccountKey)(key, \*, account)                      | A key that is of one *account*, so that [`RateLimits.forget()`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits.forget) finds it.   |
|----------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| [`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)([store, limit, window, clock, ...])  | At most *limit* failures per *window* seconds for each key, over *store*.                                                |
| [`RateLimiter`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimiter)(\*args, \*\*kwargs)                   | Records one hit on *key*; True while it is within the limit.                                                             |
| [`RateLimits`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits)(store, \*, secret[, clock, list_keys]) | Every limit of a platform, over one *store* that does not say whom it counts.                                            |
| [`SlidingWindowLimiter`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.SlidingWindowLimiter)([store, clock, ...])         | Allow at most *limit* hits per *window* seconds for each key, over *store*.                                              |

### *class* enlace_auth.ratelimit.AccountKey(key, `*`, account)

Bases: [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

A key that is of one *account*, so that [`RateLimits.forget()`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits.forget) finds it.

```pycon
>>> key = AccountKey("sign-in:ann@x.io:192.0.2.1", account="ann@x.io")
>>> key == "sign-in:ann@x.io:192.0.2.1", key.account
(True, 'ann@x.io')
```

### *class* enlace_auth.ratelimit.FailureLimit(store=None, \*, limit=10, window=300, clock=<built-in function time>, secret=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

At most *limit* failures per *window* seconds for each key, over *store*.

Unlike [`SlidingWindowLimiter`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.SlidingWindowLimiter) it counts only what is reported as failed, so
that people who get it right are not slowed, however many of them share an address.
Ask [`wait()`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit.wait) before trying; call [`failed()`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit.failed) after a failure. A key that is
over gets free again as its failures age, whatever is asked in between. What this
process counted holds also while *store* cannot be read or written. With a *secret*
the entries are named by it.

```pycon
>>> now = [0.0]
>>> tries = FailureLimit(limit=2, window=60, clock=lambda: now[0])
>>> tries.failed("ann"); tries.wait("ann")
0.0
>>> now[0] = 10.0
>>> tries.failed("ann"); tries.wait("ann"), tries.wait("bea")
(50.0, 0.0)
>>> now[0] = 60.0
>>> tries.wait("ann")
0.0
```

#### failed(key)

Count a failure of *key*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### wait(key)

Seconds until *key* may try again; `0.0` when it may now.

* **Return type:**
  [`float`](https://docs.python.org/3/builtins/functions.html#float)

### *class* enlace_auth.ratelimit.RateLimiter(\*args, \*\*kwargs)

Bases: [`Protocol`](https://docs.python.org/3/library/typing.html#typing.Protocol)

Records one hit on *key*; True while it is within the limit.

### *class* enlace_auth.ratelimit.RateLimits(store, \*, secret, clock=<built-in function time>, list_keys=<class 'list'>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Every limit of a platform, over one *store* that does not say whom it counts.

Calling it records a hit, as [`SlidingWindowLimiter`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.SlidingWindowLimiter) does (it is a
[`RateLimiter`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimiter)); [`failures()`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits.failures) makes a [`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit). Its entries
are named by *secret*, and those of an [`AccountKey`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.AccountKey) go with
[`forget()`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits.forget). *list_keys* lists the store, and raises when it cannot.

```pycon
>>> store = {}
>>> allow = RateLimits(store, secret="s3cret", clock=lambda: 0.0)
>>> mail = AccountKey("mail:ann@x.io", account="ann@x.io")
>>> allow(mail, limit=1, window=60), allow(mail, limit=1, window=60)
(True, False)
>>> allow("mail:everybody", limit=9, window=60), len(store)
(True, 2)
>>> allow.forget("ann@x.io"), len(store), allow(mail, limit=1, window=60)
(1, 1, True)
```

#### failures(`*`, limit, window)

A limit on what failed, in the same store.

* **Return type:**
  [`FailureLimit`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.FailureLimit)

#### forget(\*accounts)

Remove the entries of *accounts*, spelled as in their [`AccountKey`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.AccountKey);
return how many. Raises when the store cannot be listed, or, once the others are
gone, when one cannot be removed.

What each process counted in memory stays there until it is too old to count.
Entries made with another secret are not found: they go when they are too old.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### sweep(`*`, at_most=10000)

Remove what counts no more; return how many. For the start of a platform.

The limiters clear up after themselves, but only what is of a rate still in use,
and only once they are used enough. This goes by the names, so it also
removes what a rate since changed left, and what was named without a secret.
It looks at *at_most* of each of these two, and of those that must be read to
tell: any of them, so that the next start gets to the others. Never raises: a
store that cannot be swept is no reason not to start.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

### enlace_auth.ratelimit.SWEEP_AT_MOST *= 10000*

Entries that one start reads, and that it removes by their name alone, so that a
large store does not hold it up.

### *class* enlace_auth.ratelimit.SlidingWindowLimiter(store=None, \*, clock=<built-in function time>, sweep_every=200, sweep_limit=500, make_limiter=None, drop_legacy=False, secret=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Allow at most *limit* hits per *window* seconds for each key, over *store*.

One limiter per `(limit, window)`, all over the same store, made by
*make_limiter* (`Rate -> limiter` with an `allow(key)` method). The
default makes a `MappingSlidingWindowLimiter` over
*store*, passing it *clock*, *sweep_every* and *sweep_limit*; pass a factory
of `enlace.ratelimit.RedisLimiter` to count across hosts.

With `drop_legacy=True`, the first call deletes the entries the pre-enlace
version of this class left in *store* (64-hex keys holding a list of hit
times), which nothing reads any more. Only for a store that held nothing but
that limiter’s entries.

With a *secret* the default limiter names the entries by it, so that *store* does
not say whom they count. A *make_limiter* names its own.

#### limiter(limit, window)

The limiter counting *limit* hits per *window* (made once, then reused).


# _autosummary/enlace_auth.refusals.html.md

# enlace_auth.refusals

What a request is told when its body is not one that a route takes: where, and why.

FastAPI’s own answer (a 422) also repeats the value it refused. That value may be a
password, and it may be one that is no JSON (`NaN`, `1e999`), which makes a 500 of
the refusal. A route of [`RefusalRoute`](_autosummary/enlace_auth.refusals.html.md#enlace_auth.refusals.RefusalRoute) leaves it out:

```pycon
>>> from fastapi.exceptions import RequestValidationError
>>> e = RequestValidationError(
...     [{"type": "string_type", "loc": ("body", "label"), "msg": "Not a string",
...       "input": float("nan"), "ctx": {}}], body={"label": float("nan")})
>>> without_the_value(e).errors()
[{'type': 'string_type', 'loc': ('body', 'label'), 'msg': 'Not a string'}]
```

It also refuses half a character (`"\ud800"`), which JSON can write and no answer
can: where it was taken, it was a 500, and once stored, one for every later reader.

It is the class of the routes and not a handler of the platform, so that it holds for a
router included in any app, and changes nothing for the routes of anybody else.

### Functions

| [`without_the_value`](_autosummary/enlace_auth.refusals.html.md#enlace_auth.refusals.without_the_value)(error)   | The same refusal, saying neither the value (`input`, `ctx`) nor the body.   |
|-----------------------------------------------------------------------------|-----------------------------------------------------------------------------|

### Classes

| [`RefusalRoute`](_autosummary/enlace_auth.refusals.html.md#enlace_auth.refusals.RefusalRoute)(path, endpoint, \*[, ...])   | A route whose refusal of a request does not repeat what was sent.   |
|--------------------------------------------------------------------------------------------|---------------------------------------------------------------------|

### *class* enlace_auth.refusals.RefusalRoute(path, endpoint, \*, response_model=<fastapi.datastructures.DefaultPlaceholder object>, status_code=None, tags=None, dependencies=None, summary=None, description=None, response_description='Successful Response', responses=None, deprecated=None, name=None, methods=None, operation_id=None, response_model_include=None, response_model_exclude=None, response_model_by_alias=True, response_model_exclude_unset=False, response_model_exclude_defaults=False, response_model_exclude_none=False, include_in_schema=True, response_class=<fastapi.datastructures.DefaultPlaceholder object>, dependency_overrides_provider=None, callbacks=None, openapi_extra=None, generate_unique_id_function=<fastapi.datastructures.DefaultPlaceholder object>, strict_content_type=<fastapi.datastructures.DefaultPlaceholder object>, max_body_size=None, form_limits=None)

Bases: `APIRoute`

A route whose refusal of a request does not repeat what was sent.

### enlace_auth.refusals.without_the_value(error)

The same refusal, saying neither the value (`input`, `ctx`) nor the body.

* **Return type:**
  `RequestValidationError`


# _autosummary/enlace_auth.resource_policy.html.md

# enlace_auth.resource_policy

The OAuth per-connector allowlist: its shape, its parsing and its one rule.

`[auth.oauth_server.resource_allowlist]` maps a connector’s resource URL to the
emails allowed to authorize for it. The authorization server enforces it
([`enlace_auth.auth.oauth_server`](_autosummary/enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server)), the config model validates it
([`enlace_auth.config`](_autosummary/enlace_auth.config.html.md#module-enlace_auth.config)), and the admin dashboard describes it
([`enlace_auth.admin.routes`](_autosummary/enlace_auth.admin.routes.html.md#module-enlace_auth.admin.routes)). All three go through [`parse_resource_allowlist()`](_autosummary/enlace_auth.resource_policy.html.md#enlace_auth.resource_policy.parse_resource_allowlist)
here, so they cannot disagree about what a key means or what a value may hold.

The rule is **fail closed, and fail loudly on anything malformed**:

- A listed resource admits exactly its listed emails; `["*"]`
  ([`ANY_ACCOUNT`](_autosummary/enlace_auth.resource_policy.html.md#enlace_auth.resource_policy.ANY_ACCOUNT)), on its own, admits every authenticated account.
- A key must be the resource URL exactly as a connector spells its audience
  (lowercase scheme and host, no default port, no `//`, `.` or `..`), since
  a key in any other spelling can never match one.
- An unlisted resource is refused to everyone.
- A server with no allowlist at all would admit everyone to every resource. That
  is never the result of a typo: it has to be asked for with
  `allow_unlisted_resources = true`, and an allowlist that is present but
  malformed (a key that is not a URL, a value that is not a list of emails, a
  wildcard pattern, two keys that differ only by a trailing slash) is an error,
  not a guess.

The authorization server’s other config-time refusal lives here for the same
reason: `check_require_consent()` refuses to skip the consent screen, because
client registration is open to anyone (i2mint/enlace_auth#46).

Pure functions, no web or crypto imports, so the config model can use them.

### Module Attributes

| [`ANY_ACCOUNT`](_autosummary/enlace_auth.resource_policy.html.md#enlace_auth.resource_policy.ANY_ACCOUNT)   | A `resource_allowlist` entry that opens a resource to every authenticated account.   |
|----------------------------------------------------------------|--------------------------------------------------------------------------------------|

### Functions

| [`normalize_resource`](_autosummary/enlace_auth.resource_policy.html.md#enlace_auth.resource_policy.normalize_resource)(resource)                 | Canonical form of a resource URL: the key both maps use, and the token `aud`.   |
|-----------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`parse_resource_allowlist`](_autosummary/enlace_auth.resource_policy.html.md#enlace_auth.resource_policy.parse_resource_allowlist)(raw, \*[, ...])     | Validate *raw* and return `{normalized resource: lowercased emails}`.           |
| [`parse_resource_conditions`](_autosummary/enlace_auth.resource_policy.html.md#enlace_auth.resource_policy.parse_resource_conditions)(raw, \*[, listed]) | Validate *raw* and return `{normalized resource: condition ids}`.               |
| [`parse_resource_display_names`](_autosummary/enlace_auth.resource_policy.html.md#enlace_auth.resource_policy.parse_resource_display_names)(raw)            | Validate *raw* and return `{normalized resource: display name}`.                |

### enlace_auth.resource_policy.ANY_ACCOUNT *= '\*'*

A `resource_allowlist` entry that opens a resource to every authenticated
account. Must be written out: an unlisted resource is refused (fail-closed).

### enlace_auth.resource_policy.normalize_resource(resource)

Canonical form of a resource URL: the key both maps use, and the token `aud`.

```pycon
>>> normalize_resource("https://apps.example.com/api/x_mcp/mcp/")
'https://apps.example.com/api/x_mcp/mcp'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.resource_policy.parse_resource_allowlist(raw, `*`, allow_unlisted_resources=False)

Validate *raw* and return `{normalized resource: lowercased emails}`.

Raises `ValueError` naming the offending entry for anything that is not
exactly the documented shape, and for an empty allowlist unless
*allow_unlisted_resources* says an open server is intended. Setting that flag
alongside a non-empty allowlist is also an error: the allowlist always refuses
unlisted resources, so the flag would promise something that does not happen.

```pycon
>>> allowlist = parse_resource_allowlist(
...     {"https://a.example/api/x/mcp/": ["Ann@Example.com", "bob@example.com"]}
... )
>>> {k: sorted(v) for k, v in allowlist.items()}
{'https://a.example/api/x/mcp': ['ann@example.com', 'bob@example.com']}
>>> parse_resource_allowlist({}, allow_unlisted_resources=True)
{}
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.resource_policy.parse_resource_conditions(raw, `*`, listed=None)

Validate *raw* and return `{normalized resource: condition ids}`.

A key that names no connector of *listed* (the parsed allowlist) is an error: the
connector it was meant for would ask for nothing. So is any key when nothing is
listed: a client that spells the resource in another way, or leaves it out, would
then get a token that nobody was asked for. `None` checks neither.

```pycon
>>> parse_resource_conditions({"https://a.example/api/x/mcp/": ["x.terms"]})
{'https://a.example/api/x/mcp': ('x.terms',)}
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]]

### enlace_auth.resource_policy.parse_resource_display_names(raw)

Validate *raw* and return `{normalized resource: display name}`.

Keys follow the same rule as the allowlist’s, so a key that would never match
a resource is reported rather than silently showing generic consent copy.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]


# _autosummary/enlace_auth.signup.html.md

# enlace_auth.signup

Self-service sign-up and email-code sign-in.

`make_signup_router` mounts `/auth/email/*` (a one-time code mailed to the
address, verify-before-create), the verify-first `/auth/register`, and
self-service deletion (`/auth/account/delete`). The pieces are seams the
plugin wires from `[auth.signup]`: [`SignupPolicy`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.SignupPolicy)
(who may create an account from which app), a rate limiter
([`enlace_auth.ratelimit`](_autosummary/enlace_auth.ratelimit.html.md#module-enlace_auth.ratelimit)), and a bot check
([`TimedHoneypot`](_autosummary/enlace_auth.signup.botcheck.html.md#enlace_auth.signup.botcheck.TimedHoneypot)). The design and its
research: `misc/docs/research/self-signup-synthesis.md`.

### Functions

| [`consume_invite`](_autosummary/enlace_auth.signup.html.md#enlace_auth.signup.consume_invite)(invites, email)          | Drop *email*'s invitation once its account exists (a missing one is fine).   |
|------------------------------------------------------------------------------------------|------------------------------------------------------------------------------|
| [`invite`](_autosummary/enlace_auth.signup.html.md#enlace_auth.signup.invite)(invites, email, \*[, apps, ...]) | Invite *email* to sign up from *apps* (merged with any earlier invitation).  |

### Classes

| [`PendingCodes`](_autosummary/enlace_auth.signup.html.md#enlace_auth.signup.PendingCodes)(store, \*, signing_key[, ttl, ...])   | Issue and check one-time codes.                    |
|-----------------------------------------------------------------------------------------------------|----------------------------------------------------|
| [`SignupPolicy`](_autosummary/enlace_auth.signup.html.md#enlace_auth.signup.SignupPolicy)(\*[, default, apps, allowlist, ...])  | The per-app sign-up policy of `[auth.signup]`.     |
| [`TimedHoneypot`](_autosummary/enlace_auth.signup.html.md#enlace_auth.signup.TimedHoneypot)(signing_key, \*[, min_seconds, ...]) | Honeypot field plus a signed time-to-submit token. |

### *class* enlace_auth.signup.PendingCodes(store, \*, signing_key, ttl=600, max_attempts=3, clock=<built-in function time>, claim_once=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Issue and check one-time codes. See the module docstring.

#### check(email, code, `*`, purpose='signin', nonce='')

Spend *code* for *email* and *nonce*; return its data, else `None`.

`None` covers every failure alike (no pending code, another browser’s,
expired, wrong, too many attempts, already spent).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### discard(email, `*`, purpose='signin', nonce='')

Forget any pending code for *email* and *nonce*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### issue(email, `*`, purpose='signin', nonce='', data=None)

Store a fresh code for *email* and *nonce* (replacing theirs); return it.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### link_token(email, code, `*`, purpose='signin')

A signed token carrying *email* and *code*, for the emailed link.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### open_link_token(token)

`(email, code, purpose)` from a valid, unexpired token, else `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### *class* enlace_auth.signup.SignupPolicy(`*`, default='closed', apps=None, allowlist=(), invites=None, admin_emails=(), tokens=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The per-app sign-up policy of `[auth.signup]`. See the module docstring.

#### admit(email, app, invite=None, `*`, invite_key=None)

[`allows()`](_autosummary/enlace_auth.signup.html.md#enlace_auth.signup.SignupPolicy.allows), spending the link token when it is what admits *email*.

Call this where the account is about to be created: a token admits one
sign-up, and of two concurrent ones only one gets True.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### allows(email, app, invite=None, `*`, invite_key=None)

May *email* create an account by signing up from *app*?

*invite* is an invitation-link token; it counts under the `invite`
mode only (a closed or allowlist app is not opened by a link).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### is_admin(email)

True for an admin address, in either spelling.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### is_invited(email, app, invite=None, `*`, invite_key=None)

True when *email* holds an invitation for *app*, is allowlisted, or
presents a live invitation-link token (*invite*) that names *app*.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### mode(app)

The mode that applies to a sign-up from *app* (`None`: the default).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### on_created(email)

Called once an account for *email* exists: its invitation is used up.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### *class* enlace_auth.signup.TimedHoneypot(signing_key, \*, min_seconds=2.0, max_seconds=3600, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Honeypot field plus a signed time-to-submit token. See the module docstring.

#### challenge(`*`, issued_at=None)

A token recording when the form was rendered (*issued_at*: now).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### verify(fields)

True when the honeypot is empty and the token is old enough, not stale.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.signup.consume_invite(invites, email)

Drop *email*’s invitation once its account exists (a missing one is fine).

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.signup.invite(invites, email, `*`, apps=('\*',), invited_by=None, now=None)

Invite *email* to sign up from *apps* (merged with any earlier invitation).

`ValueError` for *apps* that name none: every app is `"*"`.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

### Modules

| [`botcheck`](_autosummary/enlace_auth.signup.botcheck.html.md#module-enlace_auth.signup.botcheck)           | A cheap check that a sign-up form was sent by a person.                                                    |
|--------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| [`codes`](_autosummary/enlace_auth.signup.codes.html.md#module-enlace_auth.signup.codes)                 | One-time codes mailed for sign-in, sign-up and account deletion.                                           |
| [`invite_tokens`](_autosummary/enlace_auth.signup.invite_tokens.html.md#module-enlace_auth.signup.invite_tokens) | Invitation links: a single-use, expiring token that admits whoever holds it.                               |
| [`pages`](_autosummary/enlace_auth.signup.pages.html.md#module-enlace_auth.signup.pages)                 | Markup for the sign-up flow: the "continue with email" step, the link page, and the account-deletion card. |
| [`policy`](_autosummary/enlace_auth.signup.policy.html.md#module-enlace_auth.signup.policy)               | Who may create an account, from which app.                                                                 |
| [`routes`](_autosummary/enlace_auth.signup.routes.html.md#module-enlace_auth.signup.routes)               | `/auth/email/*`, the verify-first `/auth/register`, and self-service deletion.                             |
| [`texts`](_autosummary/enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts)                 | What the sign-in, sign-up and account pages say, in English and French, and the emails.                    |


# _autosummary/enlace_auth.signup.botcheck.html.md

# enlace_auth.signup.botcheck

A cheap check that a sign-up form was sent by a person.

[`TimedHoneypot`](_autosummary/enlace_auth.signup.botcheck.html.md#enlace_auth.signup.botcheck.TimedHoneypot) combines a honeypot field (`website`, hidden from
people, filled in by naive bots) with a signed time-to-submit challenge: the
form carries a token minted when it was rendered, and a submission sent sooner
than *min_seconds* after it, or with no valid token, fails. The page script
waits out the remainder before sending, so a person never sees the delay.

It is a seam: anything with `challenge() -> str` and `verify(fields) -> bool`
replaces it, such as a self-hosted proof-of-work challenge (ALTCHA) or
Cloudflare Turnstile. A failed check is answered exactly like a passed one, and
no mail is sent, so a bot learns nothing.

```pycon
>>> now = [100.0]
>>> check = TimedHoneypot("k" * 32, min_seconds=2, clock=lambda: now[0])
>>> token = check.challenge()
>>> check.verify({"challenge": token})
False
>>> now[0] = 103.0
>>> check.verify({"challenge": token})
True
>>> check.verify({"challenge": token, "website": "x"})
False
```

### Classes

| [`BotCheck`](_autosummary/enlace_auth.signup.botcheck.html.md#enlace_auth.signup.botcheck.BotCheck)(\*args, \*\*kwargs)                       | Mints a challenge for a form and checks the submitted fields.   |
|-----------------------------------------------------------------------------------------------------|-----------------------------------------------------------------|
| [`TimedHoneypot`](_autosummary/enlace_auth.signup.botcheck.html.md#enlace_auth.signup.botcheck.TimedHoneypot)(signing_key, \*[, min_seconds, ...]) | Honeypot field plus a signed time-to-submit token.              |

### *class* enlace_auth.signup.botcheck.BotCheck(\*args, \*\*kwargs)

Bases: [`Protocol`](https://docs.python.org/3/library/typing.html#typing.Protocol)

Mints a challenge for a form and checks the submitted fields.

#### challenge()

A token the form sends back.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### verify(fields)

True when the submission looks like a person’s.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### *class* enlace_auth.signup.botcheck.TimedHoneypot(signing_key, \*, min_seconds=2.0, max_seconds=3600, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Honeypot field plus a signed time-to-submit token. See the module docstring.

#### challenge(`*`, issued_at=None)

A token recording when the form was rendered (*issued_at*: now).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### verify(fields)

True when the honeypot is empty and the token is old enough, not stale.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.signup.codes.html.md

# enlace_auth.signup.codes

One-time codes mailed for sign-in, sign-up and account deletion.

A pending code is stored as an HMAC, never in clear, in a `MutableMapping`
keyed by a hash of `(purpose, address, nonce)`. The *nonce* names the browser
that asked (an HttpOnly cookie the sign-up router sets), so a code can be spent
only from that browser: someone else cannot finish a sign-up they did not start
(which would let them choose the password of a victim’s account), nor sign a
victim’s browser into their own account by sending them a link. It also means a
stranger asking for codes for an address replaces only their own pending code,
never its owner’s.

A code is spent by the first check that matches it, expires after *ttl*
seconds, and is destroyed after *max_attempts* wrong guesses. Wrong guesses are
counted under their own key, so a late write of the counter (from another worker
process) can never bring a spent code back; under such races the counter can
undercount, so callers also rate-limit the check.

The emailed link carries the same code in a signed token (`link_token()`)
put in the URL *fragment*, which browsers never send to the server, so the code
does not land in access logs, and the page it opens spends it only by a POST.

```pycon
>>> now = [0.0]
>>> codes = PendingCodes({}, signing_key="k" * 32, clock=lambda: now[0])
>>> code = codes.issue("a@x.io", data={"next": "/game/"})
>>> codes.check("a@x.io", "000000" if code != "000000" else "111111")
>>> codes.check("a@x.io", code)
{'next': '/game/'}
>>> codes.check("a@x.io", code) is None  # spent
True
```

### Functions

| [`normalize_code`](_autosummary/enlace_auth.signup.codes.html.md#enlace_auth.signup.codes.normalize_code)(code)   | Digits only, so `"123 456"` and `"123-456"` are the code `"123456"`.   |
|-------------------------------------------------------------------------|------------------------------------------------------------------------|

### Classes

| [`PendingCodes`](_autosummary/enlace_auth.signup.codes.html.md#enlace_auth.signup.codes.PendingCodes)(store, \*, signing_key[, ttl, ...])   | Issue and check one-time codes.   |
|-----------------------------------------------------------------------------------------------------|-----------------------------------|

### *class* enlace_auth.signup.codes.PendingCodes(store, \*, signing_key, ttl=600, max_attempts=3, clock=<built-in function time>, claim_once=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Issue and check one-time codes. See the module docstring.

#### check(email, code, `*`, purpose='signin', nonce='')

Spend *code* for *email* and *nonce*; return its data, else `None`.

`None` covers every failure alike (no pending code, another browser’s,
expired, wrong, too many attempts, already spent).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### discard(email, `*`, purpose='signin', nonce='')

Forget any pending code for *email* and *nonce*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### issue(email, `*`, purpose='signin', nonce='', data=None)

Store a fresh code for *email* and *nonce* (replacing theirs); return it.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### link_token(email, code, `*`, purpose='signin')

A signed token carrying *email* and *code*, for the emailed link.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### open_link_token(token)

`(email, code, purpose)` from a valid, unexpired token, else `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.signup.codes.normalize_code(code)

Digits only, so `"123 456"` and `"123-456"` are the code `"123456"`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.signup.invite_tokens.html.md

# enlace_auth.signup.invite_tokens

Invitation links: a single-use, expiring token that admits whoever holds it.

An address-list invitation ([`enlace_auth.signup.policy.invite()`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.invite)) names the
person. A **link** does not: whoever opens it may create one account, from the
apps it names, once, before it expires. That is how an admin, or later a club or
class holder, invites without typing addresses.

The mechanism is that of the share links ([`enlace_auth.auth.share_links`](_autosummary/enlace_auth.auth.share_links.html.md#module-enlace_auth.auth.share_links)):
a random bearer token, only its SHA-256 stored (a leaked store reveals no usable
link), returned once by [`InviteTokenStore.create()`](_autosummary/enlace_auth.signup.invite_tokens.html.md#enlace_auth.signup.invite_tokens.InviteTokenStore.create); the page keeps it in the
URL *fragment*, which browsers send to no server. A token that was never issued
is indistinguishable from a tampered one: it hashes to nothing.

Records, keyed by the token’s SHA-256 hex:

```default
{"id": str, "apps": [str], "invited_by": str | None,
 "created_at": float, "expires_at": float}
```

```pycon
>>> store = InviteTokenStore({})
>>> token, rec = store.create(["game"], ttl=3600, now=100.0)
>>> store.resolve("game", token, now=200.0) is not None
True
>>> store.resolve("other", token, now=200.0) is None
True
>>> store.redeem("game", token, now=200.0), store.redeem("game", token, now=200.0)
(True, False)
```

### Module Attributes

| [`MAX_TTL`](_autosummary/enlace_auth.signup.invite_tokens.html.md#enlace_auth.signup.invite_tokens.MAX_TTL)     | 30 days.                                                       |
|--------------------------------------------------------------|----------------------------------------------------------------|
| [`TOKEN_BYTES`](_autosummary/enlace_auth.signup.invite_tokens.html.md#enlace_auth.signup.invite_tokens.TOKEN_BYTES) | Bytes of randomness in a token.                                |
| [`ALL_APPS`](_autosummary/enlace_auth.signup.invite_tokens.html.md#enlace_auth.signup.invite_tokens.ALL_APPS)    | `apps` entry meaning every app (as for an address invitation). |

### Classes

| [`InviteTokenStore`](_autosummary/enlace_auth.signup.invite_tokens.html.md#enlace_auth.signup.invite_tokens.InviteTokenStore)(backend, \*[, claim_once])   | Invitation-link semantics over a `MutableMapping` (`backend`).   |
|------------------------------------------------------------------------------------------------|------------------------------------------------------------------|

### enlace_auth.signup.invite_tokens.ALL_APPS *= '\*'*

`apps` entry meaning every app (as for an address invitation).

### *class* enlace_auth.signup.invite_tokens.InviteTokenStore(backend, `*`, claim_once=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Invitation-link semantics over a `MutableMapping` (`backend`).

`claim_once(sha256 hex) -> bool` is true for the first caller only, also between
processes: a link is used by whoever has it. Without one it is used by whoever
deletes its record, which is not one caller on macOS: there, several that unlink a
file at once are all told that they did.

#### create(apps=('\*',), `*`, ttl, invited_by=None, now=None)

Mint a link token: `(token, record)`. Shown once, never stored.

`ValueError` for *apps* that name none: every app is `"*"`.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### live(`*`, now=None)

The unexpired link records (never a token).

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### redeem(app, token, `*`, now=None)

Use the token up: True for exactly one caller, False for every other.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### redeem_key(app, key, `*`, now=None)

[`redeem()`](_autosummary/enlace_auth.signup.invite_tokens.html.md#enlace_auth.signup.invite_tokens.InviteTokenStore.redeem) for a token’s hash.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### resolve(app, token, `*`, now=None)

The record a live token opens for *app*, else `None` (fail closed).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### resolve_key(app, key, `*`, now=None)

[`resolve()`](_autosummary/enlace_auth.signup.invite_tokens.html.md#enlace_auth.signup.invite_tokens.InviteTokenStore.resolve) for a token’s hash (what a pending sign-up keeps).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### revoke(link_id)

Delete the link whose `id` is *link_id*; False if none or ambiguous.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.signup.invite_tokens.MAX_TTL *= 2592000*

30 days.

* **Type:**
  An invitation link is valid for at most this long (seconds)

### enlace_auth.signup.invite_tokens.TOKEN_BYTES *= 32*

Bytes of randomness in a token.


# _autosummary/enlace_auth.signup.pages.html.md

# enlace_auth.signup.pages

Markup for the sign-up flow: the “continue with email” step, the link page,
and the account-deletion card.

Every dynamic value reaches the markup through
[`enlace_auth.auth.pages.fill_template()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.fill_template) (HTML) or `_js_string` (inline
script), the same escaping boundary as the rest of the auth pages. The step is
handed to [`render_login_page()`](_autosummary/enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.render_login_page) as its
`email_section`; it carries its own script, which reuses the page’s
`postJSON` CSRF helper.

### Functions

| [`render_delete_section`](_autosummary/enlace_auth.signup.pages.html.md#enlace_auth.signup.pages.render_delete_section)(\*, lang, email)             | The account page's "delete my account" card: send a code, then confirm.   |
|-----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------|
| [`render_email_section`](_autosummary/enlace_auth.signup.pages.html.md#enlace_auth.signup.pages.render_email_section)(\*, lang, next_url, app, ...) | The "continue with email" step: address, then the 6-digit code.           |
| [`render_link_page`](_autosummary/enlace_auth.signup.pages.html.md#enlace_auth.signup.pages.render_link_page)(\*, lang)                         | The page an emailed link opens: one button that spends the token by POST. |
| [`render_provider_section`](_autosummary/enlace_auth.signup.pages.html.md#enlace_auth.signup.pages.render_provider_section)(\*, lang, next_url, ...)   | The buttons of the outside providers, for a page without the email step.  |

### enlace_auth.signup.pages.render_delete_section(`*`, lang, email)

The account page’s “delete my account” card: send a code, then confirm.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.signup.pages.render_email_section(`*`, lang, next_url, app, challenge, min_seconds, mode, code_minutes, terms_url=None, privacy_url=None, providers=())

The “continue with email” step: address, then the 6-digit code.

*mode* (the sign-up policy of *app*) picks the note under the form: an open
policy says who may sign up (15 and over), an invite or allowlist policy
says sign-up is by invitation, a closed one says accounts come from the
admin. *providers* are `(label, href)` pairs for external sign-in.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.signup.pages.render_link_page(`*`, lang)

The page an emailed link opens: one button that spends the token by POST.

The token is in the URL fragment, which the browser never sends, so a GET of
this page (a mail scanner’s preview) spends nothing.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.signup.pages.render_provider_section(`*`, lang, next_url, mode, providers, terms_url=None, privacy_url=None)

The buttons of the outside providers, for a page without the email step.

*mode* and *providers* are as in [`render_email_section()`](_autosummary/enlace_auth.signup.pages.html.md#enlace_auth.signup.pages.render_email_section), and the note under
the buttons says the same of who may sign up. Empty when there is no provider.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.signup.policy.html.md

# enlace_auth.signup.policy

Who may create an account, from which app.

A [`SignupPolicy`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.SignupPolicy) answers two questions: `allows(email, app)` (may this
address create an account when it signs up from *app*) and `mode(app)` (which
of `closed`, `allowlist`, `invite` or `open` applies, for the page copy).
It decides account *creation* only. Whether an account may open an app stays
with `enlace.access.is_user_allowed`.

An admin address is refused under every mode: a self-service sign-up must never
be the way an admin account comes into being (i2mint/enlace_auth#35, #38).

Invitations are a `MutableMapping` keyed by the normalized address, whose
value is `{"apps": [...], "invited_by": ..., "created_at": ...}`; `"*"` in
`apps` invites to every app. An allowlisted address counts as invited.

```pycon
>>> p = SignupPolicy(
...     default="closed",
...     apps={"game": "open", "beta": "invite"},
...     invites={"a@x.io": {"apps": ["beta"]}},
...     admin_emails=("boss@x.io",),
... )
>>> p.allows("anyone@x.io", "game"), p.allows("anyone@x.io", None)
(True, False)
>>> p.allows("a@x.io", "beta"), p.allows("b@x.io", "beta")
(True, False)
>>> p.allows("boss@x.io", "game")
False
```

### Functions

| [`app_from_next`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.app_from_next)(next_url, known_apps)     | The app a `next` path belongs to (`/<app>/...` or `/api/<app>/...`).        |
|------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`consume_invite`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.consume_invite)(invites, email)          | Drop *email*'s invitation once its account exists (a missing one is fine).  |
| [`invite`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.invite)(invites, email, \*[, apps, ...]) | Invite *email* to sign up from *apps* (merged with any earlier invitation). |

### Classes

| [`SignupPolicy`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.SignupPolicy)(\*[, default, apps, allowlist, ...])   | The per-app sign-up policy of `[auth.signup]`.   |
|------------------------------------------------------------------------------------------------------|--------------------------------------------------|

### *class* enlace_auth.signup.policy.SignupPolicy(`*`, default='closed', apps=None, allowlist=(), invites=None, admin_emails=(), tokens=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The per-app sign-up policy of `[auth.signup]`. See the module docstring.

#### admit(email, app, invite=None, `*`, invite_key=None)

[`allows()`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.SignupPolicy.allows), spending the link token when it is what admits *email*.

Call this where the account is about to be created: a token admits one
sign-up, and of two concurrent ones only one gets True.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### allows(email, app, invite=None, `*`, invite_key=None)

May *email* create an account by signing up from *app*?

*invite* is an invitation-link token; it counts under the `invite`
mode only (a closed or allowlist app is not opened by a link).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### is_admin(email)

True for an admin address, in either spelling.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### is_invited(email, app, invite=None, `*`, invite_key=None)

True when *email* holds an invitation for *app*, is allowlisted, or
presents a live invitation-link token (*invite*) that names *app*.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### mode(app)

The mode that applies to a sign-up from *app* (`None`: the default).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### on_created(email)

Called once an account for *email* exists: its invitation is used up.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.signup.policy.app_from_next(next_url, known_apps)

The app a `next` path belongs to (`/<app>/...` or `/api/<app>/...`).

```pycon
>>> app_from_next("/api/game/state?x=1", {"game"})
'game'
>>> app_from_next("/nope/", {"game"}) is None
True
>>> app_from_next("https://a.apps.example.com/game/", {"game"})  # cookie_domain
'game'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.signup.policy.consume_invite(invites, email)

Drop *email*’s invitation once its account exists (a missing one is fine).

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.signup.policy.invite(invites, email, `*`, apps=('\*',), invited_by=None, now=None)

Invite *email* to sign up from *apps* (merged with any earlier invitation).

`ValueError` for *apps* that name none: every app is `"*"`.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)


# _autosummary/enlace_auth.signup.routes.html.md

# enlace_auth.signup.routes

`/auth/email/*`, the verify-first `/auth/register`, and self-service deletion.

Verify before create. No user record is written until the address has proved
it receives mail: `start` mails a one-time code, `verify` spends it and then
signs in an existing account or creates the new one. That closes the two gaps
of a register-then-verify flow: answering whether an address has an account
(enumeration), and an attacker creating an account for a victim’s address
before the victim does (pre-hijacking).

The code is bound to the browser that asked for it. `start` sets an HttpOnly
cookie holding a fresh random nonce, the pending code is stored under it, and
`verify` finds the code only through that cookie (refused when the request
carries it twice). Only the newest code of a browser works. So a sign-up is finished by
the browser that began it: nobody can register a victim’s address with their
own password and wait for the victim to verify it, and nobody can sign a
victim’s browser into an account of theirs by sending a link. A stranger asking
for codes for an address replaces only their own pending code, never the
owner’s.

`start` answers every address the same way, byte for byte, and does the same
work for each: it always stores a pending code (a decoy that can never verify
for an address the policy refuses, or for an admin account) and always mails in
the background. Only the mail differs: a code, or a short “sign-up here is by
invitation” notice. A submission failing the bot check gets the same answer and
no mail. Rate limits answer 429; they count hits, not accounts.

Endpoints, all CSRF-checked like every other `/auth` POST:

- `GET  /auth/email/challenge`     a bot-check token for an API client’s form
- `POST /auth/email/start`         `{email, app?, next?, lang?, challenge, website}`
- `POST /auth/email/verify`        `{email, code}` or `{token}` (the emailed link)
- `GET  /auth/email/link`          the link’s landing page (token in the fragment)
- `POST /auth/register`            `{email, password, ...}`: `start` that also
  sets a password on the account it creates
- `POST /auth/account/delete/start`  mails the signed-in account a confirmation code
- `POST /auth/account/delete`      `{code}`: deletes it

### Module Attributes

| [`SIGNUP_MIN_PASSWORD_LEN`](_autosummary/enlace_auth.signup.routes.html.md#enlace_auth.signup.routes.SIGNUP_MIN_PASSWORD_LEN)   | Kept as a name for callers; the floor is the same everywhere (#86).           |
|----------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| [`SIGNUP_MAX_PASSWORD_LEN`](_autosummary/enlace_auth.signup.routes.html.md#enlace_auth.signup.routes.SIGNUP_MAX_PASSWORD_LEN)   | Longer than any passphrase, short enough that hashing it costs nothing extra. |
| [`NONCE_COOKIE`](_autosummary/enlace_auth.signup.routes.html.md#enlace_auth.signup.routes.NONCE_COOKIE)              | The cookie naming the browser a pending code belongs to.                      |
| [`ACCEPTED`](_autosummary/enlace_auth.signup.routes.html.md#enlace_auth.signup.routes.ACCEPTED)                  | The one answer `start` and `register` give to every address.                  |

### Functions

| [`make_limit_gates`](_autosummary/enlace_auth.signup.routes.html.md#enlace_auth.signup.routes.make_limit_gates)(rate_limiter[, limits])       | `(mail_allowed, verify_allowed)`, each `(email, client_ip) -> bool`.   |
|-------------------------------------------------------------------------------------------------|------------------------------------------------------------------------|
| [`make_signup_router`](_autosummary/enlace_auth.signup.routes.html.md#enlace_auth.signup.routes.make_signup_router)(\*, user_store, ...[, ...]) | Build the sign-up router.                                              |

### enlace_auth.signup.routes.ACCEPTED *= {'detail': 'If this address can sign in here, a code is on its way.', 'ok': True}*

The one answer `start` and `register` give to every address.

### enlace_auth.signup.routes.NONCE_COOKIE *= 'enlace_signup'*

The cookie naming the browser a pending code belongs to.

### enlace_auth.signup.routes.SIGNUP_MAX_PASSWORD_LEN *= 1024*

Longer than any passphrase, short enough that hashing it costs nothing extra.

### enlace_auth.signup.routes.SIGNUP_MIN_PASSWORD_LEN *= 15*

Kept as a name for callers; the floor is the same everywhere (#86).

### enlace_auth.signup.routes.make_limit_gates(rate_limiter, limits=None)

`(mail_allowed, verify_allowed)`, each `(email, client_ip) -> bool`.

*mail_allowed* (`kind=` `signin`, `reset` or `delete`) charges the
address, the IP and the overall budget of that kind of mail, so flooding one
kind cannot stop the others. *verify_allowed* charges the address-and-IP pair,
the IP, and the overall budget of code checks: keyed on the pair, so a
stranger’s wrong guesses do not lock the owner out, and the overall budget
bounds how many guesses all clients together get. Every key is charged even
after one is over, or a client at one cap would stop counting against the
others.

```pycon
>>> mail, _ = make_limit_gates(SlidingWindowLimiter({}), {"mail_per_address": 1})
>>> mail("a@x.io", "1.2.3.4"), mail("a@x.io", "5.6.7.8"), mail("b@x.io", "5.6.7.8")
(True, False, True)
>>> mail("a@x.io", "1.2.3.4", kind="reset")
True
```

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`bool`](https://docs.python.org/3/builtins/functions.html#bool)], [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]

### enlace_auth.signup.routes.make_signup_router(\*, user_store, session_store, signing_key, send_email, policy=None, codes=None, rate_limiter=None, bot_check=None, limits=None, client_ip=<function \_peer_host>, known_apps=(), delete_account=None, cookie_name='enlace_session', session_max_age=86400, secure_cookies=True, cookie_domain=None, former_cookie_domains=(), public_base_url=None, terms_version=None)

Build the sign-up router. See the module docstring for the endpoints.

* **Parameters:**
  * **session_store** (*user_store /*) – the platform’s account records and sessions.
  * **signing_key** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – HMAC key for codes, link tokens, challenges and cookies.
  * **send_email** ([`EmailSender`](_autosummary/enlace_auth.auth.email.html.md#enlace_auth.auth.email.EmailSender)) – delivers the mails (`to=, subject=, body=`; never raises).
  * **policy** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`SignupPolicy`](_autosummary/enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.SignupPolicy)]) – who may create an account from which app (default: nobody); its
    admin addresses are never created and get no sign-in codes.
  * **codes** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`PendingCodes`](_autosummary/enlace_auth.signup.codes.html.md#enlace_auth.signup.codes.PendingCodes)]) – the pending-code store (default: in memory, 10 minutes, 5 tries).
  * **rate_limiter** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`RateLimiter`](_autosummary/enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimiter)]) – `allow(key, *, limit, window)` (default: in memory).
  * **bot_check** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`BotCheck`](_autosummary/enlace_auth.signup.botcheck.html.md#enlace_auth.signup.botcheck.BotCheck)]) – `challenge()` / `verify(fields)` (default: honeypot plus
    a 2-second time-to-submit).
  * **limits** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]) – the counts of `SignupLimitsConfig` as a dict.
  * **client_ip** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[`Request`], [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – `(request) -> str`, the client a rate limit counts (the
    plugin reads `X-Forwarded-For` only from a trusted proxy).
  * **known_apps** ([`Iterable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterable)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – app names a sign-up may name, directly or through `next`.
  * **delete_account** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]]) – `delete(email)`, removing an account and its data;
    `None` leaves the deletion endpoints unmounted.
  * **cookie_domain** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – `[auth] cookie_domain` (#94): the session cookie a
    verified code sets carries it, and `next` may name an `https://`
    URL under it (see [`enlace_auth.auth.cookie_policy`](_autosummary/enlace_auth.auth.cookie_policy.html.md#module-enlace_auth.auth.cookie_policy)).
  * **former_cookie_domains** ([`Sequence`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Sequence)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – what it was before; a sign-in ends the session
    cookies left there.
  * **public_base_url** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – the origin put in mailed links. Without it the link is
    built from the request’s `Host`, which the requester controls.
  * **terms_version** ([`Union`](https://docs.python.org/3/library/typing.html#typing.Union)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`None`](https://docs.python.org/3/builtins/constants.html#None)]) – stored on each account created, as the terms there were; or
    what says so when the account is made.
* **Return type:**
  `APIRouter`


# _autosummary/enlace_auth.signup.texts.html.md

# enlace_auth.signup.texts

What the sign-in, sign-up and account pages say, in English and French, and the emails.

Plain dictionaries, one per language, so a translation is a reviewable diff and
a missing key falls back to English rather than raising. [`pick_lang()`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.pick_lang)
chooses from the request’s `Accept-Language` (or an explicit `lang`).

```pycon
>>> pick_lang("fr-FR,fr;q=0.9,en;q=0.8"), pick_lang("de, en;q=0.5"), pick_lang(None)
('fr', 'en', 'en')
>>> t("fr", "continue")
'Continuer avec mon e-mail'
```

### Functions

| [`code_email`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.code_email)(lang, \*, code, link, site, minutes)   | `(subject, body)` of the mail carrying a sign-in code.                          |
|----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`delete_email`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.delete_email)(lang, \*, code, site, minutes)       | `(subject, body)` of the mail confirming an account deletion.                   |
| [`outside_refusal`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.outside_refusal)(lang, detail, \*, provider)       | What to tell a person whose sign-in with *provider* was refused with *detail*.  |
| [`pick_lang`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.pick_lang)(accept_language, \*[, explicit])        | The first supported language in *explicit*, else in `Accept-Language`.          |
| [`refused_email`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.refused_email)(lang, \*, site)                     | `(subject, body)` of the mail to an address the policy does not admit.          |
| [`server_texts`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.server_texts)(lang, \*about)                       | The server's own sentences in *lang*: one that is not here is shown as it came. |
| [`t`](_autosummary/enlace_auth.signup.texts.html.md#enlace_auth.signup.texts.t)(lang, key, \*\*values)                          | The *key* string in *lang* (English when missing), formatted with *values*.     |

### enlace_auth.signup.texts.code_email(lang, `*`, code, link, site, minutes)

`(subject, body)` of the mail carrying a sign-in code.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.signup.texts.delete_email(lang, `*`, code, site, minutes)

`(subject, body)` of the mail confirming an account deletion.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.signup.texts.outside_refusal(lang, detail, `*`, provider)

What to tell a person whose sign-in with *provider* was refused with *detail*.

```pycon
>>> outside_refusal("en", "Invalid credentials", provider="GitHub")[:39]
'This sign-in could not be completed. Si'
>>> outside_refusal("fr", "something new", provider="GitHub")[:39]
'La connexion avec GitHub a été refusée.'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.signup.texts.pick_lang(accept_language, `*`, explicit=None)

The first supported language in *explicit*, else in `Accept-Language`.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.signup.texts.refused_email(lang, `*`, site)

`(subject, body)` of the mail to an address the policy does not admit.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.signup.texts.server_texts(lang, \*about)

The server’s own sentences in *lang*: one that is not here is shown as it came.

*about* adds those of the pages about `passwords`, `email`, `passkeys` or
`handles`; `{}` in one stands for what the server fills in.

```pycon
>>> server_texts("fr")["Invalid credentials"], server_texts("en", "handles")
('Adresse ou mot de passe incorrect.', {})
>>> server_texts("fr", "handles")["Use at least {} characters."]
'Utilisez au moins {} caractères.'
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.signup.texts.t(lang, key, \*\*values)

The *key* string in *lang* (English when missing), formatted with *values*.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.stores.html.md

# enlace_auth.stores

Per-user stores for enlace.

Apps never import from this package. Apps read `request.state.store` — a
`MutableMapping` scoped to `{user_id}/{app_id}/` via `PrefixedStore`, which
the browser can read and write — and `request.state.server_store`, scoped to
`{user_id}/_server/{app_id}/`, which only the backend can reach.

Public helpers:

- `PrefixedStore` — wraps any MutableMapping with a key prefix.
- `sanitize_key` — path-traversal guard for user-supplied keys.
- `make_file_store_factory` — file-backed MutableMapping factory.
- `StoreInjectionMiddleware` — pure-ASGI middleware that injects
  `scope["state"]["store"]` and `["server_store"]` based on `user_id`
  and `app_id`.
- `user_store_prefix` / `server_store_prefix` — the two key layouts.
- `make_store_router` — FastAPI router for `/api/{app_id}/store/{key}`.

### Functions

| [`make_file_store_factory`](_autosummary/enlace_auth.stores.html.md#enlace_auth.stores.make_file_store_factory)(root, \*[, use_dol, ...])   | Return a `StoreFactory` backed by JSON files under `root`.            |
|------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| [`make_store_router`](_autosummary/enlace_auth.stores.html.md#enlace_auth.stores.make_store_router)(\*, base_store_getter, ...)       | Return a router exposing the per-user store of each app that has one. |
| [`sanitize_key`](_autosummary/enlace_auth.stores.html.md#enlace_auth.stores.sanitize_key)(key, \*[, prefix])                     | Return `key` unchanged if safe for use as a store path component.     |
| [`server_store_prefix`](_autosummary/enlace_auth.stores.html.md#enlace_auth.stores.server_store_prefix)(user_id, app_id)                | The key prefix of the backend-only store of *user_id* in *app_id*.    |
| [`user_store_prefix`](_autosummary/enlace_auth.stores.html.md#enlace_auth.stores.user_store_prefix)(user_id, app_id)                  | The key prefix of *user_id*'s browser-writable store in *app_id*.     |

### Classes

| [`PrefixedStore`](_autosummary/enlace_auth.stores.html.md#enlace_auth.stores.PrefixedStore)(base, prefix)                     | Transparently prepend a prefix to every key operation on a base store.   |
|--------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------|
| [`StoreInjectionMiddleware`](_autosummary/enlace_auth.stores.html.md#enlace_auth.stores.StoreInjectionMiddleware)(app, \*[, base_store]) | Pure-ASGI middleware injecting `request.state.store` and `server_store`. |

### *class* enlace_auth.stores.PrefixedStore(base, prefix)

Bases: [`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)

Transparently prepend a prefix to every key operation on a base store.

#### keys_under(sub='')

Keys (without this store’s prefix) that start with `sub`.

Uses the base store’s own `keys_under` when it has one (the file backend
walks only the matching directory), else filters a full iteration.

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### stored_size(key)

The stored size of *key* (as `json_size()` counts), or `None`
when nothing is stored there.

Uses the base store’s `stored_size` when it has one, so a value that
no longer decodes still counts as present, with its real size.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`int`](https://docs.python.org/3/builtins/functions.html#int)]

#### usage()

`(keys, bytes)` held under this store’s prefix.

Uses the base store’s `usage_under` when it has one (the file backend
sums file sizes); otherwise reads each value and measures its JSON.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`int`](https://docs.python.org/3/builtins/functions.html#int), [`int`](https://docs.python.org/3/builtins/functions.html#int)]

### *class* enlace_auth.stores.StoreInjectionMiddleware(app, `*`, base_store=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Pure-ASGI middleware injecting `request.state.store` and `server_store`.

### enlace_auth.stores.make_file_store_factory(root, `*`, use_dol=False, any_key=False)

Return a `StoreFactory` backed by JSON files under `root`.

`factory(name)` returns a `MutableMapping` rooted at `root/name/`.

Defaults to a small stdlib implementation that auto-creates parent
directories on write. Pass `any_key=True` for a store whose keys people choose:
listings then also show one that is named as an interrupted write used to be
(`x.k3x1ab_9.tmp`). Pass `use_dol=True` to use `dol.Files` instead (pulls in
the soft dep; it has no `keys_under`, `usage_under` or `clear_under`, and
`a` beside `a/b` is the filesystem’s own error). Both assume a case-sensitive
POSIX filesystem (see `_FileDict`).

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)]

### enlace_auth.stores.make_store_router(`*`, base_store_getter, protected_apps, share_access=None, share_scope=None, link_access=None, account_active=None, account_exists=None, signed_in=None, max_items=5000, owner_key=None, lock=None, max_value_bytes=1000000, max_keys=10000, max_total_bytes=50000000)

Return a router exposing the per-user store of each app that has one.

Routes:

- `GET    /api/{app_id}/store?prefix=<p>`
  → `{"items": {key: {"value", "etag"}}, "truncated"}`
- `GET    /api/{app_id}/store/{key}` → `{"value": v, "etag": e}`, and an
  `ETag` header (the body’s copy survives a proxy that rewrites the header)
- `PUT    /api/{app_id}/store/{key}` — conditional with `If-Match: <etag>`
  or `If-None-Match: *`
- `DELETE /api/{app_id}/store/{key}` — `If-Match` likewise

A failed precondition is **412** with the current `{"value", "etag"}` (`value`
null when the key is absent), so the client can resolve and retry. Every
response, refusals included, says `Cache-Control: no-store, private`, and
names whose store answered in `X-Store-Owner` (`owner_tag()`). A write
carrying `X-Expect-Owner` that no longer matches is **409** `owner_changed`;
`owner_key` (the platform’s signing key) makes that tag an HMAC.

An ETag says what a value is, not which write made it: a request that arrives long
after its page gave it up finds the ETag it asks for again once the value is back
to what it was. So a write may carry an id (`X-Save-Id`, new for each write), and
every read of one key, and every answer to a write with an id, says the last ids in
`X-Saves`, oldest first
([`enlace_auth.stores.saves.SaveLog`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog) says how to read it). A write whose
`X-Save-After` is not the last of them, or whose id is one of them, is **412**.
All three are optional, and a listing does not say them.

A write past `max_value_bytes` (one value, as JSON), `max_keys` or
`max_total_bytes` (per user and app) is **413** with `detail`
`{"code": "over_limit", "limit": <name>, "max": <n>, "message"}`. `None`
lifts a limit.
The browser client is the npm package `enlace-store` (this repo’s `js/`).

`protected_apps` names the apps with a per-user store: `protected:user`
apps and those whose `app.toml` sets `user_store = true` (a callable is
re-read per request). `?owner=<email>` on any route acts on that user’s
data instead of the caller’s, when `share_access(app_id, owner, caller)`
says so (`"rw"`, or `"ro"` for GET only); otherwise 404, as if the owner
had nothing. Without `share_access` every `?owner=` naming someone else
is 404. See `misc/docs/decisions/0001-owner-granted-data-shares.md`.

`share_scope(app_id, owner, caller)` narrows a share to key prefixes: `None`
(or no `share_scope`) is the whole store, a list is those prefixes only
([`enlace_auth.stores.scope.in_scope()`](_autosummary/enlace_auth.stores.scope.html.md#enlace_auth.stores.scope.in_scope)); a key outside them is 404
`no_access`, and a listing returns only keys inside. `link_access(app_id,
token)` opens a share link: a request carrying `X-Share-Token` is answered, for
GET only, from the owner and prefixes the link names (`{"owner", "prefixes"}`),
signed in or not; a bad, expired or other-app token is 404 `no_access`, and a
link never writes. Both seams are optional: without them behaviour is as before.

A write asks for the share again once its body and its turn have come,
`signed_in(request)` whether the session it came with is still there, and
`account_active(user_id)` whether that account may still be used (401 if not).
The account alone would not do: an address may be given to a new account.
`account_exists(owner)` (the owner in lower case) is asked right before and right
after it: what a write or a deletion leaves while its owner’s account is being
deleted is taken out again.

`lock(name)` is held around each check and write of one user’s store in one app:
give [`enlace_auth.locks.striped_file_locks()`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.striped_file_locks) when several processes share the
data. Without it a write is one unit within this process only.

The router assumes `PlatformAuthMiddleware` has set `request.state.user_id`
(public apps get it too, when the visitor is signed in). CSRF on writes is the
`CSRFMiddleware`’s, through its `enforce_prefixes`.

* **Return type:**
  `APIRouter`

### enlace_auth.stores.sanitize_key(key, `*`, prefix=False)

Return `key` unchanged if safe for use as a store path component.

Raises `ValueError` with a specific reason if the key is unsafe. The goal
is fail-fast: we want the caller to see exactly why a key was rejected, not
a silently rewritten value.

No key may alias another: an empty or `.` segment is refused, since a
filesystem path collapses it. With `prefix=True` (a listing prefix, never a
key) one trailing `/` is allowed.

```pycon
>>> sanitize_key("notes/a")
'notes/a'
>>> sanitize_key("a//b")
Traceback (most recent call last):
...
ValueError: key has an empty path segment ('a//b' would alias another key)
>>> sanitize_key("notes/", prefix=True)
'notes/'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.stores.server_store_prefix(user_id, app_id)

The key prefix of the backend-only store of *user_id* in *app_id*.

```pycon
>>> server_store_prefix("ann@example.com", "notes")
'ann@example.com/_server/notes/'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.stores.user_store_prefix(user_id, app_id)

The key prefix of *user_id*’s browser-writable store in *app_id*.

```pycon
>>> user_store_prefix("ann@example.com", "notes")
'ann@example.com/notes/'
```

`ValueError` for ids that could reach a server store:

```pycon
>>> user_store_prefix("ann@example.com/_server", "notes")
Traceback (most recent call last):
...
ValueError: user id has a reserved '_server' segment
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### Modules

| [`backends`](_autosummary/enlace_auth.stores.backends.html.md#module-enlace_auth.stores.backends)     | MutableMapping-backed store factories for enlace.                       |
|--------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------|
| [`middleware`](_autosummary/enlace_auth.stores.middleware.html.md#module-enlace_auth.stores.middleware) | Store injection middleware and per-app store router.                    |
| [`prefixed`](_autosummary/enlace_auth.stores.prefixed.html.md#module-enlace_auth.stores.prefixed)     | PrefixedStore — MutableMapping wrapper that scopes keys under a prefix. |
| [`saves`](_autosummary/enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves)           | Which writes a stored value has seen: the last few ids, kept beside it. |
| [`scope`](_autosummary/enlace_auth.stores.scope.html.md#module-enlace_auth.stores.scope)           | Which keys of a per-user store a scoped share reaches.                  |
| [`validation`](_autosummary/enlace_auth.stores.validation.html.md#module-enlace_auth.stores.validation) | Key sanitization for user-supplied store keys.                          |


# _autosummary/enlace_auth.stores.backends.html.md

# enlace_auth.stores.backends

MutableMapping-backed store factories for enlace.

The file backend is the MVP default: one directory per named store under a
platform root (`~/.enlace/platform_store/` by default). Values are JSON.

When `dol` is installed (via `enlace[auth]`), `make_file_store_factory`
uses `dol.Files` + a JSON codec. When it isn’t, we fall back to a tiny
stdlib implementation so the core package keeps working.

### Functions

| [`every_key`](_autosummary/enlace_auth.stores.backends.html.md#enlace_auth.stores.backends.every_key)(store)                                  | The keys of *store*, or an error when some cannot be told.                                                            |
|----------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------|
| [`is_temp_name`](_autosummary/enlace_auth.stores.backends.html.md#enlace_auth.stores.backends.is_temp_name)(name)                                | Whether a file of this name is one still being written, not a stored value.                                           |
| [`make_file_store_factory`](_autosummary/enlace_auth.stores.backends.html.md#enlace_auth.stores.backends.make_file_store_factory)(root, \*[, use_dol, ...]) | Return a `StoreFactory` backed by JSON files under `root`.                                                            |
| [`maybe_temp_name`](_autosummary/enlace_auth.stores.backends.html.md#enlace_auth.stores.backends.maybe_temp_name)(name)                             | [`is_temp_name()`](_autosummary/enlace_auth.stores.backends.html.md#enlace_auth.stores.backends.is_temp_name), or as such files were named before: `<key>.<8>.tmp`. |

### enlace_auth.stores.backends.every_key(store)

The keys of *store*, or an error when some cannot be told.

For whoever acts on what is **not** there (a removal, a revocation): iterating a
file store skips a folder it may not list, so nothing found could mean nothing seen.

```pycon
>>> every_key({"a": 1})
['a']
```

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

### enlace_auth.stores.backends.is_temp_name(name)

Whether a file of this name is one still being written, not a stored value.

```pycon
>>> is_temp_name("%00k3x1"), is_temp_name("notes.tmp")
(True, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.stores.backends.make_file_store_factory(root, `*`, use_dol=False, any_key=False)

Return a `StoreFactory` backed by JSON files under `root`.

`factory(name)` returns a `MutableMapping` rooted at `root/name/`.

Defaults to a small stdlib implementation that auto-creates parent
directories on write. Pass `any_key=True` for a store whose keys people choose:
listings then also show one that is named as an interrupted write used to be
(`x.k3x1ab_9.tmp`). Pass `use_dol=True` to use `dol.Files` instead (pulls in
the soft dep; it has no `keys_under`, `usage_under` or `clear_under`, and
`a` beside `a/b` is the filesystem’s own error). Both assume a case-sensitive
POSIX filesystem (see `_FileDict`).

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)]

### enlace_auth.stores.backends.maybe_temp_name(name)

[`is_temp_name()`](_autosummary/enlace_auth.stores.backends.html.md#enlace_auth.stores.backends.is_temp_name), or as such files were named before: `<key>.<8>.tmp`.

In the platform’s own stores no key looks like that, and one read as a record would
bring back what was removed since: a grant, an account, a share link.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.stores.middleware.html.md

# enlace_auth.stores.middleware

Store injection middleware and per-app store router.

`StoreInjectionMiddleware` runs after the auth middleware. It reads
`scope["state"]["user_id"]` and `scope["state"]["app_id"]` (the latter set
by the per-mount wrapper in `enlace.compose`) and attaches a
`PrefixedStore(base, f"{user_id}/{app_id}/")` to `scope["state"]["store"]`,
and `PrefixedStore(base, f"{user_id}/_server/{app_id}/")` to
`scope["state"]["server_store"]`.

`store` is the user’s own data: the browser reads and writes it through the
store router (`/api/{app_id}/store/{key}`), and so does anyone the user shares
it with read-write. `server_store` is the backend’s alone: no route builds its
prefix, so values the backend must trust (quotas, ids it minted, records it
witnessed) go there. Both live under `{user_id}/`, so deleting the account
deletes both.

If either id is missing, both are `None` — apps are expected to handle
that case gracefully (they do so naturally by providing a dict fallback in
standalone mode).

### Module Attributes

| [`SERVER_STORE_SEGMENT`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.SERVER_STORE_SEGMENT)    | `{user}/_server/{app}/`.                                                                                                                                                                                                   |
|--------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`SAVES_SEGMENT`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.SAVES_SEGMENT)           | The path segment beside it for what the store routes keep about the values themselves ([`enlace_auth.stores.saves`](_autosummary/enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves)): `{user}/_saves/{app}/`. |
| [`RESERVED_SEGMENTS`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.RESERVED_SEGMENTS)       | No app may be named like one of these, and no user id may hold one, in any case.                                                                                                                                           |
| [`NO_ACCESS`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.NO_ACCESS)               | no (more) share for `?owner=`, or no such key.                                                                                                                                                                             |
| [`DEFAULT_MAX_ITEMS`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.DEFAULT_MAX_ITEMS)       | How many items the list route returns before it says `"truncated": true`.                                                                                                                                                  |
| [`DEFAULT_MAX_VALUE_BYTES`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.DEFAULT_MAX_VALUE_BYTES) | one value, the number of keys, and all values together.                                                                                                                                                                    |
| [`OVER_LIMIT`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.OVER_LIMIT)              | The `detail.code` of a write refused by one of those limits (413).                                                                                                                                                         |
| [`PRIVATE_HEADERS`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.PRIVATE_HEADERS)         | per-user data no cache may keep or share.                                                                                                                                                                                  |
| [`OWNER_HEADER`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.OWNER_HEADER)            | Response header naming whose store answered (see [`owner_tag()`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.owner_tag)).                                                                                                            |
| [`SHARE_TOKEN_HEADER`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.SHARE_TOKEN_HEADER)      | refuse this write (409 `owner_changed`) unless the store's [`owner_tag()`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.owner_tag) is this one.                                                                                       |
| [`SAVES_HEADER`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.SAVES_HEADER)            | the ids of the last saves of this value, oldest first ([`enlace_auth.stores.saves.SaveLog`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog)).                                                |
| [`SAVE_ID_HEADER`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.SAVE_ID_HEADER)          | the id this write is to be known by, new for each write.                                                                                                                                                                   |
| [`SAVE_AFTER_HEADER`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.SAVE_AFTER_HEADER)       | the last id `X-Saves` said when the value was read.                                                                                                                                                                        |

### Functions

| [`etag_of`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.etag_of)(value)                                | A strong ETag for a stored JSON value: a hash of its canonical serialisation.   |
|------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`is_reserved_segment`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.is_reserved_segment)(name)                     | Whether *name* is a segment of the store's own (so no app may have it).         |
| [`make_store_router`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.make_store_router)(\*, base_store_getter, ...) | Return a router exposing the per-user store of each app that has one.           |
| [`owner_tag`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.owner_tag)(caller, whose, app_id, \*[, key])   | An opaque name for "*caller* working on *whose* store in *app_id*".             |
| [`saves_prefix`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.saves_prefix)(user_id, app_id)                 | The key prefix of what is kept about *user_id*'s values in *app_id*.            |
| [`server_store_prefix`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.server_store_prefix)(user_id, app_id)          | The key prefix of the backend-only store of *user_id* in *app_id*.              |
| [`user_store_prefix`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.user_store_prefix)(user_id, app_id)            | The key prefix of *user_id*'s browser-writable store in *app_id*.               |

### Classes

| [`StoreAndNothingElse`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.StoreAndNothingElse)(app_ids, \*, normalize)     | Refuses what the store's own routes, which come first, left under its path.   |
|--------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| [`StoreInjectionMiddleware`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.StoreInjectionMiddleware)(app, \*[, base_store]) | Pure-ASGI middleware injecting `request.state.store` and `server_store`.      |

### enlace_auth.stores.middleware.DEFAULT_MAX_ITEMS *= 5000*

How many items the list route returns before it says `"truncated": true`.

### enlace_auth.stores.middleware.DEFAULT_MAX_VALUE_BYTES *= 1000000*

one value, the number of keys, and all values together.
Generous for settings and small collections, and well short of filling a disk.

* **Type:**
  Per user and app

### enlace_auth.stores.middleware.NO_ACCESS *= 'no_access'*

no (more) share for `?owner=`, or no such key.

* **Type:**
  The 404 details of the store routes

### enlace_auth.stores.middleware.OVER_LIMIT *= 'over_limit'*

The `detail.code` of a write refused by one of those limits (413).

### enlace_auth.stores.middleware.OWNER_HEADER *= 'X-Store-Owner'*

Response header naming whose store answered (see [`owner_tag()`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.owner_tag)).

### enlace_auth.stores.middleware.PRIVATE_HEADERS *= {'Access-Control-Expose-Headers': 'ETag, X-Store-Owner, X-Saves', 'Cache-Control': 'no-store, private'}*

per-user data no cache may keep or share.
(A 412 carries the stored value, and a 404 says whether a key exists.)

* **Type:**
  Every store response, refusals included

### enlace_auth.stores.middleware.RESERVED_SEGMENTS *= frozenset({'_saves', '_server'})*

No app may be named like one of these, and no user id may hold one, in any case.

### enlace_auth.stores.middleware.SAVES_HEADER *= 'X-Saves'*

the ids of the last saves of this value, oldest first
([`enlace_auth.stores.saves.SaveLog`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog)).

* **Type:**
  Response header

### enlace_auth.stores.middleware.SAVES_SEGMENT *= '_saves'*

The path segment beside it for what the store routes keep about the values
themselves ([`enlace_auth.stores.saves`](_autosummary/enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves)): `{user}/_saves/{app}/`.

### enlace_auth.stores.middleware.SAVE_AFTER_HEADER *= 'X-Save-After'*

the last id `X-Saves` said when the value was read. The write is
refused (412) when another one was stored since, also if the value is the same again
([`enlace_auth.stores.saves`](_autosummary/enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves) says which writes it cannot see).

* **Type:**
  Request header

### enlace_auth.stores.middleware.SAVE_ID_HEADER *= 'X-Save-Id'*

the id this write is to be known by, new for each write.

* **Type:**
  Request header

### enlace_auth.stores.middleware.SERVER_STORE_SEGMENT *= '_server'*

`{user}/_server/{app}/`. Both
prefix helpers refuse a user id or app id that would make a `{user}/{app}/`
prefix land there (an app id with a `/` or named like the segment, a user id
with a segment named like it, in any case), so no route that builds its prefix
with [`user_store_prefix()`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.user_store_prefix) can reach these keys.

* **Type:**
  The path segment of the server-only stores

### enlace_auth.stores.middleware.SHARE_TOKEN_HEADER *= 'X-Share-Token'*

refuse this write (409 `owner_changed`) unless the store’s
[`owner_tag()`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.owner_tag) is this one.
The header a share link’s token travels in (never the query string: logs, history).

* **Type:**
  Request header

### *class* enlace_auth.stores.middleware.StoreAndNothingElse(app_ids, `*`, normalize)

Bases: `BaseRoute`

Refuses what the store’s own routes, which come first, left under its path.

For an app that is mounted elsewhere: `/api/{app}/store` is let in by that app’s
rule, and `POST` there would go on to whichever app has `/api` or `/`,
past the rule of that one. *normalize* is how the gate reads a path (it decodes once
more than the router does), so that both mean the same paths; `None` for one that
the gate refuses.

### *class* enlace_auth.stores.middleware.StoreInjectionMiddleware(app, `*`, base_store=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Pure-ASGI middleware injecting `request.state.store` and `server_store`.

### enlace_auth.stores.middleware.etag_of(value)

A strong ETag for a stored JSON value: a hash of its canonical serialisation.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.stores.middleware.is_reserved_segment(name)

Whether *name* is a segment of the store’s own (so no app may have it).

```pycon
>>> is_reserved_segment("_Server"), is_reserved_segment("notes")
(True, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.stores.middleware.make_store_router(`*`, base_store_getter, protected_apps, share_access=None, share_scope=None, link_access=None, account_active=None, account_exists=None, signed_in=None, max_items=5000, owner_key=None, lock=None, max_value_bytes=1000000, max_keys=10000, max_total_bytes=50000000)

Return a router exposing the per-user store of each app that has one.

Routes:

- `GET    /api/{app_id}/store?prefix=<p>`
  → `{"items": {key: {"value", "etag"}}, "truncated"}`
- `GET    /api/{app_id}/store/{key}` → `{"value": v, "etag": e}`, and an
  `ETag` header (the body’s copy survives a proxy that rewrites the header)
- `PUT    /api/{app_id}/store/{key}` — conditional with `If-Match: <etag>`
  or `If-None-Match: *`
- `DELETE /api/{app_id}/store/{key}` — `If-Match` likewise

A failed precondition is **412** with the current `{"value", "etag"}` (`value`
null when the key is absent), so the client can resolve and retry. Every
response, refusals included, says `Cache-Control: no-store, private`, and
names whose store answered in `X-Store-Owner` ([`owner_tag()`](_autosummary/enlace_auth.stores.middleware.html.md#enlace_auth.stores.middleware.owner_tag)). A write
carrying `X-Expect-Owner` that no longer matches is **409** `owner_changed`;
`owner_key` (the platform’s signing key) makes that tag an HMAC.

An ETag says what a value is, not which write made it: a request that arrives long
after its page gave it up finds the ETag it asks for again once the value is back
to what it was. So a write may carry an id (`X-Save-Id`, new for each write), and
every read of one key, and every answer to a write with an id, says the last ids in
`X-Saves`, oldest first
([`enlace_auth.stores.saves.SaveLog`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog) says how to read it). A write whose
`X-Save-After` is not the last of them, or whose id is one of them, is **412**.
All three are optional, and a listing does not say them.

A write past `max_value_bytes` (one value, as JSON), `max_keys` or
`max_total_bytes` (per user and app) is **413** with `detail`
`{"code": "over_limit", "limit": <name>, "max": <n>, "message"}`. `None`
lifts a limit.
The browser client is the npm package `enlace-store` (this repo’s `js/`).

`protected_apps` names the apps with a per-user store: `protected:user`
apps and those whose `app.toml` sets `user_store = true` (a callable is
re-read per request). `?owner=<email>` on any route acts on that user’s
data instead of the caller’s, when `share_access(app_id, owner, caller)`
says so (`"rw"`, or `"ro"` for GET only); otherwise 404, as if the owner
had nothing. Without `share_access` every `?owner=` naming someone else
is 404. See `misc/docs/decisions/0001-owner-granted-data-shares.md`.

`share_scope(app_id, owner, caller)` narrows a share to key prefixes: `None`
(or no `share_scope`) is the whole store, a list is those prefixes only
([`enlace_auth.stores.scope.in_scope()`](_autosummary/enlace_auth.stores.scope.html.md#enlace_auth.stores.scope.in_scope)); a key outside them is 404
`no_access`, and a listing returns only keys inside. `link_access(app_id,
token)` opens a share link: a request carrying `X-Share-Token` is answered, for
GET only, from the owner and prefixes the link names (`{"owner", "prefixes"}`),
signed in or not; a bad, expired or other-app token is 404 `no_access`, and a
link never writes. Both seams are optional: without them behaviour is as before.

A write asks for the share again once its body and its turn have come,
`signed_in(request)` whether the session it came with is still there, and
`account_active(user_id)` whether that account may still be used (401 if not).
The account alone would not do: an address may be given to a new account.
`account_exists(owner)` (the owner in lower case) is asked right before and right
after it: what a write or a deletion leaves while its owner’s account is being
deleted is taken out again.

`lock(name)` is held around each check and write of one user’s store in one app:
give [`enlace_auth.locks.striped_file_locks()`](_autosummary/enlace_auth.locks.html.md#enlace_auth.locks.striped_file_locks) when several processes share the
data. Without it a write is one unit within this process only.

The router assumes `PlatformAuthMiddleware` has set `request.state.user_id`
(public apps get it too, when the visitor is signed in). CSRF on writes is the
`CSRFMiddleware`’s, through its `enforce_prefixes`.

* **Return type:**
  `APIRouter`

### enlace_auth.stores.middleware.owner_tag(caller, whose, app_id, `*`, key=None)

An opaque name for “*caller* working on *whose* store in *app_id*”.

A page records it when it loads a document and sends it back with each write
(`X-Expect-Owner`): when another account signed in meanwhile (in another
tab, say), the tag differs and the write is refused instead of landing in
that account’s store. ETags cannot do this: they hash content, and two
accounts can hold the same content. Only the signed-in user sees the tag.

With *key* (the platform’s signing key) it is an HMAC, so a tag that leaks (a
saved network log) cannot be used to confirm a guessed email offline.
Rotating the key changes every tag: each open page’s next write is refused
(409) as if another account had signed in, and its unsaved changes are
dropped with that message. Rotate when few pages are open.

```pycon
>>> ann = owner_tag("ann@example.com", "ann@example.com", "notes")
>>> ann == owner_tag("ann@example.com", "ann@example.com", "notes")
True
>>> ann == owner_tag("bob@example.com", "bob@example.com", "notes")
False
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.stores.middleware.saves_prefix(user_id, app_id)

The key prefix of what is kept about *user_id*’s values in *app_id*.

```pycon
>>> saves_prefix("ann@example.com", "notes")
'ann@example.com/_saves/notes/'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.stores.middleware.server_store_prefix(user_id, app_id)

The key prefix of the backend-only store of *user_id* in *app_id*.

```pycon
>>> server_store_prefix("ann@example.com", "notes")
'ann@example.com/_server/notes/'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.stores.middleware.user_store_prefix(user_id, app_id)

The key prefix of *user_id*’s browser-writable store in *app_id*.

```pycon
>>> user_store_prefix("ann@example.com", "notes")
'ann@example.com/notes/'
```

`ValueError` for ids that could reach a server store:

```pycon
>>> user_store_prefix("ann@example.com/_server", "notes")
Traceback (most recent call last):
...
ValueError: user id has a reserved '_server' segment
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# _autosummary/enlace_auth.stores.prefixed.html.md

# enlace_auth.stores.prefixed

PrefixedStore — MutableMapping wrapper that scopes keys under a prefix.

The per-user injection pattern: a single base store is shared across all users
and apps, but each request sees a `PrefixedStore(base, f"{user_id}/{app_id}/")`
so keys can’t collide across tenants.

Keys the caller passes are validated via `sanitize_key`; the prefix itself is
sanitized at construction (each slash-separated segment).

### Functions

| [`json_size`](_autosummary/enlace_auth.stores.prefixed.html.md#enlace_auth.stores.prefixed.json_size)(value)   | The size of `value` as the file backend stores it: `json.dumps` with its default ASCII escapes (a CJK character is 6 bytes).   |
|---------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------|

### Classes

| [`PrefixedStore`](_autosummary/enlace_auth.stores.prefixed.html.md#enlace_auth.stores.prefixed.PrefixedStore)(base, prefix)   | Transparently prepend a prefix to every key operation on a base store.   |
|--------------------------------------------------------------------------------|--------------------------------------------------------------------------|

### *class* enlace_auth.stores.prefixed.PrefixedStore(base, prefix)

Bases: [`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)

Transparently prepend a prefix to every key operation on a base store.

#### keys_under(sub='')

Keys (without this store’s prefix) that start with `sub`.

Uses the base store’s own `keys_under` when it has one (the file backend
walks only the matching directory), else filters a full iteration.

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### stored_size(key)

The stored size of *key* (as [`json_size()`](_autosummary/enlace_auth.stores.prefixed.html.md#enlace_auth.stores.prefixed.json_size) counts), or `None`
when nothing is stored there.

Uses the base store’s `stored_size` when it has one, so a value that
no longer decodes still counts as present, with its real size.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`int`](https://docs.python.org/3/builtins/functions.html#int)]

#### usage()

`(keys, bytes)` held under this store’s prefix.

Uses the base store’s `usage_under` when it has one (the file backend
sums file sizes); otherwise reads each value and measures its JSON.

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`int`](https://docs.python.org/3/builtins/functions.html#int), [`int`](https://docs.python.org/3/builtins/functions.html#int)]

### enlace_auth.stores.prefixed.json_size(value)

The size of `value` as the file backend stores it: `json.dumps` with
its default ASCII escapes (a CJK character is 6 bytes). A cap counts this,
so what it counts is what the disk holds.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)


# _autosummary/enlace_auth.stores.saves.html.md

# enlace_auth.stores.saves

Which writes a stored value has seen: the last few ids, kept beside it.

An ETag is a hash of the content, so it cannot tell a value nobody touched from one that
was changed and changed back, nor one page’s edit from the same edit made by another.
A page whose request got no answer needs both: was *that* write stored, and can it still
be? [`SaveLog`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog) answers the first, and refusing a write that was made on an older
id (`X-Save-After`) settles the second.

One small record per key, only for keys that were ever written with an id:

```default
{"etag": <of the value as it was saved>, "saves": ["0", <id>, <id>, ...]}
```

The record is written before the value, so the two can disagree: after a crash between
the two, or after the app’s backend wrote the value itself. The record is then about
another value and nothing it holds is said (`ids` is empty, “not known”). It is never
taken for a no.

A key that has no record has seen nothing since the store’s *start*: `"0"`, or a new
mark once a key was deleted. So what was read before a deletion is “not known” after it,
and a write made on it is refused, for every key of that store (it is then read again).
Whoever may open only a part of the store is not told the start, nor that a key’s list
begins with one: it changes with what they may not open.

What this cannot see are writes without an id on a key that has no record (its deletion
too, on a disk too full to keep a new start), and a backend that changes a value and
changes it back: a write made before those is let through when its other conditions
hold, as if nothing had happened in between.

Whoever writes or deletes holds a lock around the log and the value; reads need none.

### Module Attributes

| [`START`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.START)      | Stands first for "before any write with an id", until a key of the store is deleted.   |
|-------------------------------------------------------------|----------------------------------------------------------------------------------------|
| [`MOST_SAVES`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.MOST_SAVES) | How many ids are kept.                                                                 |

### Functions

| [`is_save_id`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.is_save_id)(text)   | Whether *text* may be the id of a write: 8 to 40 letters, digits, `_`, `-`.   |
|---------------------------------------------------------------------|-------------------------------------------------------------------------------|

### Classes

| [`SaveLog`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog)(records, \*[, keys, most, whole])   | The last ids of each key's writes, in *records* (a mapping of their own).   |
|----------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|

### enlace_auth.stores.saves.MOST_SAVES *= 32*

How many ids are kept. A page asks about the writes of its last minute or so; one
that is no longer listed is “not known”, never “not stored”.

### enlace_auth.stores.saves.START *= '0'*

Stands first for “before any write with an id”, until a key of the store is deleted.
No write can have it as its id ([`is_save_id()`](_autosummary/enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.is_save_id)).

### *class* enlace_auth.stores.saves.SaveLog(records, \*, keys=<class 'tuple'>, most=None, whole=True)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The last ids of each key’s writes, in *records* (a mapping of their own).

A record outlives its value when the backend deletes the value itself. With *keys*
(what the store holds now) and *most*, those are dropped once there are more than
*most* records. *whole* is false for somebody who may open only a part of the store.

```pycon
>>> log = SaveLog({})
>>> log.ids("prefs", None)  # nothing was ever written with an id
('0',)
>>> with log.saving("prefs", "id-one-1", before=lambda: None, etag="A") as saves:
...     pass  # the value is stored here
>>> saves == log.ids("prefs", "A") == ('0', 'id-one-1')
True
```

A page that read `(..., x)` and then sent a write knows, from a later list: its id
is there, so it was stored; or `x` is there and its id is not, so it was not, and
if `x` is no longer last it never will be; or neither is there: not known.

A value the record is not about (somebody wrote it past this log):

```pycon
>>> log.ids("prefs", "B")
()
```

#### deleting(key)

Around the deletion of *key*’s value, which is there. Its record goes too, or
stays, about no value, when there is no room for a new start: a full disk keeps
nobody from deleting.

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`None`](https://docs.python.org/3/builtins/constants.html#None)]

#### erase(key)

Keep nothing of *key*, nor of the store’s start: the account is gone.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### ids(key, etag)

The last writes of *key*, whose value has *etag* now (`None`: no value).

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]

#### saving(key, save_id, `*`, before, etag)

Around the write of *key*’s new value (*etag*): gives the ids it will have.

*before* reads the ETag of the value being replaced. A write without an id on a
key that has a record gets one, so that it counts as a write in between; on a
key that has none, nothing is kept, and `None` is given.

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]]]

### enlace_auth.stores.saves.is_save_id(text)

Whether *text* may be the id of a write: 8 to 40 letters, digits, `_`, `-`.

```pycon
>>> is_save_id("k3x1ab_9"), is_save_id(START), is_save_id("two words")
(True, False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.stores.scope.html.md

# enlace_auth.stores.scope

Which keys of a per-user store a scoped share reaches.

A share may be limited to key *prefixes* (`playlists/<id>`, `items/<id>`): the
grantee then reaches those keys of the owner’s data and nothing else. A prefix names a
path, not a string start: `playlists/a` covers `playlists/a` and
`playlists/a/x`, never `playlists/ab`. `None` is the whole store.

```pycon
>>> scope = ["playlists/a"]
>>> in_scope("playlists/a/x", scope), in_scope("playlists/ab", scope)
(True, False)
>>> in_scope("anything", None)
True
```

### Module Attributes

| [`MAX_PREFIXES`](_autosummary/enlace_auth.stores.scope.html.md#enlace_auth.stores.scope.MAX_PREFIXES)   | The most prefixes one share or link may carry.   |
|-----------------------------------------------------------------|--------------------------------------------------|

### Functions

| [`clean_prefixes`](_autosummary/enlace_auth.stores.scope.html.md#enlace_auth.stores.scope.clean_prefixes)(prefixes)   | Validate and normalise the prefixes of a share: `None` means the whole store (an empty list is refused).   |
|-----------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| [`in_scope`](_autosummary/enlace_auth.stores.scope.html.md#enlace_auth.stores.scope.in_scope)(key, scope)       | Whether `key` lies inside `scope` (`None`: everything; empty: nothing).                                    |

### enlace_auth.stores.scope.MAX_PREFIXES *= 20*

The most prefixes one share or link may carry.

### enlace_auth.stores.scope.clean_prefixes(prefixes)

Validate and normalise the prefixes of a share: `None` means the
whole store (an empty list is refused). Each goes through `sanitize_key()`;
a trailing `/` is dropped;
order is kept and duplicates removed. Raises `ValueError`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.stores.scope.in_scope(key, scope)

Whether `key` lies inside `scope` (`None`: everything; empty: nothing).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)


# _autosummary/enlace_auth.stores.validation.html.md

# enlace_auth.stores.validation

Key sanitization for user-supplied store keys.

Blocks the standard path-traversal attack surface: `..` segments, backslashes,
null bytes, control characters, absolute paths, URL-encoded variants, and empty
or `.` path segments (`a//b`, `a/./b` and `a/` all name `a/b`’s or
`a`’s file once a filesystem path is built from them). Keys
that survive sanitization are still filesystem-safe and can be composed into a
prefix without risk of escaping the tenant namespace.

### Module Attributes

| [`MAX_SEGMENT_BYTES`](_autosummary/enlace_auth.stores.validation.html.md#enlace_auth.stores.validation.MAX_SEGMENT_BYTES)   | The longest path segment, in UTF-8 bytes, a filesystem holds (NAME_MAX on Linux): a longer one would make the file backend raise ENAMETOOLONG (a 500).   |
|----------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------|

### Functions

| [`sanitize_key`](_autosummary/enlace_auth.stores.validation.html.md#enlace_auth.stores.validation.sanitize_key)(key, \*[, prefix])   | Return `key` unchanged if safe for use as a store path component.   |
|------------------------------------------------------------------------------------|---------------------------------------------------------------------|

### enlace_auth.stores.validation.MAX_SEGMENT_BYTES *= 255*

The longest path segment, in UTF-8 bytes, a filesystem holds (NAME_MAX on
Linux): a longer one would make the file backend raise ENAMETOOLONG (a 500).

### enlace_auth.stores.validation.sanitize_key(key, `*`, prefix=False)

Return `key` unchanged if safe for use as a store path component.

Raises `ValueError` with a specific reason if the key is unsafe. The goal
is fail-fast: we want the caller to see exactly why a key was rejected, not
a silently rewritten value.

No key may alias another: an empty or `.` segment is refused, since a
filesystem path collapses it. With `prefix=True` (a listing prefix, never a
key) one trailing `/` is allowed.

```pycon
>>> sanitize_key("notes/a")
'notes/a'
>>> sanitize_key("a//b")
Traceback (most recent call last):
...
ValueError: key has an empty path segment ('a//b' would alias another key)
>>> sanitize_key("notes/", prefix=True)
'notes/'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)


# ai-agents.html.md

# For AI agents

`enlace_auth` ships artifacts for coding agents alongside its code. This page lists
them, says where each lives in the repository, and points at the
machine-readable copies of this documentation.

## Skills

Skills are folders holding a `SKILL.md` (the [Agent Skills](https://agentskills.io) format): a description that tells an agent when to use it and a body with the procedure. Install one into your agent with `gh skill` (any host: `--agent claude-code`, `copilot`, `cursor`, `codex`, `gemini`), or use the copy bundled in the wheel.

### `enlace-auth-usage`

How to add sign-in, sessions, CSRF protection, admin accounts, per-app access levels, runtime grants and per-user storage to an enlace multi-app platform with the enlace_auth plugin. Use when the user mentions enlace_auth, the enlace-auth CLI, protected:user or protected:shared apps, ENLACE_SIGNING_KEY, ENLACE_ADMIN_EMAILS, X-CSRF-Token or /auth/csrf, request.state.store, add-user, reset-link, grant, share, invite, [auth.signup], sign-up, “continue with email” or account deletion, passkeys, WebAuthn, Face ID or Touch ID sign-in, a step-up confirmation or step-up proof, usernames or handles (request.state.handles, /auth/handles, “by @name”, set-handle); or wants to put login, self-service sign-up, a username, or a “confirm this action with your passkey” tap in front of apps served by enlace.

```bash
gh skill install i2mint/enlace_auth enlace-auth-usage --agent claude-code
```

Source: [`enlace_auth/data/skills/enlace-auth-usage`](https://github.com/i2mint/enlace_auth/tree/HEAD/enlace_auth/data/skills/enlace-auth-usage) (bundled with the pip package).

### `enlace-auth-dev`

How to work on the enlace_auth codebase itself: run and write tests, change the auth, CSRF, session, grant, share or admin code safely, and what a change must keep true. Use when editing files in enlace_auth/, fixing an enlace_auth issue, reviewing a pull request to it, or when asked how enlace_auth is organized or tested.

```bash
gh skill install i2mint/enlace_auth enlace-auth-dev --agent claude-code
```

Source: [`skills/enlace-auth-dev`](https://github.com/i2mint/enlace_auth/tree/HEAD/skills/enlace-auth-dev).

The bundled skills are also on disk after `pip install enlace_auth`, under the package’s `data/skills/` directory; link them into an agent without network access with `skill link-skills <that directory>`.

## Instruction files

Files agents read before working in this repository.

- [`CLAUDE.md`](https://github.com/i2mint/enlace_auth/tree/HEAD/CLAUDE.md): read by Claude Code

## Machine-readable documentation

This site publishes the same documentation in forms that fit an agent’s context window:

- [`llms.txt`](https://i2mint.github.io/enlace_auth/llms.txt): an index of every page with a one-line description ([llms.txt](https://llmstxt.org) format)
- [`enlace_auth.md`](https://i2mint.github.io/enlace_auth/enlace_auth.md): the whole documentation as one Markdown file
- `<page>.html.md`: a rendered Markdown twin of every page, advertised from each page’s `<head>` with `<link rel="alternate" type="text/markdown">`
- [`objects.inv`](https://i2mint.github.io/enlace_auth/objects.inv): the Sphinx inventory: a symbol-to-URL index (`sphobjinv convert plain objects.inv -`)


# about-this-build.html.md

# About this build

This documentation was built on **2026-12-29 00:13 UTC** from commit fb7a61d on branch main, for **enlace_auth 0.1.153** (from pyproject.toml).

#### NOTE
Nothing suggests a mismatch: the tree was clean at the commit above, and the documented version is the one on PyPI.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | fb7a61d3dffa50e3020af8de8307964295a81548 |
| Branch              | main                                     |
| Tags at this commit | 0.1.153                                  |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 52413801446                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | 594a8776ddd2688d972de932be88f4480352ef98 (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.36  |
| Sphinx   | 9.1.1   |
| docutils | 0.22.4  |
| Python   | 3.12.16 |

## Configuration as resolved

|               |                                         |
|---------------|-----------------------------------------|
| theme         | auto (Sphinx theme pydata_sphinx_theme) |
| accent        | #0e599d                                 |
| api_generator | autosummary                             |
| ignore        | tests/, scrap/, examples/               |
| agent_outputs | true                                    |
| aggregates    | md                                      |
| ai_artifacts  | true                                    |

## Package on PyPI

Latest release: 0.1.153, the same as the documented version.

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout fb7a61d3dffa50e3020af8de8307964295a81548
pip install "epythet==0.2.36"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).


