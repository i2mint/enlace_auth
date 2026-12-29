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
