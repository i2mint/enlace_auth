# enlace_auth.auth.shares

Owner-granted data shares: let named users at one user’s per-user data in one app.

Grants ([`enlace_auth.auth.grants`](enlace_auth.auth.grants.html.md#module-enlace_auth.auth.grants)) answer *may this user open this app?* A
**share** answers a different question: \*may this user act on that user’s data in
this app?\* A share is `(app_id, owner, grantee)` plus an access level, and the
per-user store ([`enlace_auth.stores.middleware`](enlace_auth.stores.middleware.html.md#module-enlace_auth.stores.middleware)) honours it when a request
names an owner with `?owner=`. The design, and why it is shaped this way, is
`misc/docs/decisions/0001-owner-granted-data-shares.md`.

Storage mirrors [`GrantStore`](enlace_auth.auth.grants.html.md#enlace_auth.auth.grants.GrantStore): a thin adapter over a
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
- **A share dies with either account**: [`ShareStore.remove_account()`](#enlace_auth.auth.shares.ShareStore.remove_account) deletes
  every share an email is part of, and account deletion calls it.

### Module Attributes

| [`KEEP`](#enlace_auth.auth.shares.KEEP)          | keep the existing share's prefixes (None if new).                                |
|----------------------------------------------------------------|----------------------------------------------------------------------------------|
| [`ACCESS_LEVELS`](#enlace_auth.auth.shares.ACCESS_LEVELS) | read-write, or read-only (GET).                                                  |
| [`MAX_LABEL`](#enlace_auth.auth.shares.MAX_LABEL)     | The longest `label` a share may carry (the grantee sees it as the space's name). |

### Functions

| [`shares_lock`](#enlace_auth.auth.shares.shares_lock)(store_root)   | The lock every process that changes shares under *store_root* holds.   |
|----------------------------------------------------------------------------|------------------------------------------------------------------------|

### Classes

| [`ShareStore`](#enlace_auth.auth.shares.ShareStore)(backend, \*[, root, ...])   | Share semantics over a `MutableMapping`.   |
|-----------------------------------------------------------------------------------------|--------------------------------------------|

### Exceptions

| [`ShareError`](#enlace_auth.auth.shares.ShareError)(message, \*[, code])   | An invalid share.   |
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
  * **account_exists** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `email -> bool`. When given, [`share()`](#enlace_auth.auth.shares.ShareStore.share) refuses an
    owner or grantee with no account. `None` skips the check (tests).
  * **lock** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]]) – held from the read to the write of every change. The default holds in this
    process only; the platform’s is [`shares_lock()`](#enlace_auth.auth.shares.shares_lock).

#### access(app_id, owner, grantee, `*`, now=None)

`"rw"`, `"ro"` or `None`: what `grantee` may do with the data.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### add_prefix(app_id, owner, grantee, prefix, `*`, access=None, now=None)

Let the share reach one more prefix; its other fields stay as they are.

Two at once are both kept. A share of the whole store stays one. Where there is
no share, one of this prefix is made with *access*.

A [`ShareError`](#enlace_auth.auth.shares.ShareError) without *access* where there is no share (`"no_share"`),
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
[`share()`](#enlace_auth.auth.shares.ShareStore.share) that says no prefixes keeps those there are, and with no share to
keep them from, it would open the whole store.

A [`ShareError`](#enlace_auth.auth.shares.ShareError) when the grantee would reach *prefix* all the same
(`"wider"`), and when it is not one of the share’s (`"no_share"`).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### revoke(app_id, owner, grantee, `*`, widen_owner=False, widen_grantee=False, first_only=False)

Delete the share `owner` -> `grantee`; return the `(owner, grantee)`
pairs removed (empty, so falsy, when there was none).

A side that was *typed* (an admin’s pick, a URL segment) may be widened
to both canonical spellings of its address, as [`share()`](#enlace_auth.auth.shares.ShareStore.share) resolved it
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

### enlace_auth.auth.shares.shares_lock(store_root)

The lock every process that changes shares under *store_root* holds.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]
