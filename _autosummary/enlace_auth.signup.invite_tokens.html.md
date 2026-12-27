# enlace_auth.signup.invite_tokens

Invitation links: a single-use, expiring token that admits whoever holds it.

An address-list invitation ([`enlace_auth.signup.policy.invite()`](enlace_auth.signup.policy.html.md#enlace_auth.signup.policy.invite)) names the
person. A **link** does not: whoever opens it may create one account, from the
apps it names, once, before it expires. That is how an admin, or later a club or
class holder, invites without typing addresses.

The mechanism is that of the share links ([`enlace_auth.auth.share_links`](enlace_auth.auth.share_links.html.md#module-enlace_auth.auth.share_links)):
a random bearer token, only its SHA-256 stored (a leaked store reveals no usable
link), returned once by [`InviteTokenStore.create()`](#enlace_auth.signup.invite_tokens.InviteTokenStore.create); the page keeps it in the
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

| [`MAX_TTL`](#enlace_auth.signup.invite_tokens.MAX_TTL)     | 30 days.                                                       |
|--------------------------------------------------------------|----------------------------------------------------------------|
| [`TOKEN_BYTES`](#enlace_auth.signup.invite_tokens.TOKEN_BYTES) | Bytes of randomness in a token.                                |
| [`ALL_APPS`](#enlace_auth.signup.invite_tokens.ALL_APPS)    | `apps` entry meaning every app (as for an address invitation). |

### Classes

| [`InviteTokenStore`](#enlace_auth.signup.invite_tokens.InviteTokenStore)(backend, \*[, claim_once])   | Invitation-link semantics over a `MutableMapping` (`backend`).   |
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

[`redeem()`](#enlace_auth.signup.invite_tokens.InviteTokenStore.redeem) for a token’s hash.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### resolve(app, token, `*`, now=None)

The record a live token opens for *app*, else `None` (fail closed).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### resolve_key(app, key, `*`, now=None)

[`resolve()`](#enlace_auth.signup.invite_tokens.InviteTokenStore.resolve) for a token’s hash (what a pending sign-up keeps).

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
