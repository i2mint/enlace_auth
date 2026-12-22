# enlace_auth.auth.share_links

Time-limited share links: read-only access to some of an owner’s per-user data.

A **link** is a bearer token an owner hands to someone who needs a look, with no
account: it names an app, an owner and (optionally) key prefixes, is **read-only**
(a link never writes), and **always expires** (at most [`MAX_TTL`](#enlace_auth.auth.share_links.MAX_TTL)). Only the
token’s SHA-256 is stored, so a leaked store reveals no usable link; the token itself
is returned once, by [`ShareLinkStore.create()`](#enlace_auth.auth.share_links.ShareLinkStore.create). The store router takes it in the
`X-Share-Token` header (keep it in the link’s URL *fragment*, which browsers do not
send to servers or write to logs, and let the page copy it into the header).

Records, keyed by the token’s SHA-256 hex:

```default
{"id": str,               # the first 16 hex of the key: how an owner revokes it
 "app_id": str, "owner": str, "access": "ro",
 "prefixes": [str] | None,  # None = the owner's whole store in that app
 "label": str | None, "created_at": float, "expires_at": float}
```

Links die with the owner’s account ([`ShareLinkStore.remove_account()`](#enlace_auth.auth.share_links.ShareLinkStore.remove_account), called by
`ShareStore.remove_account`). See ADR 0001 (`misc/docs/decisions`), “Amendment:
prefix scopes and share links”.

### Module Attributes

| [`MAX_TTL`](#enlace_auth.auth.share_links.MAX_TTL)     | 30 days.                                           |
|--------------------------------------------------------------|----------------------------------------------------|
| [`MAX_LINKS`](#enlace_auth.auth.share_links.MAX_LINKS)   | The most live links one owner may hold in one app. |
| [`TOKEN_BYTES`](#enlace_auth.auth.share_links.TOKEN_BYTES) | Bytes of randomness in a token.                    |

### Functions

| [`hash_token`](#enlace_auth.auth.share_links.hash_token)(token)   | The key a token is stored under: its SHA-256 hex.   |
|----------------------------------------------------------------------|-----------------------------------------------------|

### Classes

| [`ShareLinkStore`](#enlace_auth.auth.share_links.ShareLinkStore)(backend, \*[, account_exists])   | Share-link semantics over a `MutableMapping` (`backend`).   |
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
