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

| [`SERVER_STORE_SEGMENT`](#enlace_auth.stores.middleware.SERVER_STORE_SEGMENT)    | `{user}/_server/{app}/`.                                                                                                                                                                                                   |
|--------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`SAVES_SEGMENT`](#enlace_auth.stores.middleware.SAVES_SEGMENT)           | The path segment beside it for what the store routes keep about the values themselves ([`enlace_auth.stores.saves`](enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves)): `{user}/_saves/{app}/`. |
| [`RESERVED_SEGMENTS`](#enlace_auth.stores.middleware.RESERVED_SEGMENTS)       | No app may be named like one of these, and no user id may hold one, in any case.                                                                                                                                           |
| [`NO_ACCESS`](#enlace_auth.stores.middleware.NO_ACCESS)               | no (more) share for `?owner=`, or no such key.                                                                                                                                                                             |
| [`DEFAULT_MAX_ITEMS`](#enlace_auth.stores.middleware.DEFAULT_MAX_ITEMS)       | How many items the list route returns before it says `"truncated": true`.                                                                                                                                                  |
| [`DEFAULT_MAX_VALUE_BYTES`](#enlace_auth.stores.middleware.DEFAULT_MAX_VALUE_BYTES) | one value, the number of keys, and all values together.                                                                                                                                                                    |
| [`OVER_LIMIT`](#enlace_auth.stores.middleware.OVER_LIMIT)              | The `detail.code` of a write refused by one of those limits (413).                                                                                                                                                         |
| [`PRIVATE_HEADERS`](#enlace_auth.stores.middleware.PRIVATE_HEADERS)         | per-user data no cache may keep or share.                                                                                                                                                                                  |
| [`OWNER_HEADER`](#enlace_auth.stores.middleware.OWNER_HEADER)            | Response header naming whose store answered (see [`owner_tag()`](#enlace_auth.stores.middleware.owner_tag)).                                                                                                            |
| [`SHARE_TOKEN_HEADER`](#enlace_auth.stores.middleware.SHARE_TOKEN_HEADER)      | refuse this write (409 `owner_changed`) unless the store's [`owner_tag()`](#enlace_auth.stores.middleware.owner_tag) is this one.                                                                                       |
| [`SAVES_HEADER`](#enlace_auth.stores.middleware.SAVES_HEADER)            | the ids of the last saves of this value, oldest first ([`enlace_auth.stores.saves.SaveLog`](enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog)).                                                |
| [`SAVE_ID_HEADER`](#enlace_auth.stores.middleware.SAVE_ID_HEADER)          | the id this write is to be known by, new for each write.                                                                                                                                                                   |
| [`SAVE_AFTER_HEADER`](#enlace_auth.stores.middleware.SAVE_AFTER_HEADER)       | the last id `X-Saves` said when the value was read.                                                                                                                                                                        |

### Functions

| [`etag_of`](#enlace_auth.stores.middleware.etag_of)(value)                                | A strong ETag for a stored JSON value: a hash of its canonical serialisation.   |
|------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`is_reserved_segment`](#enlace_auth.stores.middleware.is_reserved_segment)(name)                     | Whether *name* is a segment of the store's own (so no app may have it).         |
| [`make_store_router`](#enlace_auth.stores.middleware.make_store_router)(\*, base_store_getter, ...) | Return a router exposing the per-user store of each app that has one.           |
| [`owner_tag`](#enlace_auth.stores.middleware.owner_tag)(caller, whose, app_id, \*[, key])   | An opaque name for "*caller* working on *whose* store in *app_id*".             |
| [`saves_prefix`](#enlace_auth.stores.middleware.saves_prefix)(user_id, app_id)                 | The key prefix of what is kept about *user_id*'s values in *app_id*.            |
| [`server_store_prefix`](#enlace_auth.stores.middleware.server_store_prefix)(user_id, app_id)          | The key prefix of the backend-only store of *user_id* in *app_id*.              |
| [`user_store_prefix`](#enlace_auth.stores.middleware.user_store_prefix)(user_id, app_id)            | The key prefix of *user_id*'s browser-writable store in *app_id*.               |

### Classes

| [`StoreAndNothingElse`](#enlace_auth.stores.middleware.StoreAndNothingElse)(app_ids, \*, normalize)     | Refuses what the store's own routes, which come first, left under its path.   |
|--------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| [`StoreInjectionMiddleware`](#enlace_auth.stores.middleware.StoreInjectionMiddleware)(app, \*[, base_store]) | Pure-ASGI middleware injecting `request.state.store` and `server_store`.      |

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

Response header naming whose store answered (see [`owner_tag()`](#enlace_auth.stores.middleware.owner_tag)).

### enlace_auth.stores.middleware.PRIVATE_HEADERS *= {'Access-Control-Expose-Headers': 'ETag, X-Store-Owner, X-Saves', 'Cache-Control': 'no-store, private'}*

per-user data no cache may keep or share.
(A 412 carries the stored value, and a 404 says whether a key exists.)

* **Type:**
  Every store response, refusals included

### enlace_auth.stores.middleware.RESERVED_SEGMENTS *= frozenset({'_saves', '_server'})*

No app may be named like one of these, and no user id may hold one, in any case.

### enlace_auth.stores.middleware.SAVES_HEADER *= 'X-Saves'*

the ids of the last saves of this value, oldest first
([`enlace_auth.stores.saves.SaveLog`](enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog)).

* **Type:**
  Response header

### enlace_auth.stores.middleware.SAVES_SEGMENT *= '_saves'*

The path segment beside it for what the store routes keep about the values
themselves ([`enlace_auth.stores.saves`](enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves)): `{user}/_saves/{app}/`.

### enlace_auth.stores.middleware.SAVE_AFTER_HEADER *= 'X-Save-After'*

the last id `X-Saves` said when the value was read. The write is
refused (412) when another one was stored since, also if the value is the same again
([`enlace_auth.stores.saves`](enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves) says which writes it cannot see).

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
with [`user_store_prefix()`](#enlace_auth.stores.middleware.user_store_prefix) can reach these keys.

* **Type:**
  The path segment of the server-only stores

### enlace_auth.stores.middleware.SHARE_TOKEN_HEADER *= 'X-Share-Token'*

refuse this write (409 `owner_changed`) unless the store’s
[`owner_tag()`](#enlace_auth.stores.middleware.owner_tag) is this one.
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
names whose store answered in `X-Store-Owner` ([`owner_tag()`](#enlace_auth.stores.middleware.owner_tag)). A write
carrying `X-Expect-Owner` that no longer matches is **409** `owner_changed`;
`owner_key` (the platform’s signing key) makes that tag an HMAC.

An ETag says what a value is, not which write made it: a request that arrives long
after its page gave it up finds the ETag it asks for again once the value is back
to what it was. So a write may carry an id (`X-Save-Id`, new for each write), and
every read of one key, and every answer to a write with an id, says the last ids in
`X-Saves`, oldest first
([`enlace_auth.stores.saves.SaveLog`](enlace_auth.stores.saves.html.md#enlace_auth.stores.saves.SaveLog) says how to read it). A write whose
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
([`enlace_auth.stores.scope.in_scope()`](enlace_auth.stores.scope.html.md#enlace_auth.stores.scope.in_scope)); a key outside them is 404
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
give [`enlace_auth.locks.striped_file_locks()`](enlace_auth.locks.html.md#enlace_auth.locks.striped_file_locks) when several processes share the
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
