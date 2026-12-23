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

| [`make_file_store_factory`](#enlace_auth.stores.make_file_store_factory)(root, \*[, use_dol, ...])   | Return a `StoreFactory` backed by JSON files under `root`.            |
|------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| [`make_store_router`](#enlace_auth.stores.make_store_router)(\*, base_store_getter, ...)       | Return a router exposing the per-user store of each app that has one. |
| [`sanitize_key`](#enlace_auth.stores.sanitize_key)(key, \*[, prefix])                     | Return `key` unchanged if safe for use as a store path component.     |
| [`server_store_prefix`](#enlace_auth.stores.server_store_prefix)(user_id, app_id)                | The key prefix of the backend-only store of *user_id* in *app_id*.    |
| [`user_store_prefix`](#enlace_auth.stores.user_store_prefix)(user_id, app_id)                  | The key prefix of *user_id*'s browser-writable store in *app_id*.     |

### Classes

| [`PrefixedStore`](#enlace_auth.stores.PrefixedStore)(base, prefix)                     | Transparently prepend a prefix to every key operation on a base store.   |
|--------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------|
| [`StoreInjectionMiddleware`](#enlace_auth.stores.StoreInjectionMiddleware)(app, \*[, base_store]) | Pure-ASGI middleware injecting `request.state.store` and `server_store`. |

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

| [`backends`](enlace_auth.stores.backends.html.md#module-enlace_auth.stores.backends)     | MutableMapping-backed store factories for enlace.                       |
|--------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------|
| [`middleware`](enlace_auth.stores.middleware.html.md#module-enlace_auth.stores.middleware) | Store injection middleware and per-app store router.                    |
| [`prefixed`](enlace_auth.stores.prefixed.html.md#module-enlace_auth.stores.prefixed)     | PrefixedStore — MutableMapping wrapper that scopes keys under a prefix. |
| [`saves`](enlace_auth.stores.saves.html.md#module-enlace_auth.stores.saves)           | Which writes a stored value has seen: the last few ids, kept beside it. |
| [`scope`](enlace_auth.stores.scope.html.md#module-enlace_auth.stores.scope)           | Which keys of a per-user store a scoped share reaches.                  |
| [`validation`](enlace_auth.stores.validation.html.md#module-enlace_auth.stores.validation) | Key sanitization for user-supplied store keys.                          |
