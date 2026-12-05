# enlace_auth.stores.prefixed

PrefixedStore — MutableMapping wrapper that scopes keys under a prefix.

The per-user injection pattern: a single base store is shared across all users
and apps, but each request sees a `PrefixedStore(base, f"{user_id}/{app_id}/")`
so keys can’t collide across tenants.

Keys the caller passes are validated via `sanitize_key`; the prefix itself is
sanitized at construction (each slash-separated segment).

### Functions

| [`json_size`](#enlace_auth.stores.prefixed.json_size)(value)   | The size of `value` as the file backend stores it: `json.dumps` with its default ASCII escapes (a CJK character is 6 bytes).   |
|---------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------|

### Classes

| [`PrefixedStore`](#enlace_auth.stores.prefixed.PrefixedStore)(base, prefix)   | Transparently prepend a prefix to every key operation on a base store.   |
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

The stored size of *key* (as [`json_size()`](#enlace_auth.stores.prefixed.json_size) counts), or `None`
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
