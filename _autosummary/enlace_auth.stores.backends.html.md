# enlace_auth.stores.backends

MutableMapping-backed store factories for enlace.

The file backend is the MVP default: one directory per named store under a
platform root (`~/.enlace/platform_store/` by default). Values are JSON.

When `dol` is installed (via `enlace[auth]`), `make_file_store_factory`
uses `dol.Files` + a JSON codec. When it isn’t, we fall back to a tiny
stdlib implementation so the core package keeps working.

### Functions

| [`every_key`](#enlace_auth.stores.backends.every_key)(store)                                  | The keys of *store*, or an error when some cannot be told.                                                            |
|----------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------|
| [`is_temp_name`](#enlace_auth.stores.backends.is_temp_name)(name)                                | Whether a file of this name is one still being written, not a stored value.                                           |
| [`make_file_store_factory`](#enlace_auth.stores.backends.make_file_store_factory)(root, \*[, use_dol, ...]) | Return a `StoreFactory` backed by JSON files under `root`.                                                            |
| [`maybe_temp_name`](#enlace_auth.stores.backends.maybe_temp_name)(name)                             | [`is_temp_name()`](#enlace_auth.stores.backends.is_temp_name), or as such files were named before: `<key>.<8>.tmp`. |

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

[`is_temp_name()`](#enlace_auth.stores.backends.is_temp_name), or as such files were named before: `<key>.<8>.tmp`.

In the platform’s own stores no key looks like that, and one read as a record would
bring back what was removed since: a grant, an account, a share link.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)
