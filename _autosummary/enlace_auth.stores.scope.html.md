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

| [`MAX_PREFIXES`](#enlace_auth.stores.scope.MAX_PREFIXES)   | The most prefixes one share or link may carry.   |
|-----------------------------------------------------------------|--------------------------------------------------|

### Functions

| [`clean_prefixes`](#enlace_auth.stores.scope.clean_prefixes)(prefixes)   | Validate and normalise the prefixes of a share: `None` means the whole store (an empty list is refused).   |
|-----------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| [`in_scope`](#enlace_auth.stores.scope.in_scope)(key, scope)       | Whether `key` lies inside `scope` (`None`: everything; empty: nothing).                                    |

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
