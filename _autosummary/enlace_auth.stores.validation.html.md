# enlace_auth.stores.validation

Key sanitization for user-supplied store keys.

Blocks the standard path-traversal attack surface: `..` segments, backslashes,
null bytes, control characters, absolute paths, URL-encoded variants, and empty
or `.` path segments (`a//b`, `a/./b` and `a/` all name `a/b`’s or
`a`’s file once a filesystem path is built from them). Keys
that survive sanitization are still filesystem-safe and can be composed into a
prefix without risk of escaping the tenant namespace.

### Module Attributes

| [`MAX_SEGMENT_BYTES`](#enlace_auth.stores.validation.MAX_SEGMENT_BYTES)   | The longest path segment, in UTF-8 bytes, a filesystem holds (NAME_MAX on Linux): a longer one would make the file backend raise ENAMETOOLONG (a 500).   |
|----------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------|

### Functions

| [`sanitize_key`](#enlace_auth.stores.validation.sanitize_key)(key, \*[, prefix])   | Return `key` unchanged if safe for use as a store path component.   |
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
