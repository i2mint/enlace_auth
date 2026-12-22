# enlace_auth.stores.saves

Which writes a stored value has seen: the last few ids, kept beside it.

An ETag is a hash of the content, so it cannot tell a value nobody touched from one that
was changed and changed back, nor one page’s edit from the same edit made by another.
A page whose request got no answer needs both: was *that* write stored, and can it still
be? [`SaveLog`](#enlace_auth.stores.saves.SaveLog) answers the first, and refusing a write that was made on an older
id (`X-Save-After`) settles the second.

One small record per key, only for keys that were ever written with an id:

```default
{"etag": <of the value as it was saved>, "saves": ["0", <id>, <id>, ...]}
```

The record is written before the value, so the two can disagree: after a crash between
the two, or after the app’s backend wrote the value itself. The record is then about
another value and nothing it holds is said (`ids` is empty, “not known”). It is never
taken for a no.

A key that has no record has seen nothing since the store’s *start*: `"0"`, or a new
mark once a key was deleted. So what was read before a deletion is “not known” after it,
and a write made on it is refused, for every key of that store (it is then read again).
Whoever may open only a part of the store is not told the start, nor that a key’s list
begins with one: it changes with what they may not open.

What this cannot see are writes without an id on a key that has no record (its deletion
too, on a disk too full to keep a new start), and a backend that changes a value and
changes it back: a write made before those is let through when its other conditions
hold, as if nothing had happened in between.

Whoever writes or deletes holds a lock around the log and the value; reads need none.

### Module Attributes

| [`START`](#enlace_auth.stores.saves.START)      | Stands first for "before any write with an id", until a key of the store is deleted.   |
|-------------------------------------------------------------|----------------------------------------------------------------------------------------|
| [`MOST_SAVES`](#enlace_auth.stores.saves.MOST_SAVES) | How many ids are kept.                                                                 |

### Functions

| [`is_save_id`](#enlace_auth.stores.saves.is_save_id)(text)   | Whether *text* may be the id of a write: 8 to 40 letters, digits, `_`, `-`.   |
|---------------------------------------------------------------------|-------------------------------------------------------------------------------|

### Classes

| [`SaveLog`](#enlace_auth.stores.saves.SaveLog)(records, \*[, keys, most, whole])   | The last ids of each key's writes, in *records* (a mapping of their own).   |
|----------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|

### enlace_auth.stores.saves.MOST_SAVES *= 32*

How many ids are kept. A page asks about the writes of its last minute or so; one
that is no longer listed is “not known”, never “not stored”.

### enlace_auth.stores.saves.START *= '0'*

Stands first for “before any write with an id”, until a key of the store is deleted.
No write can have it as its id ([`is_save_id()`](#enlace_auth.stores.saves.is_save_id)).

### *class* enlace_auth.stores.saves.SaveLog(records, \*, keys=<class 'tuple'>, most=None, whole=True)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The last ids of each key’s writes, in *records* (a mapping of their own).

A record outlives its value when the backend deletes the value itself. With *keys*
(what the store holds now) and *most*, those are dropped once there are more than
*most* records. *whole* is false for somebody who may open only a part of the store.

```pycon
>>> log = SaveLog({})
>>> log.ids("prefs", None)  # nothing was ever written with an id
('0',)
>>> with log.saving("prefs", "id-one-1", before=lambda: None, etag="A") as saves:
...     pass  # the value is stored here
>>> saves == log.ids("prefs", "A") == ('0', 'id-one-1')
True
```

A page that read `(..., x)` and then sent a write knows, from a later list: its id
is there, so it was stored; or `x` is there and its id is not, so it was not, and
if `x` is no longer last it never will be; or neither is there: not known.

A value the record is not about (somebody wrote it past this log):

```pycon
>>> log.ids("prefs", "B")
()
```

#### deleting(key)

Around the deletion of *key*’s value, which is there. Its record goes too, or
stays, about no value, when there is no room for a new start: a full disk keeps
nobody from deleting.

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`None`](https://docs.python.org/3/builtins/constants.html#None)]

#### erase(key)

Keep nothing of *key*, nor of the store’s start: the account is gone.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### ids(key, etag)

The last writes of *key*, whose value has *etag* now (`None`: no value).

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]

#### saving(key, save_id, `*`, before, etag)

Around the write of *key*’s new value (*etag*): gives the ids it will have.

*before* reads the ETag of the value being replaced. A write without an id on a
key that has a record gets one, so that it counts as a write in between; on a
key that has none, nothing is kept, and `None` is given.

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]]]

### enlace_auth.stores.saves.is_save_id(text)

Whether *text* may be the id of a write: 8 to 40 letters, digits, `_`, `-`.

```pycon
>>> is_save_id("k3x1ab_9"), is_save_id(START), is_save_id("two words")
(True, False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)
