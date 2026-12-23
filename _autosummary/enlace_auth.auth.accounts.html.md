# enlace_auth.auth.accounts

Disabled accounts, and the one way a sign-in opens a session.

A user record is a plain dict in the user store. `disabled_at` (epoch
seconds) marks an account that exists, keeps its grants, shares and history,
but cannot sign in by any path; its connector grants are refused too (see
`enlace_auth.plugin._make_is_active`). Disabling also ends its sessions;
re-enabling only removes the mark.

The platform keeps that mark in its own mapping, not in the stored record
([`AccountRecords`](#enlace_auth.auth.accounts.AccountRecords), #71): several paths rewrite a whole record from a copy
read moments earlier (password change, reset, OAuth subject binding), and the
file store has no compare-and-set, so a mark inside the record could be undone
by any of them. Reads still show `disabled_at` on the record, so every
`is_disabled(record)` check is unchanged; only [`set_disabled()`](#enlace_auth.auth.accounts.set_disabled) writes it.

Every sign-in path opens its session through [`open_session()`](#enlace_auth.auth.accounts.open_session), which
re-checks the record after creating the session, so a sign-in racing an admin’s
disable, a deletion or a password change cannot keep a session the revocation
already missed.

An account is only ever written under the store’s lock: [`add_account()`](#enlace_auth.auth.accounts.add_account) makes one,
[`revise_account()`](#enlace_auth.auth.accounts.revise_account) changes one from the record as it is by then, never from a copy
read earlier. So of a reset and a password change at once neither undoes the other
unseen, and nothing brings a deleted account back.

Deleting an account takes several steps, and any can fail. Its address is held until all
are done ([`AddressHeld`](#enlace_auth.auth.accounts.AddressHeld)): nobody can sign up with it while something of the old
account is still there, and the deletion can be asked again until nothing is
([`make_account_deleter()`](#enlace_auth.auth.accounts.make_account_deleter)).

The last sign-in time is NOT kept on the user record (a read-modify-write there
at every login could overwrite a concurrent disable); `SessionStore` records
it in its own mapping (`sign_ins`).

### Module Attributes

| [`DISABLED_DETAIL`](#enlace_auth.auth.accounts.DISABLED_DETAIL)     | What a disabled account is told when it tries to sign in.              |
|----------------------------------------------------------------------|------------------------------------------------------------------------|
| [`ADDRESS_HELD_DETAIL`](#enlace_auth.auth.accounts.ADDRESS_HELD_DETAIL) | What whoever asks for the address of an account being deleted is told. |
| [`ANY_PASSWORD`](#enlace_auth.auth.accounts.ANY_PASSWORD)        | an admin's, a reset.                                                   |

### Functions

| [`account_to_delete`](#enlace_auth.auth.accounts.account_to_delete)(user_store, email)               | The key that a request to delete a written *email* is about: an account, or one whose deletion is unfinished.                                                    |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`accounts_lock`](#enlace_auth.auth.accounts.accounts_lock)(store_root)                          | The lock every process that writes accounts under *store_root* holds.                                                                                            |
| [`add_account`](#enlace_auth.auth.accounts.add_account)(user_store, email, record)             | Make an account; `False`, writing nothing, when there is one already.                                                                                            |
| [`check_address_is_free`](#enlace_auth.auth.accounts.check_address_is_free)(user_store, email)           | Raise [`AddressHeld`](#enlace_auth.auth.accounts.AddressHeld) when no account can be made for *email* yet.                                                  |
| [`deletions_lock`](#enlace_auth.auth.accounts.deletions_lock)(store_root)                         | The lock every process that deletes an account under *store_root* holds.                                                                                         |
| [`disabled_accounts`](#enlace_auth.auth.accounts.disabled_accounts)(user_store)                      | Each disabled account and its record; an `OSError` when they cannot be listed.                                                                                   |
| [`is_being_deleted`](#enlace_auth.auth.accounts.is_being_deleted)(user_store, email)                | Whether a deletion of *email* began and has not finished.                                                                                                        |
| [`is_disabled`](#enlace_auth.auth.accounts.is_disabled)(record)                                | True when *record* is a user record marked disabled.                                                                                                             |
| [`is_listed`](#enlace_auth.auth.accounts.is_listed)(user_store, key)                         | Whether *key* is, letter for letter, an account's or an unfinished deletion's.                                                                                   |
| [`make_account_deleter`](#enlace_auth.auth.accounts.make_account_deleter)(\*, user_store, ...[, ...])   | Return `delete(email, *, keep_data=False, give_up=())`: remove an account and what hangs off it (all but its per-user data, with `keep_data`).                   |
| [`make_account_records`](#enlace_auth.auth.accounts.make_account_records)(store_factory, \*[, ...])     | The platform's user records: `users`, the `disabled_accounts` marks, and the `unfinished_deletions`.                                                             |
| [`open_session`](#enlace_auth.auth.accounts.open_session)(session_store, user_store, email, \*) | Create a session for *email* and return its id, unless it is disabled.                                                                                           |
| [`reads_as_another`](#enlace_auth.auth.accounts.reads_as_another)(user_store, key)                  | Whether *key* is an old one (capitals, a space) beside the account it reads as.                                                                                  |
| [`record_or_none`](#enlace_auth.auth.accounts.record_or_none)(store, key)                         | What is stored under *key*, or None when nothing is.                                                                                                             |
| [`revise_account`](#enlace_auth.auth.accounts.revise_account)(user_store, email, change)          | Write `change(record)` over the account's record as it is now; return it.                                                                                        |
| [`set_disabled`](#enlace_auth.auth.accounts.set_disabled)(user_store, email, disabled, \*)      | Mark *email*'s record disabled (or not); return the new record.                                                                                                  |
| [`unfinished_deletions`](#enlace_auth.auth.accounts.unfinished_deletions)(user_store)                   | The accounts that are gone, but not all that hung off them, in order; with what could not be removed of each (nothing for one that stopped before it could say). |
| [`with_new_password`](#enlace_auth.auth.accounts.with_new_password)(password_hash, \*[, over])       | The change that sets a password, for [`revise_account()`](#enlace_auth.auth.accounts.revise_account).                                                          |

### Classes

| [`AccountRecords`](#enlace_auth.auth.accounts.AccountRecords)(users, disabled, \*[, ...])   | User records whose disabled mark lives in its own mapping.   |
|-----------------------------------------------------------------------------------------------|--------------------------------------------------------------|

### Exceptions

| [`AddressHeld`](#enlace_auth.auth.accounts.AddressHeld)(email[, held])   | The last account of this address is not completely deleted: a new one would get what is left of it.   |
|-------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------|
| [`PasswordChanged`](#enlace_auth.auth.accounts.PasswordChanged)              | Somebody else changed the password since this request proved to know it.                              |

### enlace_auth.auth.accounts.ADDRESS_HELD_DETAIL *= 'This address cannot be used yet: the account it belonged to is not completely deleted. Contact the platform admin.'*

What whoever asks for the address of an account being deleted is told.

### enlace_auth.auth.accounts.ANY_PASSWORD *= <object object>*

an admin’s, a reset.

* **Type:**
  [`with_new_password()`](#enlace_auth.auth.accounts.with_new_password) over whatever password there is

### *class* enlace_auth.auth.accounts.AccountRecords(users, disabled, `*`, deletions=None, lock=None, deletion_lock=None)

Bases: [`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)

User records whose disabled mark lives in its own mapping.

Reading a record adds `disabled_at` from *disabled*; writing one drops
that key, so a path that rewrites a record from a copy read before an
admin’s disable cannot undo it. Only [`set_disabled()`](#enlace_auth.auth.accounts.set_disabled) writes
*disabled*, one key at a time, with no read-modify-write.

```pycon
>>> users = AccountRecords({"a@x.io": {"password_hash": "old"}}, {})
>>> copy = users["a@x.io"]                   # a password change reads...
>>> _ = users.set_disabled("a@x.io", True, now=5)  # ...an admin disables...
>>> users["a@x.io"] = {**copy, "password_hash": "new"}  # ...it writes back
>>> is_disabled(users["a@x.io"]), users["a@x.io"]["password_hash"]
(True, 'new')
```

A mark that exists but cannot be read counts as disabled (fail closed). A
record written before this split (#70) may still carry the key itself:
[`make_account_records()`](#enlace_auth.auth.accounts.make_account_records) moves such marks out at startup, and until then
the record stays disabled (rewrites keep it) until an enable clears it.

*lock* makes the context manager every write holds, and *deletion_lock* the one a
whole deletion does; the defaults hold within this process only. Give
[`enlace_auth.locks.file_lock()`](enlace_auth.locks.html.md#enlace_auth.locks.file_lock) when several share the store.

*deletions* holds the address of each account whose deletion began and did not
finish (the default forgets them with the process: give one that lasts as long as
the accounts). No account can be made for one:

```pycon
>>> users = AccountRecords({"a@x.io": {}}, {})
>>> _ = users.start_deletion("a@x.io")
>>> users.add("a@x.io", {})
Traceback (most recent call last):
...
enlace_auth.auth.accounts.AddressHeld: a@x.io
>>> users.finish_deletion("a@x.io")
>>> users.add("a@x.io", {})
True
```

#### add(email, record)

Make an account; `False`, writing nothing, when there is one already.
Raises [`AddressHeld`](#enlace_auth.auth.accounts.AddressHeld) while the last one’s deletion is unfinished.

```pycon
>>> users = AccountRecords({"a@x.io": {}}, {})
>>> users.add("a@x.io", {"password_hash": "h"}), users.add("b@x.io", {})
(False, True)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### deleting()

Held for a whole deletion. A second one that ran beside the first could still
be removing things when the address is given to somebody else.

* **Return type:**
  [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)

#### every_key()

The accounts, or an error when some cannot be listed.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### finish_deletion(email)

Free the address: nothing of the account is left.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### is_being_deleted(email)

Whether a deletion of *email* began and has not finished.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### left_behind(email, what)

Note *what* a deletion could not remove: the address stays held.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### migrate_legacy_marks()

Move marks written into records (before #71) to *disabled*; return how many.

```pycon
>>> records = AccountRecords({"a@x.io": {"disabled_at": 3.0}}, {})
>>> records.migrate_legacy_marks(), records.users, records.disabled
(1, {'a@x.io': {}}, {'a@x.io': 3.0})
```

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### revise(email, change)

Write `change(record)` over *email*’s record as it is now; return it.

Raises `KeyError` when there is no such account (any more). *change* may
raise to leave the record as it is.

```pycon
>>> users = AccountRecords({"a@x.io": {"n": 1}}, {})
>>> users.revise("a@x.io", lambda record: {**record, "n": record["n"] + 1})
{'n': 2}
>>> users.revise("b@x.io", dict)
Traceback (most recent call last):
...
KeyError: 'b@x.io'
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### set_disabled(email, disabled, `*`, now=None)

Mark *email* disabled (or not); return its record as now read.

Raises `KeyError` when there is no such account.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### start_deletion(email, `*`, keep_data=False)

Remove the record, and hold the address until [`finish_deletion()`](#enlace_auth.auth.accounts.AccountRecords.finish_deletion).

Returns whether the account’s data is kept: as asked now, or when the deletion
that removed the record was asked, so that finishing it never erases what was to
stay. One that stopped before that is asked afresh.

```pycon
>>> users = AccountRecords({"a@x.io": {}}, {})
>>> users.start_deletion("a@x.io", keep_data=True)
True
>>> users.start_deletion("a@x.io")
True
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### *exception* enlace_auth.auth.accounts.AddressHeld(email, held=None)

Bases: [`Exception`](https://docs.python.org/3/builtins/exceptions.html#Exception)

The last account of this address is not completely deleted: a new one would get
what is left of it.

`held` is the key under deletion: an old one may be written another way.

### enlace_auth.auth.accounts.DISABLED_DETAIL *= 'This account is disabled. Contact the platform admin.'*

What a disabled account is told when it tries to sign in.

### *exception* enlace_auth.auth.accounts.PasswordChanged

Bases: [`Exception`](https://docs.python.org/3/builtins/exceptions.html#Exception)

Somebody else changed the password since this request proved to know it.

### enlace_auth.auth.accounts.account_to_delete(user_store, email)

The key that a request to delete a written *email* is about: an account, or one
whose deletion is unfinished.

The very key that is listed wins, even one that no address is written like today
(capitals, a space). Then an exact match, whichever of the two it is: the other
spelling of an
internationalized domain can be another account. When there is none, *email* in
lower case, which names nobody.

```pycon
>>> users = AccountRecords({"ann@bücher.example": {}}, {})
>>> account_to_delete(users, "ann@xn--bcher-kva.example")
'ann@bücher.example'
>>> users.users["ann@xn--bcher-kva.example"] = {}
>>> _ = users.start_deletion("ann@bücher.example")
>>> account_to_delete(users, "ann@bücher.example")
'ann@bücher.example'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.accounts.accounts_lock(store_root)

The lock every process that writes accounts under *store_root* holds.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.auth.accounts.add_account(user_store, email, record)

Make an account; `False`, writing nothing, when there is one already.

Two sign-ups of one address at once make one account, and the second does not
replace the first one’s password. On [`AccountRecords`](#enlace_auth.auth.accounts.AccountRecords) (the platform’s store)
this holds its lock, and raises [`AddressHeld`](#enlace_auth.auth.accounts.AddressHeld) while the last account of that
address is not completely deleted; a plain mapping is written as it is.

```pycon
>>> s = {}
>>> add_account(s, "a@x.io", {"n": 1}), add_account(s, "a@x.io", {"n": 2}), s
(True, False, {'a@x.io': {'n': 1}})
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.check_address_is_free(user_store, email)

Raise [`AddressHeld`](#enlace_auth.auth.accounts.AddressHeld) when no account can be made for *email* yet.

In either spelling of it: what is left of one can admit the other. Nor while an old
key that reads as this address (capitals, a space) is being deleted: most of what it
leaves is stored under the address.

```pycon
>>> users = AccountRecords({"Ann@x.io": {}}, {})
>>> _ = users.start_deletion("Ann@x.io")
>>> check_address_is_free(users, "ann@x.io")
Traceback (most recent call last):
...
enlace_auth.auth.accounts.AddressHeld: ann@x.io
```

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.auth.accounts.deletions_lock(store_root)

The lock every process that deletes an account under *store_root* holds.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.auth.accounts.disabled_accounts(user_store)

Each disabled account and its record; an `OSError` when they cannot be listed.
A mark counts, readable or not. An account whose record cannot be read is left out,
and said in the log: it must not stand in the way of everybody else.

```pycon
>>> users = AccountRecords({"a@x.io": {}, "b@x.io": {}}, {})
>>> _ = users.set_disabled("a@x.io", True, now=5)
>>> list(disabled_accounts(users))
[('a@x.io', {})]
```

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]]

### enlace_auth.auth.accounts.is_being_deleted(user_store, email)

Whether a deletion of *email* began and has not finished.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.is_disabled(record)

True when *record* is a user record marked disabled.

```pycon
>>> is_disabled({"disabled_at": 1.0}), is_disabled({}), is_disabled(None)
(True, False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.is_listed(user_store, key)

Whether *key* is, letter for letter, an account’s or an unfinished deletion’s.

Not `in`: where file names ignore case, a file store has `Ann@x.io` when it has
`ann@x.io`, and everything else of that account is under the second.

```pycon
>>> is_listed(AccountRecords({"ann@x.io": {}}, {}), "Ann@x.io")
False
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.make_account_deleter(`*`, user_store, credentials_changed, share_store=None, grant_store=None, user_data=None, sign_ins=None, passkeys=None, identities=None, handles=None, display_names=None, forget_conditions=None, forget_limits=None)

Return `delete(email, *, keep_data=False, give_up=())`: remove an account and
what hangs off it (all but its per-user data, with `keep_data`).

1. Its sessions and connector refresh families end (`credentials_changed`). When
   the sessions cannot be ended this raises, and nothing else is removed.
2. The record goes, and the address is held. From here every guard that asks whether
   the account is there turns away what is under way.
3. The sessions of whoever signed in meanwhile end. Then, each optional and each
   failing alone: the shares naming it, its runtime grants (stored under exactly its
   key: the other spelling of the address may be another account), its per-user data
   (every key under `{email}/` in the base store), its last-sign-in time, its
   passkeys, which outside identities open it, its handle (released into quarantine
   with the email erased) and display name, what it accepted
   (`forget_conditions`), and what the rate limits counted
   of it (`forget_limits`, [`enlace_auth.ratelimit.RateLimits.forget()`](enlace_auth.ratelimit.html.md#enlace_auth.ratelimit.RateLimits.forget)), but
   for its tries at an app’s shared password, which guard the app.
4. When nothing failed, the address is free again.

So nobody gets what a failed step left behind, and asking for the same deletion
again does what is left (and keeps the data that the first one was to keep). Raises
`KeyError` when there is no such account, nor a deletion of it to finish. One
deletion runs at a time.

`give_up` names steps that may fail for good (a lost key, a store that is beyond
repair): they are tried and reported like the others, and hold the address no more.
What they leave is the next account’s of that address, so only an operator who has
looked says so. `ValueError` for a step that lets its old holder in (sessions,
connector sessions, passkeys, shares), and for a name that is no step.

It returns what it removed: `{what: count}` for each store it was given (without
`"user data"` when that is kept), and `None` for a step that failed (logged), so
an operator can tell a partial erasure from a complete one. `credentials_changed`
may return such counts too.

An old store can have `Ann@x.io` beside `ann@x.io`. What is kept under the
address in lower case is the second one’s: to delete the first, the steps that would
read its key as the other’s take it letter for letter (`exact=True`, given only
then).

Holding the address needs the platform’s [`AccountRecords`](#enlace_auth.auth.accounts.AccountRecords): with a plain
mapping only a retry through this same function works.

```pycon
>>> users, ended = {"a@x.io": {}, "b@x.io": {}}, []
>>> data = {"a@x.io/game/progress": 1, "b@x.io/game/progress": 2}
>>> delete = make_account_deleter(
...     user_store=users, credentials_changed=ended.append, user_data=data
... )
>>> delete("a@x.io")
{'sessions': 0, 'user data': 1}
>>> sorted(users), ended, sorted(data)
(['b@x.io'], ['a@x.io', 'a@x.io'], ['b@x.io/game/progress'])
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

### enlace_auth.auth.accounts.make_account_records(store_factory, `*`, lock=None, deletion_lock=None)

The platform’s user records: `users`, the `disabled_accounts` marks, and the
`unfinished_deletions`.

Marks still inside records (written before #71) are moved out first. The locks are
[`AccountRecords`](#enlace_auth.auth.accounts.AccountRecords)’.

```pycon
>>> stores = {}
>>> records = make_account_records(lambda name: stores.setdefault(name, {}))
>>> sorted(stores)
['disabled_accounts', 'unfinished_deletions', 'users']
```

* **Return type:**
  [`AccountRecords`](#enlace_auth.auth.accounts.AccountRecords)

### enlace_auth.auth.accounts.open_session(session_store, user_store, email, `*`, method='unknown', still=None)

Create a session for *email* and return its id, unless it is disabled.

*method* names how the account proved itself (`password`, `email-code`,
`oauth`, `passkey`, …). Before anything is created, the session store’s
`admit(email, method)` hook, when it has one, may refuse it (the
passkey-required policy, [`enlace_auth.passkeys`](enlace_auth.passkeys.html.md#module-enlace_auth.passkeys)): every sign-in path
comes through here, so a path that forgets to name its method is refused
like any method that is not a passkey.

The account is read again AFTER the session exists. If it was disabled or deleted
(and its sessions ended) while this sign-in was in flight, if `admit` no longer
lets this method in (it became passkey-only), or if `still(record)`
says that what the sign-in proved holds no more (the password was changed), the new
session is deleted here and the sign-in refused: whoever changed the account wrote
it before ending its sessions, so one of the two sees the other. Raises
`fastapi.HTTPException`: 403, or 401 when what was proved holds no more.

An old key beside the account it reads as is refused ([`reads_as_another()`](#enlace_auth.auth.accounts.reads_as_another)).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.accounts.reads_as_another(user_store, key)

Whether *key* is an old one (capitals, a space) beside the account it reads as.

What is stored under the address in lower case is then that other account’s, and
much is stored so (shares, usernames, the values an app keeps for its user): whoever
was signed in with the old key would act as the other. So it opens no session, and
can only be deleted.

```pycon
>>> users = {"Ann@x.io": {}, "ann@x.io": {}, "Bob@x.io": {}}
>>> [reads_as_another(users, key) for key in users]
[True, False, False]
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.accounts.record_or_none(store, key)

What is stored under *key*, or None when nothing is. Raises `OSError` when
something is there and cannot be read, or is damaged.

```pycon
>>> record_or_none({"a@x.io": {"n": 1}}, "a@x.io"), record_or_none({}, "a@x.io")
({'n': 1}, None)
```

* **Return type:**
  [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)

### enlace_auth.auth.accounts.revise_account(user_store, email, change)

Write `change(record)` over the account’s record as it is now; return it.

Do what is slow (hashing, asking a server) before, and check in *change* that what
was decided then still holds: it may raise, and nothing is written. Raises
`KeyError` when there is no such account (any more).

```pycon
>>> s = {"a@x.io": {"n": 1}}
>>> revise_account(s, "a@x.io", lambda record: {**record, "n": 2}), s
({'n': 2}, {'a@x.io': {'n': 2}})
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

### enlace_auth.auth.accounts.set_disabled(user_store, email, disabled, `*`, now=None)

Mark *email*’s record disabled (or not); return the new record.

Raises `KeyError` when there is no such account. On
[`AccountRecords`](#enlace_auth.auth.accounts.AccountRecords) (the platform’s store) the mark is written apart
from the record; on a plain mapping it is written into the record.

```pycon
>>> s = {"a@x.io": {"created_at": 0}}
>>> is_disabled(set_disabled(s, "a@x.io", True, now=5))
True
>>> is_disabled(set_disabled(s, "a@x.io", False))
False
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

### enlace_auth.auth.accounts.unfinished_deletions(user_store)

The accounts that are gone, but not all that hung off them, in order; with what
could not be removed of each (nothing for one that stopped before it could say).

Not one whose deletion stopped before the account itself went: it is still an
account like any other.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.auth.accounts.with_new_password(password_hash, \*, over=<object object>, recovery)

The change that sets a password, for [`revise_account()`](#enlace_auth.auth.accounts.revise_account).

*over* is the hash the request proved to know: when the record has another one by
now, somebody changed it meanwhile, and [`PasswordChanged`](#enlace_auth.auth.accounts.PasswordChanged) is raised rather
than their change undone. *recovery* (a reset, an admin’s or the operator’s) unlinks
external sign-ins too, or whoever linked one walks straight back in.

```pycon
>>> change = with_new_password("new", over="old", recovery=True)
>>> change({"password_hash": "old", "oauth_links": {"x": "1"}, "created_at": 0})
{'password_hash': 'new', 'created_at': 0}
>>> change({"password_hash": "other"})
Traceback (most recent call last):
...
enlace_auth.auth.accounts.PasswordChanged
```
