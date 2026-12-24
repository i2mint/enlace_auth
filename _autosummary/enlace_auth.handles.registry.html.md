# enlace_auth.handles.registry

The handle registry: which account holds which handle, kept unique under a lock.

Two mappings, each a plain `MutableMapping` (a `dict` in tests, the platform’s
file store in production):

- `handles`: uniqueness key -> `{"handle", "account", "at", "released_at"}`,
  public names only. A live entry has `released_at` `None`. A released one keeps
  the name out of reach for *quarantine_seconds*: after a rename it still names its
  old account (who may take it back, and whose old links resolve to the new name);
  after an account deletion its `account` is `None` (the email is erased).
- `owners`: account -> `{"handle", "chosen", "at", "changed_at", "previous"}`.
  `chosen` is `False` for a private default the account has not confirmed: a
  frontend shows its “choose your username” step, and nobody else can see it.

A name is public only while both halves agree: a live `handles` entry naming the
account, and the account’s chosen record naming that key. Writes are ordered so
that an interrupted one leaves at most one half, which every read ignores: never
two owners, never a name freed before its quarantine.

Uniqueness: every write runs under *lock* (a context manager). The default is a
process-local `threading.Lock`; the platform passes [`file_lock()`](#enlace_auth.handles.registry.file_lock), which holds
across worker processes on one host. A store with a conditional write (S3
`If-None-Match`, a database unique index) is the replacement for a multi-host
deployment.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True, clock=lambda: 0.0)
>>> reg.ensure("ann.lee@example.com")
{'handle': 'ann.lee', 'chosen': False}
>>> reg.ensure("annlee@example.org")["handle"]   # private defaults do not collide
'annlee'
>>> reg.claim("annlee@example.org", "Ann_Music")
{'handle': 'ann_music', 'chosen': True}
>>> reg.account_of("@annmusic")
'annlee@example.org'
>>> reg.handle_of("ann.lee@example.com") is None   # an unconfirmed default is private
True
```

### Functions

| [`file_lock`](#enlace_auth.handles.registry.file_lock)(path, \*[, folder])                     | A lock factory over `flock` on *path*: exclusive across processes on a host.   |
|----------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------|
| [`make_handle_registry`](#enlace_auth.handles.registry.make_handle_registry)(handles_cfg, \*, ...[, ...]) | The platform's registry, from `[auth.handles]` (a `HandlesConfig`).            |

### Classes

| [`HandleRegistry`](#enlace_auth.handles.registry.HandleRegistry)(handles, owners, \*[, policy, ...])   | Handles of accounts: assign defaults, claim, rename, release, look up.   |
|-------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------|

### Exceptions

| [`HandleError`](#enlace_auth.handles.registry.HandleError)(code, message, \*[, suggestions])   | A handle could not be set.   |
|--------------------------------------------------------------------------------------------------|------------------------------|

### *exception* enlace_auth.handles.registry.HandleError(code, message, `*`, suggestions=())

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A handle could not be set. *code* says why, *message* says it to a person.

Codes: `invalid`, `reserved`, `taken`, `cooldown`, `no-account`,
`exhausted`.

### *class* enlace_auth.handles.registry.HandleRegistry(handles, owners, \*, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'robots', 'autodiscover', 'login', 'api', 'nobody', 'terms', 'all', 'register', 'xrpc', 'auth', 'settings', 'help', 'dashboard', 'account', 'none', 'webmaster', 'true', 'root', 'docs', 'signup', 'official', 'here', 'null', 'guest', 'about', 'moderator', 'choose', 'mailer-daemon', 'well-known', 'undefined', 'accounts', 'removed', 'status', 'hostmaster', 'system', 'abuse', 'noc', 'favicon', 'staff', 'info', 'everyone', 'signin', 'unknown', 'search', 'oauth', 'app', 'superuser', 'anonymous', 'me', 'check', 'signout', 'you', 'test', 'deleted', 'contact', 'apps', 'mod', 'blog', 'user', 'home', 'wpad', 'admin', 'administrator', 'localhost', 'www', 'callback', 'false', 'sysadmin', 'operator', 'no-reply', 'postmaster', 'new', 'users', 'owner', 'support', 'privacy', 'autoconfig', 'static', 'logout', 'team', 'security', 'noreply', 'admins', 'csrf', 'mail', 'store', 'mods'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), lock=None, account_exists=<function HandleRegistry.<lambda>>, quarantine_seconds=7776000.0, rename_cooldown_seconds=2592000.0, stale_grace_seconds=86400.0, screen=None, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Handles of accounts: assign defaults, claim, rename, release, look up.

A default handle (made from the email) is *private* until its account confirms
or changes it: it lives only in the account’s own `owners` record, never in
`handles`. So lookups, the availability check, timings and other accounts’
defaults are all unaffected by it, two accounts may hold the same private
default, and confirming one is an ordinary claim that can find the name taken.
A handle made from an email gives part of the address away, so it is published
only by its owner’s own action (GDPR Art. 25(2); see
`misc/docs/research/general/usernames.md`).

* **Parameters:**
  * **handles** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – uniqueness key -> public name entry (see the module docstring)
  * **owners** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – account -> its handle record
  * **policy** ([`HandlePolicy`](enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy)) – the rules ([`HandlePolicy`](enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy))
  * **lock** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]]) – a zero-argument factory of a context manager held around writes
  * **account_exists** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – whether an account exists; checked under the lock, so
    nothing is written for an account deleted meanwhile
  * **quarantine_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – how long a released public name stays out of others’
    reach (a renamed one redirects meanwhile)
  * **rename_cooldown_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – the least time between two public names (the
    first choice is free)
  * **stale_grace_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – how long after first seeing it [`sweep()`](#enlace_auth.handles.registry.HandleRegistry.sweep)
    leaves an entry an interrupted claim left behind (so a retry, or a
    repair of a damaged record, still finds it)
  * **screen** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]]) – `handle -> reason or None`; a claim the screen flags is held
    for an admin’s review instead of published (see
    [`screen`](enlace_auth.handles.screen.html.md#module-enlace_auth.handles.screen)). `None` screens nothing.
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – the time, in epoch seconds

#### account_of(handle)

The account holding *handle* publicly (any spelling of it), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### admin_release(account, `*`, block=False, reason='')

An admin takes *account*’s public handle away: the account goes back to
a private default (which it can confirm, or replace, as on its first
visit; the cooldown does not apply to that choice).

The released name is held from everyone, the account included, for the
quarantine (it does not redirect), or with *block* until [`unblock()`](#enlace_auth.handles.registry.HandleRegistry.unblock).
The account sees a `released` notice. Returns the account’s new record,
or `None` if it has no public handle. Raises [`HandleError`](#enlace_auth.handles.registry.HandleError).

Order: the name stops being the account’s first (alone, the account looks
unconfirmed and gets a new default on its next visit), then the record.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### admin_rename(account, wanted, `*`, skip_reserved=False, take_quarantined=False, block_old=False, reason='')

An admin gives *account* the public handle *wanted*.

Never subject to the cooldown, and it does not start one: the account can
still change the name itself as if the admin had not. Never takes a name
another account holds publicly. The account sees a notice (see
[`notice_of()`](#enlace_auth.handles.registry.HandleRegistry.notice_of)) naming the old and new names and *reason*.

* **Parameters:**
  * **skip_reserved** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a reserved name (`admin`, a group’s name)
  * **take_quarantined** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a name another account renamed away from,
    or a deleted account’s, while it is still in quarantine
  * **block_old** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – a moderation rename: the old public name is blocked for
    everyone (it neither redirects nor frees) until [`unblock()`](#enlace_auth.handles.registry.HandleRegistry.unblock)
  * **reason** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – shown to the account in the notice
* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("a@example.com", "rude")
>>> reg.admin_rename("a@example.com", "polite", block_old=True)
{'handle': 'polite', 'chosen': True}
>>> reg.is_free("rude"), reg.resolve("rude")
(False, None)
>>> reg.notice_of("a@example.com")["kind"]
'renamed'
```

#### approve(account)

Publish the name *account* chose and the screen held. The cooldown was
checked when it was chosen, so it is not checked again; the approval
counts as the account’s own change. The account sees an `approved`
notice. Raises [`HandleError`](#enlace_auth.handles.registry.HandleError) `no-review`.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### block(handle, `*`, reason='')

Block *handle* for everyone (no one can claim it, and it never frees)
until [`unblock()`](#enlace_auth.handles.registry.HandleRegistry.unblock); return whether it was newly blocked.

For a name nobody holds publicly: a free one, one in quarantine (its
account loses it), or one an interrupted moderation rename left
unblocked. A name someone holds publicly is refused: rename that
account first ([`admin_rename()`](#enlace_auth.handles.registry.HandleRegistry.admin_rename) with *block_old*).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### blocked()

`[{"handle", "at", "reason"?}]`: the names an admin blocked.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### check(wanted, `*`, account=None)

What a “choose your username” field shows while the person types.

`{"handle", "available", "problem", "code", "suggestions"}`: *handle* is
the normalised form (show it as the preview), *problem* a sentence or
`None`, *code* one of [`HandleError`](#enlace_auth.handles.registry.HandleError)’s codes or `None`.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("thorwhalen@example.com", "thorwhalen")
>>> reg.check("Thor.Whalen")["suggestions"]
['thor.whalen1', 'thor.whalen2', 'thor.whalen3']
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### claim(account, wanted, `*`, force=False, still=None)

Publish *wanted* as *account*’s handle (also: confirm its default).

The first public name is free; changing it waits
*rename_cooldown_seconds* after the last change, and the old name stays
with the account for the quarantine (it redirects). Raises
[`HandleError`](#enlace_auth.handles.registry.HandleError); a `taken` one carries suggestions.

*force* is [`admin_rename()`](#enlace_auth.handles.registry.HandleRegistry.admin_rename) with every override (reserved names,
quarantined names), kept for existing callers; an admin should name the
overrides it means.

*still* is asked under the lock, beside whether the account is there: whether
who asks is still signed in, say. The address may be somebody else’s by now.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### dismiss_notice(account)

Forget *account*’s notice (it has read it); return whether there was one.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### ensure(account, `*`, missing_ok=False)

The handle record of *account*, giving it a private default if needed.

The default is the email’s local part, then `1`, `2` … until a name no
one holds publicly ([`candidates()`](enlace_auth.handles.core.html.md#enlace_auth.handles.core.candidates)). A private
default that someone has since published is replaced by the next one. An
account that does not exist gets nothing: `None` with *missing_ok*, else
[`HandleError`](#enlace_auth.handles.registry.HandleError) `no-account`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### handle_of(account)

The public handle of *account*: `None` until it has confirmed one.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### handles_of(accounts)

`{account: handle}` for each of *accounts* with a public handle.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### is_free(handle, `*`, account=None)

Whether *handle* could be claimed by *account* (by anyone, if `None`).

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### notice_of(account)

The last admin change to *account*’s handle, until the account
dismisses it: `{"kind": "renamed" | "released", "from", "to", "at",
"reason"?}`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### pending_of(account)

The name *account* chose that waits for an admin’s review:
`{"handle", "at"}`, or `None`. (The screen’s reason is for admins.)

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### pending_reviews()

`[{"account", "handle", "at", "reason", "current"}]`: every name held
for review, oldest first.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)

#### record_of(account)

`{"handle", "chosen"}` of *account*, for the account itself.

`chosen` is true only while the name is really published (so a write
interrupted half-way shows as not chosen, and the account confirms again).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### reject(account, `*`, reason='', block=False)

Refuse the name *account* chose and the screen held; return whether
there was one. It does not count against the account’s cooldown. The
account sees a `rejected` notice; with *block* the name is blocked for
everyone, else it is free again.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### release_account(account)

Forget *account*’s handles (the account is being deleted); return 1 or 0.

Its public name, and the names it renamed away from, stay out of others’
reach for the quarantine with no account attached (the email is erased);
then they are free. An entry an interrupted claim left behind (which never
made a name public) is deleted, so no entry keeps the email. Only entries
that name this account are touched, and the record goes last, so an
interrupted release never frees a name early.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### resolve(handle)

`{"handle": current}` for *handle*, following a recent rename.

A name its account renamed away from, still in quarantine, resolves to that
account’s current handle with `"renamed_from"`; a deleted account’s name,
a private default, or an unknown one resolves to `None`.

```pycon
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("a@example.com", "first")
>>> _ = reg.claim("a@example.com", "second", force=True)
>>> reg.resolve("FIRST")
{'handle': 'second', 'renamed_from': 'first'}
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### sweep()

Remove released entries whose quarantine is over, and entries an
interrupted claim left behind (which name an account but were never
public) *stale_grace_seconds* after a sweep first saw them; return how
many were removed.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### unblock(handle)

Lift an admin’s block on *handle* (it becomes free); return whether it
was blocked.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### writing()

Held for a change of what goes with the handles. Not reentrant.

* **Return type:**
  [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)

### enlace_auth.handles.registry.file_lock(path, `*`, folder=False)

A lock factory over `flock` on *path*: exclusive across processes on a host.

*path* is a file, or with *folder* a directory (one there is anyway): then a command
an operator runs as another user leaves no lock file that the platform may not open.
Either is made when missing. For a local filesystem: Linux over NFS cannot lock a
directory, and other network filesystems lock on one host only.

Each call returns a fresh context manager. Without `fcntl` (Windows) it falls
back to a process-local lock. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.handles.registry.make_handle_registry(handles_cfg, `*`, store_factory, store_root, account_exists, groups=(), lock=None)

The platform’s registry, from `[auth.handles]` (a `HandlesConfig`).

The two mappings are the platform store’s `handles` and `handle_owners`, and
the lock is a `flock` on `<store_root>/handles.lock`, so the gunicorn
workers of one host agree (pass *lock* for stores shared across hosts). The
names of *groups* (`[auth.groups]`) are reserved too, so no account can be
called `@family`.

* **Return type:**
  [`HandleRegistry`](#enlace_auth.handles.registry.HandleRegistry)
