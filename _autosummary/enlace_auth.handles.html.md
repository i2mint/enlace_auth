# enlace_auth.handles

Handles (usernames): the public, unique, case-insensitive name of an account.

The email stays the account’s private key; the handle is what other people and
apps see (“by @thorwhalen”). Three layers, imported one way:

- [`core`](enlace_auth.handles.core.html.md#module-enlace_auth.handles.core): the rules (normal form, validity, reserved
  names, the default from an email, suggestions). Pure; no web or storage imports.
- [`registry`](enlace_auth.handles.registry.html.md#module-enlace_auth.handles.registry): [`HandleRegistry`](#enlace_auth.handles.HandleRegistry), which account holds
  which handle, over two `MutableMapping` s, unique under a lock.
- [`screen`](enlace_auth.handles.screen.html.md#module-enlace_auth.handles.screen): [`default_screen()`](#enlace_auth.handles.default_screen), which flags a
  chosen name for an admin’s review (offensive words as whole tokens, names that
  read as the platform speaking). Pure.
- [`display`](enlace_auth.handles.display.html.md#module-enlace_auth.handles.display): [`DisplayNames`](#enlace_auth.handles.DisplayNames), the free-form,
  non-unique name shown beside a handle, and its rules.
- [`directory`](enlace_auth.handles.directory.html.md#module-enlace_auth.handles.directory): [`HandleDirectory`](#enlace_auth.handles.HandleDirectory), the read-only
  view every app gets at `request.state.handles` (set by
  [`HandleDirectoryMiddleware`](#enlace_auth.handles.HandleDirectoryMiddleware)).
- [`routes`](enlace_auth.handles.routes.html.md#module-enlace_auth.handles.routes): `/auth/handles/*` for the browser.

An app’s server shows “by <handle>” with `request.state.handles.handle_of(owner)`,
where *owner* is the `request.state.user_id` it stored; it never sends emails to
the browser. See `misc/docs/research/general/usernames.md` for the rules’ sources.

### Functions

| [`base_from_email`](#enlace_auth.handles.base_from_email)(email, \*[, policy, ...])          | The base of a default handle: the email's local part, made into a handle.                                                                 |
|-----------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------|
| [`candidates`](#enlace_auth.handles.candidates)(base, \*[, policy, limit, rng, tries])  | Valid handles to try, in order: *base*, `base1` .                                                                                         |
| [`default_screen`](#enlace_auth.handles.default_screen)(\*[, languages, extra_words, ...])  | The platform's screen: the shipped lists plus what config adds.                                                                           |
| [`display_name_problem`](#enlace_auth.handles.display_name_problem)(name, \*[, max_length])       | Why *name* (already normalised) cannot be a display name, or `None`.                                                                      |
| [`file_lock`](#enlace_auth.handles.file_lock)(path, \*[, folder])                      | A lock factory over `flock` on *path*: exclusive across processes on a host.                                                              |
| [`handle_problem`](#enlace_auth.handles.handle_problem)(handle, \*[, policy])               | Why *handle* (already normalised) cannot be a handle, or `None` if it can.                                                                |
| [`make_handle_registry`](#enlace_auth.handles.make_handle_registry)(handles_cfg, \*, ...[, ...])  | The platform's registry, from `[auth.handles]` (a `HandlesConfig`).                                                                       |
| [`normalize`](#enlace_auth.handles.normalize)(text)                                    | The stored form of what a person typed: NFKC, case-folded, trimmed, no `@`.                                                               |
| [`normalize_display_name`](#enlace_auth.handles.normalize_display_name)(text)                       | Invisible characters dropped, spaces collapsed and trimmed, then NFC.                                                                     |
| [`suggestions`](#enlace_auth.handles.suggestions)(wanted, is_free, \*[, policy, n, ...]) | Up to *n* free handles close to *wanted*, for a name that is taken or invalid.                                                            |
| [`uniqueness_key`](#enlace_auth.handles.uniqueness_key)(handle)                             | The form two handles are compared by: normalised, without separators, with look-alike characters folded (`0` as `o`; `1` and `i` as `l`). |

### Classes

| [`DisplayNames`](#enlace_auth.handles.DisplayNames)(names, \*, registry[, ...])           | Account -> display name, over one mapping, shown only beside a public handle.   |
|-----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`HandleDirectory`](#enlace_auth.handles.HandleDirectory)(registry, \*[, display_names])     | Look handles up by account and accounts up by handle; nothing else.             |
| [`HandleDirectoryMiddleware`](#enlace_auth.handles.HandleDirectoryMiddleware)(app, \*, directory)      | Pure-ASGI middleware that sets `request.state.handles` on every request.        |
| [`HandlePolicy`](#enlace_auth.handles.HandlePolicy)([min_length, max_length, ...])        | The knobs of the handle rules.                                                  |
| [`HandleRegistry`](#enlace_auth.handles.HandleRegistry)(handles, owners, \*[, policy, ...]) | Handles of accounts: assign defaults, claim, rename, release, look up.          |
| [`Screen`](#enlace_auth.handles.Screen)([words, substrings, allow])                 | A callable that says why a handle should be reviewed, or `None`.                |

### Exceptions

| [`DisplayNameError`](#enlace_auth.handles.DisplayNameError)(message)                     | A display name was refused; `message` is for the person.   |
|------------------------------------------------------------------------------------------------|------------------------------------------------------------|
| [`HandleError`](#enlace_auth.handles.HandleError)(code, message, \*[, suggestions]) | A handle could not be set.                                 |

### *exception* enlace_auth.handles.DisplayNameError(message)

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A display name was refused; `message` is for the person.

### *class* enlace_auth.handles.DisplayNames(names, \*, registry, account_exists=<function DisplayNames.<lambda>>, max_length=50, clock=<built-in function time>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Account -> display name, over one mapping, shown only beside a public handle.

* **Parameters:**
  * **names** ([`MutableMapping`](https://docs.python.org/3/library/collections.abc.html#collections.abc.MutableMapping)) – account -> `{"name", "at"}` (accounts lowercased)
  * **registry** – the [`HandleRegistry`](enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry)
    whose public handles decide who shows a name and which names would pose
    as someone else
  * **account_exists** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]) – whether an account exists; a name is never stored for
    one that does not (a request racing the account’s deletion)
  * **max_length** ([`int`](https://docs.python.org/3/builtins/functions.html#int)) – the longest name, in code points
  * **clock** ([`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`float`](https://docs.python.org/3/builtins/functions.html#float)]) – the time, in epoch seconds

```pycon
>>> from enlace_auth.handles.registry import HandleRegistry
>>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
>>> _ = reg.claim("thor@example.com", "thorwhalen")
>>> names = DisplayNames({}, registry=reg)
>>> names.set("thor@example.com", " Thor  Whalen ")
'Thor Whalen'
>>> names.display_name_of("Thor@Example.com")
'Thor Whalen'
>>> _ = reg.ensure("ann@example.com")
>>> names.set("ann@example.com", "ThorWhalen")   # exactly @thorwhalen
Traceback (most recent call last):
...
enlace_auth.handles.display.DisplayNameError: That name is someone else's username.
>>> names.set("ann@example.com", "Thor Whalen")  # a shared real name is fine
'Thor Whalen'
```

#### display_name_of(account)

The display name others see: `None` unless the handle is public, or
if the name has since become someone else’s handle (checked when shown
too, since that account may have confirmed it after this name was set).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_names_of(accounts)

`{account: name}` for each of *accounts* that shows one.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### own(account)

*account*’s display name, for the account itself (public or not).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### problem(account, text)

Why *account* cannot use *text* (normalised first), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### release_account(account, `*`, exact=False)

Forget *account*’s display name (it is being deleted); return 1 or 0.

Names are kept under the account in lower case; with *exact*, that is another
account’s name, and only one under *account* letter for letter goes.

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### set(account, text, `*`, still=None)

Set (or, with an empty *text*, clear) *account*’s display name.

Returns the stored form. Raises [`DisplayNameError`](#enlace_auth.handles.DisplayNameError), also when the account
is not there, or *still* (whether who asks is still signed in, say) is false:
both are asked under the registry’s lock, which a deletion waits for to remove
the name.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### *class* enlace_auth.handles.HandleDirectory(registry, `*`, display_names=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Look handles up by account and accounts up by handle; nothing else.

Only confirmed handles: an account that has not yet confirmed its default (made
from its email) has none to show, and `handle_of` returns `None`. An app
then shows no name, or sends its user to its “choose your username” step.

This is a convenience for trusted server code, not a boundary between apps:
every app server on the platform runs in the platform’s process and already
sees its own users’ emails. What must never happen is an email reaching a
browser; that is the app’s duty, and this view makes it easy by dealing in
handles.

#### account_of(handle)

The account holding *handle* (any spelling, `@` or not), or `None`.

For server code only (filtering “everything by @x”); never send it on.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_name_of(account)

The display name of *account* (“Thor Whalen”), or `None`.

Only beside a public handle; show both (“Thor Whalen @thorwhalen”), since
display names are not unique.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### display_names_of(accounts)

`{account: display name}` for many accounts at once.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### handle_of(account)

The public handle of *account* (a `request.state.user_id`), or `None`.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### handles_of(accounts)

`{account: handle}` for many accounts at once (a list page).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### resolve(handle)

`{"handle"}`, or `{"handle", "renamed_from"}` after a recent rename.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

### *class* enlace_auth.handles.HandleDirectoryMiddleware(app, `*`, directory)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Pure-ASGI middleware that sets `request.state.handles` on every request.

### *exception* enlace_auth.handles.HandleError(code, message, `*`, suggestions=())

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A handle could not be set. *code* says why, *message* says it to a person.

Codes: `invalid`, `reserved`, `taken`, `cooldown`, `no-account`,
`exhausted`.

### *class* enlace_auth.handles.HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'about', 'abuse', 'account', 'accounts', 'admin', 'administrator', 'admins', 'all', 'anonymous', 'api', 'app', 'apps', 'auth', 'autoconfig', 'autodiscover', 'blog', 'callback', 'check', 'choose', 'contact', 'csrf', 'dashboard', 'deleted', 'docs', 'everyone', 'false', 'favicon', 'guest', 'help', 'here', 'home', 'hostmaster', 'info', 'localhost', 'login', 'logout', 'mail', 'mailer-daemon', 'me', 'mod', 'moderator', 'mods', 'new', 'no-reply', 'nobody', 'noc', 'none', 'noreply', 'null', 'oauth', 'official', 'operator', 'owner', 'postmaster', 'privacy', 'register', 'removed', 'robots', 'root', 'search', 'security', 'settings', 'signin', 'signout', 'signup', 'staff', 'static', 'status', 'store', 'superuser', 'support', 'sysadmin', 'system', 'team', 'terms', 'test', 'true', 'undefined', 'unknown', 'user', 'users', 'webmaster', 'well-known', 'wpad', 'www', 'xrpc', 'you'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The knobs of the handle rules. The defaults are the platform’s.

*reserved* is compared by [`uniqueness_key()`](#enlace_auth.handles.uniqueness_key), so reserving `no-reply` also
reserves `noreply` and `no.reply`.

#### fallback_base *: [str](https://docs.python.org/3/builtins/stdtypes.html#str)* *= 'user'*

the base of a default handle when the email gives nothing usable

#### max_sequential *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 99*

sequential suffixes tried (`name1` .. `name<N>`) before random ones

#### random_suffix_digits *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 6*

digits of the random suffix used once the sequential ones are spent

#### random_tries *: [int](https://docs.python.org/3/builtins/functions.html#int)* *= 1000*

random suffixes tried before giving up (a crowded base, a tiny max_length)

#### *property* reserved_keys *: [frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)*

The uniqueness keys of the reserved names.

#### with_reserved(extra)

This policy with *extra* names reserved too (a host’s group names).

```pycon
>>> "acme" in DEFAULT_POLICY.with_reserved(["Acme"]).reserved_keys
True
```

* **Return type:**
  [`HandlePolicy`](enlace_auth.handles.core.html.md#enlace_auth.handles.core.HandlePolicy)

### *class* enlace_auth.handles.HandleRegistry(handles, owners, \*, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'guest', 'hostmaster', 'administrator', 'xrpc', 'autodiscover', 'undefined', 'admins', 'me', 'privacy', 'user', 'webmaster', 'app', 'status', 'removed', 'api', 'security', 'anonymous', 'auth', 'true', 'test', 'false', 'no-reply', 'store', 'well-known', 'admin', 'settings', 'info', 'support', 'mod', 'new', 'autoconfig', 'www', 'null', 'owner', 'noc', 'noreply', 'contact', 'static', 'sysadmin', 'all', 'callback', 'postmaster', 'operator', 'signup', 'robots', 'mods', 'dashboard', 'official', 'mail', 'help', 'users', 'moderator', 'none', 'accounts', 'account', 'signout', 'apps', 'here', 'mailer-daemon', 'oauth', 'logout', 'favicon', 'superuser', 'root', 'about', 'everyone', 'terms', 'team', 'system', 'localhost', 'blog', 'wpad', 'choose', 'home', 'staff', 'abuse', 'you', 'docs', 'search', 'csrf', 'check', 'login', 'nobody', 'deleted', 'signin', 'register', 'unknown'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), lock=None, account_exists=<function HandleRegistry.<lambda>>, quarantine_seconds=7776000.0, rename_cooldown_seconds=2592000.0, stale_grace_seconds=86400.0, screen=None, clock=<built-in function time>)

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
  * **stale_grace_seconds** ([`float`](https://docs.python.org/3/builtins/functions.html#float)) – how long after first seeing it [`sweep()`](#enlace_auth.handles.HandleRegistry.sweep)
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
quarantine (it does not redirect), or with *block* until [`unblock()`](#enlace_auth.handles.HandleRegistry.unblock).
The account sees a `released` notice. Returns the account’s new record,
or `None` if it has no public handle. Raises [`HandleError`](#enlace_auth.handles.HandleError).

Order: the name stops being the account’s first (alone, the account looks
unconfirmed and gets a new default on its next visit), then the record.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)]

#### admin_rename(account, wanted, `*`, skip_reserved=False, take_quarantined=False, block_old=False, reason='')

An admin gives *account* the public handle *wanted*.

Never subject to the cooldown, and it does not start one: the account can
still change the name itself as if the admin had not. Never takes a name
another account holds publicly. The account sees a notice (see
[`notice_of()`](#enlace_auth.handles.HandleRegistry.notice_of)) naming the old and new names and *reason*.

* **Parameters:**
  * **skip_reserved** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a reserved name (`admin`, a group’s name)
  * **take_quarantined** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – allow a name another account renamed away from,
    or a deleted account’s, while it is still in quarantine
  * **block_old** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – a moderation rename: the old public name is blocked for
    everyone (it neither redirects nor frees) until [`unblock()`](#enlace_auth.handles.HandleRegistry.unblock)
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
notice. Raises [`HandleError`](#enlace_auth.handles.HandleError) `no-review`.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)

#### block(handle, `*`, reason='')

Block *handle* for everyone (no one can claim it, and it never frees)
until [`unblock()`](#enlace_auth.handles.HandleRegistry.unblock); return whether it was newly blocked.

For a name nobody holds publicly: a free one, one in quarantine (its
account loses it), or one an interrupted moderation rename left
unblocked. A name someone holds publicly is refused: rename that
account first ([`admin_rename()`](#enlace_auth.handles.HandleRegistry.admin_rename) with *block_old*).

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
`None`, *code* one of [`HandleError`](#enlace_auth.handles.HandleError)’s codes or `None`.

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
[`HandleError`](#enlace_auth.handles.HandleError); a `taken` one carries suggestions.

*force* is [`admin_rename()`](#enlace_auth.handles.HandleRegistry.admin_rename) with every override (reserved names,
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
[`HandleError`](#enlace_auth.handles.HandleError) `no-account`.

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

### *class* enlace_auth.handles.Screen(words=frozenset(), substrings=frozenset(), allow=frozenset())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

A callable that says why a handle should be reviewed, or `None`.

* **Parameters:**
  * **words** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – list entries, matched as whole tokens or runs of adjacent
    tokens (folded on build); entries shorter than `MIN_TOKEN_LENGTH`
    match only the whole name
  * **substrings** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – matched as a whole token, or at the start or end of the
    name without separators (`officialthor`; `badminton` passes)
  * **allow** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – never flagged, as a list entry or as the whole name (folded)

### enlace_auth.handles.base_from_email(email, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'guest', 'hostmaster', 'administrator', 'xrpc', 'autodiscover', 'undefined', 'admins', 'me', 'privacy', 'user', 'webmaster', 'app', 'status', 'removed', 'api', 'security', 'anonymous', 'auth', 'true', 'test', 'false', 'no-reply', 'store', 'well-known', 'admin', 'settings', 'info', 'support', 'mod', 'new', 'autoconfig', 'www', 'null', 'owner', 'noc', 'noreply', 'contact', 'static', 'sysadmin', 'all', 'callback', 'postmaster', 'operator', 'signup', 'robots', 'mods', 'dashboard', 'official', 'mail', 'help', 'users', 'moderator', 'none', 'accounts', 'account', 'signout', 'apps', 'here', 'mailer-daemon', 'oauth', 'logout', 'favicon', 'superuser', 'root', 'about', 'everyone', 'terms', 'team', 'system', 'localhost', 'blog', 'wpad', 'choose', 'home', 'staff', 'abuse', 'you', 'docs', 'search', 'csrf', 'check', 'login', 'nobody', 'deleted', 'signin', 'register', 'unknown'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), transliterate=None)

The base of a default handle: the email’s local part, made into a handle.

The `+tag` of plus-addressing is dropped (it is private routing, and often
names the site), accents are folded, other characters removed, separator runs
collapsed, and the result cut so a suffix still fits. When nothing usable is
left, or the local part is a reserved word (`info@`, `admin@`: role
mailboxes), *policy.fallback_base*. The base may still be too short:
[`candidates()`](#enlace_auth.handles.candidates) then starts at the first suffix.

```pycon
>>> base_from_email("José.Ñúñez@example.com")
'jose.nunez'
>>> base_from_email("o'brien@example.com")
'obrien'
>>> base_from_email("--@example.com"), base_from_email("info@example.com")
('user', 'user')
```

*transliterate* (text -> text, default `default_transliterate()`) turns
other scripts into Latin before the fold:

```pycon
>>> base_from_email("иван@example.com", transliterate=lambda t: "ivan")
'ivan'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.candidates(base, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'guest', 'hostmaster', 'administrator', 'xrpc', 'autodiscover', 'undefined', 'admins', 'me', 'privacy', 'user', 'webmaster', 'app', 'status', 'removed', 'api', 'security', 'anonymous', 'auth', 'true', 'test', 'false', 'no-reply', 'store', 'well-known', 'admin', 'settings', 'info', 'support', 'mod', 'new', 'autoconfig', 'www', 'null', 'owner', 'noc', 'noreply', 'contact', 'static', 'sysadmin', 'all', 'callback', 'postmaster', 'operator', 'signup', 'robots', 'mods', 'dashboard', 'official', 'mail', 'help', 'users', 'moderator', 'none', 'accounts', 'account', 'signout', 'apps', 'here', 'mailer-daemon', 'oauth', 'logout', 'favicon', 'superuser', 'root', 'about', 'everyone', 'terms', 'team', 'system', 'localhost', 'blog', 'wpad', 'choose', 'home', 'staff', 'abuse', 'you', 'docs', 'search', 'csrf', 'check', 'login', 'nobody', 'deleted', 'signin', 'register', 'unknown'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), limit=None, rng=None, tries=None)

Valid handles to try, in order: *base*, `base1` .. `base<max_sequential>`,
then `base` plus a random number of *policy.random_suffix_digits* digits.
Endless unless *tries* bounds the names generated (valid or not): a caller
that must terminate passes it.

Invalid ones (too short, reserved) are skipped, so `bo` starts at `bo1`. The
base is cut so the suffix fits. Sequential suffixes are what people expect (the
first `john` is `john`, the next `john1`); the random tail keeps a crowded
base from costing a hundred lookups.

```pycon
>>> list(candidates("thorwhalen", limit=3))
['thorwhalen', 'thorwhalen1', 'thorwhalen2']
>>> list(candidates("agent007", limit=2))
['agent007', 'agent007_1']
>>> no_sequence = HandlePolicy(max_sequential=0)
>>> list(candidates("xyz", policy=no_sequence, rng=lambda a, b: 424242, limit=2))
['xyz', 'xyz424242']
```

* **Return type:**
  [`Iterator`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Iterator)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.default_screen(`*`, languages=('en', 'es', 'fr', 'de', 'it', 'pt', 'nl'), extra_words=(), substrings=frozenset({'admin', 'moderator', 'official', 'security', 'staff', 'support'}), extra_substrings=(), allow=frozenset({'con', 'cu', 'del', 'gat', 'hol', 'pau', 'pis', 'pot'}), extra_allow=())

The platform’s screen: the shipped lists plus what config adds.

```pycon
>>> s = default_screen(extra_substrings=["acme"], extra_allow=["sh1t"])
>>> s("acme.helpdesk"), s("sh1t")
('it reads as the platform speaking', None)
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.handles.display_name_problem(name, `*`, max_length=50)

Why *name* (already normalised) cannot be a display name, or `None`.

The empty name is fine: it means none.

```pycon
>>> display_name_problem("a" * 51)
'A display name has at most 50 characters.'
>>> display_name_problem("e" + "́" * 5)
'Too many accents on one letter.'
>>> display_name_problem("Ann\nLee")
'A display name cannot contain line breaks or control characters.'
>>> display_name_problem("Official")
'That name is reserved.'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.file_lock(path, `*`, folder=False)

A lock factory over `flock` on *path*: exclusive across processes on a host.

*path* is a file, or with *folder* a directory (one there is anyway): then a command
an operator runs as another user leaves no lock file that the platform may not open.
Either is made when missing. For a local filesystem: Linux over NFS cannot lock a
directory, and other network filesystems lock on one host only.

Each call returns a fresh context manager. Without `fcntl` (Windows) it falls
back to a process-local lock. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.handles.handle_problem(handle, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'guest', 'hostmaster', 'administrator', 'xrpc', 'autodiscover', 'undefined', 'admins', 'me', 'privacy', 'user', 'webmaster', 'app', 'status', 'removed', 'api', 'security', 'anonymous', 'auth', 'true', 'test', 'false', 'no-reply', 'store', 'well-known', 'admin', 'settings', 'info', 'support', 'mod', 'new', 'autoconfig', 'www', 'null', 'owner', 'noc', 'noreply', 'contact', 'static', 'sysadmin', 'all', 'callback', 'postmaster', 'operator', 'signup', 'robots', 'mods', 'dashboard', 'official', 'mail', 'help', 'users', 'moderator', 'none', 'accounts', 'account', 'signout', 'apps', 'here', 'mailer-daemon', 'oauth', 'logout', 'favicon', 'superuser', 'root', 'about', 'everyone', 'terms', 'team', 'system', 'localhost', 'blog', 'wpad', 'choose', 'home', 'staff', 'abuse', 'you', 'docs', 'search', 'csrf', 'check', 'login', 'nobody', 'deleted', 'signin', 'register', 'unknown'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000))

Why *handle* (already normalised) cannot be a handle, or `None` if it can.

The message is written for the person choosing the name.

```pycon
>>> handle_problem("ab")
'Use at least 3 characters.'
>>> handle_problem("josé")
'Use only letters a-z, digits, and . _ -'
>>> handle_problem("12345")
'Use at least one letter.'
>>> handle_problem("admin")
'This name is reserved.'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.make_handle_registry(handles_cfg, `*`, store_factory, store_root, account_exists, groups=(), lock=None)

The platform’s registry, from `[auth.handles]` (a `HandlesConfig`).

The two mappings are the platform store’s `handles` and `handle_owners`, and
the lock is a `flock` on `<store_root>/handles.lock`, so the gunicorn
workers of one host agree (pass *lock* for stores shared across hosts). The
names of *groups* (`[auth.groups]`) are reserved too, so no account can be
called `@family`.

* **Return type:**
  [`HandleRegistry`](enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry)

### enlace_auth.handles.normalize(text)

The stored form of what a person typed: NFKC, case-folded, trimmed, no `@`.

It does not validate: [`handle_problem()`](#enlace_auth.handles.handle_problem) does, on this form.

```pycon
>>> normalize("  @Ｔhor_Whalen")
'thor_whalen'
>>> normalize("Straße")
'strasse'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.normalize_display_name(text)

Invisible characters dropped, spaces collapsed and trimmed, then NFC.

It does not validate: [`display_name_problem()`](#enlace_auth.handles.display_name_problem) does, on this form. It is
idempotent, and linear in the length of *text*.

```pycon
>>> normalize_display_name("Ann‮Lee​")   # bidi override, zero width
'AnnLee'
>>> normalize_display_name("a‍b") == "a‍b"   # a joiner between two
True
>>> normalize_display_name("e​́") == "é"   # NFC after the strip
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.suggestions(wanted, is_free, `*`, policy=HandlePolicy(min_length=3, max_length=30, reserved=frozenset({'guest', 'hostmaster', 'administrator', 'xrpc', 'autodiscover', 'undefined', 'admins', 'me', 'privacy', 'user', 'webmaster', 'app', 'status', 'removed', 'api', 'security', 'anonymous', 'auth', 'true', 'test', 'false', 'no-reply', 'store', 'well-known', 'admin', 'settings', 'info', 'support', 'mod', 'new', 'autoconfig', 'www', 'null', 'owner', 'noc', 'noreply', 'contact', 'static', 'sysadmin', 'all', 'callback', 'postmaster', 'operator', 'signup', 'robots', 'mods', 'dashboard', 'official', 'mail', 'help', 'users', 'moderator', 'none', 'accounts', 'account', 'signout', 'apps', 'here', 'mailer-daemon', 'oauth', 'logout', 'favicon', 'superuser', 'root', 'about', 'everyone', 'terms', 'team', 'system', 'localhost', 'blog', 'wpad', 'choose', 'home', 'staff', 'abuse', 'you', 'docs', 'search', 'csrf', 'check', 'login', 'nobody', 'deleted', 'signin', 'register', 'unknown'}), fallback_base='user', max_sequential=99, random_suffix_digits=6, random_tries=1000), n=3, max_tries=200)

Up to *n* free handles close to *wanted*, for a name that is taken or invalid.

*wanted* is first made into a base the way an email’s local part is, so
`Thor Whalen!` suggests `thorwhalen1` and so on.

```pycon
>>> taken = {"thorwhalen", "thorwhalen1"}
>>> suggestions("ThorWhalen", lambda h: h not in taken)
['thorwhalen2', 'thorwhalen3', 'thorwhalen4']
```

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.handles.uniqueness_key(handle)

The form two handles are compared by: normalised, without separators, with
look-alike characters folded (`0` as `o`; `1` and `i` as `l`).

So `th0r.whalen` cannot pose as `thorwhalen`. It is a key, never shown.

```pycon
>>> uniqueness_key("@Thor.Whalen") == uniqueness_key("th0r-whalen")
True
>>> uniqueness_key("bill") == uniqueness_key("b1ll")
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### Modules

| [`core`](enlace_auth.handles.core.html.md#module-enlace_auth.handles.core)           | What a handle is: its normal form, its rules, and the default made from an email.   |
|-------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|
| [`directory`](enlace_auth.handles.directory.html.md#module-enlace_auth.handles.directory) | The read-only view of handles every app gets at `request.state.handles`.            |
| [`display`](enlace_auth.handles.display.html.md#module-enlace_auth.handles.display)     | Display names: the free-form, non-unique name shown beside a handle.                |
| [`page`](enlace_auth.handles.page.html.md#module-enlace_auth.handles.page)           | The platform's "choose your username" page, for apps without their own step.        |
| [`registry`](enlace_auth.handles.registry.html.md#module-enlace_auth.handles.registry)   | The handle registry: which account holds which handle, kept unique under a lock.    |
| [`routes`](enlace_auth.handles.routes.html.md#module-enlace_auth.handles.routes)       | `/auth/handles/*`: the signed-in user's handle, the availability check, lookups.    |
| [`screen`](enlace_auth.handles.screen.html.md#module-enlace_auth.handles.screen)       | Screening handles for offensive or misleading names: flag, never refuse.            |
| [`texts`](enlace_auth.handles.texts.html.md#module-enlace_auth.handles.texts)         | What the "choose your username" page says, in English and French.                   |
