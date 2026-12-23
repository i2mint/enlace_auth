# enlace_auth.handles.display

Display names: the free-form, non-unique name shown beside a handle.

The handle is ASCII, unique and a lookup key; the display name is what a person
calls themselves (“Thor Whalen”, “Zoë”, “李雷”), in any script, shared by anyone
who likes. Two layers, as for handles:

- [`normalize_display_name()`](#enlace_auth.handles.display.normalize_display_name) and [`display_name_problem()`](#enlace_auth.handles.display.display_name_problem): the rules. Pure.
- [`DisplayNames`](#enlace_auth.handles.display.DisplayNames): account -> name over one `MutableMapping`. A name is
  shown only while its account’s handle is public (an account that has not
  confirmed a handle shows nothing), never prefilled from the email or an
  identity provider’s name claim (GDPR Art. 25(2), as for the default handle).

What the rules refuse, and why (see `misc/docs/research/general/usernames.md`):

- invisible and direction-changing characters (Unicode’s default-ignorable code
  points: bidi controls, zero-width characters, the blank “letters” used for empty
  names) are dropped, except a zero-width joiner or non-joiner between two visible
  characters (Persian, Indic scripts, emoji), a variation selector after a base
  that uses it, and the tags of the three standard subdivision flags; any other format
  character is refused;
- control, private-use, surrogate and unassigned characters, and line breaks;
- a flood of combining marks on one character (Vietnamese needs two), and a name
  that starts with one;
- an `@` anywhere (in any width), so a display name never reads as a handle
  reference;
- a name whose visible characters spell another account’s public handle
  (separators aside), or a staff word (`admin`, `support`, `official`
  …). Look-alikes are not folded: display names
  are not unique, so a second “John Smith” beside `@johnsmith` is fine, and
  “Ali” is not `all`. Show the handle beside the name wherever it appears;
  that, not this check, is what tells two people apart.

```pycon
>>> normalize_display_name("  Thor  Whalen ")
'Thor Whalen'
>>> display_name_problem("Zoë")
>>> display_name_problem("@thorwhalen")
'A display name cannot contain @.'
```

### Module Attributes

| [`DEFAULT_MAX_LENGTH`](#enlace_auth.handles.display.DEFAULT_MAX_LENGTH)   | Longest display name, in code points after normalising.                     |
|-----------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`STAFF_WORDS`](#enlace_auth.handles.display.STAFF_WORDS)          | Display names that would read as the platform speaking (exact, case-blind). |

### Functions

| [`display_name_problem`](#enlace_auth.handles.display.display_name_problem)(name, \*[, max_length])   | Why *name* (already normalised) cannot be a display name, or `None`.   |
|-------------------------------------------------------------------------------------------------|------------------------------------------------------------------------|
| [`normalize_display_name`](#enlace_auth.handles.display.normalize_display_name)(text)                   | Invisible characters dropped, spaces collapsed and trimmed, then NFC.  |

### Classes

| [`DisplayNames`](#enlace_auth.handles.display.DisplayNames)(names, \*, registry[, ...])   | Account -> display name, over one mapping, shown only beside a public handle.   |
|---------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|

### Exceptions

| [`DisplayNameError`](#enlace_auth.handles.display.DisplayNameError)(message)   | A display name was refused; `message` is for the person.   |
|------------------------------------------------------------------------------|------------------------------------------------------------|

### enlace_auth.handles.display.DEFAULT_MAX_LENGTH *= 50*

Longest display name, in code points after normalising.

### *exception* enlace_auth.handles.display.DisplayNameError(message)

Bases: [`ValueError`](https://docs.python.org/3/builtins/exceptions.html#ValueError)

A display name was refused; `message` is for the person.

### *class* enlace_auth.handles.display.DisplayNames(names, \*, registry, account_exists=<function DisplayNames.<lambda>>, max_length=50, clock=<built-in function time>)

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

Returns the stored form. Raises [`DisplayNameError`](#enlace_auth.handles.display.DisplayNameError), also when the account
is not there, or *still* (whether who asks is still signed in, say) is false:
both are asked under the registry’s lock, which a deletion waits for to remove
the name.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.handles.display.STAFF_WORDS *= frozenset({'admin', 'administrator', 'help desk', 'helpdesk', 'mod', 'moderator', 'official', 'root', 'security', 'staff', 'support', 'system'})*

Display names that would read as the platform speaking (exact, case-blind).

### enlace_auth.handles.display.display_name_problem(name, `*`, max_length=50)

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

### enlace_auth.handles.display.normalize_display_name(text)

Invisible characters dropped, spaces collapsed and trimmed, then NFC.

It does not validate: [`display_name_problem()`](#enlace_auth.handles.display.display_name_problem) does, on this form. It is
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
