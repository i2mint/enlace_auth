# enlace_auth.handles.screen

Screening handles for offensive or misleading names: flag, never refuse.

A name the screen flags is **held for a moderator’s review** instead of being
refused (see [`claim()`](enlace_auth.handles.registry.html.md#enlace_auth.handles.registry.HandleRegistry.claim)): word
lists over-match (the Scunthorpe problem), and a refusal would teach people to
spell around the list. The match is narrow on purpose:

- **whole tokens** after removing accents and the look-alike fold, never
  substrings: the name is split on `._-` and, separately, on digit runs, and
  each piece, each run of adjacent pieces (for multi-word entries) and the whole
  name are compared to the word lists. So `sussex` and `scunthorpe` pass,
  while `sh1t` and `big.shit` are flagged. Entries shorter than three letters
  match only a whole name;
- **a few words that read as the platform speaking** (`admin`, `official`
  …), plus any the platform adds (its brand), as a token or at the start or end
  of the name (`officialthor`; `badminton` passes);
- **an allowlist** for false positives (`pau`, `del`: names in some language).

The word lists are LDNOOBW’s Latin-script lists (CC-BY-4.0, see
`data/offensive/NOTICE`), pinned in the package. Non-Latin lists are left out:
handles are ASCII. A private default made from an email is never screened (it is
seen by nobody); confirming it is a claim, and is. Only `0`, `1` and `i`
are folded as look-alikes, as in the uniqueness key: `fvck` passes. The screen
is a first filter for admins, not a guarantee.

```pycon
>>> screen = default_screen()
>>> screen("thorwhalen") is None
True
>>> screen("scunthorpe") is None   # a substring is not a token
True
>>> screen("sh1t")
'a word on the offensive-words list'
>>> screen("official.thor")
'it reads as the platform speaking'
```

### Module Attributes

| [`DEFAULT_LANGUAGES`](#enlace_auth.handles.screen.DEFAULT_LANGUAGES)   | handles are ASCII).                                                        |
|----------------------------------------------------------------------|----------------------------------------------------------------------------|
| [`DEFAULT_SUBSTRINGS`](#enlace_auth.handles.screen.DEFAULT_SUBSTRINGS)  | Substrings that read as the platform speaking, flagged anywhere in a name. |
| [`DEFAULT_ALLOW`](#enlace_auth.handles.screen.DEFAULT_ALLOW)       | List entries that are also ordinary name parts in some language.           |

### Functions

| [`default_screen`](#enlace_auth.handles.screen.default_screen)(\*[, languages, extra_words, ...])   | The platform's screen: the shipped lists plus what config adds.       |
|------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| [`load_words`](#enlace_auth.handles.screen.load_words)([languages])                             | The shipped list entries of *languages* (one per line, as published). |

### Classes

| [`Screen`](#enlace_auth.handles.screen.Screen)([words, substrings, allow])   | A callable that says why a handle should be reviewed, or `None`.   |
|---------------------------------------------------------------------------------------|--------------------------------------------------------------------|

### enlace_auth.handles.screen.DEFAULT_ALLOW *= frozenset({'con', 'cu', 'del', 'gat', 'hol', 'pau', 'pis', 'pot'})*

List entries that are also ordinary name parts in some language.

### enlace_auth.handles.screen.DEFAULT_LANGUAGES *= ('en', 'es', 'fr', 'de', 'it', 'pt', 'nl')*

handles are ASCII).

* **Type:**
  The LDNOOBW lists shipped (Latin script

### enlace_auth.handles.screen.DEFAULT_SUBSTRINGS *= frozenset({'admin', 'moderator', 'official', 'security', 'staff', 'support'})*

Substrings that read as the platform speaking, flagged anywhere in a name.

### *class* enlace_auth.handles.screen.Screen(words=frozenset(), substrings=frozenset(), allow=frozenset())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

A callable that says why a handle should be reviewed, or `None`.

* **Parameters:**
  * **words** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – list entries, matched as whole tokens or runs of adjacent
    tokens (folded on build); entries shorter than `MIN_TOKEN_LENGTH`
    match only the whole name
  * **substrings** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – matched as a whole token, or at the start or end of the
    name without separators (`officialthor`; `badminton` passes)
  * **allow** ([`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)) – never flagged, as a list entry or as the whole name (folded)

### enlace_auth.handles.screen.default_screen(`*`, languages=('en', 'es', 'fr', 'de', 'it', 'pt', 'nl'), extra_words=(), substrings=frozenset({'admin', 'moderator', 'official', 'security', 'staff', 'support'}), extra_substrings=(), allow=frozenset({'con', 'cu', 'del', 'gat', 'hol', 'pau', 'pis', 'pot'}), extra_allow=())

The platform’s screen: the shipped lists plus what config adds.

```pycon
>>> s = default_screen(extra_substrings=["acme"], extra_allow=["sh1t"])
>>> s("acme.helpdesk"), s("sh1t")
('it reads as the platform speaking', None)
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.handles.screen.load_words(languages=('en', 'es', 'fr', 'de', 'it', 'pt', 'nl'))

The shipped list entries of *languages* (one per line, as published).

* **Return type:**
  [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)
