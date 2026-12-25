# enlace_auth.features

Per-user features and release rings: “feature X is for ring R”.

An app names its features and who gets each, in its `app.toml`:

```default
[features]
camera_describe = "family"              # a ring
studio_daw = ["family", "@alpha_crew"]  # an audience: rings, @groups, emails, "*"
experiment = true                       # the platform's default ring
retired = false                         # nobody (a kill switch)
```

and the platform names its rings once, innermost first, in `platform.toml`:

```default
[auth]
default_ring = "family"
[auth.rings]
owner = ["@admins"]
family = ["@family"]
alpha = []            # inner rings only, until members are named
beta = []
everyone = ["*"]      # every signed-in account
```

A ring contains every ring above it, so `"alpha"` admits owner, family and alpha.
Membership has one source: rings are written in terms of `[auth.groups]`
([`enlace_auth.groups`](enlace_auth.groups.html.md#module-enlace_auth.groups)) and emails, so moving a person is one edit and moving a
feature outward is one word.

Semantics, chosen to fail closed:

- a feature an app does not declare is off;
- an empty audience (`[]`, `false`) admits nobody (unlike `allowed_users`,
  where an empty list admits every account);
- an unknown ring or group in an `app.toml` matches nobody and is reported
  ([`parse_features()`](#enlace_auth.features.parse_features) returns the problems); in `platform.toml` it is an error
  ([`parse_rings()`](#enlace_auth.features.parse_rings) raises), as every malformed group is;
- a visitor with no account (anonymous, shared password) has no features.

**The seam for later audiences** (a canary percentage, a paid tier, a per-feature
grant): an entry `kind:value` (`pct:10`, `tier:pro`) is decided by
`resolvers[kind](value, principal, key)`, where `key` is `(app, feature)` so a
canary can hash per feature (each experiment gets its own slice, not the same users
every time). An entry with no resolver matches nobody, and [`parse_features()`](#enlace_auth.features.parse_features)
reports it. An entry that the resolver’s own `problem(value, key)`, if it has one,
says anything against is reported and left out. When `problem` itself fails, that is
reported and the resolver is asked all the same. One that reads something for each
answer can have `once(principal)` too: the resolver for one request, which may
remember what it read.
The platform’s resolvers are assembled in one place,
`enlace_auth.plugin.feature_resolvers()`, which the gate and the CLI share. One
ships: `accepted:<condition>`, for who accepted it and has not taken it back
([`enlace_auth.conditions.service.Accepted`](enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Accepted), with `[auth.conditions]` on). The
others are named in `platform.toml`, never in an `app.toml`, since they are code
that runs in the gate’s own process and is told who asks:

```default
[auth.feature_resolvers]
tier = "acme_billing.features:has_tier"     # module:object, installed there
```

They are imported once, at start ([`load_resolvers()`](#enlace_auth.features.load_resolvers)). One that cannot be used
admits nobody, and the log says why. A resolver answers `True` or it admits nobody:
anything else (a coroutine, a count) is no answer. It is asked in the event loop, at
each request to an app with such a feature and at each `/auth/whoami?app=` about one:
it must be quick, and keep what it reads. What it keeps under an address is its own
package’s to erase: the deletion of an account does not reach it.

Any app may write its kind, and so learn its answer about whoever visits; so may any
page of the same origin, through `/auth/whoami?app=`. `key[0]` is the app asked
about, not the page that asks: one meant for some apps only looks at it.

The entries of an audience are alternatives: `["family", "accepted:notes.ai"]` is on
for the family, and for whoever accepted `notes.ai`.

Pure functions and one dataclass, no web imports, so the config model, the
middleware, the CLI and the tests read features the same way.

### Module Attributes

| [`ANY_ACCOUNT`](#enlace_auth.features.ANY_ACCOUNT)   | every signed-in account                                                 |
|----------------------------------------------------------------|-------------------------------------------------------------------------|
| [`DEFAULT_RINGS`](#enlace_auth.features.DEFAULT_RINGS) | the admins, then everyone                                               |
| [`Resolver`](#enlace_auth.features.Resolver)      | `(value, principal, (app, feature)) -> bool`, for an entry `kind:value` |

### Functions

| [`admits`](#enlace_auth.features.admits)(audience, principal, \*[, key, resolvers])   | Whether *audience* (a parsed one: no ring names left) admits *principal*.                                                                          |
|------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------|
| [`enabled_features`](#enlace_auth.features.enabled_features)(features, principal, \*[, ...])    | The names of *features* (`{feature: audience}`) that admit *principal*.                                                                            |
| [`load_resolvers`](#enlace_auth.features.load_resolvers)(names)                               | The resolvers of `[auth.feature_resolvers]`, imported: `{kind: resolver}`.                                                                         |
| [`parse_features`](#enlace_auth.features.parse_features)(raw, \*, rings[, ...])               | An app's `[features]` as `{feature: audience}`, plus the problems found.                                                                           |
| [`parse_resolver_names`](#enlace_auth.features.parse_resolver_names)(raw)                           | Validate `[auth.feature_resolvers]` (`{kind: "module:object"}`), or `ValueError` naming the entry.                                                 |
| [`parse_rings`](#enlace_auth.features.parse_rings)(raw, \*[, groups])                      | Validate `[auth.rings]` into `{ring: audience}`, each audience containing every ring above it (innermost first), or `ValueError` naming the entry. |

### Classes

| [`Principal`](#enlace_auth.features.Principal)([email, groups])   | Who is asking: an email (`None` for no account) and its group names.   |
|-------------------------------------------------------------------------------|------------------------------------------------------------------------|

### enlace_auth.features.ANY_ACCOUNT *= '\*'*

every signed-in account

### enlace_auth.features.DEFAULT_RINGS *: [Mapping](https://docs.python.org/3/library/collections.abc.html#collections.abc.Mapping)[[str](https://docs.python.org/3/builtins/stdtypes.html#str), [tuple](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[str](https://docs.python.org/3/builtins/stdtypes.html#str), ...]]* *= {'everyone': ('\*',), 'owner': ('@admins',)}*

the admins, then everyone

* **Type:**
  the rings a platform has when `[auth.rings]` is absent

### *class* enlace_auth.features.Principal(email=None, groups=frozenset())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Who is asking: an email (`None` for no account) and its group names.

`groups` is exactly `request.state.user_groups` (`[auth.groups]` names
plus `"admins"`), so `@x` in an audience matches exactly when
`allowed_users = ["@x"]` would.

#### *classmethod* from_state(state)

From a request’s `state` (a dict or an object with attributes).

* **Return type:**
  [`Principal`](#enlace_auth.features.Principal)

### enlace_auth.features.Resolver

`(value, principal, (app, feature)) -> bool`, for an entry `kind:value`

alias of [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Principal`](#enlace_auth.features.Principal), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

### enlace_auth.features.admits(audience, principal, `*`, key=(), resolvers={})

Whether *audience* (a parsed one: no ring names left) admits *principal*.

No email (no account) is admitted by nothing. `@x` is a group of the
principal, `*` any account, an email compares in every spelling
(case, Unicode and punycode domain), `kind:value` asks `resolvers[kind]`
(absent: no). Only `True` is a yes. A resolver that raises admits nobody (fail
closed), and the log names its kind and the error’s type.

```pycon
>>> ann = Principal("Ann@x.io", frozenset({"family"}))
>>> admits(("@family",), ann), admits(("ann@x.io",), ann)
(True, True)
>>> admits(("*",), Principal())
False
>>> yes = {"pct": lambda value, principal, key: True}
>>> admits(("pct:10",), ann), admits(("pct:10",), ann, resolvers=yes)
(False, True)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.features.enabled_features(features, principal, `*`, app='', resolvers={})

The names of *features* (`{feature: audience}`) that admit *principal*.

```pycon
>>> feats = {"cam": ("@family",), "daw": ("@admins",)}
>>> sorted(enabled_features(feats, Principal("a@x.io", frozenset({"family"}))))
['cam']
```

* **Return type:**
  [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)

### enlace_auth.features.load_resolvers(names)

The resolvers of `[auth.feature_resolvers]`, imported: `{kind: resolver}`.

`ValueError` for a table that [`parse_resolver_names()`](#enlace_auth.features.parse_resolver_names) refuses, and never for
what a module does: one that is missing, breaks while it is imported, or could give
no answer is logged and admits nobody.

```pycon
>>> tier = load_resolvers({"tier": "no_such_package:has_tier"})["tier"]
>>> tier("pro", Principal("ann@x.io"), ("notes", "studio"))
False
>>> tier.problem("pro")
'its resolver no_such_package:has_tier cannot be imported (ModuleNotFoundError)'
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Principal`](#enlace_auth.features.Principal), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]

### enlace_auth.features.parse_features(raw, `*`, rings, default_ring=None, where='[features]', kinds=(), app='')

An app’s `[features]` as `{feature: audience}`, plus the problems found.

A value is a ring name, a list of entries (ring names, `@group`, emails,
`"*"`, `kind:value`), `true` (the default ring) or `false` (nobody).
A `kind:value` whose kind is not in *kinds* is reported. Given as the resolvers
wired (`{kind: resolver}`), so is a value its resolver has a `problem` with,
for *app*.
Never raises on an app’s own table: a bad value admits nobody and is reported,
so one app’s typo cannot stop the platform (the `allowed_users` rule).

```pycon
>>> rings = parse_rings({"owner": ["@admins"], "family": ["@family"]},
...                     groups={"family": ["ann@x.io"]})
>>> feats, problems = parse_features(
...     {"cam": "family", "daw": ["owner", "bob@x.io"], "x": "nope"}, rings=rings)
>>> feats["cam"], feats["daw"], feats["x"]
(('@admins', '@family'), ('@admins', 'bob@x.io'), ())
>>> print(problems[0])
[features] 'x': 'nope' names no ring in [auth.rings] (known: owner, family);
it admits nobody
```

* **Return type:**
  [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]], [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.features.parse_resolver_names(raw)

Validate `[auth.feature_resolvers]` (`{kind: "module:object"}`), or
`ValueError` naming the entry. Nothing is imported.

```pycon
>>> parse_resolver_names({"tier": "acme_billing.features:has_tier"})
{'tier': 'acme_billing.features:has_tier'}
>>> parse_resolver_names({"accepted": "acme:yes"})
Traceback (most recent call last):
...
ValueError: [auth.feature_resolvers] 'accepted' is built in: choose another name
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.features.parse_rings(raw, `*`, groups={})

Validate `[auth.rings]` into `{ring: audience}`, each audience containing
every ring above it (innermost first), or `ValueError` naming the entry.

`None` (the table absent) gives [`DEFAULT_RINGS`](#enlace_auth.features.DEFAULT_RINGS).

```pycon
>>> raw = {"owner": ["@admins"], "family": ["@family"], "alpha": []}
>>> rings = parse_rings({**raw, "everyone": ["*"]}, groups={"family": ["a@x.io"]})
>>> rings["alpha"]
('@admins', '@family')
>>> rings["everyone"]
('@admins', '@family', '*')
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis)]]
