# enlace_auth.conditions.service

From `[auth.conditions]` to the check that the gate makes for each request.

Conditions only ever narrow: [`AppConditions.check()`](#enlace_auth.conditions.service.AppConditions.check) is asked once the gate has let
the request through, so nobody learns that an app has conditions who may not open it.
What cannot be read (the package missing, a broken file, no key) shuts the apps that
have rules, and no other.

There is no route that takes a path and says what it asks for. The gate signs what it
asks of this person, here and now (an [`Ask`](#enlace_auth.conditions.service.Ask)), and the page reads that.

### Module Attributes

| [`LONGEST_ASK`](#enlace_auth.conditions.service.LONGEST_ASK)   | A signed question longer than this is asked without where a no is told, then without where they were going too.   |
|----------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------|

### Functions

| [`ledger_folder`](#enlace_auth.conditions.service.ledger_folder)(store_root)                       | Where a platform whose stores are at *store_root* keeps what was accepted.   |
|--------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------|
| [`load_conditions`](#enlace_auth.conditions.service.load_conditions)(cfg, \*, app_names, ...[, ...]) | What `[auth.conditions]` says, or `None` when it is off.                     |
| [`make_forgetter`](#enlace_auth.conditions.service.make_forgetter)(cfg, \*, store_root[, lock])     | `forget(email)` for an account that is deleted: how many answers it had.     |

### Classes

| [`Accepted`](#enlace_auth.conditions.service.Accepted)(conditions)                             | The audience `accepted:<condition>` of an app's `[features]`.                 |
|---------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| [`AppConditions`](#enlace_auth.conditions.service.AppConditions)(\*, tables[, make, registry, ...]) | The conditions of a platform's apps.                                          |
| [`Ask`](#enlace_auth.conditions.service.Ask)(who, app, require[, offer, next, ...])       | What the gate asked of one person: signed, so the page asks that and no more. |
| [`Refusal`](#enlace_auth.conditions.service.Refusal)(kind[, pending, ask])                    | Why conditions keep a request out.                                            |

### *class* enlace_auth.conditions.service.Accepted(conditions)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The audience `accepted:<condition>` of an app’s `[features]`.

It admits an account while what it accepted counts: asked at each request, so
taking it back turns the feature off from the next one on. Whatever cannot be read
admits nobody.

An app may name only what its own rules can show. Nobody could accept another one
there, and an app’s own file is not to learn what its visitors
accepted somewhere else: the rules are the platform’s to write.

#### once(principal)

This resolver for one request of *principal*: what they accepted is read
when it is first asked for, and once, however many features ask.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`...`](https://docs.python.org/3/builtins/constants.html#Ellipsis), [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]

#### problem(condition, key=())

Why *condition* could never admit anybody to the `(app, feature)` of *key*;
`None` when it could.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.conditions.service.AppConditions(`*`, tables, make=None, registry=None, ledger=None, subject_of=None, signing_key, ask_ttl=3600, problem=None, lock=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The conditions of a platform’s apps. Built by [`load_conditions()`](#enlace_auth.conditions.service.load_conditions).

#### accept_for(subject, action, `*`, condition, \*\*shown)

Record that *subject* accepted *condition* for one *action*. Under the lock,
once [`rights()`](#enlace_auth.conditions.service.AppConditions.rights) said that there is none yet.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### answers

To record and to ask about answers, whatever the app.

#### *property* apps *: [frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]*

The apps that have rules.

#### check(app, `*`, mounts, path, normalized, email)

`None` when the request may go on, else why not.

`path` is the request’s, `normalized` the one the gate matched. `mounts`
are all the prefixes the app may be served under: which one the router took is
not known here, so a rule holds when the path is under it from any of them.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](#enlace_auth.conditions.service.Refusal)]

#### check_terms(condition, `*`, url)

Say at the start what is wrong with *condition* as the terms of sign-up,
which are read at *url*. Sign-up goes on: what an account keeps is a note.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### claim(app, conditions, `*`, action, email)

`None` when *email* accepted all of these *conditions* for this *action*,
and the right to it, which this uses up; else why not.

For the code of *app*, about conditions of its own that are asked each time. No
right is used up unless all of them are there: the act was not done. (Each has
its own hour: one that ends between the two takes the other with it.)

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](#enlace_auth.conditions.service.Refusal)]

#### in_force(condition)

*condition* with its version in force now, as an account keeps the terms it
was made under: `platform.terms@3`.

Without a version that can be told, the name alone, and the log says why. The
account’s date still tells which one it was, once the condition can be read.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### *property* lists_papers *: [bool](https://docs.python.org/3/builtins/functions.html#bool)*

Whether the installed `enlace_conditions` can list what was signed on
paper. An older one cannot, and everything else goes on without.

#### lock

Held from reading what somebody answered to writing what follows.

#### missing(app, conditions, `*`, email, kind=None)

`None` when *email* accepted all of these *conditions*, else why not.

For the code of *app*, which may ask for what its rules name and for what it
owns, and learns nothing of any other condition.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](#enlace_auth.conditions.service.Refusal)]

#### missing_of(asking, conditions, `*`, email)

[`missing()`](#enlace_auth.conditions.service.AppConditions.missing), for what the platform itself asks in the name of *asking*:
any condition there is.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](#enlace_auth.conditions.service.Refusal)]

#### named_by(app)

The conditions that *app*’s own rules ask for, or offer beside one they ask
for: an offer alone is never shown.

* **Return type:**
  [`frozenset`](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### problem

Why nothing can be read (then `ledger` is `None`).

#### rights(subject, action=None)

What *subject* accepted for one act (this *action*, or any) and has not done,
by condition. Only what counts for the words in force now.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Any`](https://docs.python.org/3/library/typing.html#typing.Any)]

#### seal(ask)

The question as a signed text, for the page’s address.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### subject(email)

The name the ledger knows an account by: a keyed hash, never the address.

*email* is the account’s key exactly as it is stored: two accounts may have
addresses that read the same ([`enlace_auth.emails`](enlace_auth.emails.html.md#module-enlace_auth.emails)).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### unseal(token)

The question that was sealed; `None` for anything else, or too old.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Ask`](#enlace_auth.conditions.service.Ask)]

#### was_asked(ask, subject)

Whether *ask* was put to *subject*.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### why_not_asked(condition, `*`, mode='once')

Why nobody could be asked for *condition*, once for all or each time;
`None` when they can.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.conditions.service.Ask(who, app, require, offer=(), next=None, connector=None, not_now=None, action=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

What the gate asked of one person: signed, so the page asks that and no more.

`who` tells whether it was asked of a given subject, and nothing else: the
question is part of an address, which ends up in logs and histories.

#### action *: [Optional](https://docs.python.org/3/library/typing.html#typing.Optional)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]* *= None*

The one act that what is asked each time is accepted for.

#### connector *: [Optional](https://docs.python.org/3/library/typing.html#typing.Optional)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]* *= None*

its name, and where a no is told to the application.

* **Type:**
  For a connector

#### next *: [Optional](https://docs.python.org/3/library/typing.html#typing.Optional)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]* *= None*

Where they were going; `None` for a request that no person can be sent back to.

### enlace_auth.conditions.service.LONGEST_ASK *= 8000*

A signed question longer than this is asked without where a no is told, then
without where they were going too.

### *class* enlace_auth.conditions.service.Refusal(kind, pending=(), ask=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Why conditions keep a request out.

`kind` is `pending` (there is something to accept: `pending`, and `ask` to
do it with), `sign_in` (nobody is signed in to accept it), `unclear` (the path
can be read in two ways) or `unavailable` (what is asked cannot be worked out).

### enlace_auth.conditions.service.ledger_folder(store_root)

Where a platform whose stores are at *store_root* keeps what was accepted.

* **Return type:**
  [`Path`](https://docs.python.org/3/library/pathlib.html#pathlib.Path)

### enlace_auth.conditions.service.load_conditions(cfg, `*`, app_names, store_root, signing_key, read_only=False)

What `[auth.conditions]` says, or `None` when it is off.

It never stops the platform. When something is wrong, the error is logged and every
app with rules is shut (503) until it is put right. With `read_only` nothing is
written to the ledger’s folder, not even what reading it works out: a file made
there by another system user could shut the server out.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`AppConditions`](#enlace_auth.conditions.service.AppConditions)]

### enlace_auth.conditions.service.make_forgetter(cfg, `*`, store_root, lock=None)

`forget(email)` for an account that is deleted: how many answers it had.

It works from the ledger that is there, whether or not conditions are on now: what
was accepted last month is erased all the same. When it cannot be (no key, no
package), it raises, and the deletion says so; `enlace-auth forget-conditions`
does it later. A record made with another key cannot be found.

It waits for an answer that is being recorded, and one that comes later finds its
session gone ([`make_conditions_router()`](enlace_auth.conditions.routes.html.md#enlace_auth.conditions.routes.make_conditions_router)): end the sessions first. It
goes by the address: somebody who makes the account again before this ran is asked
everything once more. *lock* is that of the [`AppConditions`](#enlace_auth.conditions.service.AppConditions) in this process,
if there is one.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`int`](https://docs.python.org/3/builtins/functions.html#int)]
