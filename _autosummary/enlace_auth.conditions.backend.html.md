# enlace_auth.conditions.backend

What an app’s own backend asks about conditions: `request.state.conditions`.

The gate asks by path. Some things have no path of their own (an item that a person
made, a button that uses their data), and only the app knows what they need:

```default
from fastapi import Depends
from enlace_auth.conditions import require_conditions, require_purposes

@app.post("/summary", dependencies=[Depends(require_purposes("notes.ai"))])
def summarize(): ...
```

What is missing is answered as the gate answers it: a browser is sent to the page that
asks, anything else gets 403 `conditions_required` with the page’s address. The gate
writes that answer itself, in place of the app’s own 403 ([`HereAndNow.instead()`](#enlace_auth.conditions.backend.HereAndNow.instead)),
so an app never handles the signed question.

**Asked each time.** A condition declared with `mode = "per_use"` is accepted for one
act, and [`require_use()`](#enlace_auth.conditions.backend.require_use) lets that act through once:

```default
from enlace_auth.conditions import require_use

@app.post("/albums/{id}/publish")
def publish(id: int, request: Request):
    ...  # whatever may refuse for another reason comes first
    require_use(request, "notes.publish", action=f"publish:{id}")
    ...  # the right is used up: do it
```

The page that sent the request opens `accept_url` with `&next=` and its own address
added, and sends its request again when the person is back. The right lasts an hour, for
that person and that `action` alone. The action is an id (letters, digits and
`:._/-`). The person reads it on the page that asks, it is kept with the answer, and
it can be read in the address of that page: name nobody in it. A plain HTML form will
not do: it gets the refusal as JSON, and nothing sends it again.

An app without FastAPI calls `request.state.conditions.require("notes.ai")`, and
answers with the `status_code` and the `headers` of the
`HTTPException` it raises (Starlette’s too, which that one extends). By
those headers the gate knows the answer for the one to replace: an app that catches the
refusal and goes on, or refuses for a reason of its own, is left alone. So a handler of
`HTTPException` that an app writes must pass `exc.headers` on, or nobody is asked.

### Module Attributes

| [`STATUS`](#enlace_auth.conditions.backend.STATUS)   | What each kind of refusal is answered with.   |
|-----------------------------------------------------------|-----------------------------------------------|

### Functions

| [`require_conditions`](#enlace_auth.conditions.backend.require_conditions)(\*conditions)           | A FastAPI dependency: whoever asks has accepted all of *conditions*.                                                                                                        |
|---------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`require_purposes`](#enlace_auth.conditions.backend.require_purposes)(\*purposes)               | A FastAPI dependency: whoever asks agrees, now, to these uses of their data.                                                                                                |
| [`require_use`](#enlace_auth.conditions.backend.require_use)(request, \*conditions, action) | Go on only if whoever asks accepted all of *conditions* for this one *action*, and use that up ([`HereAndNow.require_use()`](#enlace_auth.conditions.backend.HereAndNow.require_use)). |
| [`without_mark`](#enlace_auth.conditions.backend.without_mark)(headers)                      | *headers* as they may leave the platform.                                                                                                                                   |

### Classes

| [`HereAndNow`](#enlace_auth.conditions.backend.HereAndNow)(conditions, \*, app, email[, method])   | The conditions of one app, for whoever made one request.   |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------|

### *class* enlace_auth.conditions.backend.HereAndNow(conditions, `*`, app, email, method=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The conditions of one app, for whoever made one request.

The account is the one the gate let in: a backend cannot ask about somebody else.

#### instead(headers)

What to answer in place of an answer of the app’s with these *headers*: the
refusal that [`require()`](#enlace_auth.conditions.backend.HereAndNow.require) raised, when that is what the app answers with.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### passed_over(status)

Whether *status* is that of a refusal here, so that an answer without the
mark may be one whose headers an app’s own handler left out.

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

#### require(\*conditions, kind=None)

Raise, unless this person accepted all of *conditions*, as they stand now.

Each is one that the app’s rules name, or its own (`<app>.<name>`), and of
*kind* when that is given. Anything else is a mistake in the app: it is logged,
and the request is refused (503).

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### require_use(\*conditions, action)

Raise, unless this person accepted all of *conditions* for this one *action*
and has not done it yet. From here on they have: call it last, just before.

Each is the app’s own, and asked each time (`mode = "per_use"`). *action* is
the same whenever the same thing is asked for: `"publish:42"`, of letters,
digits and `:._/-`. The person reads it, and it is part of an address. Not in
answer to a GET, which a browser sends again as it likes: that is a mistake in
the app, logged and refused (503) like the others.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.conditions.backend.STATUS *= {'pending': 403, 'sign_in': 401, 'unavailable': 503}*

What each kind of refusal is answered with.

### enlace_auth.conditions.backend.require_conditions(\*conditions)

A FastAPI dependency: whoever asks has accepted all of *conditions*.

```pycon
>>> require_conditions()
Traceback (most recent call last):
...
TypeError: require_conditions takes the ids of the conditions, at least one
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.backend.require_purposes(\*purposes)

A FastAPI dependency: whoever asks agrees, now, to these uses of their data.

Like [`require_conditions()`](#enlace_auth.conditions.backend.require_conditions), for conditions declared with `kind = "purpose"`
and no other: those can always be taken back, so the answer is looked up at each
request. Put it where the data is *used*, not only where it is collected.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.backend.require_use(request, \*conditions, action)

Go on only if whoever asks accepted all of *conditions* for this one *action*,
and use that up ([`HereAndNow.require_use()`](#enlace_auth.conditions.backend.HereAndNow.require_use)).

A call and not a dependency: only the route knows what the act is about, and that
nothing else keeps it from being done. In an `async` route, call it in a thread
(`run_in_threadpool`): it waits its turn, and writes.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### enlace_auth.conditions.backend.without_mark(headers)

*headers* as they may leave the platform.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)
