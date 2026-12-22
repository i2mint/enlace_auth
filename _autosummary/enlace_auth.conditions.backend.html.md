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

| [`require_conditions`](#enlace_auth.conditions.backend.require_conditions)(\*conditions)   | A FastAPI dependency: whoever asks has accepted all of *conditions*.         |
|-------------------------------------------------------------------------------------|------------------------------------------------------------------------------|
| [`require_purposes`](#enlace_auth.conditions.backend.require_purposes)(\*purposes)       | A FastAPI dependency: whoever asks agrees, now, to these uses of their data. |
| [`without_mark`](#enlace_auth.conditions.backend.without_mark)(headers)              | *headers* as they may leave the platform.                                    |

### Classes

| [`HereAndNow`](#enlace_auth.conditions.backend.HereAndNow)(conditions, \*, app, email)   | The conditions of one app, for whoever made one request.   |
|-------------------------------------------------------------------------------------------|------------------------------------------------------------|

### *class* enlace_auth.conditions.backend.HereAndNow(conditions, `*`, app, email)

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

### enlace_auth.conditions.backend.without_mark(headers)

*headers* as they may leave the platform.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)
