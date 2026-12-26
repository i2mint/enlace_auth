# enlace_auth.conditions

Conditions to accept before an app opens: the gate’s third answer.

Off unless `[auth.conditions] enabled`. The gate says yes, no, or “yes, once you
accept these”. What a condition is, who accepted what and which are still to accept is
the `enlace_conditions` package (imported on first use, and only when this is on);
this package is what a platform adds: the settings, who is asking, and the pages.

- [`enlace_auth.conditions.service`](enlace_auth.conditions.service.html.md#module-enlace_auth.conditions.service): from `[auth.conditions]` to the check that
  the gate makes, and the signed question it sends a visitor to the page with;
- [`enlace_auth.conditions.routes`](enlace_auth.conditions.routes.html.md#module-enlace_auth.conditions.routes): `/auth/conditions` and what it posts to;
- [`enlace_auth.conditions.pages`](enlace_auth.conditions.pages.html.md#module-enlace_auth.conditions.pages): the two pages;
- [`enlace_auth.conditions.backend`](enlace_auth.conditions.backend.html.md#module-enlace_auth.conditions.backend): what an app’s own code asks,
  [`require_conditions()`](#enlace_auth.conditions.require_conditions), [`require_purposes()`](#enlace_auth.conditions.require_purposes) and [`require_use()`](#enlace_auth.conditions.require_use);
- [`enlace_auth.conditions.admin`](enlace_auth.conditions.admin.html.md#module-enlace_auth.conditions.admin): agreements signed on paper.

### Functions

| [`require_conditions`](#enlace_auth.conditions.require_conditions)(\*conditions)           | A FastAPI dependency: whoever asks has accepted all of *conditions*.                                                         |
|---------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------|
| [`require_purposes`](#enlace_auth.conditions.require_purposes)(\*purposes)               | A FastAPI dependency: whoever asks agrees, now, to these uses of their data.                                                 |
| [`require_use`](#enlace_auth.conditions.require_use)(request, \*conditions, action) | Go on only if whoever asks accepted all of *conditions* for this one *action*, and use that up (`HereAndNow.require_use()`). |

### enlace_auth.conditions.require_conditions(\*conditions)

A FastAPI dependency: whoever asks has accepted all of *conditions*.

```pycon
>>> require_conditions()
Traceback (most recent call last):
...
TypeError: require_conditions takes the ids of the conditions, at least one
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.require_purposes(\*purposes)

A FastAPI dependency: whoever asks agrees, now, to these uses of their data.

Like [`require_conditions()`](#enlace_auth.conditions.require_conditions), for conditions declared with `kind = "purpose"`
and no other: those can always be taken back, so the answer is looked up at each
request. Put it where the data is *used*, not only where it is collected.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/typing.html#typing.Callable)[[`HTTPConnection`], [`None`](https://docs.python.org/3/builtins/constants.html#None)]

### enlace_auth.conditions.require_use(request, \*conditions, action)

Go on only if whoever asks accepted all of *conditions* for this one *action*,
and use that up (`HereAndNow.require_use()`).

A call and not a dependency: only the route knows what the act is about, and that
nothing else keeps it from being done. In an `async` route, call it in a thread
(`run_in_threadpool`): it waits its turn, and writes.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

### Modules

| [`admin`](enlace_auth.conditions.admin.html.md#module-enlace_auth.conditions.admin)           | `/_admin/api/papers`: an agreement that was signed on paper, recorded by an admin.   |
|------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------|
| [`backend`](enlace_auth.conditions.backend.html.md#module-enlace_auth.conditions.backend)       | What an app's own backend asks about conditions: `request.state.conditions`.         |
| [`connectors`](enlace_auth.conditions.connectors.html.md#module-enlace_auth.conditions.connectors) | What must be accepted before a connector gets a token.                               |
| [`pages`](enlace_auth.conditions.pages.html.md#module-enlace_auth.conditions.pages)           | The two pages of conditions: what is asked before an app opens, and what was.        |
| [`routes`](enlace_auth.conditions.routes.html.md#module-enlace_auth.conditions.routes)         | `/auth/conditions`: read what is asked, accept it, see it again, take it back.       |
| [`service`](enlace_auth.conditions.service.html.md#module-enlace_auth.conditions.service)       | From `[auth.conditions]` to the check that the gate makes for each request.          |
