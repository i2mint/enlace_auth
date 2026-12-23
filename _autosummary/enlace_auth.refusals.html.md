# enlace_auth.refusals

What a request is told when its body is not one that a route takes: where, and why.

FastAPI’s own answer (a 422) also repeats the value it refused. That value may be a
password, and it may be one that is no JSON (`NaN`, `1e999`), which makes a 500 of
the refusal. A route of [`RefusalRoute`](#enlace_auth.refusals.RefusalRoute) leaves it out:

```pycon
>>> from fastapi.exceptions import RequestValidationError
>>> e = RequestValidationError(
...     [{"type": "string_type", "loc": ("body", "label"), "msg": "Not a string",
...       "input": float("nan"), "ctx": {}}], body={"label": float("nan")})
>>> without_the_value(e).errors()
[{'type': 'string_type', 'loc': ('body', 'label'), 'msg': 'Not a string'}]
```

It also refuses half a character (`"\ud800"`), which JSON can write and no answer
can: where it was taken, it was a 500, and once stored, one for every later reader.

It is the class of the routes and not a handler of the platform, so that it holds for a
router included in any app, and changes nothing for the routes of anybody else.

### Functions

| [`without_the_value`](#enlace_auth.refusals.without_the_value)(error)   | The same refusal, saying neither the value (`input`, `ctx`) nor the body.   |
|-----------------------------------------------------------------------------|-----------------------------------------------------------------------------|

### Classes

| [`RefusalRoute`](#enlace_auth.refusals.RefusalRoute)(path, endpoint, \*[, ...])   | A route whose refusal of a request does not repeat what was sent.   |
|--------------------------------------------------------------------------------------------|---------------------------------------------------------------------|

### *class* enlace_auth.refusals.RefusalRoute(path, endpoint, \*, response_model=<fastapi.datastructures.DefaultPlaceholder object>, status_code=None, tags=None, dependencies=None, summary=None, description=None, response_description='Successful Response', responses=None, deprecated=None, name=None, methods=None, operation_id=None, response_model_include=None, response_model_exclude=None, response_model_by_alias=True, response_model_exclude_unset=False, response_model_exclude_defaults=False, response_model_exclude_none=False, include_in_schema=True, response_class=<fastapi.datastructures.DefaultPlaceholder object>, dependency_overrides_provider=None, callbacks=None, openapi_extra=None, generate_unique_id_function=<fastapi.datastructures.DefaultPlaceholder object>, strict_content_type=<fastapi.datastructures.DefaultPlaceholder object>, max_body_size=None, form_limits=None)

Bases: `APIRoute`

A route whose refusal of a request does not repeat what was sent.

### enlace_auth.refusals.without_the_value(error)

The same refusal, saying neither the value (`input`, `ctx`) nor the body.

* **Return type:**
  `RequestValidationError`
