# enlace_auth.auth.end_dates

The body of a request that gives access until a date: no unknown name in it.

A misspelled `expires_at` that is ignored gives access for ever, and answers 200. So a
name that means nothing is refused, but for those of a record as it was read, which a
client may send back whole: each body says which these are (`read_back`).

```pycon
>>> class Body(EndDateBody):
...     read_back = frozenset({"owner", "active"})
>>> Body.model_validate({"expires_at": "2027-06-01", "owner": "ann@x.io"})
Body(expires_at='2027-06-01')
>>> Body.model_validate({"expires": "2027-06-01"})
Traceback (most recent call last):
...
fastapi.exceptions.HTTPException: 422: Not a name that this takes: 'expires'
```

### Classes

| [`EndDateBody`](#enlace_auth.auth.end_dates.EndDateBody)(\*[, expires_at])   | What a request that makes a share, a share link or a grant may say.   |
|----------------------------------------------------------------------------------|-----------------------------------------------------------------------|

### *class* enlace_auth.auth.end_dates.EndDateBody(`*`, expires_at=None)

Bases: `BaseModel`

What a request that makes a share, a share link or a grant may say.

#### model_config *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[ConfigDict]* *= {'extra': 'forbid'}*

Configuration for the model, should be a dictionary conforming to [`ConfigDict`][pydantic.config.ConfigDict].

#### read_back *: [ClassVar](https://docs.python.org/3/library/typing.html#typing.ClassVar)[[frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]]* *= frozenset({})*

accepted, and never used.

* **Type:**
  What the record says beside what its maker chose
