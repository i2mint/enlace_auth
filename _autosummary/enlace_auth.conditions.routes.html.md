# enlace_auth.conditions.routes

`/auth/conditions`: read what is asked, accept it, see it again, take it back.

These routes speak of the signed-in account only, and of what the gate asked it: the
page and the acceptance need the signed question (`ask`) that the gate gave, so nobody
can list a platform’s conditions, or learn what a path would ask for.

The server names the person, the time and the method. The page names the words, by their
hash, and they must be the ones in force.

### Functions

| [`make_conditions_router`](#enlace_auth.conditions.routes.make_conditions_router)(conditions, \*[, ...])   | The router over a platform's conditions ([`load_conditions()`](enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.load_conditions)).   |
|--------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------|

### enlace_auth.conditions.routes.make_conditions_router(conditions, `*`, cookie_domain=None, rate_limiter=None, change_limit=60, change_window_seconds=3600)

The router over a platform’s conditions ([`load_conditions()`](enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.load_conditions)).

*rate_limiter* (`allow(key, *, limit, window)`) bounds how often one account may
answer: each answer is kept for good. The default counts in memory, per process.

* **Return type:**
  `APIRouter`
