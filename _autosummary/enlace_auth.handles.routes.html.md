# enlace_auth.handles.routes

`/auth/handles/*`: the signed-in user’s handle, the availability check, lookups.

Every route needs a signed-in account (a handle is public to the platform’s users,
not to the open web) and none of them ever returns an email.

- `GET  /auth/handles/me` -> `{"handle", "chosen"}`; assigns the default on
  first call. While `chosen` is false, a frontend offers its “choose your
  username” step.
- `GET  /auth/handles/choose?next=<path>` -> the platform’s “choose your
  username” page ([`page`](enlace_auth.handles.page.html.md#module-enlace_auth.handles.page)), for apps without their own
  step; a signed-out visitor is sent to sign in first.
- `GET  /auth/handles/check?handle=<typed>` -> `{"handle", "available",
  "problem", "code", "suggestions"}`. Called as the person types.
- `POST /auth/handles/me` body `{"handle"}` -> `{"handle", "chosen"}`; posting
  the current handle confirms it. Errors are `{"detail": {"code", "message",
  "suggestions"}}` with 409 (taken), 429 (cooldown) or 422 (invalid, reserved).
  Under `/auth/`, so the platform’s double-submit CSRF check covers it.
- `GET  /auth/handles/{handle}` -> `{"handle"}` or `{"handle",
  "renamed_from"}` (a recent rename), plus `"display_name"` when the account
  has one; 404 when no account holds it publicly.
- `PUT  /auth/handles/me/display-name` body `{"display_name"}` ->
  `{"display_name"}` (the stored form; empty clears it), 422 with
  `{"detail": {"code": "invalid", "message"}}` when refused. `GET /me` also
  returns `"display_name"` once the account has one (its own; others see it
  only once its handle is public).
- `POST /me` answers **409** `{"detail": {"code": "review", "message",
  "suggestions": [], "pending": {"handle", "at"}}}` when the name is held for an
  admin’s review (it matched the offensive-words lists, or reads as the platform
  speaking): an error status, so a client unaware of the code shows the message.
  The account keeps its current name, nobody else can take the held one, and
  `GET /me` carries `"pending": {"handle", "at"}` until an admin decides
  (then a `notice` of kind `approved` or `rejected`). The check answers
  `available: true, code: "review"` and a `note` (`problem` stays null).
- `GET /me` also carries `"notice"` after an admin renamed the account or
  took its name away: `{"kind": "renamed" | "released", "from", "to", "at",
  "reason"?}`; show it once, then `DELETE /auth/handles/me/notice`.

Every route but `GET /me` is rate-limited per account (429): the check and the
lookup at *check_limit* per *check_window_seconds*, a claim at *claim_limit*.

### Functions

| [`make_handle_router`](#enlace_auth.handles.routes.make_handle_router)(\*, registry, signing_key)   | Build the `/auth/handles` router over *registry*.   |
|--------------------------------------------------------------------------------------------------|-----------------------------------------------------|

### enlace_auth.handles.routes.make_handle_router(`*`, registry, signing_key, display_names=None, rate_limiter=None, check_limit=120, check_window_seconds=60.0, claim_limit=20, cookie_domain=None, signed_in=None)

Build the `/auth/handles` router over *registry*.

*rate_limiter* (`allow(key, *, limit, window)`) bounds the availability
check and the lookup to *check_limit* calls per account per
*check_window_seconds*, and claims, and display-name changes, each to
*claim_limit*; the default counts in memory, per process. Without
*display_names* there is no display-name route and `/me` carries none.
*cookie_domain* (`[auth] cookie_domain`) lets the choose page return to an
app on a sibling subdomain, as the other auth pages do. *signing_key* makes the
mark by which the choose page knows whose an unsaved name is.

*signed_in* says whether the request’s own session is still there. A change asks it
once the body has come, and again under the registry’s lock: by then the account may
be deleted, and its address somebody else’s.

* **Return type:**
  `APIRouter`
