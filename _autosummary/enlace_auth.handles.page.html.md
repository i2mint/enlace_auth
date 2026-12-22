# enlace_auth.handles.page

The platform’s “choose your username” page, for apps without their own step.

`GET /auth/handles/choose?next=<path>` serves it (see
[`make_handle_router()`](enlace_auth.handles.routes.html.md#enlace_auth.handles.routes.make_handle_router)); an app sends a signed-in
person there while `GET /auth/handles/me` says `chosen: false`, and gets them
back at *next*. `/auth/account` links to it (“Your username”) for renames.

It follows the username-ux pattern: the default prefilled with where it came from,
an `@` preview, the availability check as you type (debounced, stale replies
dropped, one `role="status"` line tied to the field), up to three suggestions as
buttons, and one primary button that says what it does (“Continue as @name”).
The rules live on the server: the page prints the server’s words. Same shell and
stylesheet as the other auth pages ([`enlace_auth.auth.pages`](enlace_auth.auth.pages.html.md#module-enlace_auth.auth.pages)), no build step.

### Module Attributes

| [`CHECK_DEBOUNCE_MS`](#enlace_auth.handles.page.CHECK_DEBOUNCE_MS)   | Milliseconds after the last keystroke before the availability check runs.   |
|----------------------------------------------------------------------|-----------------------------------------------------------------------------|

### Functions

| [`render_choose_page`](#enlace_auth.handles.page.render_choose_page)(\*[, next_url, ...])   | The "choose your username" page; *next_url* (already made safe with [`safe_next()`](enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next)) is where it returns to; *cooldown_days* is said on the rename view; *whose* tells the account from any other of the platform without naming it, so a name left unsaved is shown again to the account that typed it only.   |
|--------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|

### enlace_auth.handles.page.CHECK_DEBOUNCE_MS *= 350*

Milliseconds after the last keystroke before the availability check runs.

### enlace_auth.handles.page.render_choose_page(`*`, next_url='/', cooldown_days=30, whose='', lang='en')

The “choose your username” page; *next_url* (already made safe with
[`safe_next()`](enlace_auth.auth.pages.html.md#enlace_auth.auth.pages.safe_next)) is where it returns to;
*cooldown_days* is said on the rename view; *whose* tells the account from any
other of the platform without naming it, so a name left unsaved is shown again to
the account that typed it only. *lang* is the page’s language.

```pycon
>>> html = render_choose_page(next_url="/app/?a=1&b=2")
>>> '"/app/?a=1\\u0026b=2"' in html and 'role="status"' in html
True
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)
