# enlace_auth.auth.pages

HTML pages for the enlace_auth browser-facing flows.

Single source of truth for the auth UI: the sign-in page, the account page
(sign out, change your own password), the password-recovery pages, and a generic notice
page. Pages are returned as plain HTML strings — the
same inline-HTML, no-build-step pattern used elsewhere in enlace
(`enlace.frontend._NOT_FOUND_PAGE`). All pages share one dark, minimal
stylesheet so the platform feels consistent from the very first unauthenticated
screen.

`PlatformAuthMiddleware` 303-redirects a blocked browser navigation to
`/auth/login?login_required=1&next=<path>`; [`render_login_page()`](#enlace_auth.auth.pages.render_login_page) is the
page that redirect lands on, and it threads `next` back through after sign-in.

### Module Attributes

| [`PRIVATE_PAGE_HEADERS`](#enlace_auth.auth.pages.PRIVATE_PAGE_HEADERS)   | never framed (a click on it could be borrowed), never kept by the browser (Back after a sign-out must ask again).   |
|-------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|

### Functions

| [`account_url`](#enlace_auth.auth.pages.account_url)([next_url])                            | The account page's own URL, keeping *next_url* (already [`safe_next()`](#enlace_auth.auth.pages.safe_next)).                                                                                     |
|-----------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [`fill_template`](#enlace_auth.auth.pages.fill_template)(template, /, \*\*values)             | Fill `{name}` placeholders in *template* with HTML-escaped *values*.                                                                                                                                       |
| [`refused_notice`](#enlace_auth.auth.pages.refused_notice)(\*, email, next_url, lang)          | For [`render_login_page()`](#enlace_auth.auth.pages.render_login_page): *email* is signed in, and the page asked for sent them back all the same (it is not for them, or it reads an older cookie, say). |
| [`render_account_page`](#enlace_auth.auth.pages.render_account_page)(\*, email[, error, ...])       | Render the signed-in user's account page: "Sign out" and "change my password".                                                                                                                             |
| [`render_forbidden_page`](#enlace_auth.auth.pages.render_forbidden_page)(\*, email, switch_url)       | The 403 a signed-in user sees for a page their account may not open.                                                                                                                                       |
| [`render_forgot_page`](#enlace_auth.auth.pages.render_forgot_page)(\*[, error, ...])               | Render the "request a password-reset link" form.                                                                                                                                                           |
| [`render_login_page`](#enlace_auth.auth.pages.render_login_page)(\*[, next_url, notice, ...])     | Render the sign-in form.                                                                                                                                                                                   |
| [`render_notice_page`](#enlace_auth.auth.pages.render_notice_page)(\*, title, heading, ...[, ...]) | Render a centered notice card.                                                                                                                                                                             |
| [`render_reset_page`](#enlace_auth.auth.pages.render_reset_page)(\*, token[, error, lang])        | Render the "set a new password" form for a reset `token`, in *lang*.                                                                                                                                       |
| [`render_shared_login_page`](#enlace_auth.auth.pages.render_shared_login_page)(\*, app[, next_url, ...]) | Render the shared-password form for a `protected:shared` app.                                                                                                                                              |
| [`safe_next`](#enlace_auth.auth.pages.safe_next)(raw, \*[, default, cookie_domain])       | Return a same-origin path safe to redirect to, or `default`.                                                                                                                                               |
| [`say_naming`](#enlace_auth.auth.pages.say_naming)(lang, key, \*\*names)                   | The *key* sentence as markup, with what it names in bold.                                                                                                                                                  |
| [`several_accounts_notice`](#enlace_auth.auth.pages.several_accounts_notice)(\*, lang)                  | For [`render_login_page()`](#enlace_auth.auth.pages.render_login_page): this browser held several accounts.                                                                                              |

### enlace_auth.auth.pages.PRIVATE_PAGE_HEADERS *= {'Cache-Control': 'no-store', 'Content-Security-Policy': "frame-ancestors 'none'", 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY'}*

never framed (a click on it
could be borrowed), never kept by the browser (Back after a sign-out must ask again).

* **Type:**
  For a page that shows or acts on the signed-in account

### enlace_auth.auth.pages.account_url(next_url='/')

The account page’s own URL, keeping *next_url* (already [`safe_next()`](#enlace_auth.auth.pages.safe_next)).

```pycon
>>> account_url(), account_url("/app/?a=1&b=2")
('/auth/account', '/auth/account?next=%2Fapp%2F%3Fa%3D1%26b%3D2')
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.fill_template(template, `/`, \*\*values)

Fill `{name}` placeholders in *template* with HTML-escaped *values*.

The escaping boundary for any page that interpolates request- or
user-supplied data into HTML. Escaping happens **here**, once, rather than
at each interpolation site: a value cannot reach the markup without passing
through [`html.escape()`](https://docs.python.org/3/library/html.html#html.escape), so a placeholder added later is safe by
construction instead of by the author remembering. Note that `_page()`
escapes only the page *title* — the body it receives is inserted verbatim,
so a body built by string interpolation must come through this function.

`quote=True` covers both sinks used here: element text, and attribute
values in either quote style.

*template* is trusted, static markup and must contain no literal braces
other than its placeholders ([`str.format()`](https://docs.python.org/3/builtins/stdtypes.html#str.format) rules apply). Compose a
page from several `fill_template` results rather than leaving an
un-escaped hole in one big template.

```pycon
>>> fill_template('<input value="{v}">', v='" onx=1')
'<input value="&quot; onx=1">'
```

Only *values* are escaped; the template’s own markup passes through as-is:

```pycon
>>> fill_template("<p>{who} &amp; {what}</p>", who="a<b", what="c>d")
'<p>a&lt;b &amp; c&gt;d</p>'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.refused_notice(`*`, email, next_url, lang)

For [`render_login_page()`](#enlace_auth.auth.pages.render_login_page): *email* is signed in, and the page asked for sent
them back all the same (it is not for them, or it reads an older cookie, say).

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_account_page(`*`, email, error=None, extra_section='', username_url=None, next_url='/', lang='en')

Render the signed-in user’s account page: “Sign out” and “change my password”.

*lang* is its language ([`enlace_auth.signup.texts`](enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts)), and *extra_section*’s.

*next_url* is where “Sign out” leaves for, already sanitized by the caller
via [`safe_next()`](#enlace_auth.auth.pages.safe_next). The script replaces the page in the history; an earlier
visit further back is kept from showing the signed-out person’s account by the
[`PRIVATE_PAGE_HEADERS`](#enlace_auth.auth.pages.PRIVATE_PAGE_HEADERS), and in a browser that restores the page anyway, by
the reload on `pageshow`.

*extra_section* is trusted markup appended as a second card (the account
deletion step from [`enlace_auth.signup.pages`](enlace_auth.signup.pages.html.md#module-enlace_auth.signup.pages)). *username_url* adds a
“Your username” link (the platform’s choose-your-username page, given without a
query: `?next=` is added to it) that comes back here.

Posts to `/auth/me/password`, which requires the *current* password —
so this page is safe to leave reachable on a shared machine: possession of
a live session alone doesn’t let someone change the password out from
under the owner.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_forbidden_page(`*`, email, switch_url, lang='en')

The 403 a signed-in user sees for a page their account may not open.

Says who they are signed in as (a redirect to sign-in would read as “you
are not signed in”, which is false) and offers to switch account.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_forgot_page(`*`, error=None, email_delivery_configured=True, lang='en')

Render the “request a password-reset link” form.

* **Parameters:**
  * **error** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – optional error banner.
  * **email_delivery_configured** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – whether the platform has a mail sender
    wired. When it does not, the page says so and points at the admin
    instead of inviting the user to watch an inbox nothing will arrive
    in. This is a property of the deployment, not of any account, so
    showing it leaks nothing about who is registered — the *submit*
    response stays identical either way.
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the page’s language.
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_login_page(`*`, next_url='/', notice='', error=None, show_register_hint=True, email_section='', password_summary=None, lang='en', passkey_section='', provider_section='', head='')

Render the sign-in form.

* **Parameters:**
  * **next_url** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – where to send the browser after a successful login. Already
    sanitized by the caller via [`safe_next()`](#enlace_auth.auth.pages.safe_next).
  * **notice** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown first: why somebody who is signed in sees this
    ([`refused_notice()`](#enlace_auth.auth.pages.refused_notice), [`several_accounts_notice()`](#enlace_auth.auth.pages.several_accounts_notice)).
  * **error** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – optional error banner (e.g. a stale-session note).
  * **show_register_hint** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – whether to show the “ask an admin” footnote.
  * **email_section** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown above the password form (the
    “continue with email” step from [`enlace_auth.signup.pages`](enlace_auth.signup.pages.html.md#module-enlace_auth.signup.pages)).
    When given, the password form folds under *password_summary* and
    the section carries its own sign-up note instead of the hint.
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the page’s language ([`enlace_auth.signup.texts`](enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts)).
  * **passkey_section** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown first (the passkey button and
    autofill from [`enlace_auth.passkeys.pages`](enlace_auth.passkeys.pages.html.md#module-enlace_auth.passkeys.pages)).
  * **provider_section** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup shown under the password form (the buttons
    of the outside providers, when no *email_section* holds them). It
    carries its own sign-up note too.
  * **head** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – trusted markup for the `<head>` (the link preview of the page
    asked for, from [`enlace_auth.auth.link_previews`](enlace_auth.auth.link_previews.html.md#module-enlace_auth.auth.link_previews)).
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_notice_page(`*`, title, heading, message, links, wide=False, lang='en')

Render a centered notice card.

* **Parameters:**
  * **title** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – `<title>` text.
  * **heading** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the card’s `<h1>`.
  * **message** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – a sentence or two of explanation (HTML-escaped here).
  * **links** ([`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`tuple`](https://docs.python.org/3/builtins/stdtypes.html#tuple)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]]) – `(label, href, is_primary)` tuples rendered as a row of
    actions; primary links get the filled-button style.
  * **wide** ([`bool`](https://docs.python.org/3/builtins/functions.html#bool)) – use the wider card (for longer content).
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the language of these words.
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_reset_page(`*`, token, error=None, lang='en')

Render the “set a new password” form for a reset `token`, in *lang*.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.render_shared_login_page(`*`, app, next_url='/', error=None, lang='en')

Render the shared-password form for a `protected:shared` app.

Unlike [`render_login_page()`](#enlace_auth.auth.pages.render_login_page) this asks for a single shared password
(no email) and posts to `/auth/shared-login` with the `app` id, so a
browser hitting a password-gated app with no frontend has something to
fill in.

* **Parameters:**
  * **app** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the app id whose shared password is being entered. Shown to the
    user and threaded into the POST body.
  * **next_url** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – where to send the browser after success. Already sanitized
    by the caller via [`safe_next()`](#enlace_auth.auth.pages.safe_next).
  * **error** ([`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]) – optional error banner.
  * **lang** ([`str`](https://docs.python.org/3/builtins/stdtypes.html#str)) – the page’s language.
* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.safe_next(raw, `*`, default='/', cookie_domain=None)

Return a same-origin path safe to redirect to, or `default`.

Guards against open-redirect: only local absolute paths are accepted —
no scheme, no `//host` form, no control characters. This is applied to
every `?next=` value before it reaches a page or a redirect.

With `cookie_domain` (`[auth] cookie_domain`, #94), an `https://` URL on
that host or one under it is accepted too, so sign-in on the parent host can
return to an app on a sibling subdomain. Nothing else absolute is.

```pycon
>>> safe_next("https://a.apps.example.com/x", cookie_domain="apps.example.com")
'https://a.apps.example.com/x'
>>> safe_next("https://a.apps.example.com/x")
'/'
>>> safe_next("https://evil.example.com/", cookie_domain="apps.example.com")
'/'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.say_naming(lang, key, \*\*names)

The *key* sentence as markup, with what it names in bold. Escapes both.

```pycon
>>> say_naming("en", "signed_in_as", email="a<b@example.com")
'Signed in as <strong>a&lt;b@example.com</strong>'
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.pages.several_accounts_notice(`*`, lang)

For [`render_login_page()`](#enlace_auth.auth.pages.render_login_page): this browser held several accounts.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)
