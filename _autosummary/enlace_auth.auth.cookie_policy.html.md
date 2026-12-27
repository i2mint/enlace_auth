# enlace_auth.auth.cookie_policy

Where the platform’s sign-in cookies go, in one place (#94).

Every sign-in path (password, reset, email code, passkey, OAuth, shared password)
sets the same kind of cookie, and every sign-out clears it. They used to build the
`Set-Cookie` line each on its own; [`CookiePolicy`](#enlace_auth.auth.cookie_policy.CookiePolicy) builds it once, so adding
an attribute (`Domain`) cannot miss a path.

`cookie_domain` (`[auth] cookie_domain`) lets one sign-in serve apps on sibling
subdomains of one parent (`a.apps.example.com`, `b.apps.example.com`, sign-in on
`apps.example.com`): sign-in cookies then carry `Domain=apps.example.com` when
the request came to that host or one under it. On any other host (an IP, a second
name) the cookie stays host-only, as a browser would refuse the `Domain` there.
Unset, nothing changes.

Every host under `cookie_domain` receives the session cookie, so it must be one
the platform serves: an outside service on a sibling subdomain would see it.

```pycon
>>> p = CookiePolicy(secure=True, domain="apps.example.com")
>>> p.set_header("s", "v", max_age=60, host="a.apps.example.com")
's=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax; Secure; Domain=apps.example.com'
>>> p.set_header("s", "v", max_age=60, host="10.0.0.5")
's=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax; Secure'
>>> len(p.clear_headers("s"))  # the Domain form and the host-only one
2
```

The cookies of a domain the setting named before (`[auth] former_cookie_domains`) are
older than the ones set now, so a browser sends them first, and the gate reads the
first. Signing in and signing out therefore end them too. A host can do that only for a
domain it is on, so one below the domain in use is refused ([`former_problem()`](#enlace_auth.auth.cookie_policy.former_problem)):

```pycon
>>> p = CookiePolicy(secure=False, former=("apps.example.com",))
>>> for header in p.set_headers("s", "v", max_age=60, host="a.apps.example.com"):
...     print(header)
s=; Path=/; Max-Age=0; SameSite=Lax; Domain=apps.example.com
s=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax
```

### Functions

| [`absolute_next_problem`](#enlace_auth.auth.cookie_policy.absolute_next_problem)(raw, domain)   | None when *raw* is an `https://` URL on *domain* or a host under it.        |
|---------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| [`cookie_domain_problem`](#enlace_auth.auth.cookie_policy.cookie_domain_problem)(domain)        | Why *domain* cannot be a `cookie_domain`, or None when it can.              |
| [`cookies_named`](#enlace_auth.auth.cookie_policy.cookies_named)(headers, name)         | Every *name* cookie a request carries, in the order the browser sent them.  |
| [`first_cookie`](#enlace_auth.auth.cookie_policy.first_cookie)(headers, name)          | The FIRST *name* cookie a request carries, as the auth middleware reads it. |
| [`former_problem`](#enlace_auth.auth.cookie_policy.former_problem)(former, domain)       | Why *former* cannot be a former domain once *domain* is in use, or None.    |
| [`host_within`](#enlace_auth.auth.cookie_policy.host_within)(host, domain)            | Whether *host* (a bare host name, no port) is *domain* or under it.         |
| [`request_host`](#enlace_auth.auth.cookie_policy.request_host)(headers)                | The lower-case host name a request was sent to (`Host` without its port).   |
| [`request_port`](#enlace_auth.auth.cookie_policy.request_port)(headers)                | The port in a request's `Host` header, when it names one (digits only).     |

### Classes

| [`CookiePolicy`](#enlace_auth.auth.cookie_policy.CookiePolicy)([secure, domain, former])            | The attributes of the platform's sign-in cookies.                               |
|----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`SessionCookies`](#enlace_auth.auth.cookie_policy.SessionCookies)(name, signing_key[, max_age, ...]) | The platform's session cookie: whose session a request carries, and setting it. |

### *class* enlace_auth.auth.cookie_policy.CookiePolicy(secure=True, domain=None, former=())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The attributes of the platform’s sign-in cookies.

`secure` adds `Secure`; `domain` is `[auth] cookie_domain`, and `former`
what it was before (`[auth] former_cookie_domains`): no cookie is set there any
more, and those left are ended. The domain in use is never a former one.

#### clear_cookie(response, name, `*`, path='/', also=())

Append [`clear_headers()`](#enlace_auth.auth.cookie_policy.CookiePolicy.clear_headers) to a Starlette *response*.

*also* are further values that end *name*, at other places; one that would set
it, or touches another cookie, is refused.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### clear_headers(name, `*`, path='/')

`Set-Cookie` values that remove *name*: host-only, and the Domain forms.

All, whatever the host: a browser holding a cookie from before
`cookie_domain` was set, or changed, must lose it too.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### domain_for(host)

The `Domain` to set for a request to *host*, or None (host-only).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### move_to_domain(request, response, name, value, `*`, max_age)

Put a host-only *name* cookie of *request*, still good, on the domain.

One from before `cookie_domain` was set never reaches the apps’ own hosts.
The signed *value* stays as it is, so its age does too. Off the domain, or
with none set, there is nothing to do. Nobody signs in here, so a cookie of a
former domain stays: elsewhere on it, it is what keeps its holder signed in.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### set_cookie(response, name, value, \*\*kwargs)

Append [`set_headers()`](#enlace_auth.auth.cookie_policy.CookiePolicy.set_headers) to a Starlette *response*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### set_header(name, value, `*`, max_age, host=None, path='/')

The `Set-Cookie` value for a sign-in cookie sent to *host*.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### set_headers(name, value, `*`, max_age, host=None, path='/')

The `Set-Cookie` values that leave exactly one *name* cookie in place.

An older one elsewhere (host-only when the cookie goes on the domain, or on a
former domain) is cleared first: a browser would otherwise keep sending it
first, and the platform, reading the first, would keep seeing a session that
may be dead.

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### *class* enlace_auth.auth.cookie_policy.SessionCookies(name, signing_key, max_age=86400, policy=CookiePolicy(secure=True, domain=None, former=()))

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The platform’s session cookie: whose session a request carries, and setting it.

One reader for the gate and every router, so that they cannot disagree on who is
asking: the session of a request is the one its FIRST session cookie names
([`first_cookie()`](#enlace_auth.auth.cookie_policy.first_cookie)), and a later one names nobody.

```pycon
>>> cookies = SessionCookies("s", signing_key="k" * 32)
>>> value = cookies.sign("session-1")
>>> cookies.session_id({"cookie": f"s={value}; s={cookies.sign('session-2')}"})
'session-1'
>>> cookies.session_id({"cookie": f"s=damaged; s={value}"}) is None
True
```

#### session_id(headers)

The id of the session a request is made with, or None.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### set(request, response, session_id)

Give the browser behind *request* the session *session_id*.

* **Return type:**
  [`None`](https://docs.python.org/3/builtins/constants.html#None)

#### sign(session_id)

The cookie value that names *session_id*.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### verify(value)

The session id in a cookie *value*, or None when it does not verify.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.absolute_next_problem(raw, domain)

None when *raw* is an `https://` URL on *domain* or a host under it.

Strict on purpose: the authority must be a plain host name (an optional port),
so a backslash, `@` or percent sign that a browser reads differently from
Python is refused, not parsed.

```pycon
>>> d = "apps.example.com"
>>> absolute_next_problem("https://a.apps.example.com/x?y=1", d)
>>> absolute_next_problem("https://evil.com\\.apps.example.com/", d)
'control or ambiguous character'
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.cookie_domain_problem(domain)

Why *domain* cannot be a `cookie_domain`, or None when it can.

```pycon
>>> cookie_domain_problem("apps.example.com") is None
True
>>> cookie_domain_problem("localhost")
"'localhost' has no dot: browsers refuse a Domain cookie for a single label"
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.cookies_named(headers, name)

Every *name* cookie a request carries, in the order the browser sent them.

*headers* is an ASGI header list or a mapping. As the gate, it reads one `Cookie`
header, and a value as it is written (quotes are part of it).

```pycon
>>> cookies_named({"cookie": "s=a; t=x; s=b"}, "s")
['a', 'b']
>>> cookies_named([(b"Cookie", b"s=a; t=x; s=b")], "s")
['a', 'b']
```

* **Return type:**
  [`list`](https://docs.python.org/3/builtins/stdtypes.html#list)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.first_cookie(headers, name)

The FIRST *name* cookie a request carries, as the auth middleware reads it.

A browser sends the more specific (older, host-only) cookie first, and a
sibling subdomain can plant a second one; Starlette’s `request.cookies`
keeps the last. Anything that re-issues “the session” must act on the one that
was authenticated, which is the first.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.former_problem(former, domain)

Why *former* cannot be a former domain once *domain* is in use, or None.

People sign in on *domain*, and a browser takes no word from there about a cookie of
a host below it.

```pycon
>>> former_problem("apps.example.com", None)
>>> former_problem("example.com", "apps.example.com")
>>> former_problem("apps.example.com", "example.com")[:51]
"'apps.example.com' is below cookie_domain 'example."
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.host_within(host, domain)

Whether *host* (a bare host name, no port) is *domain* or under it.

```pycon
>>> host_within("a.apps.example.com", "apps.example.com")
True
>>> host_within("apps.example.com", "apps.example.com")
True
>>> host_within("evilapps.example.com", "apps.example.com")
False
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)

### enlace_auth.auth.cookie_policy.request_host(headers)

The lower-case host name a request was sent to (`Host` without its port).

*headers* is an ASGI header list or a mapping. Returns None for anything that
is not a plain host name.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.cookie_policy.request_port(headers)

The port in a request’s `Host` header, when it names one (digits only).

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]
