"""Where the platform's sign-in cookies go, in one place (#94).

Every sign-in path (password, reset, email code, passkey, OAuth, shared password)
sets the same kind of cookie, and every sign-out clears it. They used to build the
``Set-Cookie`` line each on its own; :class:`CookiePolicy` builds it once, so adding
an attribute (``Domain``) cannot miss a path.

``cookie_domain`` (``[auth] cookie_domain``) lets one sign-in serve apps on sibling
subdomains of one parent (``a.apps.example.com``, ``b.apps.example.com``, sign-in on
``apps.example.com``): sign-in cookies then carry ``Domain=apps.example.com`` when
the request came to that host or one under it. On any other host (an IP, a second
name) the cookie stays host-only, as a browser would refuse the ``Domain`` there.
Unset, nothing changes.

Every host under ``cookie_domain`` receives the session cookie, so it must be one
the platform serves: an outside service on a sibling subdomain would see it.

>>> p = CookiePolicy(secure=True, domain="apps.example.com")
>>> p.set_header("s", "v", max_age=60, host="a.apps.example.com")
's=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax; Secure; Domain=apps.example.com'
>>> p.set_header("s", "v", max_age=60, host="10.0.0.5")
's=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax; Secure'
>>> len(p.clear_headers("s"))  # the Domain form and the host-only one
2

The cookies of a domain the setting named before (``[auth] former_cookie_domains``) are
older than the ones set now, so a browser sends them first, and the gate reads the
first. Signing in and signing out therefore end them too. A host can do that only for a
domain it is on, so one below the domain in use is refused (:func:`former_problem`):

>>> p = CookiePolicy(secure=False, former=("apps.example.com",))
>>> for header in p.set_headers("s", "v", max_age=60, host="a.apps.example.com"):
...     print(header)
s=; Path=/; Max-Age=0; SameSite=Lax; Domain=apps.example.com
s=v; Path=/; HttpOnly; Max-Age=60; SameSite=Lax
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Iterable, Optional
from urllib.parse import urlsplit

from enlace_auth.auth.cookies import sign_cookie, verify_cookie

# A host name as a cookie Domain or an allowed ``next`` host: lower-case labels of
# letters, digits and hyphens. Anything else (a backslash, ``@``, ``%``, a space)
# is refused rather than parsed, since browsers and Python disagree on those.
_HOST = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_PORT = re.compile(r"^[0-9]{1,5}$")


def former_problem(former: str, domain: Optional[str]) -> Optional[str]:
    """Why *former* cannot be a former domain once *domain* is in use, or None.

    People sign in on *domain*, and a browser takes no word from there about a cookie of
    a host below it.

    >>> former_problem("apps.example.com", None)
    >>> former_problem("example.com", "apps.example.com")
    >>> former_problem("apps.example.com", "example.com")[:51]
    "'apps.example.com' is below cookie_domain 'example."
    """
    if former == domain or not host_within(former, domain):
        return None
    return (
        f"{former!r} is below cookie_domain {domain!r}, where people sign in: a "
        "browser does not let that host end the cookies left there. Give "
        "session_cookie_name a new value instead; everybody with an account signs in "
        "once more"
    )


def cookie_domain_problem(domain: str) -> Optional[str]:
    """Why *domain* cannot be a ``cookie_domain``, or None when it can.

    >>> cookie_domain_problem("apps.example.com") is None
    True
    >>> cookie_domain_problem("localhost")
    "'localhost' has no dot: browsers refuse a Domain cookie for a single label"
    """
    if not isinstance(domain, str) or not _HOST.match(domain):
        return (
            f"{domain!r} must be a lower-case host name "
            "(no scheme, port, path or leading dot)"
        )
    if "." not in domain:
        return (
            f"{domain!r} has no dot: browsers refuse a Domain cookie for a single label"
        )
    return None


def host_within(host: Optional[str], domain: Optional[str]) -> bool:
    """Whether *host* (a bare host name, no port) is *domain* or under it.

    >>> host_within("a.apps.example.com", "apps.example.com")
    True
    >>> host_within("apps.example.com", "apps.example.com")
    True
    >>> host_within("evilapps.example.com", "apps.example.com")
    False
    """
    if not host or not domain or not _HOST.match(host):
        return False
    return host == domain or host.endswith("." + domain)


def request_port(headers) -> Optional[str]:
    """The port in a request's ``Host`` header, when it names one (digits only)."""
    if isinstance(headers, (list, tuple)):
        raw = next(
            (v.decode("latin-1") for k, v in headers if k.lower() == b"host"), ""
        )
    else:
        raw = headers.get("host", "") or ""
    _, _, port = raw.strip().partition(":")
    return port if port and _PORT.match(port) else None


def cookies_named(headers, name: str) -> list[str]:
    """Every *name* cookie a request carries, in the order the browser sent them.

    *headers* is an ASGI header list or a mapping. As the gate, it reads one ``Cookie``
    header, and a value as it is written (quotes are part of it).

    >>> cookies_named({"cookie": "s=a; t=x; s=b"}, "s")
    ['a', 'b']
    >>> cookies_named([(b"Cookie", b"s=a; t=x; s=b")], "s")
    ['a', 'b']
    """
    if isinstance(headers, (list, tuple)):
        raw = next(
            (v.decode("latin-1") for k, v in headers if k.lower() == b"cookie"), ""
        )
    else:
        raw = headers.get("cookie", "")
    pairs = (part.strip().partition("=") for part in (raw or "").split(";"))
    return [value.strip() for key, sep, value in pairs if sep and key.strip() == name]


def first_cookie(headers, name: str) -> Optional[str]:
    """The FIRST *name* cookie a request carries, as the auth middleware reads it.

    A browser sends the more specific (older, host-only) cookie first, and a
    sibling subdomain can plant a second one; Starlette's ``request.cookies``
    keeps the last. Anything that re-issues "the session" must act on the one that
    was authenticated, which is the first.
    """
    return next(iter(cookies_named(headers, name)), None)


def request_host(headers) -> Optional[str]:
    """The lower-case host name a request was sent to (``Host`` without its port).

    *headers* is an ASGI header list or a mapping. Returns None for anything that
    is not a plain host name.
    """
    if isinstance(headers, (list, tuple)):
        raw = next(
            (v.decode("latin-1") for k, v in headers if k.lower() == b"host"), ""
        )
    else:
        raw = headers.get("host", "") or ""
    host, _, port = raw.strip().lower().partition(":")
    if port and not _PORT.match(port):
        return None
    return host if _HOST.match(host) else None


def absolute_next_problem(raw: str, domain: Optional[str]) -> Optional[str]:
    """None when *raw* is an ``https://`` URL on *domain* or a host under it.

    Strict on purpose: the authority must be a plain host name (an optional port),
    so a backslash, ``@`` or percent sign that a browser reads differently from
    Python is refused, not parsed.

    >>> d = "apps.example.com"
    >>> absolute_next_problem("https://a.apps.example.com/x?y=1", d)
    >>> absolute_next_problem("https://evil.com\\\\.apps.example.com/", d)
    'control or ambiguous character'
    """
    if not domain:
        return "no cookie_domain"
    if any(c in raw for c in "\\\r\n\t ") or any(ord(c) < 32 for c in raw):
        return "control or ambiguous character"
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "unparsable"
    if parts.scheme != "https":
        return "not https"
    host, _, port = parts.netloc.lower().partition(":")
    if "@" in parts.netloc or (port and not _PORT.match(port)):
        return "authority is not a plain host"
    if not host_within(host, domain):
        return "host outside cookie_domain"
    return None


@dataclass(frozen=True)
class CookiePolicy:
    """The attributes of the platform's sign-in cookies.

    ``secure`` adds ``Secure``; ``domain`` is ``[auth] cookie_domain``, and ``former``
    what it was before (``[auth] former_cookie_domains``): no cookie is set there any
    more, and those left are ended. The domain in use is never a former one.
    """

    secure: bool = True
    domain: Optional[str] = None
    former: tuple[str, ...] = ()

    def domain_for(self, host: Optional[str]) -> Optional[str]:
        """The ``Domain`` to set for a request to *host*, or None (host-only)."""
        return self.domain if host_within(host, self.domain) else None

    def set_header(
        self,
        name: str,
        value: str,
        *,
        max_age: int,
        host: Optional[str] = None,
        path: str = "/",
    ) -> str:
        """The ``Set-Cookie`` value for a sign-in cookie sent to *host*."""
        attrs = [f"{name}={value}", f"Path={path}", "HttpOnly", f"Max-Age={max_age}"]
        attrs.append("SameSite=Lax")
        if self.secure:
            attrs.append("Secure")
        if domain := self.domain_for(host):
            attrs.append(f"Domain={domain}")
        return "; ".join(attrs)

    def _clear(self, name: str, path: str, domain: Optional[str]) -> str:
        """The ``Set-Cookie`` value that ends *name* on *domain* (None: host-only)."""
        return (
            f"{name}=; Path={path}; Max-Age=0; SameSite=Lax"
            + ("; Secure" if self.secure else "")
            + (f"; Domain={domain}" if domain else "")
        )

    def clear_headers(self, name: str, *, path: str = "/") -> list[str]:
        """``Set-Cookie`` values that remove *name*: host-only, and the Domain forms.

        All, whatever the host: a browser holding a cookie from before
        ``cookie_domain`` was set, or changed, must lose it too.
        """
        places = dict.fromkeys((None, self.domain or None, *self.former))
        return [self._clear(name, path, domain) for domain in places]

    def set_headers(
        self,
        name: str,
        value: str,
        *,
        max_age: int,
        host: Optional[str] = None,
        path: str = "/",
    ) -> list[str]:
        """The ``Set-Cookie`` values that leave exactly one *name* cookie in place.

        An older one elsewhere (host-only when the cookie goes on the domain, or on a
        former domain) is cleared first: a browser would otherwise keep sending it
        first, and the platform, reading the first, would keep seeing a session that
        may be dead.
        """
        older = [None] if self.domain_for(host) else []
        older += [domain for domain in self.former if domain != self.domain]
        return [
            *(self._clear(name, path, domain) for domain in older),
            self.set_header(name, value, max_age=max_age, host=host, path=path),
        ]

    def set_cookie(self, response, name: str, value: str, **kwargs) -> None:
        """Append :meth:`set_headers` to a Starlette *response*."""
        for header in self.set_headers(name, value, **kwargs):
            response.headers.append("set-cookie", header)

    def move_to_domain(
        self, request, response, name: str, value: str, *, max_age: int
    ) -> None:
        """Put a host-only *name* cookie of *request*, still good, on the domain.

        One from before ``cookie_domain`` was set never reaches the apps' own hosts.
        The signed *value* stays as it is, so its age does too. Off the domain, or
        with none set, there is nothing to do. Nobody signs in here, so a cookie of a
        former domain stays: elsewhere on it, it is what keeps its holder signed in.
        """
        host = request_host(request.headers)
        if self.domain_for(host):
            here = replace(self, former=())
            here.set_cookie(response, name, value, max_age=max_age, host=host)

    def clear_cookie(
        self, response, name: str, *, path: str = "/", also: Iterable[str] = ()
    ) -> None:
        """Append :meth:`clear_headers` to a Starlette *response*.

        *also* are further values that end *name*, at other places; one that would set
        it, or touches another cookie, is refused.
        """
        for header in (*self.clear_headers(name, path=path), *also):
            if not header.startswith(f"{name}=; ") or "; Max-Age=0" not in header:
                raise ValueError(f"not a clear of the {name!r} cookie: {header!r}")
            response.headers.append("set-cookie", header)


@dataclass(frozen=True)
class SessionCookies:
    """The platform's session cookie: whose session a request carries, and setting it.

    One reader for the gate and every router, so that they cannot disagree on who is
    asking: the session of a request is the one its FIRST session cookie names
    (:func:`first_cookie`), and a later one names nobody.

    >>> cookies = SessionCookies("s", signing_key="k" * 32)
    >>> value = cookies.sign("session-1")
    >>> cookies.session_id({"cookie": f"s={value}; s={cookies.sign('session-2')}"})
    'session-1'
    >>> cookies.session_id({"cookie": f"s=damaged; s={value}"}) is None
    True
    """

    name: str
    signing_key: str = field(repr=False)
    max_age: int = 86400
    policy: CookiePolicy = CookiePolicy()

    def sign(self, session_id: str) -> str:
        """The cookie value that names *session_id*."""
        return sign_cookie(session_id, self.signing_key, salt="session")

    def verify(self, value: Optional[str]) -> Optional[str]:
        """The session id in a cookie *value*, or None when it does not verify."""
        if not value:
            return None
        return verify_cookie(
            value, self.signing_key, max_age=self.max_age, salt="session"
        )

    def session_id(self, headers) -> Optional[str]:
        """The id of the session a request is made with, or None."""
        return self.verify(first_cookie(headers, self.name))

    def set(self, request, response, session_id: str) -> None:
        """Give the browser behind *request* the session *session_id*."""
        self.policy.set_cookie(
            response,
            self.name,
            self.sign(session_id),
            max_age=self.max_age,
            host=request_host(request.headers),
        )
