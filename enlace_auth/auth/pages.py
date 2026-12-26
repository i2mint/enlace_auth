"""HTML pages for the enlace_auth browser-facing flows.

Single source of truth for the auth UI: the sign-in page, the account page
(sign out, change your own password), the password-recovery pages, and a generic notice
page. Pages are returned as plain HTML strings — the
same inline-HTML, no-build-step pattern used elsewhere in enlace
(``enlace.frontend._NOT_FOUND_PAGE``). All pages share one dark, minimal
stylesheet so the platform feels consistent from the very first unauthenticated
screen.

``PlatformAuthMiddleware`` 303-redirects a blocked browser navigation to
``/auth/login?login_required=1&next=<path>``; :func:`render_login_page` is the
page that redirect lands on, and it threads ``next`` back through after sign-in.
"""

from __future__ import annotations

import json
import re
from html import escape
from typing import Mapping, Optional
from urllib.parse import quote

from enlace_auth.auth.passwords import MIN_PASSWORD_LEN
from enlace_auth.signup.texts import server_texts, t


def _js_string(value: object) -> str:
    """Encode a Python string as a JS string literal safe to embed inline in a
    ``<script>`` element.

    ``html.escape`` is WRONG here: inside a ``<script>`` element the browser does
    not decode HTML entities, so escaping ``&`` to ``&amp;`` corrupts the string
    at runtime (e.g. a ``next`` URL's ``?a=1&b=2`` query becomes ``?a=1&amp;b=2``,
    dropping every parameter after the first). JSON is the correct encoding for a
    JS string literal; the extra ``\\uXXXX`` replacements keep ``&``/``<``/``>``
    inert in the HTML tokenizer (no ``</script>`` breakout) while the JS engine
    decodes them back to the original characters at runtime. Returns the literal
    *including* its surrounding quotes.
    """
    return (
        json.dumps(value)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


#: For a page that shows or acts on the signed-in account: never framed (a click on it
#: could be borrowed), never kept by the browser (Back after a sign-out must ask again).
PRIVATE_PAGE_HEADERS = {
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
}
#: The same for a browser that restores such a page whatever its headers say.
_RELOAD_RESTORED_JS = """
window.addEventListener('pageshow', (e) => {
  if (e.persisted) window.location.reload();
});
"""


# --------------------------------------------------------------------------
# Shared chrome
# --------------------------------------------------------------------------

_CSS = """
*{box-sizing:border-box}
body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;
     background:#0f1115;color:#e6e8eb;margin:0;min-height:100vh;
     display:grid;place-items:center;padding:20px}
.card{width:100%;max-width:400px;background:#171a21;border:1px solid #2a2e38;
      border-radius:12px;padding:28px 32px}
.card.wide{max-width:560px}
h1{margin:0 0 6px;font-size:21px;font-weight:600;text-align:center}
h2{margin:24px 0 6px;font-size:17px;font-weight:600;text-align:center}
.card>h2:first-child{margin-top:0}
.sub{margin:0 0 20px;color:#8a90a0;font-size:14px;text-align:center;
  overflow-wrap:anywhere}
p{color:#c4c8d0;margin:0 0 16px}
label{display:block;font-size:13px;color:#8a90a0;margin:14px 0 4px}
input{width:100%;background:#0f1115;border:1px solid #2a2e38;border-radius:8px;
      color:#e6e8eb;font-size:15px;padding:10px 12px}
input:focus{outline:none;border-color:#7cc4ff}
button{width:100%;margin-top:20px;background:#7cc4ff;color:#0a1420;border:0;
       border-radius:8px;font-size:15px;font-weight:600;padding:11px;
       cursor:pointer}
button:hover{background:#9aa6ff}
button:disabled{opacity:.6;cursor:default}
a{color:#7cc4ff;text-decoration:none}
a:hover{text-decoration:underline}
a.btn{display:inline-block;width:auto;background:#7cc4ff;color:#0a1420;
      font-weight:600;padding:9px 18px;border-radius:8px;margin-top:4px}
a.btn:hover{background:#9aa6ff;text-decoration:none}
.nav{margin-top:18px;text-align:center;font-size:13px}
.nav a{margin:0 8px}
.msg{margin-top:14px;padding:9px 12px;border-radius:8px;font-size:14px;
     display:none}
.msg.err{display:block;background:#2a1416;border:1px solid #5a2a2e;
         color:#ffb4b4}
.msg.ok{display:block;background:#13241a;border:1px solid #2a5a3a;
        color:#a4e8c0}
.muted{color:#8a90a0;font-size:13px;text-align:center;margin-top:14px}
code{background:#0f1115;padding:1px 6px;border-radius:4px;
     border:1px solid #2a2e38;color:#e6e8eb;word-break:break-all}
.actions{text-align:center}
.pw-wrap{position:relative}
.pw-wrap input{padding-right:64px}
.pw-toggle{position:absolute;right:6px;top:50%;transform:translateY(-50%);
           width:auto;margin:0;background:transparent;color:#8a90a0;border:0;
           font-size:13px;font-weight:500;padding:4px 8px;cursor:pointer}
.pw-toggle:hover{background:transparent;color:#7cc4ff;text-decoration:underline}
details.pw-alt{margin-top:18px;border-top:1px solid #2a2e38;padding-top:12px}
details.pw-alt summary{cursor:pointer;color:#8a90a0;font-size:14px;text-align:center}
.hp{position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden}
.card~.card{margin-top:16px}
a.alt{display:block;text-align:center;margin-top:12px;padding:10px;
      border:1px solid #2a2e38;border-radius:8px;color:#e6e8eb}
a.alt:hover{border-color:#7cc4ff;text-decoration:none}
button.danger{background:#ff8a8a}
button.danger:hover{background:#ffb0b0}
button.quiet{width:auto;min-height:44px;margin:0;padding:8px 16px;font-size:14px;
             font-weight:500;background:transparent;color:#e6e8eb;
             border:1px solid #2a2e38}
button.quiet:hover{background:transparent;border-color:#7cc4ff}
""".strip()

_SHELL = (
    "<!doctype html>\n"
    '<html lang="en"><head><meta charset="utf-8">\n'
    '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
    "<title>__TITLE__</title>\n"
    "__HEAD__"
    "<style>__CSS__</style></head><body>\n"
    "__BODY__\n"
    "</body></html>"
)

# Shared client helper: the CSRF double-submit dance. enlace's CSRFMiddleware
# requires GET /auth/csrf first, then the unsigned token echoed in a header on
# every mutating request. ``postJSON`` throws a TypeError (as ``fetch`` does) when the
# request itself got no answer, from the server or from the proxy before it: it may have
# been done all the same. It throws an Error when there was no token to send it with.
_CSRF_JS = """
async function csrfToken(){
  const r = await fetch('/auth/csrf', {credentials:'include'}).catch(() => {
    throw new Error('No answer from the server. Please try again.');
  });
  let token = '';
  if(r.ok) { try { token = (await r.json()).csrf; } catch(e) {} }
  if(!token) throw new Error('Could not get a security token. Reload and retry.');
  return token;
}
async function postJSON(url, data){
  const token = await csrfToken();
  const r = await fetch(url, {
    method:'POST', credentials:'include',
    headers:{'Content-Type':'application/json','X-CSRF-Token':token},
    body: JSON.stringify(data),
  });
  let body = {};
  try { body = await r.json(); } catch(e) {}
  body = body || {};
  if((r.status === 502 || r.status === 504) && !body.detail)
    throw new TypeError('No answer from the server. Please try again.');
  return {ok:r.ok, status:r.status, detail:body.detail || '', body:body};
}
"""


# Shared client helper: where to go after signing in. A protected page's fragment
# (``/app/page/#state=abc``) never reaches the server, so the gate's redirect to the
# sign-in page cannot put it in ``next``; the browser carries it onto the sign-in page
# instead (a ``Location`` with no fragment keeps the request's). Re-attach it to
# ``next`` unless ``next`` has a fragment of its own, so a signed-out visitor lands
# where a signed-in one would. No ``next``: the platform root, without the fragment,
# which belonged to a page we no longer know. The fragment stays in the browser: it
# is never sent to the server (an emailed sign-in link, opened elsewhere, cannot
# carry it for that reason).
_NEXT_JS = """
function nextUrl(next){
  if(!next) return '/';
  return next.indexOf('#') === -1 ? next + location.hash : next;
}
"""


# Shared client helper: wire every ``.pw-toggle`` button to flip its target
# input between ``password`` and ``text``. One handler covers all password
# fields on a page (login has one; the reset page has two).
_PW_TOGGLE_JS = """
function wirePasswordToggles(){
  document.querySelectorAll('.pw-toggle').forEach(function(btn){
    btn.addEventListener('click', function(){
      var inp = document.getElementById(btn.dataset.target);
      if(!inp) return;
      var reveal = inp.type === 'password';
      inp.type = reveal ? 'text' : 'password';
      var d = btn.dataset;
      btn.textContent = reveal ? d.hide : d.show;
      btn.setAttribute('aria-label', reveal ? d.hideLabel : d.showLabel);
    });
  });
}
wirePasswordToggles();
"""


# Shared client helper: the page's sentences. ``said(text)`` is the server's own in the
# page's language ("{}" in one we know stands for what the server filled in),
# ``refused(res, otherwise)`` why the server refused, ``why(err)`` what a request that
# threw means: no answer at all (``fetch`` throws a TypeError), or our own Error with
# its message; and ``fill(text, values)`` fills the {names} of a sentence.
_TEXTS_JS = r"""
const T = __TEXTS__;
function fill(text, values){
  return text.replace(/\{(\w+)\}/g, (hole, k) => k in values ? values[k] : hole);
}
function said(text){
  if (typeof text !== 'string') return '';
  const known = Object.keys(T.server);
  if (known.includes(text)) return T.server[text];
  for (const form of known) {
    const parts = form.split('{}');
    if (parts.length < 2) continue;
    const plain = parts.map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    const found = new RegExp('^' + plain.join('(.+)') + '$').exec(text);
    let nth = 0;
    if (found) return T.server[form].replace(/\{\}/g, () => found[++nth]);
  }
  return text;
}
function why(err){ return err instanceof TypeError ? T.no_answer : said(err.message); }
function refused(res, otherwise){
  return said(res.detail) || otherwise.replace('{status}', res.status);
}
"""


def _said_js(lang: str, texts: Mapping[str, str], *about: str) -> str:
    """:data:`_TEXTS_JS` with ``T``: *texts*, and the server's sentences for a page
    *about* those things (:func:`~enlace_auth.signup.texts.server_texts`)."""
    server = server_texts(lang, *about)
    literal = _js_string({"no_answer": t(lang, "no_answer"), **texts, "server": server})
    return _TEXTS_JS.replace("__TEXTS__", literal)


def _texts_js(
    lang: str, *keys: str, about: tuple[str, ...] = (), **values: object
) -> str:
    """:func:`_said_js` with *keys* in *lang* (``{status}`` is left for the script to
    fill in)."""
    texts = {k: t(lang, k, status="{status}", **values) for k in keys}
    return _said_js(lang, texts, *about)


def _password_input(
    *, id: str, autocomplete: str, extra: str = "", lang: str = "en"
) -> str:
    """Render a password input wrapped with a show/hide visibility toggle.

    The toggle button carries ``data-target`` so the shared
    :data:`_PW_TOGGLE_JS` handler can flip the field's ``type``. ``extra``
    threads through any additional input attributes (e.g. ``minlength``).
    """
    return (
        f'<div class="pw-wrap">'
        f'<input id="{id}" name="{id}" type="password" required '
        f'autocomplete="{autocomplete}"{extra}>'
        + fill_template(
            '<button type="button" class="pw-toggle" data-target="{id}" '
            'data-show="{show}" data-hide="{hide}" data-show-label="{show_label}" '
            'data-hide-label="{hide_label}" aria-label="{show_label}">{show}</button>',
            id=id,
            show=t(lang, "show"),
            hide=t(lang, "hide"),
            show_label=t(lang, "show_password"),
            hide_label=t(lang, "hide_password"),
        )
        + "</div>"
    )


def fill_template(template: str, /, **values: object) -> str:
    """Fill ``{name}`` placeholders in *template* with HTML-escaped *values*.

    The escaping boundary for any page that interpolates request- or
    user-supplied data into HTML. Escaping happens **here**, once, rather than
    at each interpolation site: a value cannot reach the markup without passing
    through :func:`html.escape`, so a placeholder added later is safe by
    construction instead of by the author remembering. Note that :func:`_page`
    escapes only the page *title* — the body it receives is inserted verbatim,
    so a body built by string interpolation must come through this function.

    ``quote=True`` covers both sinks used here: element text, and attribute
    values in either quote style.

    *template* is trusted, static markup and must contain no literal braces
    other than its placeholders (:meth:`str.format` rules apply). Compose a
    page from several ``fill_template`` results rather than leaving an
    un-escaped hole in one big template.

    >>> fill_template('<input value="{v}">', v='" onx=1')
    '<input value="&quot; onx=1">'

    Only *values* are escaped; the template's own markup passes through as-is:

    >>> fill_template("<p>{who} &amp; {what}</p>", who="a<b", what="c>d")
    '<p>a&lt;b &amp; c&gt;d</p>'
    """
    return template.format(**{k: escape(str(v), quote=True) for k, v in values.items()})


def say_naming(lang: str, key: str, **names: object) -> str:
    """The *key* sentence as markup, with what it names in bold. Escapes both.

    >>> say_naming("en", "signed_in_as", email="a<b@example.com")
    'Signed in as <strong>a&lt;b@example.com</strong>'
    """
    bold = {
        k: fill_template("<strong>{v}</strong>", v=value) for k, value in names.items()
    }
    return escape(t(lang, key)).format(**bold)


def _page(title: str, body: str, *, lang: str = "en", head: str = "") -> str:
    """Wrap ``body`` HTML in the shared shell with ``title``.

    ``body`` is inserted **verbatim** — it is expected to be markup the caller
    assembled, so any dynamic value in it must already have gone through
    :func:`fill_template`. So is ``head``, extra markup for the ``<head>``.

    The marks are filled in one pass, so a value that contains one stays text.
    """
    parts = {
        "TITLE": escape(title),
        "HEAD": f"{head}\n" if head else "",
        "CSS": _CSS,
        "BODY": body,
    }
    shell = _SHELL.replace('<html lang="en">', f'<html lang="{escape(lang)}">')
    return re.sub("__(TITLE|HEAD|CSS|BODY)__", lambda m: parts[m[1]], shell)


def _msg_div(error: Optional[str]) -> str:
    """Return the ``#msg`` status element, pre-populated when ``error`` is set.

    Forms reuse a single status line: server-rendered errors land here on first
    paint, and the client script rewrites the same element after a submit.
    """
    if error:
        return f'<div id="msg" class="msg err">{escape(error)}</div>'
    return '<div id="msg" class="msg"></div>'


def safe_next(
    raw: Optional[str], *, default: str = "/", cookie_domain: Optional[str] = None
) -> str:
    """Return a same-origin path safe to redirect to, or ``default``.

    Guards against open-redirect: only local absolute paths are accepted —
    no scheme, no ``//host`` form, no control characters. This is applied to
    every ``?next=`` value before it reaches a page or a redirect.

    With ``cookie_domain`` (``[auth] cookie_domain``, #94), an ``https://`` URL on
    that host or one under it is accepted too, so sign-in on the parent host can
    return to an app on a sibling subdomain. Nothing else absolute is.

    >>> safe_next("https://a.apps.example.com/x", cookie_domain="apps.example.com")
    'https://a.apps.example.com/x'
    >>> safe_next("https://a.apps.example.com/x")
    '/'
    >>> safe_next("https://evil.example.com/", cookie_domain="apps.example.com")
    '/'
    """
    if not raw or not isinstance(raw, str):
        return default
    if cookie_domain and raw.lower().startswith("https://"):
        from enlace_auth.auth.cookie_policy import absolute_next_problem

        return default if absolute_next_problem(raw, cookie_domain) else raw
    if not raw.startswith("/") or raw.startswith("//") or raw.startswith("/\\"):
        return default
    if any(c in raw for c in ("\n", "\r", "\t", "\\")) or ":" in raw.split("?", 1)[0]:
        return default
    return raw


def render_forbidden_page(
    *, email: Optional[str], switch_url: str, lang: str = "en"
) -> str:
    """The 403 a signed-in user sees for a page their account may not open.

    Says who they are signed in as (a redirect to sign-in would read as "you
    are not signed in", which is false) and offers to switch account.
    """
    title = t(lang, "forbidden_title")
    who = (
        say_naming(lang, "forbidden_body", email=email)
        if email
        else say_naming(lang, "forbidden_nameless")
    )
    links = fill_template(
        '<a href="{switch_url}">{other}</a> &middot; <a href="/">{home}</a>',
        switch_url=switch_url,
        other=t(lang, "other_account"),
        home=t(lang, "home"),
    )
    body = f"<h1>{escape(title)}</h1><p>{who}</p><p>{links}</p>"
    return _page(title, body, lang=lang)


# --------------------------------------------------------------------------
# Sign-in
# --------------------------------------------------------------------------


#: For a notice above the sign-in form: the link keeps what follows a ``#``, as the form
#: does, and whoever starts at the field in focus is told of the notice.
_NOTICE_JS = """
document.addEventListener('DOMContentLoaded', () => {
  const again = document.getElementById('again');
  if (again) again.href = nextUrl(again.getAttribute('href'));
  const first = document.querySelector('[autofocus]');
  if (first) first.setAttribute('aria-describedby', 'why');
});
"""


def refused_notice(*, email: str, next_url: str, lang: str) -> str:
    """For :func:`render_login_page`: *email* is signed in, and the page asked for sent
    them back all the same (it is not for them, or it reads an older cookie, say)."""
    said = fill_template(
        '<p id="why">{said} <a id="again" href="{next_url}">{again}</a></p>'
        '<p class="muted">{else_}</p>',
        said=t(lang, "in_but_sent_back").format(email=email),
        next_url=next_url,
        again=t(lang, "try_page_again"),
        else_=t(lang, "sent_back_again"),
    )
    return f"{said}<script>{_NOTICE_JS}{_RELOAD_RESTORED_JS}</script>\n"


def several_accounts_notice(*, lang: str) -> str:
    """For :func:`render_login_page`: this browser held several accounts."""
    said = fill_template('<p id="why">{said}</p>', said=t(lang, "several_accounts"))
    return f"{said}<script>{_NOTICE_JS}</script>\n"


def render_login_page(
    *,
    next_url: str = "/",
    notice: str = "",
    error: Optional[str] = None,
    show_register_hint: bool = True,
    email_section: str = "",
    password_summary: Optional[str] = None,
    lang: str = "en",
    passkey_section: str = "",
    provider_section: str = "",
    head: str = "",
) -> str:
    """Render the sign-in form.

    Args:
        next_url: where to send the browser after a successful login. Already
            sanitized by the caller via :func:`safe_next`.
        notice: trusted markup shown first: why somebody who is signed in sees this
            (:func:`refused_notice`, :func:`several_accounts_notice`).
        error: optional error banner (e.g. a stale-session note).
        show_register_hint: whether to show the "ask an admin" footnote.
        email_section: trusted markup shown above the password form (the
            "continue with email" step from :mod:`enlace_auth.signup.pages`).
            When given, the password form folds under *password_summary* and
            the section carries its own sign-up note instead of the hint.
        lang: the page's language (:mod:`enlace_auth.signup.texts`).
        passkey_section: trusted markup shown first (the passkey button and
            autofill from :mod:`enlace_auth.passkeys.pages`).
        provider_section: trusted markup shown under the password form (the buttons
            of the outside providers, when no *email_section* holds them). It
            carries its own sign-up note too.
        head: trusted markup for the ``<head>`` (the link preview of the page
            asked for, from :mod:`enlace_auth.auth.link_previews`).
    """
    next_js = _js_string(next_url)

    def say(key: str) -> str:
        return escape(t(lang, key))

    hint = (
        f'<p class="muted">{say("note_closed")}</p>'
        if show_register_hint and not (email_section or provider_section)
        else ""
    )
    password_form = f"""<form id="f" autocomplete="on">
  <label for="email">{say("email")}</label>
  <input id="email" name="email" type="email" required autocomplete="username"
         {"" if email_section else "autofocus"}>
  <label for="password">{say("password")}</label>
  {_password_input(id="password", autocomplete="current-password", lang=lang)}
  <button id="submit" type="submit">{say("verify")}</button>
</form>"""
    if email_section:
        summary = escape(password_summary or t(lang, "or_password"))
        password_form = (
            f'<details class="pw-alt"><summary>{summary}</summary>'
            f"{password_form}</details>"
        )
    body = f"""<div class="card">
<h1>{say("sign_in_title")}</h1>
<p class="sub">{say("sign_in_sub")}</p>
{notice}{passkey_section}
{email_section}
{password_form}
{_msg_div(error)}
{provider_section}
<div class="nav">
  <a href="/auth/forgot-password">{say("forgot")}</a>
  <a href="/">{say("back_to_apps")}</a>
</div>
{hint}
</div>
<script>
{_CSRF_JS}
{_PW_TOGGLE_JS}
{_NEXT_JS}
{_texts_js(lang, "signing_in", "sign_in_failed", "verify", about=("passwords",))}
const NEXT = {next_js};
const f = document.getElementById('f');
const msg = document.getElementById('msg');
const submit = document.getElementById('submit');
f.addEventListener('submit', async (e) => {{
  e.preventDefault();
  msg.className = 'msg'; submit.disabled = true; submit.textContent = T.signing_in;
  try {{
    const res = await postJSON('/auth/login', {{
      email: document.getElementById('email').value.trim(),
      password: document.getElementById('password').value,
    }});
    if (res.ok) {{ window.location.assign(nextUrl(NEXT)); return; }}
    msg.textContent = refused(res, T.sign_in_failed);
    msg.className = 'msg err';
  }} catch (err) {{
    msg.textContent = why(err);
    msg.className = 'msg err';
  }}
  submit.disabled = false; submit.textContent = T.verify;
}});
</script>"""
    return _page(t(lang, "sign_in_title"), body, lang=lang, head=head)


# --------------------------------------------------------------------------
# Shared-password sign-in (protected:shared apps)
# --------------------------------------------------------------------------


def render_shared_login_page(
    *,
    app: str,
    next_url: str = "/",
    error: Optional[str] = None,
    lang: str = "en",
) -> str:
    """Render the shared-password form for a ``protected:shared`` app.

    Unlike :func:`render_login_page` this asks for a single shared password
    (no email) and posts to ``/auth/shared-login`` with the ``app`` id, so a
    browser hitting a password-gated app with no frontend has something to
    fill in.

    Args:
        app: the app id whose shared password is being entered. Shown to the
            user and threaded into the POST body.
        next_url: where to send the browser after success. Already sanitized
            by the caller via :func:`safe_next`.
        error: optional error banner.
        lang: the page's language.
    """

    def say(key: str) -> str:
        return escape(t(lang, key))

    app_js = escape(app, quote=True)
    next_js = _js_string(next_url)
    app_disp = escape(app)
    body = f"""<div class="card">
<h1>{say("shared_title")}</h1>
<p class="sub"><code>{app_disp}</code> {say("shared_sub")}</p>
<form id="f">
  <label for="password">{say("password")}</label>
  <input id="password" name="password" type="password" required autofocus
         autocomplete="current-password">
  <button id="submit" type="submit">{say("go_on")}</button>
</form>
{_msg_div(error)}
<div class="nav">
  <a href="/">{say("back_to_apps")}</a>
</div>
</div>
<script>
{_CSRF_JS}
{_NEXT_JS}
{_texts_js(lang, "checking", "sign_in_failed", "go_on", about=("passwords",))}
const APP = "{app_js}";
const NEXT = {next_js};
const f = document.getElementById('f');
const msg = document.getElementById('msg');
const submit = document.getElementById('submit');
f.addEventListener('submit', async (e) => {{
  e.preventDefault();
  msg.className = 'msg'; submit.disabled = true; submit.textContent = T.checking;
  try {{
    const res = await postJSON('/auth/shared-login', {{
      app: APP,
      password: document.getElementById('password').value,
    }});
    if (res.ok) {{ window.location.assign(nextUrl(NEXT)); return; }}
    msg.textContent = refused(res, T.sign_in_failed);
    msg.className = 'msg err';
  }} catch (err) {{
    msg.textContent = why(err);
    msg.className = 'msg err';
  }}
  submit.disabled = false; submit.textContent = T.go_on;
}});
</script>"""
    return _page(t(lang, "shared_title"), body, lang=lang)


# --------------------------------------------------------------------------
# Forgot password — request a reset link
# --------------------------------------------------------------------------


def render_forgot_page(
    *,
    error: Optional[str] = None,
    email_delivery_configured: bool = True,
    lang: str = "en",
) -> str:
    """Render the "request a password-reset link" form.

    Args:
        error: optional error banner.
        email_delivery_configured: whether the platform has a mail sender
            wired. When it does not, the page says so and points at the admin
            instead of inviting the user to watch an inbox nothing will arrive
            in. This is a property of the deployment, not of any account, so
            showing it leaks nothing about who is registered — the *submit*
            response stays identical either way.
        lang: the page's language.
    """

    def say(key: str) -> str:
        return escape(t(lang, key))

    if not email_delivery_configured:
        return render_notice_page(
            title=t(lang, "reset_title"),
            heading=t(lang, "reset_no_mail"),
            message=t(lang, "reset_no_mail_body"),
            links=[(t(lang, "back"), "/auth/login", True)],
            lang=lang,
        )
    keys = ("sending", "reset_sent", "reset_refused", "reset_send")
    texts = _texts_js(lang, *keys, about=("passwords",))
    body = f"""<div class="card">
<h1>{say("reset_title")}</h1>
<p class="sub">{say("reset_sub")}</p>
<form id="f">
  <label for="email">{say("email")}</label>
  <input id="email" name="email" type="email" required autocomplete="username"
         autofocus>
  <button id="submit" type="submit">{say("reset_send")}</button>
</form>
{_msg_div(error)}
<div class="nav">
  <a href="/auth/login">{say("back")}</a>
</div>
</div>
<script>
{_CSRF_JS}
{texts}
const f = document.getElementById('f');
const msg = document.getElementById('msg');
const submit = document.getElementById('submit');
f.addEventListener('submit', async (e) => {{
  e.preventDefault();
  msg.className = 'msg'; submit.disabled = true; submit.textContent = T.sending;
  try {{
    const res = await postJSON('/auth/password-reset/request', {{
      email: document.getElementById('email').value.trim(),
    }});
    if (res.ok) {{
      msg.textContent = T.reset_sent;
      msg.className = 'msg ok';
      f.style.display = 'none';
    }} else {{
      msg.textContent = refused(res, T.reset_refused);
      msg.className = 'msg err';
      submit.disabled = false; submit.textContent = T.reset_send;
    }}
  }} catch (err) {{
    msg.textContent = why(err);
    msg.className = 'msg err';
    submit.disabled = false; submit.textContent = T.reset_send;
  }}
}});
</script>"""
    return _page(t(lang, "reset_title"), body, lang=lang)


# --------------------------------------------------------------------------
# Reset password — set a new one from a token
# --------------------------------------------------------------------------


def render_reset_page(
    *, token: str, error: Optional[str] = None, lang: str = "en"
) -> str:
    """Render the "set a new password" form for a reset ``token``, in *lang*."""

    def say(key: str) -> str:
        return escape(t(lang, key))

    token_js = escape(token, quote=True)
    pw_field = _password_input(
        id="pw",
        autocomplete="new-password",
        extra=f' minlength="{MIN_PASSWORD_LEN}" autofocus',
        lang=lang,
    )
    pw2_field = _password_input(
        id="pw2",
        autocomplete="new-password",
        extra=f' minlength="{MIN_PASSWORD_LEN}"',
        lang=lang,
    )
    texts = _texts_js(
        lang,
        *("choose_differ", "too_short", "changing", "choose_done"),
        *("choose_failed", "choose_set"),
        about=("passwords",),
        min=MIN_PASSWORD_LEN,
    )
    body = f"""<div class="card">
<h1>{say("choose_title")}</h1>
<p class="sub">{say("choose_sub")}</p>
<form id="f">
  <label for="pw">{say("new_password")}</label>
  {pw_field}
  <label for="pw2">{say("repeat_password")}</label>
  {pw2_field}
  <button id="submit" type="submit">{say("choose_set")}</button>
</form>
{_msg_div(error)}
<div id="kept" hidden>
  <p>{say("kept_count")} <strong id="kept-n"></strong>. {say("kept_body")}</p>
  <div class="actions"><a class="btn" href="/">{say("go_on")}</a></div>
</div>
<div class="nav">
  <a href="/auth/login">{say("back")}</a>
</div>
</div>
<script>
{_CSRF_JS}
{_PW_TOGGLE_JS}
{texts}
const TOKEN = "{token_js}";
const f = document.getElementById('f');
const msg = document.getElementById('msg');
const submit = document.getElementById('submit');
f.addEventListener('submit', async (e) => {{
  e.preventDefault();
  const pw = document.getElementById('pw').value;
  const pw2 = document.getElementById('pw2').value;
  msg.className = 'msg';
  if (pw !== pw2) {{
    msg.textContent = T.choose_differ;
    msg.className = 'msg err'; return;
  }}
  if ([...pw].length < {MIN_PASSWORD_LEN}) {{
    msg.textContent = T.too_short;
    msg.className = 'msg err'; return;
  }}
  submit.disabled = true; submit.textContent = T.changing;
  try {{
    const res = await postJSON('/auth/password-reset/confirm', {{
      token: TOKEN, new_password: pw,
    }});
    if (res.ok) {{
      msg.textContent = T.choose_done;
      msg.className = 'msg ok';
      f.style.display = 'none';
      // A new password removes no passkey: say so, and give time to read it.
      const kept = res.body.passkeys_kept || 0;
      if (kept) {{
        document.getElementById('kept-n').textContent = kept;
        document.getElementById('kept').hidden = false;
      }} else setTimeout(() => window.location.assign('/'), 1200);
    }} else {{
      msg.textContent = refused(res, T.choose_failed);
      msg.className = 'msg err';
      submit.disabled = false; submit.textContent = T.choose_set;
    }}
  }} catch (err) {{
    msg.textContent = why(err);
    msg.className = 'msg err';
    submit.disabled = false; submit.textContent = T.choose_set;
  }}
}});
</script>"""
    return _page(t(lang, "choose_title"), body, lang=lang)


# --------------------------------------------------------------------------
# Account — sign out, change your own password
# --------------------------------------------------------------------------


def account_url(next_url: str = "/") -> str:
    """The account page's own URL, keeping *next_url* (already :func:`safe_next`).

    >>> account_url(), account_url("/app/?a=1&b=2")
    ('/auth/account', '/auth/account?next=%2Fapp%2F%3Fa%3D1%26b%3D2')
    """
    if next_url == "/":
        return "/auth/account"
    return "/auth/account?next=" + quote(next_url, safe="")


def render_account_page(
    *,
    email: str,
    error: Optional[str] = None,
    extra_section: str = "",
    username_url: Optional[str] = None,
    next_url: str = "/",
    lang: str = "en",
) -> str:
    """Render the signed-in user's account page: "Sign out" and "change my password".

    *lang* is its language (:mod:`enlace_auth.signup.texts`), and *extra_section*'s.

    *next_url* is where "Sign out" leaves for, already sanitized by the caller
    via :func:`safe_next`. The script replaces the page in the history; an earlier
    visit further back is kept from showing the signed-out person's account by the
    :data:`PRIVATE_PAGE_HEADERS`, and in a browser that restores the page anyway, by
    the reload on ``pageshow``.

    *extra_section* is trusted markup appended as a second card (the account
    deletion step from :mod:`enlace_auth.signup.pages`). *username_url* adds a
    "Your username" link (the platform's choose-your-username page, given without a
    query: ``?next=`` is added to it) that comes back here.

    Posts to ``/auth/me/password``, which requires the *current* password —
    so this page is safe to leave reachable on a shared machine: possession of
    a live session alone doesn't let someone change the password out from
    under the owner.
    """

    def say(key: str) -> str:
        return escape(t(lang, key))

    who = fill_template(
        '<p class="sub">{who}</p>', who=t(lang, "signed_in_as", email=email)
    )
    old_field = _password_input(id="old", autocomplete="current-password", lang=lang)
    new = dict(
        autocomplete="new-password",
        extra=f' minlength="{MIN_PASSWORD_LEN}"',
        lang=lang,
    )
    pw_field = _password_input(id="pw", **new)
    pw2_field = _password_input(id="pw2", **new)
    username_link = (
        fill_template(
            '\n  <a href="{url}?next={back}">{label}</a>',
            label=t(lang, "your_username"),
            url=username_url,
            back=quote(account_url(next_url), safe=""),
        )
        if username_url
        else ""
    )
    keys = ("sign_out_failed", "sign_out_not_sent", "sign_out_no_answer", "mismatch")
    keys += ("too_short", "changing", "changed", "change", "change_failed")
    keys += ("change_no_answer",)
    texts = _texts_js(lang, *keys, about=("passwords",), min=MIN_PASSWORD_LEN)
    body = f"""<div class="card">
<h1>{say("account_title")}</h1>
{who}
<div class="actions">
  <button id="signout" class="quiet" type="button">{say("sign_out")}</button>
</div>
<div id="signout-msg" class="msg" role="alert"></div>
<h2>{say("change_title")}</h2>
<form id="f">
  <label for="old">{say("old_password")}</label>
  {old_field}
  <label for="pw">{say("new_password")}</label>
  {pw_field}
  <label for="pw2">{say("repeat_password")}</label>
  {pw2_field}
  <button id="submit" type="submit">{say("change")}</button>
</form>
{_msg_div(error)}
<div class="nav">
  <a href="/">{say("back_to_apps")}</a>{username_link}
</div>
</div>
{extra_section}
<script>
{_CSRF_JS}
{_PW_TOGGLE_JS}
{texts}
{_RELOAD_RESTORED_JS}
const NEXT = {_js_string(next_url)};
const signout = document.getElementById('signout');
const signoutMsg = document.getElementById('signout-msg');
signout.addEventListener('click', async () => {{
  signoutMsg.className = 'msg'; signout.disabled = true;
  try {{
    const res = await postJSON('/auth/logout', {{}});
    if (res.ok) {{ window.location.replace(NEXT); return; }}
    signoutMsg.textContent = refused(res, T.sign_out_failed);
  }} catch (err) {{
    // No answer: the session may be over all the same. Else it was never asked for.
    signoutMsg.textContent =
      err instanceof TypeError ? T.sign_out_no_answer : T.sign_out_not_sent;
  }}
  signoutMsg.className = 'msg err'; signout.disabled = false; signout.focus();
}});
const f = document.getElementById('f');
const msg = document.getElementById('msg');
const submit = document.getElementById('submit');
f.addEventListener('submit', async (e) => {{
  e.preventDefault();
  const old = document.getElementById('old').value;
  const pw = document.getElementById('pw').value;
  const pw2 = document.getElementById('pw2').value;
  msg.className = 'msg';
  if (pw !== pw2) {{
    msg.textContent = T.mismatch;
    msg.className = 'msg err'; return;
  }}
  if ([...pw].length < {MIN_PASSWORD_LEN}) {{
    msg.textContent = T.too_short;
    msg.className = 'msg err'; return;
  }}
  submit.disabled = true; submit.textContent = T.changing;
  try {{
    const res = await postJSON('/auth/me/password', {{
      old_password: old, new_password: pw,
    }});
    if (res.ok) {{
      msg.textContent = T.changed;
      msg.className = 'msg ok';
      f.style.display = 'none';
    }} else {{
      msg.textContent = refused(res, T.change_failed);
      msg.className = 'msg err';
      submit.disabled = false; submit.textContent = T.change;
    }}
  }} catch (err) {{
    msg.textContent = err instanceof TypeError ? T.change_no_answer : why(err);
    msg.className = 'msg err';
    submit.disabled = false; submit.textContent = T.change;
  }}
}});
</script>"""
    return _page(t(lang, "account_title"), body, lang=lang)


# --------------------------------------------------------------------------
# Generic notice page (errors, confirmations)
# --------------------------------------------------------------------------


def render_notice_page(
    *,
    title: str,
    heading: str,
    message: str,
    links: list[tuple[str, str, bool]],
    wide: bool = False,
    lang: str = "en",
) -> str:
    """Render a centered notice card.

    Args:
        title: ``<title>`` text.
        heading: the card's ``<h1>``.
        message: a sentence or two of explanation (HTML-escaped here).
        links: ``(label, href, is_primary)`` tuples rendered as a row of
            actions; primary links get the filled-button style.
        wide: use the wider card (for longer content).
        lang: the language of these words.
    """
    link_html = " ".join(
        (
            f'<a class="btn" href="{escape(href, quote=True)}">{escape(label)}</a>'
            if primary
            else f'<a href="{escape(href, quote=True)}">{escape(label)}</a>'
        )
        for label, href, primary in links
    )
    cls = "card wide" if wide else "card"
    body = f"""<div class="{cls}">
<h1>{escape(heading)}</h1>
<p style="text-align:center">{escape(message)}</p>
<div class="actions">{link_html}</div>
</div>"""
    return _page(title, body, lang=lang)
