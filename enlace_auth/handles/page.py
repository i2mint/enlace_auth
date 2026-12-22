"""The platform's "choose your username" page, for apps without their own step.

``GET /auth/handles/choose?next=<path>`` serves it (see
:func:`~enlace_auth.handles.routes.make_handle_router`); an app sends a signed-in
person there while ``GET /auth/handles/me`` says ``chosen: false``, and gets them
back at *next*. ``/auth/account`` links to it ("Your username") for renames.

It follows the username-ux pattern: the default prefilled with where it came from,
an ``@`` preview, the availability check as you type (debounced, stale replies
dropped, one ``role="status"`` line tied to the field), up to three suggestions as
buttons, and one primary button that says what it does ("Continue as @name").
The rules live on the server: the page prints the server's words. Same shell and
stylesheet as the other auth pages (:mod:`enlace_auth.auth.pages`), no build step.
"""

from __future__ import annotations

from importlib.resources import files

from enlace_auth.auth.pages import (
    _CSRF_JS,
    _NEXT_JS,
    _RELOAD_RESTORED_JS,
    _js_string,
    _page,
    _said_js,
    fill_template,
)
from enlace_auth.handles.texts import texts_for

__all__ = ["CHECK_DEBOUNCE_MS", "render_choose_page"]

#: Milliseconds after the last keystroke before the availability check runs.
CHECK_DEBOUNCE_MS = 350

_EXTRA_CSS = """
<style>
.at{display:flex;align-items:center;gap:6px}
.at span{color:#8a90a0;font-size:17px}
.verdict{min-height:1.5em;margin:8px 0 0;font-size:14px;color:#8a90a0}
.verdict.ok{color:#a4e8c0}.verdict.err{color:#ffb4b4}
.sugg{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.sugg button{width:auto;margin:0;padding:6px 12px;font-size:14px;font-weight:500;
  background:transparent;color:#e6e8eb;border:1px solid #2a2e38}
.sugg button:hover{border-color:#7cc4ff;background:transparent}
.note{background:#13202e;border:1px solid #2a4060;border-radius:8px;padding:9px 12px;
  font-size:14px;color:#c4d8f0;margin:0 0 14px}
button[aria-disabled=true]{opacity:.6;cursor:default}
</style>
"""

_BODY = """<div class="card">
<h1 id="title">{title}</h1>
<p class="sub">{sub}</p>
<div id="note" class="note" hidden></div>
<form id="f" novalidate>
  <label for="h">{username}</label>
  <div class="at"><span aria-hidden="true">@</span>
    <input id="h" name="handle" autocapitalize="none" autocorrect="off"
      spellcheck="false" autocomplete="off" aria-describedby="verdict" disabled>
  </div>
  <p id="verdict" class="verdict" role="status">{loading}</p>
  <div id="sugg" class="sugg"></div>
  <button id="go" type="submit" aria-disabled="true">{go_on}</button>
  <p id="rename" class="muted" hidden></p>
</form>
<div class="nav"><a id="skip" href="/">{not_now}</a></div>
</div>"""


def render_choose_page(
    *,
    next_url: str = "/",
    cooldown_days: float = 30,
    whose: str = "",
    lang: str = "en",
) -> str:
    """The "choose your username" page; *next_url* (already made safe with
    :func:`~enlace_auth.auth.pages.safe_next`) is where it returns to;
    *cooldown_days* is said on the rename view; *whose* tells the account from any
    other of the platform without naming it, so a name left unsaved is shown again to
    the account that typed it only. *lang* is the page's language.

    >>> html = render_choose_page(next_url="/app/?a=1&b=2")
    >>> '"/app/?a=1\\\\u0026b=2"' in html and 'role="status"' in html
    True
    """
    template = (files("enlace_auth.handles") / "data" / "choose_page.js").read_text(
        encoding="utf-8"
    )
    texts = texts_for(lang)
    shown = ("title", "sub", "username", "loading", "go_on", "not_now")
    body = fill_template(_BODY, **{k: texts[k] for k in shown})
    script = (
        "<script>\n"
        + _RELOAD_RESTORED_JS
        + (
            template.replace("__CSRF__", _CSRF_JS)
            .replace("__NEXT__", _NEXT_JS)
            .replace("__DEBOUNCE__", str(CHECK_DEBOUNCE_MS))
            .replace("__COOLDOWN_DAYS__", str(max(0, round(cooldown_days))))
            .replace("__WHOSE__", _js_string(whose))
            .replace("__SAID__", _said_js(lang, texts, "handles"))
            # last, so text inside next_url is never taken for a placeholder
            .replace("__NEXT_URL__", _js_string(next_url))
        )
        + "</script>"
    )
    return _page(texts["title"], _EXTRA_CSS + body + script, lang=lang)
