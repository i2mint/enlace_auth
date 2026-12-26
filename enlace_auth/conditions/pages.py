"""The two pages of conditions: what is asked before an app opens, and what was.

Every box starts empty, and each condition has its own. What is only offered stands
apart, and "Continue" works without it. A box carries the hashes of the words beside it,
so what is recorded is what was on the screen.
"""

from __future__ import annotations

import json
from typing import Any, Iterable, Mapping, Optional

from enlace_auth.auth.pages import (
    _CSRF_JS,
    _NEXT_JS,
    _RELOAD_RESTORED_JS,
    _js_string,
    _page,
    fill_template,
)

_EN = {
    "ask_title": "Before you continue",
    "ask_intro": "Read this, then tick each box to accept it.",
    "ask_connector": "To connect an application to {connector}, read this, then tick each box to accept it.",
    "ask_unnamed": "To connect this application, read this, then tick each box to accept it.",
    "again": "This has changed since you accepted it.",
    "offer_title": "Your choice",
    "offer_intro": "You can continue without these.",
    "accept": "I accept",
    "read": "I have read this",
    "agree": "I agree",
    "continue": "Continue",
    "not_now": "Not now",
    "not_connect": "Don't connect",
    "changed": "This page is out of date. Loading it again…",
    "failed": "That did not work. Please try again.",
    "slow": "Too many tries. Wait an hour, then open the page again.",
    "changed_here": "These words have changed. Please read them again.",
    "take_back_any": "You can take this back at any time, on the page /auth/conditions.",
    "take_back_once": "Until it is done, you can take this back on the page /auth/conditions.",
    "old_title": "This page is out of date",
    "old_body": "Open the page you wanted again: it asks what is still to accept.",
    "other_title": "This was asked of another account",
    "other_body": "Continue with the account signed in here, or go to it to sign out.",
    "home": "Home",
    "mine_title": "What you accepted",
    "mine_none": "You have not been asked to accept anything.",
    "accepted_on": "Accepted on {day}, version {version}.",
    "on_paper": "Signed on paper on {day}, version {version}.",
    "paper_recorded": "Recorded here by an administrator on {day}.",
    "wrong_paper": "If you did not sign this, or something in it is wrong, tell whoever runs this site.",
    "no_details": "Accepted. When and how cannot be shown now.",
    "only_once": "For this one time only: {action}",
    "each_time": "Asked each time.",
    "not_used": "Accepted, and not used yet.",
    "taken_back": "Taken back on {day}.",
    "one_act": "Accepted on {day}, version {version}: {action}",
    "earlier": "All of them ({count})",
    "no_acts": "When and for what cannot be shown now.",
    "lapsed": "Not accepted now.",
    "withdraw": "Withdraw",
    "account": "Your account",
}
_FR = {
    "ask_title": "Avant de continuer",
    "ask_intro": "Lisez ce qui suit, puis cochez chaque case pour l'accepter.",
    "ask_connector": "Pour connecter une application à {connector}, lisez ce qui suit, puis cochez chaque case pour l'accepter.",
    "ask_unnamed": "Pour connecter cette application, lisez ce qui suit, puis cochez chaque case pour l'accepter.",
    "again": "Ce texte a changé depuis que vous l'avez accepté.",
    "offer_title": "À vous de choisir",
    "offer_intro": "Vous pouvez continuer sans accepter ce qui suit.",
    "accept": "J'accepte",
    "read": "J'ai lu ce texte",
    "agree": "Je suis d'accord",
    "continue": "Continuer",
    "not_now": "Plus tard",
    "not_connect": "Ne pas connecter",
    "changed": "Cette page n'est plus à jour. Elle se recharge…",
    "failed": "Cela n'a pas fonctionné. Réessayez.",
    "slow": "Trop d'essais. Attendez une heure, puis rouvrez la page.",
    "changed_here": "Ce texte a changé. Relisez-le.",
    "take_back_any": "Vous pouvez revenir sur ce choix à tout moment, sur la page /auth/conditions.",
    "take_back_once": "Tant que ce n'est pas fait, vous pouvez revenir sur ce choix sur la page /auth/conditions.",
    "old_title": "Cette page n'est plus à jour",
    "old_body": "Rouvrez la page voulue : elle demande ce qui reste à accepter.",
    "other_title": "Ceci a été demandé à un autre compte",
    "other_body": (
        "Continuez avec le compte connecté ici, ou ouvrez-le pour vous déconnecter."
    ),
    "home": "Accueil",
    "mine_title": "Ce que vous avez accepté",
    "mine_none": "On ne vous a rien demandé d'accepter.",
    "accepted_on": "Accepté le {day}, version {version}.",
    "on_paper": "Signé sur papier le {day}, version {version}.",
    "paper_recorded": "Enregistré ici par un administrateur le {day}.",
    "wrong_paper": "Si vous n'avez pas signé ceci, ou si quelque chose est inexact, dites-le au responsable de ce site.",
    "no_details": "Accepté. La date et la manière ne peuvent pas être affichées pour l'instant.",
    "only_once": "Pour cette fois seulement : {action}",
    "each_time": "Demandé à chaque fois.",
    "not_used": "Accepté, et pas encore utilisé.",
    "taken_back": "Retiré le {day}.",
    "one_act": "Accepté le {day}, version {version} : {action}",
    "earlier": "Tout afficher ({count})",
    "no_acts": "Les dates et ce que vous avez accepté ne peuvent pas être affichés pour l'instant.",
    "lapsed": "Non accepté à ce jour.",
    "withdraw": "Retirer",
    "account": "Votre compte",
}
#: How many acts the page lists for what is asked each time; ``/mine`` has them all.
_ACTS_SHOWN = 20
_LABEL_OF_KIND = {"agreement": "accept", "notice": "read", "purpose": "agree"}

_STYLE = """<style>
.cond{border:1px solid #8884;border-radius:8px;padding:.75rem 1rem;margin:0 0 1rem}
.cond h2{font-size:1.05rem;margin:0 0 .5rem;text-align:left}
.cond .words{white-space:pre-wrap;overflow-wrap:anywhere;max-height:40vh;overflow:auto;
  margin:0 0 .75rem}
.cond label{display:flex;gap:.6rem;align-items:center;min-height:44px;margin:0;
  font-size:1rem;color:inherit;cursor:pointer}
.cond input[type=checkbox]{width:1.25rem;height:1.25rem;margin:0;flex:none}
.later{margin-top:1rem}
</style>"""


def texts(lang: str) -> dict[str, str]:
    """The words of these pages in a language (English when there are none)."""
    return _FR if lang == "fr" else _EN


def label_of(shown: Mapping[str, Any], *, lang: str) -> str:
    """What the box of a condition says: its own label, or the one of its kind."""
    return shown["label"] or texts(lang)[_LABEL_OF_KIND[shown["kind"]]]


def screen_texts(lang: str, *, action: Optional[str]) -> dict[str, Optional[str]]:
    """The sentences around the boxes, for a page that shows them itself. ``once`` says
    for which *action* it is asked, when it is for one."""
    say = texts(lang)
    return {
        "title": say["ask_title"],
        "intro": say["ask_intro"],
        "changed": say["changed_here"],
        "once": say["only_once"].format(action=action) if action else None,
        "take_back": say["take_back_once" if action else "take_back_any"],
        **{
            name: say[name]
            for name in (
                *("again", "offer_title", "offer_intro", "continue", "not_now"),
                *("failed", "slow"),
            )
        },
    }


def _box(shown: Mapping[str, Any], *, lang: str, required: bool, again: bool) -> str:
    """One condition: its words, and a box of its own."""
    say = texts(lang)
    sent = {
        k: shown[k]
        for k in (
            "condition",
            "version",
            "locale",
            "content_hash",
            "presentation_hash",
        )
    }
    changed = shown.get("change_summary") if again else None
    note = (
        fill_template(
            "<p><strong>{again}</strong> {what}</p>",
            again=say["again"],
            what=changed or "",
        )
        if again
        else ""
    )
    return (
        fill_template(
            '<section class="cond" lang="{lang}"><h2 id="title-{condition}">{title}</h2>',
            lang=shown["locale"],
            condition=shown["condition"],
            title=shown["title"] or shown["condition"],
        )
        + note
        + fill_template(
            '<div class="words" tabindex="0">{text}</div>'
            '<label><input type="checkbox" aria-describedby="title-{condition}"'
            ' data-shown="{sent}"',
            condition=shown["condition"],
            text=shown["text"],
            sent=json.dumps(sent),
        )
        + (" required" if required else ' data-offer="1"')
        + fill_template(
            "><span>{label}</span></label></section>",
            label=label_of(shown, lang=lang),
        )
    )


def render_ask_page(
    *,
    lang: str,
    ask: str,
    required: Iterable[tuple[Mapping[str, Any], bool]],
    offered: Iterable[tuple[Mapping[str, Any], bool]],
    next_url: str,
    connector: Optional[str] = None,
    not_now: Optional[str] = None,
    action: Optional[str] = None,
) -> str:
    """The page the gate sends to; ``required`` and ``offered`` pair what to show with
    "again".

    On the way to a connector it says so, with the name of the *connector* if it has
    one, and whoever would rather not goes to *not_now*, which tells the application.
    What is asked for one *action* says which.
    """
    say = texts(lang)
    boxes = "".join(_box(s, lang=lang, required=True, again=a) for s, a in required)
    offers = "".join(_box(s, lang=lang, required=False, again=a) for s, a in offered)
    if offers:
        offers = (
            fill_template(
                "<h2>{title}</h2><p>{intro}</p>",
                title=say["offer_title"],
                intro=say["offer_intro"],
            )
            + offers
        )
    if connector:
        intro = say["ask_connector"].format(connector=connector)
    else:
        intro = say["ask_unnamed" if not_now else "ask_intro"]
    head = fill_template(
        "<h1>{title}</h1><p>{intro}</p>", title=say["ask_title"], intro=intro
    )
    if action:
        head += fill_template(
            "<p><strong>{once}</strong></p>",
            once=say["only_once"].format(action=action),
        )
    foot = fill_template(
        '<button id="go" type="submit">{go}</button></form>'
        '<div id="msg" class="msg" role="status"></div>'
        '<p class="later"><a href="{not_now}">{later}</a></p>',
        go=say["continue"],
        not_now=not_now or "/",
        later=say["not_connect" if not_now else "not_now"],
    )
    said = _js_string(json.dumps({k: say[k] for k in ("changed", "failed", "slow")}))
    script = f"""<script>
{_CSRF_JS}
{_RELOAD_RESTORED_JS}
{_NEXT_JS}
(function(){{
const T = JSON.parse({said});
const ASK = {_js_string(ask)}, NEXT = {_js_string(next_url)};
const form = document.getElementById('f'), go = document.getElementById('go');
const msg = document.getElementById('msg');
function say(text, cls){{
  msg.textContent = text; msg.className = 'msg ' + (cls || '');
}}
form.addEventListener('submit', async (e) => {{
  e.preventDefault(); go.disabled = true; say('');
  const boxes = [...form.querySelectorAll('input[data-shown]')];
  const shown = (b) => JSON.parse(b.dataset.shown);
  let res;
  try {{
    res = await postJSON('/auth/conditions/accept', {{
      ask: ASK,
      accepted: boxes.filter((b) => b.checked).map(shown),
      declined: boxes.filter((b) => b.dataset.offer && !b.checked)
        .map((b) => shown(b).condition),
    }});
  }} catch (_) {{ res = {{ok: false, status: 0}}; }}
  if (res.ok) {{ window.location.replace(nextUrl(NEXT)); return; }}
  if (res.status === 409 || res.status === 401) {{
    say(T.changed); setTimeout(() => window.location.reload(), 1200); return;
  }}
  if (res.status === 429) {{ say(T.slow, 'err'); return; }}
  say(T.failed, 'err'); go.disabled = false;
}});
}})();
</script>"""
    body = (
        f'{_STYLE}<div class="card wide">{head}<form id="f">{boxes}{offers}{foot}</div>'
        + script
    )
    return _page(say["ask_title"], body, lang=lang)


def _where_it_stands(c: Mapping[str, Any], say: Mapping[str, str]) -> Iterable[str]:
    """The lines on whether a condition is accepted now, and since when."""
    if c["each_time"]:
        yield say["each_time"]
        if c["accepted"]:
            yield say["not_used"]
        elif c["taken_back_at"]:
            yield say["taken_back"].format(day=c["taken_back_at"][:10])
        if c["acts"] is None:
            yield say["no_acts"]
    elif not c["accepted"]:
        yield say["lapsed"]
    elif here := c["accepted_here"]:
        yield say["accepted_on"].format(day=here["at"][:10], version=here["version"])
    elif c["papers"] is None:
        yield say["no_details"]


def _what_was_said(c: Mapping[str, Any], say: Mapping[str, str]) -> Iterable[str]:
    """The lines on one condition: where it stands, the last acts it was accepted for,
    then what was recorded for them."""
    yield from _where_it_stands(c, say)
    for act in (c["acts"] or ())[:_ACTS_SHOWN]:
        yield say["one_act"].format(
            day=act["at"][:10], version=act["version"], action=act["action"] or "?"
        )
    for paper in c["papers"] or ():
        signed = say["on_paper"].format(
            day=paper["signed_on"], version=paper["version"]
        )
        when = paper["recorded_at"]  # an imported one need not say
        recorded = when and say["paper_recorded"].format(day=when[:10])
        yield " ".join(filter(None, (signed, recorded)))
    if c["papers"]:
        yield say["wrong_paper"]


def render_mine_page(*, lang: str, mine: Iterable[Mapping[str, Any]]) -> str:
    """What the signed-in account accepted, with a button to take back what can be."""
    say = texts(lang)
    items = ""
    for c in mine:
        items += fill_template(
            '<section class="cond"><h2>{title}</h2>', title=c["title"] or c["condition"]
        )
        for line in _what_was_said(c, say):
            items += fill_template("<p>{line}</p>", line=line)
        if len(c["acts"] or ()) > _ACTS_SHOWN:
            items += fill_template(
                '<p><a href="/auth/conditions/mine">{all}</a></p>',
                all=say["earlier"].format(count=len(c["acts"])),
            )
        if c["accepted"] and c["revocable"]:
            items += fill_template(
                '<button type="button" data-condition="{id}">{withdraw}</button>',
                id=c["condition"],
                withdraw=say["withdraw"],
            )
        items += "</section>"
    head = fill_template("<h1>{title}</h1>", title=say["mine_title"])
    none = fill_template("<p>{none}</p>", none=say["mine_none"])
    foot = fill_template(
        '<div id="msg" class="msg" role="status"></div>'
        '<p><a href="/auth/account">{account}</a></p>',
        account=say["account"],
    )
    script = f"""<script>
{_CSRF_JS}
{_RELOAD_RESTORED_JS}
document.querySelectorAll('button[data-condition]').forEach((b) => {{
  b.addEventListener('click', async () => {{
    b.disabled = true;
    let res;
    try {{
      res = await postJSON('/auth/conditions/withdraw',
        {{condition: b.dataset.condition}});
    }} catch (_) {{ res = {{ok: false}}; }}
    if (res.ok) {{ window.location.reload(); return; }}
    const msg = document.getElementById('msg');
    msg.textContent = res.status === 429 ? {_js_string(say["slow"])}
      : {_js_string(say["failed"])};
    msg.className = 'msg err';
    b.disabled = false;
  }});
}});
</script>"""
    return _page(
        say["mine_title"],
        f'{_STYLE}<div class="card wide">{head}{items or none}{foot}</div>{script}',
        lang=lang,
    )
