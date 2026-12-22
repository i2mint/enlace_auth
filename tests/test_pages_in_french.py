"""The sign-in, password, account, username and passkey pages in the browser's language,
down to what the server refuses with.

Three nets. What a person can read of a page opened in French is made of the French
sentences of the tables, and nothing else. No script holds a sentence, or shows one of
the server's as it came. And every sentence the code can refuse with on these pages has
its translation, found by reading the code, so a new or reworded one fails here.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

import pytest

import enlace_auth
from enlace_auth.auth.pages import _said_js
from enlace_auth.auth.passwords import hash_password
from enlace_auth.auth.reset_tokens import mint_reset_token
from enlace_auth.auth.step_up import StepUpError, StepUpProofs, audience_key
from enlace_auth.handles import texts as handles_texts
from enlace_auth.passkeys import texts as passkeys_texts
from enlace_auth.passkeys.pages import render_confirm_section
from enlace_auth.signup import texts
from enlace_auth.signup.pages import render_email_section, render_link_page
from enlace_auth.stores.backends import make_file_store_factory
from tests import test_oauth_server as connector
from tests.test_account_sign_out import (  # noqa: F401
    _EMAIL,
    _EVERY_CARD,
    _signed_in,
    make_client,
)

FRENCH = {"Accept-Language": "fr-CH, fr;q=0.9, en;q=0.8"}
HERE = Path(enlace_auth.__file__).parent
KEY = "a-key-of-these-tests-thirtytwobytes-long!"
TABLES = {
    "pages": (texts._EN, texts._FR),
    "passkeys": (passkeys_texts._TEXTS["en"], passkeys_texts._TEXTS["fr"]),
    "handles": (handles_texts._TEXTS["en"], handles_texts._TEXTS["fr"]),
}

#: Each page: its title in French, and what the server's sentences on it are about.
PAGES = {
    "sign in": ("Connexion", {"email", "passkeys"}),
    "forgotten": ("Réinitialiser votre mot de passe", {"passwords"}),
    "forgotten, no mail": ("Réinitialiser votre mot de passe", set()),
    "new password": ("Choisissez un nouveau mot de passe", {"passwords"}),
    "bad reset link": ("Lien invalide", set()),
    "shared": ("Saisissez le mot de passe", {"passwords"}),
    "not shared": ("Application introuvable", set()),
    "emailed link": ("Terminer la connexion", {"email"}),
    "account": ("Votre compte", {"passwords", "email", "passkeys"}),
    "username": ("Choisissez votre nom d'utilisateur", {"handles"}),
    "confirm": ("Confirmer une action", {"passkeys"}),
    "confirm, another's": ("Confirmer une action", set()),
    "confirm, bad link": ("Confirmer une action", set()),
    "confirm, used": ("Confirmer une action", set()),
    "not for them": ("Page non ouverte à ce compte", set()),
    "consent": ("Autoriser l'accès", set()),
    "consent, named": ("Autoriser l'accès", set()),
    "consent, not for them": ("Accès refusé", set()),
    "consent, too late": ("Autorisation expirée", set()),
    "consent, unknown app": ("Erreur d'autorisation", set()),
    "consent, for an app now gone": ("Erreur d'autorisation", set()),
}
WHERE = {
    "sign in": "/auth/login",
    "forgotten": "/auth/forgot-password",
    "forgotten, no mail": "/auth/forgot-password",
    "bad reset link": "/auth/reset-password?token=no",
    "shared": "/auth/shared-login?app=shr",
    "not shared": "/auth/shared-login?app=no",
    "emailed link": "/auth/email/link",
    "account": "/auth/account",
    "username": "/auth/handles/choose",
    "confirm, bad link": "/auth/passkeys/confirm?r=no",
}


def _used(self, request_id):
    raise StepUpError("used")


def _consent(folder, page, headers):
    """A page of the connectors' authorization server."""
    kwargs = {"resource_display_names": {connector.RESOURCE: "jobs"}}
    if page == "consent, not for them":
        kwargs = {"resource_allowlist": {connector.RESOURCE: ["bob@example.com"]}}
    apps = {}
    client, cookie = connector._build(folder, client_store=apps, **kwargs)
    app = connector._register(client)
    _, challenge = connector._pkce()
    params = {
        "response_type": "code",
        "client_id": app,
        "redirect_uri": connector.REDIRECT,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": connector.RESOURCE,
    }
    if page == "consent":  # of a connector that nobody gave a name
        params["resource"] = "https://unnamed.example/mcp"
    if page == "consent, unknown app":
        params["client_id"] = "nobody"
    url = "/auth/oauth/authorize"
    if page == "consent, too late":
        form = {**params, "csrf": "old", "decision": "approve"}
        r = client.post(url, data=form, headers=headers)
    elif page == "consent, for an app now gone":  # since its form was opened
        html = client.get(url, params=params).text
        form = dict(re.findall(r'name="(\w+)" value="([^"]*)"', html))
        apps.clear()
        form["decision"] = "approve"
        r = client.post(url, data=form, headers=headers)
    else:
        r = client.get(url, params=params, headers=headers)
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY"
    return r.text


@pytest.fixture
def open_page(make_client, tmp_path, monkeypatch):  # noqa: F811
    """``open_page(page)``: the html of one of :data:`PAGES`, with every card on."""
    folder = tmp_path / "apps" / "shr"
    folder.mkdir(parents=True)
    (folder / "server.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    (folder / "app.toml").write_text(
        'access = "protected:shared"\nshared_password_env = "SHARED_PW"\n'
    )
    hers = tmp_path / "apps" / "hers"
    hers.mkdir()
    (hers / "server.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    (hers / "app.toml").write_text(
        'access = "protected:user"\nallowed_users = ["bob@example.com"]\n'
    )
    monkeypatch.setenv("SHARED_PW", hash_password("the shared one"))
    monkeypatch.setenv("ENLACE_SIGNING_KEY", KEY)

    def where(client, page):
        if page == "new password":
            record = make_file_store_factory(str(tmp_path / "platform"))("users")[
                _EMAIL
            ]
            minted = dict(record=record, email=_EMAIL, signing_key=KEY, ttl_seconds=60)
            return f"/auth/reset-password?token={mint_reset_token(**minted)}"
        if page in ("confirm", "confirm, another's", "confirm, used"):
            who = "bob@example.com" if "another" in page else _EMAIL
            asked = client.post(
                "/auth/passkeys/step-up/request",
                json={"email": who, "action": "42", "audience": "jobs"},
                headers={"Authorization": f"Bearer {audience_key(KEY, 'jobs')}"},
            )
            if page == "confirm, used":
                monkeypatch.setattr(StepUpProofs, "check_unspent", _used)
            return f"/auth/passkeys/confirm?r={asked.json()['request']}"
        return WHERE[page]

    def open_(page, headers=FRENCH):
        if page == "forgotten, no mail":
            monkeypatch.delenv("ENLACE_SMTP_HOST", raising=False)
        else:
            monkeypatch.setenv("ENLACE_SMTP_HOST", "localhost")
        if page.startswith("consent"):
            return _consent(tmp_path / "oauth", page, headers)
        client = make_client(**_EVERY_CARD)
        if page == "not for them":
            _signed_in(client)
            asks = {**headers, "Accept": "text/html"}
            r = client.get("/api/hers/x", headers=asks)
            assert r.status_code == 403
            return r.text
        if page in ("account", "username") or page.startswith("confirm"):
            _signed_in(client)
        return client.get(where(client, page), headers=headers).text

    return open_


class _Reader(HTMLParser):
    """The texts of a page, those of its attributes included, and its scripts."""

    def __init__(self, html):
        super().__init__()
        self.inside, self.texts, self.scripts = [], [], []
        self.in_a_sentence = self.after_text = False
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        # a name in bold does not end the sentence it stands in
        self.in_a_sentence = tag == "strong" and self.after_text
        self.after_text = False
        if tag in ("script", "style"):
            self.inside.append(tag)
        said = ("title", "alt", "placeholder", "aria-label", "aria-description")
        self.texts += [value for name, value in attrs if name in said and value]

    def handle_endtag(self, tag):
        self.in_a_sentence, self.after_text = tag == "strong", False
        if self.inside and self.inside[-1] == tag:
            self.inside.pop()

    def handle_data(self, data):
        self.after_text = True
        if self.in_a_sentence and not self.inside:
            self.texts[-1] += data
        elif self.inside == ["script"]:
            self.scripts.append(data)
        elif not self.inside:
            self.texts.append(data)


def _tables(page: _Reader) -> list[dict]:
    """What each script of the page may say (its ``T``)."""
    found = re.findall(r"^\s*const T = (\{.*\});$", "\n".join(page.scripts), re.M)
    return [json.loads(table) for table in found]


#: Read on these pages and in no language: the account, the app, the action to confirm,
#: and the label of the field that only a robot fills in.
NAMES = {_EMAIL, "bob@example.com", "shr", "42", "jobs", "Website"}


def _not_french(text: str) -> str:
    """What is left of *text* without the French of the tables and the names."""
    said = {sentence for _, fr in TABLES.values() for sentence in fr.values()} | NAMES
    left = " ".join(text.split())
    for sentence in sorted(said, key=len, reverse=True):
        parts = re.split(r"\{\w+\}", " ".join(sentence.split()))
        if any(re.search(r"\w\w", part) for part in parts):
            form = r"[\w@.:/{}-]+".join(map(re.escape, parts))
            left = re.sub(rf"(?<!\w){form}(?!\w)", " ", left)
    return " ".join(re.findall(r"[^\W\d_]{2,}.*", left))


@pytest.mark.parametrize("page", PAGES)
def test_a_page_in_french_says_nothing_else(open_page, page):
    title, about = PAGES[page]
    html = open_page(page)
    read = _Reader(html)
    assert '<html lang="fr">' in html and read.texts.count(title) >= 1
    servers = [table.pop("server") for table in _tables(read)]
    said = [
        *read.texts,
        *(
            text
            for table in _tables(read)
            for text in table.values()
            if isinstance(text, str)
        ),
    ]
    assert [left for text in said if (left := _not_french(text))] == []
    for thing in about:
        known = texts.server_texts("fr", thing).items()
        assert any(known <= server.items() for server in servers), thing
    assert '<html lang="en">' in open_page(page, headers={})


def test_consent_says_the_same_in_both_languages(open_page):
    """Who asks, for what, as whom, and where it sends them: every name is in both."""
    for page in ("consent", "consent, named"):
        named, sent = [], []
        for headers in ({}, FRENCH):
            html = open_page(page, headers=headers)
            named.append(sorted(re.findall("<strong>(.*?)</strong>", html)))
            form = re.findall(r'name="(\w+)" value="([^"]*)"', html)
            one_time = ("client_id", "csrf", "code_challenge")
            sent.append([f for f in form if f[0] not in one_time])
            assert [value for name, value in form if name == "decision"] == [
                "approve",
                "deny",
            ]
        assert sent[0] == sent[1] and len(sent[0]) > 2  # more than the two answers
        english, french = (names[:] for names in named)
        app = next(name for name in english if name not in french)  # one per run
        english.remove(app)
        assert set(english) < set(french) and len(english) == len(french) - 1
        assert connector.EMAIL in english and "https://claude.ai" in english
        assert ("jobs" in english) == (page == "consent, named")


@pytest.mark.parametrize(
    "headers, yes, no, asks, sends",
    [
        ({}, "Approve", "Deny", "{app} is requesting access to your jobs data as {me}.", "sends you, with an access code, to {to}."),  # noqa: E501
        (FRENCH, "Autoriser", "Refuser", "{app} demande l'accès à vos données jobs en tant que {me}.", "vous serez envoyé, avec un code d'accès, vers {to}."),  # noqa: E501
    ],
)  # fmt: skip
def test_each_button_and_name_is_in_its_place(open_page, headers, yes, no, asks, sends):
    """A label on the wrong button, or a name on the wrong side, grants by mistake."""
    html = open_page("consent, named", headers=headers)
    buttons = re.findall(r"<button([^>]*)>\s*(.*?)</button>", html, re.S)
    said = {re.search(r'value="(\w+)"', at)[1]: label for at, label in buttons}
    assert said == {"approve": yes, "deny": no}
    app = re.search(r'name="client_id" value="([^"]*)"', html)[1]
    text = unescape(re.sub(r"\s+", " ", re.sub("<[^>]+>", "", html)))
    assert asks.format(app=app, me=connector.EMAIL) in text
    assert sends.format(to="https://claude.ai") in text


def test_what_has_no_name_is_said_in_french_too():
    from enlace_auth.auth.oauth_server import _redirect_destination
    from enlace_auth.auth.pages import render_forbidden_page

    page = render_forbidden_page(email=None, switch_url="/", lang="fr")
    assert "Cette page n'est pas ouverte au compte" in unescape(page)
    assert "signed in" in render_forbidden_page(email=None, switch_url="/")
    assert _redirect_destination("//[", lang="fr") == "une adresse non reconnue"


def test_a_name_on_these_pages_is_never_markup():
    from enlace_auth.auth.pages import render_forbidden_page, say_naming

    bad = "<img src=x>{client}"
    said = say_naming("fr", "consent_named", client=bad, connector=bad, email=bad)
    assert "<img" not in said and said.count("&lt;img src=x&gt;{client}") == 3
    page = render_forbidden_page(email=bad, switch_url='"><img>', lang="fr")
    assert "<img" not in page


@pytest.mark.parametrize("mode", ["open", "invite", "closed"])
@pytest.mark.parametrize(
    "links", [("terms_url", "privacy_url"), ("terms_url",), ("privacy_url",)]
)
def test_the_email_step_in_french_says_nothing_else(mode, links):
    """Its notes, legal line and other ways in: no one platform shows them all."""
    urls = {name: "https://x.example/" for name in links}
    html = render_email_section(
        lang="fr",
        next_url="/",
        app=None,
        challenge="c",
        min_seconds=0,
        mode=mode,
        code_minutes=10,
        providers=[("Google", "/auth/login/google")],
        **urls,
    )
    labels = re.findall(r"<a [^>]*>(.*?)</a>", html)  # some inside a sentence
    page = _Reader(re.sub(r"<a [^>]*>.*?</a>", "x", html) + "\n".join(labels))
    said = [text.replace("Google", "x") for text in page.texts]
    assert [left for text in said if (left := _not_french(text))] == []


#: Words of the scripts that nobody is shown.
NOT_SAID = {
    "use strict",
    "msg err",
    "msg ok",
    "msg ",
    # a new passkey is named after its device
    "Android",
    "Windows",
    "Mac",
    "Content-Type",
    "Error",
    # said() finds the sentence that the two make
    "Request failed (",
}
#: Where a script reads the server's words without showing them: each a whole statement,
#: or all of it but what is shown through ``said``.
ONLY_READ = {
    "if((r.status === 502 || r.status === 504) && !body.detail)",
    "return {ok:r.ok, status:r.status, detail:body.detail || '', body:body};",
    "const words = c.note ? T.free : T.available;",
    "const d = (body && body.detail) || {};",
    "if (res.detail === 'CSRF check failed') res.detail = '';",
    "go.disabled = bad || (res.status === 403 && !!res.detail);",
}
#: An error put on a page as it is.
BARE_ERROR = (
    r"(?:\b(?:say|refuse)\(|textContent\s*=)\s*(?:String\()?"
    r"(?:e|err|error)\b(?!\s*(?:\.name|instanceof))"
)


def _code(script: str) -> str:
    """A script without its table and its comments."""
    script = re.sub(r"^\s*const T = .*$", "", script, flags=re.M)
    return re.sub(r"/\*[\s\S]*?\*/|(?<![:'\"\\])//[^\n]*", "", script)


def _sentences_in(code: str) -> set[str]:
    """The strings of *code* that look like something said to a person."""
    strings = re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"|`([^`]*)`", code)
    found = {"".join(string) for string in strings}
    return {
        text
        for text in found
        if re.search(r"[A-Za-z]{2,}[ ,;]+\(?[A-Za-z]*", text)
        or re.fullmatch(r"[A-Z][a-z]+\W*", text)
    }


def _scripts(open_page) -> dict[str, str]:
    file = (HERE / "passkeys" / "passkeys.js").read_text(encoding="utf-8")
    pages = {page: "\n".join(_Reader(open_page(page)).scripts) for page in PAGES}
    return {"passkeys.js": _code(file), **{k: _code(v) for k, v in pages.items()}}


def test_no_sentence_is_written_in_a_script(open_page):
    """Only in the tables, where a translation can stand beside it."""
    known = texts.server_texts("fr")
    for name, code in _scripts(open_page).items():
        assert _sentences_in(code) - known.keys() - NOT_SAID == set(), name


def test_no_script_shows_the_words_of_the_server_as_they_came(open_page):
    """Through ``said`` only. (passkeys.js shows nothing: it throws them.)"""
    scripts = _scripts(open_page)
    del scripts["passkeys.js"]
    for name, code in scripts.items():
        for use in ONLY_READ:
            code = code.replace(use, "")
        assert re.findall(rf".*{BARE_ERROR}.*", code) == [], name
        code = re.sub(r"said\(\w+(\.\w+)?\)", "", code)
        assert re.findall(r".*\.(?:detail|problem|note|message)\b.*", code) == [], name


# --- What the server can refuse with


#: What a page about each thing can be told, by the file that says it (and the functions
#: whose answer is shown).
SAID_BY = {
    "passkeys": [
        ("passkeys/core.py", "refusal", "_passkey_still_there"),
        ("passkeys/routes.py",),
        ("auth/step_up.py", "purpose_problem"),
    ],
    "handles": [
        ("handles/core.py", "handle_problem"),
        ("handles/registry.py",),
        ("handles/routes.py",),
    ],
    "passwords": [
        ("auth/passwords.py", "password_problem", "password_length_problem"),
        ("auth/passwords.py", "password_problem_async"),
        ("auth/routes.py",),
        ("auth/accounts.py",),
    ],
    "email": [
        ("signup/routes.py",),
        ("emails.py", "local_part_problem", "normalize_email"),
    ],
}
#: What in these files no page of ours is told: it goes to an app's backend or to an
#: admin, or is no refusal.
NOT_FOR_A_PAGE = {
    "passkeys": {
        "A passkey purpose is a name of letters, digits, '.', '_' or '-'.",
        "A step-up request names its audience.",
        "A step-up request names the account that confirms.",
        "An action is one line of at most {} printable characters.",
        "An audience is a name of letters, digits, '.', '_' or '-' (at most {}).",
        "An audience key is needed.",
        "An audience key needs an audience.",
        "Not this audience's key.",
        "The account behind this proof is gone.",
        "The passkey behind this proof was removed.",
        "This step-up proof has expired.",
        "This step-up proof is for another account.",
        "This step-up proof is for another action.",
        "This step-up proof is for another audience.",
        "This step-up proof was already used.",
        "This step-up proof was made with another passkey kind.",
        "This step-up was confirmed by {}, refused here.",
        "purpose {} is not one of audience {} ({} or '{}.<name>')",
        "return_url must be a path on this site (or an https URL "
        "under [auth] cookie_domain).",
    },
    "handles": {
        "No such username",
        "Nothing waits for review.",
        "Someone holds this name publicly; rename them first.",
        "That is not a username.",
        "This name is blocked; unblock it first.",
        "This name is in quarantine for another account.",
    },
    "passwords": {
        "CSRF token unavailable; retry this request"
    },  # the page says its own
    "email": {
        "If this address can sign in here, a code is on its way.",
        "Password is too long.",  # of POST /auth/register, which no page calls
    },
}
#: What passes on words read somewhere else in these files, or in the tables. A new one
#: fails here until somebody has looked at where its words come from.
PASSED_ON = {
    "DISABLED_DETAIL",  # tests/test_account_sign_out.py
    "ADDRESS_HELD_DETAIL",  # tests/test_unfinished_deletion.py
    "problem",
    "refusal",
    "refusal or DISABLED_DETAIL",
    "f'{problem}: {_shown(email)}'",
    "run_in_threadpool(password_problem, password, min_length=min_length)",
    "password_problem(password, min_length=min_length, breached=_never)",
    "_email_adapter().validate_python(bare).lower()",
    "str(e)",
    "err.message",
    "t('en', 'wrong_code')",
    "t(data.get('lang') or 'en', 'signup_closed')",
}
#: A sentence that ends in pieces, and all that it can be.
IN_PIECES = {
    "You changed your username recently. You can change it again in {} day{}.{}": {
        "You changed your username recently. You can change it again in {} day.",
        "You changed your username recently. You can change it again in {} days.",
        "You changed your username recently. You can change it again in {} day. "
        "Until then you can keep @{}.",
        "You changed your username recently. You can change it again in {} days. "
        "Until then you can keep @{}.",
    }
}
#: The errors whose words go to the browser.
REFUSALS = {"HTTPException", "PasskeyError", "HandleError", "StepUpError"}


#: The keys of an answer whose value a page may show.
SAYING = ("detail", "note", "message", "problem")


#: Functions whose answer is read where they are, not where they are called: those of
#: :data:`SAID_BY`, the passkey policy's (``refusal``), and an app backend's own.
READ_ELSEWHERE = {
    name for files in SAID_BY.values() for _, *names in files for name in names
} | {"admit", "purpose_problem", "still_valid"}


def _sentences(file: str, *inside: str) -> tuple[set[str], set[str]]:
    """What *file* can say, with ``{}`` for each value: what it raises, or gives as a
    ``detail``, ``note``, ``message`` or ``problem``, what it calls a ``problem`` or
    a ``refusal``, and what the functions named *inside* return or
    raise. And the code of what this cannot read."""
    tree = ast.parse((HERE / file).read_text(encoding="utf-8"))
    constants = {
        target.id: node.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    said, unread = set(), set()

    def read(node):
        if isinstance(node, ast.Constant):
            said.add(str(node.value or ""))
        elif isinstance(node, ast.JoinedStr):
            parts = [getattr(part, "value", None) for part in node.values]
            text = "".join(p if isinstance(p, str) else "{}" for p in parts)
            said.add(text)
            if not re.search(r"[A-Za-z]{2}", text):
                unread.add(ast.unparse(node))  # nothing but holes
        elif isinstance(node, ast.IfExp):
            read(node.body), read(node.orelse)
        elif isinstance(node, ast.Await):
            read(node.value)
        elif getattr(getattr(node, "func", None), "id", None) in READ_ELSEWHERE:
            pass
        elif isinstance(node, ast.Name) and node.id in constants:
            read(constants[node.id])
        else:
            unread.add(ast.unparse(node))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") in REFUSALS:
            named = {k.arg: k.value for k in node.keywords}
            words = node.args[1:] if len(node.args) > 1 else node.args
            if node.func.id == "HTTPException":
                words = [named["detail"]] if "detail" in named else node.args[1:2]
            for value in words:
                if not isinstance(value, ast.Dict):
                    read(value)
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if getattr(key, "value", None) in SAYING:
                    if not isinstance(value, ast.Dict):  # that one is read by itself
                        read(value)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = getattr(node, "targets", None) or [node.target]
            for target in targets:
                pairs = [(target, node.value)]
                if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                    pairs = zip(target.elts, node.value.elts)
                for name, value in pairs:
                    if getattr(name, "id", None) in ("problem", "refusal"):
                        read(value)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
            node.name in inside
        ):
            for part in ast.walk(node):
                if isinstance(part, ast.Return) and part.value is not None:
                    read(part.value)
                if isinstance(part, ast.Raise) and isinstance(part.exc, ast.Call):
                    read(part.exc.args[0])
    return {t for t in said if re.search(r"[A-Za-z]{2}", t)}, unread


def _is_known(sentence: str, about: str) -> bool:
    """Whether a page's ``said`` finds it, whatever stands in its holes."""
    known = texts.server_texts("fr", about)
    if sentence in IN_PIECES:
        return IN_PIECES[sentence] <= known.keys()
    forms = ("(.+)".join(map(re.escape, form.split("{}"))) for form in known)
    return any(re.fullmatch(form, sentence.replace("{}", "x")) for form in forms)


@pytest.mark.parametrize("about", SAID_BY)
def test_whatever_the_server_refuses_with_is_translated(about):
    found = [_sentences(*where) for where in SAID_BY[about]]
    said = set().union(*(sentences for sentences, _ in found))
    assert set().union(*(unread for _, unread in found)) - PASSED_ON == set()
    spared = NOT_FOR_A_PAGE[about]
    assert spared <= said, "reworded, or gone: it has no place in the list any more"
    assert {text for text in said - spared if not _is_known(text, about)} == set()


#: The same word in both languages.
SAME = set()


def test_no_sentence_of_the_french_tables_was_left_in_english():
    both = {
        (table, key)
        for table, (en, fr) in TABLES.items()
        for key in en
        if en[key] == fr.get(key)
    }
    assert both == SAME


# --- The helper of the pages

needs_node = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is not installed"
)


def _said(tmp_path, about, *sentences, lang="fr") -> list[str]:
    script = tmp_path / "said.js"
    script.write_text(
        _said_js(lang, {}, about)
        + f"console.log(JSON.stringify({json.dumps(sentences)}.map(said)));"
    )
    run = ["node", str(script)]
    out = subprocess.run(run, capture_output=True, text=True, timeout=30, check=True)
    return json.loads(out.stdout)


@needs_node
def test_a_sentence_with_a_value_in_it_is_translated(tmp_path):
    told = {
        "Use at least 3 characters.": "Utilisez au moins 3 caractères.",
        "This name is reserved.": "Ce nom est réservé.",
        "You changed your username recently. You can change it again in 1 day.": (
            "Vous avez changé de nom récemment. Vous pourrez en changer à nouveau dans "
            "1 jour."
        ),
        "You changed your username recently. You can change it again in 12 days. "
        "Until then you can keep @ann.": (
            "Vous avez changé de nom récemment. Vous pourrez en changer à nouveau dans "
            "12 jours. D'ici là, vous pouvez garder @ann."
        ),
        "Something nobody translated": "Something nobody translated",
        "constructor": "constructor",
    }
    assert _said(tmp_path, "handles", *told) == list(told.values())
    assert _said(tmp_path, "handles", *told, lang="en") == list(told)
    odd = "not a valid email address: 'a$&b{}(c)$1@x'"
    assert _said(tmp_path, "email", odd) == [
        "Ce n'est pas une adresse e-mail valable : 'a$&b{}(c)$1@x'"
    ]


@needs_node
@pytest.mark.parametrize(
    "thrown, said",
    [
        ('new DOMException("x", "NotAllowedError")', "Annulé."),
        (
            'new DOMException("The operation is insecure.", "SecurityError")',
            "Votre appareil n'a pas pu utiliser de clé d'accès (SecurityError).",
        ),
        (
            'new DOMException("x", "InvalidStateError")',
            "Votre appareil n'a pas pu utiliser de clé d'accès (InvalidStateError).",
        ),
        (
            'new TypeError("Failed to execute")',
            "Votre appareil n'a pas pu utiliser de clé d'accès (TypeError).",
        ),
        ('new Error("No such passkey.")', "Cette clé d'accès n'existe plus."),
        ('new Error("Request failed (502).")', "La demande a échoué (502)."),
    ],
)
def test_a_passkey_that_does_not_work_says_why_in_french(tmp_path, thrown, said):
    from enlace_auth.passkeys.pages import _script_texts

    script = tmp_path / "why.js"
    script.write_text(
        _script_texts("fr") + f"console.log(JSON.stringify(whyNot({thrown})));"
    )
    run = ["node", str(script)]
    out = subprocess.run(run, capture_output=True, text=True, timeout=30, check=True)
    assert json.loads(out.stdout) == said


@pytest.mark.parametrize("table", TABLES)
def test_both_languages_have_the_same_sentences_and_holes(table):
    en, fr = TABLES[table]
    assert en.keys() == fr.keys()
    for key in en:
        holes = [sorted(re.findall(r"\{\w+\}", text[key])) for text in (en, fr)]
        assert holes[0] == holes[1], key


def test_the_mail_with_a_reset_link_is_in_french_too():
    mail = texts.t("fr", "mail_reset", site="https://x.example", link="L", minutes=30)
    assert "https://x.example" in mail and "  L\n" in mail and "30 minutes" in mail


#: A page of its own for a script: elements by id, and one tap at a time.
_DOM = """
const window = globalThis, els = {}, went = [];
const element = (id) => ({disabled: false, hidden: HIDDEN.includes(id),
  textContent: '', className: '',
  addEventListener(kind, f) { this[kind] = f; }});
globalThis.document = {getElementById: (id) => els[id] ??= element(id)};
globalThis.location = {hash: '#t=tok', pathname: '/p', assign: (to) => went.push(to)};
globalThis.history = {replaceState() {}};
const rest = () => new Promise((done) => setTimeout(done, 5));
const tap = async (id) => {
  if (!els[id].disabled && !els[id].hidden) els[id].click();
  await rest();
};
const seen = (id, msg) => [els[id].disabled, els[msg].textContent];
"""


def _drive(tmp_path, html, before, steps):
    """What *steps* prints as JSON, on the page of *html* after *before*."""
    code = "\n".join(_Reader(html).scripts)
    hidden = re.findall(r'<\w+ id="([^"]+)"[^>]*\shidden[\s>]', html)
    before = f"const HIDDEN = {json.dumps(hidden)};\n{before}"
    script = tmp_path / "page.js"
    script.write_text(
        f"{_DOM}{before}\n{{{code}}}\n(async () => {{ await rest();\n{steps}\n}})();"
    )
    run = ["node", str(script)]
    out = subprocess.run(run, capture_output=True, text=True, timeout=30, check=True)
    return json.loads(out.stdout)


@needs_node
def test_the_confirm_page_never_asks_the_device_with_nothing_prepared(tmp_path):
    """A second tap before the new request was ready read as a fault of the device."""
    html = render_confirm_section(
        lang="fr", request_id="r", action="42", audience="jobs", return_url=""
    )
    before = """
const asked = [];
let ready;
window.enlacePasskeys = {
  supported: () => true,
  prepareStepUp: () => new Promise((ok, no) => { ready = {ok, no}; }),
  stepUp: async (p) => {
    asked.push(p);
    throw new DOMException('x', 'NotAllowedError');
  },
};"""
    steps = """
const told = [];
ready.ok('one'); await rest();
await tap('pk-go'); told.push(seen('pk-go', 'pk-msg'));      // cancelled: not ready yet
await tap('pk-go');
ready.no(new Error('No answer from the server. Please try again.')); await rest();
told.push(seen('pk-go', 'pk-msg'));
await tap('pk-go'); told.push(seen('pk-go', 'pk-msg'));      // asks for another
ready.ok('two'); await rest();
told.push(seen('pk-go', 'pk-msg'));
await tap('pk-go');
console.log(JSON.stringify([told, asked]));"""
    told, asked = _drive(tmp_path, html, before, steps)
    no_answer = "Pas de réponse du serveur. Veuillez réessayer."
    assert told == [[True, "Annulé."], [False, no_answer], [True, ""], [False, ""]]
    assert asked == ["one", "two"]


@needs_node
@pytest.mark.parametrize(
    "supported, status, hidden, said",
    [
        ("true", "undefined", False, "Pas de réponse du serveur. Veuillez réessayer."),
        ("true", "503", False, "Pas de réponse du serveur. Veuillez réessayer."),
        ("true", "409", True, "Pas de réponse du serveur. Veuillez réessayer."),
        ("true", "400", True, "Pas de réponse du serveur. Veuillez réessayer."),
        ("false", "undefined", True, "Ce navigateur ne gère pas les clés d'accès."),
    ],
)
def test_the_confirm_page_that_got_no_request_leaves_a_way_on(
    tmp_path, supported, status, hidden, said
):
    """It said "try again" beside a button that was still hidden."""
    html = render_confirm_section(
        lang="fr", request_id="r", action="42", audience="jobs", return_url=""
    )
    before = f"""
window.enlacePasskeys = {{
  supported: () => {supported},
  prepareStepUp: async () => {{
    throw Object.assign(
      new Error('No answer from the server. Please try again.'), {{status: {status}}});
  }},
}};"""
    steps = """
console.log(JSON.stringify([els['pk-go'].hidden, els['pk-msg'].textContent]));"""
    assert _drive(tmp_path, html, before, steps) == [hidden, said]


@needs_node
@pytest.mark.parametrize(
    "answer, spent, said",
    [
        ("{status: 400, body: {detail: 'x'}}", True, "link_bad"),
        ("{status: 422, body: {detail: [{}]}}", True, "link_bad"),
        ("{status: 403, body: {detail: 'This account is disabled.'}}", True, None),
        ("{status: 403, body: {detail: 'CSRF check failed'}}", False, "failed"),
        ("{status: 403}", False, "failed"),
        ("{status: 429, body: {detail: 'x'}}", False, "too_many"),
        ("{status: 502}", False, "no_answer"),
        ("{status: 200, csrf: true}", False, "no_answer"),
    ],
)
def test_an_emailed_link_is_called_bad_only_when_it_is(tmp_path, answer, spent, said):
    """And the page never says to reload: its token is gone from the address."""
    before = f"""
const answer = {answer};
const reply = (status, body) => ({{ok: status < 300, status,
  json: async () => {{ if (!body) throw new SyntaxError(); return body; }}}});
globalThis.fetch = async (url) => url === '/auth/csrf'
  ? reply(200, answer.csrf ? null : {{csrf: 'c'}})
  : reply(answer.status, answer.body);"""
    steps = "await tap('go'); console.log(JSON.stringify(seen('go', 'msg')));"
    done, told = _drive(tmp_path, render_link_page(lang="fr"), before, steps)
    want = texts.t("fr", said, status=403) if said else "This account is disabled."
    assert (done, told) == (spent, want)


@needs_node
@pytest.mark.parametrize(
    "fetch, said",
    [
        (
            'Promise.reject(new TypeError("Failed to fetch"))',
            "No answer from the server. Please try again.",
        ),
        (
            "Promise.resolve({json: () => Promise.reject(new SyntaxError())})",
            "Could not get a security token. Reload and retry.",
        ),
        (
            "Promise.resolve({ok: true, status: 200, json: () => url === '/auth/csrf' "
            "? Promise.resolve({csrf: 'c'}) : Promise.reject(new SyntaxError())})",
            "No answer from the server. Please try again.",
        ),
    ],
)
def test_passkeys_js_says_what_went_wrong_in_words_we_know(tmp_path, fetch, said):
    file = (HERE / "passkeys" / "passkeys.js").read_text(encoding="utf-8")
    script = tmp_path / "passkeys_js.js"
    script.write_text(
        f"const window = globalThis; globalThis.fetch = (url) => {fetch};\n{file}\n"
        "window.enlacePasskeys.prepareSignIn().catch((e) => "
        "console.log(JSON.stringify([e.name, e.message])));"
    )
    run = ["node", str(script)]
    out = subprocess.run(run, capture_output=True, text=True, timeout=30, check=True)
    assert json.loads(out.stdout) == ["Error", said]
    assert said in texts.server_texts("fr")
