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
from html.parser import HTMLParser
from pathlib import Path

import pytest

import enlace_auth
from enlace_auth.auth.pages import _said_js
from enlace_auth.auth.passwords import hash_password
from enlace_auth.auth.reset_tokens import mint_reset_token
from enlace_auth.auth.step_up import audience_key
from enlace_auth.handles import texts as handles_texts
from enlace_auth.passkeys import texts as passkeys_texts
from enlace_auth.signup import texts
from enlace_auth.stores.backends import make_file_store_factory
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


@pytest.fixture
def open_page(make_client, tmp_path, monkeypatch):  # noqa: F811
    """``open_page(page)``: the html of one of :data:`PAGES`, with every card on."""
    folder = tmp_path / "apps" / "shr"
    folder.mkdir(parents=True)
    (folder / "server.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    (folder / "app.toml").write_text(
        'access = "protected:shared"\nshared_password_env = "SHARED_PW"\n'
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
        if page in ("confirm", "confirm, another's"):
            who = _EMAIL if page == "confirm" else "bob@example.com"
            asked = client.post(
                "/auth/passkeys/step-up/request",
                json={"email": who, "action": "42", "audience": "jobs"},
                headers={"Authorization": f"Bearer {audience_key(KEY, 'jobs')}"},
            )
            return f"/auth/passkeys/confirm?r={asked.json()['request']}"
        return WHERE[page]

    def open_(page, headers=FRENCH):
        if page == "forgotten, no mail":
            monkeypatch.delenv("ENLACE_SMTP_HOST", raising=False)
        else:
            monkeypatch.setenv("ENLACE_SMTP_HOST", "localhost")
        client = make_client(**_EVERY_CARD)
        if page in ("account", "username") or page.startswith("confirm"):
            _signed_in(client)
        return client.get(where(client, page), headers=headers).text

    return open_


class _Reader(HTMLParser):
    """The texts of a page, those of its attributes included, and its scripts."""

    def __init__(self, html):
        super().__init__()
        self.inside, self.texts, self.scripts = [], [], []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.inside.append(tag)
        said = ("title", "alt", "placeholder", "aria-label", "aria-description")
        self.texts += [value for name, value in attrs if name in said and value]

    def handle_endtag(self, tag):
        if self.inside and self.inside[-1] == tag:
            self.inside.pop()

    def handle_data(self, data):
        if self.inside == ["script"]:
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
            form = r"[\w@.{}-]+".join(map(re.escape, parts))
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
#: Where a script reads the server's words without showing them.
ONLY_READ = {"!body.detail", "body.detail ||", "c.note ?", "body.detail) || {}"}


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
        code = re.sub(r"said\(\w+(\.\w+)?\)", "", code)
        assert re.findall(r".*\.(?:detail|problem|note|message)\b.*", code) == [], name


# --- What the server can refuse with


#: What a page about each thing can be told, by the file that says it (and the functions
#: whose answer is shown).
SAID_BY = {
    "passkeys": [
        ("passkeys/core.py", "refusal"),
        ("passkeys/routes.py",),
        ("auth/step_up.py",),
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
        "This step-up proof has expired.",
        "This step-up proof is for another account.",
        "This step-up proof is for another action.",
        "This step-up proof is for another audience.",
        "This step-up proof was already used.",
        "This step-up proof was made with another passkey kind.",
        "This step-up was confirmed by {}, refused here.",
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
    "problem",
    "refusal",
    "refusal or DISABLED_DETAIL",
    "await run_in_threadpool(password_problem, password, min_length=min_length)",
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


def _sentences(file: str, *inside: str) -> tuple[set[str], set[str]]:
    """What *file* can say, with ``{}`` for each value: what it raises, or gives as a
    ``detail``, ``note`` or ``message``, and what the functions named *inside* return or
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
            said.add("".join(p if isinstance(p, str) else "{}" for p in parts))
        elif isinstance(node, ast.IfExp):
            read(node.body), read(node.orelse)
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
                if getattr(key, "value", None) in ("detail", "note", "message"):
                    if not isinstance(value, ast.Dict):  # that one is read by itself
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
    ],
)
def test_passkeys_js_says_what_went_wrong_in_words_we_know(tmp_path, fetch, said):
    file = (HERE / "passkeys" / "passkeys.js").read_text(encoding="utf-8")
    script = tmp_path / "passkeys_js.js"
    script.write_text(
        f"const window = globalThis; globalThis.fetch = () => {fetch};\n{file}\n"
        "window.enlacePasskeys.prepareSignIn().catch((e) => "
        "console.log(JSON.stringify([e.name, e.message])));"
    )
    run = ["node", str(script)]
    out = subprocess.run(run, capture_output=True, text=True, timeout=30, check=True)
    assert json.loads(out.stdout) == ["Error", said]
    assert said in texts.server_texts("fr")
