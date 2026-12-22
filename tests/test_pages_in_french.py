"""Every page in the browser's language, down to what the server refuses with.

Three nets: no page opened in French holds an English sentence; every sentence that the
code can refuse with on these pages has its translation, found by reading the code, so a
new or reworded one fails here; and the page's own helper finds them.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from html import unescape
from pathlib import Path

import pytest

import enlace_auth
from enlace_auth.auth.pages import _said_js
from enlace_auth.handles import texts as handles_texts
from enlace_auth.passkeys import texts as passkeys_texts
from enlace_auth.signup import texts
from tests.test_account_sign_out import _EVERY_CARD, _signed_in, make_client  # noqa: F401

FRENCH = {"Accept-Language": "fr-CH, fr;q=0.9, en;q=0.8"}
HERE = Path(enlace_auth.__file__).parent
TABLES = {
    "pages": (texts._EN, texts._FR),
    "passkeys": (passkeys_texts._TEXTS["en"], passkeys_texts._TEXTS["fr"]),
    "handles": (handles_texts._TEXTS["en"], handles_texts._TEXTS["fr"]),
}


def _english() -> set[str]:
    """What the pages say in English, in pieces without holes, where French differs."""
    said = set()
    for en, fr in TABLES.values():
        for key, text in en.items():
            if fr[key] != text and not key.startswith("mail_"):
                pieces = [piece.strip() for piece in re.split(r"\{\w+\}", text)]
                said |= {
                    p for p in pieces if " " in p or (len(pieces) == 1 and len(p) > 5)
                }
    return said


def _tables(html: str) -> list[dict]:
    """What the page gives its scripts to say, without the server's sentences."""
    tables = [
        json.loads(t) for t in re.findall(r"^\s*const T = (\{.*\});$", html, re.M)
    ]
    assert all(table.pop("server") for table in tables), "the server is translated"
    return tables


def _read(html: str) -> str:
    """What a person can read of the page, now or once a script says it."""
    said = [text for table in _tables(html) for text in table.values()]
    return "\n".join(
        [unescape(re.sub(r"<script>.*?</script>", "", html, flags=re.S)), *said]
    )


#: Each page: where it is, whether one signs in first, its title in French.
PAGES = {
    "sign in": ("/auth/login", False, "Connexion"),
    "forgotten": ("/auth/forgot-password", False, "Réinitialiser votre mot de passe"),
    "new password": ("reset", False, "Choisissez un nouveau mot de passe"),
    "bad link": ("/auth/reset-password?token=no", False, "Lien invalide"),
    "shared": ("/auth/shared-login?app=shr", False, "Saisissez le mot de passe"),
    "not shared": ("/auth/shared-login?app=no", False, "Application introuvable"),
    "emailed link": ("/auth/email/link", False, "Terminer la connexion"),
    "account": ("/auth/account", True, "Votre compte"),
    "username": ("/auth/handles/choose", True, "Choisissez votre nom d'utilisateur"),
    "confirm": ("/auth/passkeys/confirm?r=no", True, "Confirmer une action"),
}


@pytest.fixture
def client(make_client, tmp_path, monkeypatch):  # noqa: F811
    from enlace_auth.auth.passwords import hash_password

    folder = tmp_path / "apps" / "shr"
    folder.mkdir(parents=True)
    (folder / "server.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    (folder / "app.toml").write_text(
        'access = "protected:shared"\nshared_password_env = "SHARED_PW"\n'
    )
    monkeypatch.setenv("SHARED_PW", hash_password("the shared one"))
    return make_client(**_EVERY_CARD)


def _open(client, page, headers=FRENCH):
    from enlace_auth.auth.reset_tokens import mint_reset_token
    from enlace_auth.stores.backends import make_file_store_factory
    from tests.test_account_sign_out import _EMAIL

    where, signed_in, _ = PAGES[page]
    if where == "reset":
        users = make_file_store_factory(client.users)("users")
        token = mint_reset_token(
            record=users[_EMAIL], email=_EMAIL, signing_key=client.key, ttl_seconds=60
        )
        where = f"/auth/reset-password?token={token}"
    if signed_in:
        _signed_in(client)
    return client.get(where, headers=headers)


@pytest.mark.parametrize("page", PAGES)
def test_a_page_in_french_holds_no_english(client, tmp_path, monkeypatch, page):
    import os

    client.users, client.key = (
        str(tmp_path / "platform"),
        os.environ["ENLACE_SIGNING_KEY"],
    )
    r = _open(client, page)
    assert '<html lang="fr">' in r.text
    assert f"<title>{PAGES[page][2]}</title>" in unescape(r.text)
    words = re.compile(r"(?<!\w)(" + "|".join(map(re.escape, _english())) + r")(?!\w)")
    assert not words.findall(_read(r.text))
    assert '<html lang="en">' in _open(client, page, headers={}).text


def test_no_sentence_is_written_in_a_script(client, tmp_path):
    """Only in the tables, where a translation can stand beside it."""
    import os

    client.users, client.key = (
        str(tmp_path / "platform"),
        os.environ["ENLACE_SIGNING_KEY"],
    )
    known = texts.server_texts("fr")
    for page in PAGES:
        for script in re.findall(
            r"<script>(.*?)</script>", _open(client, page).text, re.S
        ):
            code = re.sub(r"^\s*const T = .*$|//.*$", "", script, flags=re.M)
            for text in re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"", code):
                text = "".join(text)
                if re.search(r"[A-Za-z]{2,}[ ,;]+[A-Za-z]{2,}", text):
                    assert text in known or text in ALLOWED, (page, text)


#: Not said to anybody: a class list, a field's autocomplete.
ALLOWED = {"msg err", "msg ok"}


# --- What the server can refuse with


#: The errors whose words go to the browser (and a ValueError, from ``emails.py``).
REFUSALS = {"HTTPException", "PasskeyError", "HandleError"}


def _sentences(file: str, inside: tuple[str, ...] = ()) -> set[str]:
    """What *file* raises, or answers as a ``detail``, with ``{}`` for each value; and
    what the functions named *inside* return."""

    def text_of(node) -> set[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {node.value}
        if isinstance(node, ast.JoinedStr):
            parts = [getattr(part, "value", None) for part in node.values]
            return {"".join(p if isinstance(p, str) else "{}" for p in parts)}
        if isinstance(node, ast.IfExp):
            return text_of(node.body) | text_of(node.orelse)
        return set()

    refusals = REFUSALS | ({"ValueError"} if file == "emails.py" else set())
    found = set()
    for node in ast.walk(ast.parse((HERE / file).read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") in refusals:
            given = [k.value for k in node.keywords if k.arg == "detail"]
            for value in [*node.args, *given]:
                found |= text_of(value)
        if isinstance(node, ast.FunctionDef) and node.name in inside:
            for part in ast.walk(node):
                if isinstance(part, ast.Return) and part.value is not None:
                    found |= text_of(part.value)
    return {text for text in found if " " in text and re.search("[a-z]", text)}


#: What a page about each thing can be told, by the file that says it, and what in these
#: files no page of ours is ever told: it goes to an app's backend, to an admin, or
#: replaces a stored record that cannot be read.
SAID_BY = {
    "passkeys": [("passkeys/core.py",), ("passkeys/routes.py",)],
    "handles": [("handles/core.py", "handle_problem"), ("handles/registry.py",)],
    "passwords": [("auth/passwords.py", "password_problem"), ("auth/routes.py",)],
    "email": [("signup/routes.py",), ("emails.py", "local_part_problem")],
}
NOT_FOR_A_PAGE = {
    "passkeys": {
        "A passkey purpose is a name of letters, digits, '.', '_' or '-'.",
        "An audience key is needed.",
        "return_url must be a path on this site (or an https URL "
        "under [auth] cookie_domain).",
        "The account behind this proof is gone.",
    },
    "handles": {
        "This name is blocked; unblock it first.",
        "This name is in quarantine for another account.",
        "Nothing waits for review.",
        "That is not a username.",
        "Someone holds this name publicly; rename them first.",
    },
    "passwords": {
        "User not found",
        "Corrupt user record",
        "CSRF token unavailable; retry this request",
    },
    "email": {"Password is too long."},  # of POST /auth/register, which no page calls
}


def _is_known(sentence: str, about: str) -> bool:
    """Whether a page translates it, whatever stands in its holes."""
    begins = sentence.partition("{}")[0]
    for known in texts.server_texts("fr", about):
        form = "(.+)".join(map(re.escape, known.split("{}")))
        if re.fullmatch(form, sentence.replace("{}", "x")):
            return True
        if "{}" in known and begins and known.startswith(begins):
            return True  # its end is made of pieces: "day{}.{}"
    return False


@pytest.mark.parametrize("about", SAID_BY)
def test_whatever_the_server_refuses_with_is_translated(about):
    said = set().union(*(_sentences(file, tuple(f)) for file, *f in SAID_BY[about]))
    spared = NOT_FOR_A_PAGE[about]
    assert spared <= said, "reworded, or gone: it has no place in the list any more"
    missing = {text for text in said - spared if not _is_known(text, about)}
    assert not missing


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
            'new DOMException("x", "InvalidStateError")',
            "Cet appareil a déjà une clé d'accès pour ce compte.",
        ),
        (
            'new DOMException("The operation is insecure.", "SecurityError")',
            "Votre appareil n'a pas pu utiliser de clé d'accès (SecurityError).",
        ),
        ('new Error("No such passkey.")', "Cette clé d'accès n'existe plus."),
        ('new Error("Request failed (502).")', "La demande a échoué (502)."),
        (
            'new TypeError("Failed to fetch")',
            "Pas de réponse du serveur. Veuillez réessayer.",
        ),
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
