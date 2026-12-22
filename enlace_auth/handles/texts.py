"""What the "choose your username" page says, in English and French.

Same shape as :mod:`enlace_auth.passkeys.texts`: one dictionary per language, and
English where a text is missing. The page's script fills in ``{name}``, ``{note}`` and
the like. What the server refuses a name with is in :mod:`enlace_auth.signup.texts`.
"""

from __future__ import annotations

_TEXTS: dict[str, dict[str, str]] = {
    "en": {
        "title": "Choose your username",
        "sub": "Other people see this name. Your email address stays private.",
        "username": "Username",
        "loading": "Loading…",
        "go_on": "Continue",
        "not_now": "Not now",
        "saving": "Saving…",
        "keep": "Keep @{name}",
        "continue_as": "Continue as @{name}",
        "free_instead": "Free instead:",
        "yours": "This is your username.",
        "made": (
            "We made this from your email address. Keep it or type another; "
            "others see it once you continue."
        ),
        "session_ended": "Your session ended. ",
        "sign_in_again": "Sign in again",
        "hint": "Letters, digits, and . _ - between them.",
        "checking": "Checking @{name}…",
        "slow": "Slow down a little, then press the button to check again.",
        "no_check": "Could not check right now; press the button to try again.",
        "free": "@{name} is free. {note}",
        "available": "@{name} is available.",
        "unusable": "This name cannot be used.",
        "renamed": "An administrator changed your username to {to}.",
        "released": "An administrator took your username away; choose a new one.",
        "approved": "Your username {to} was approved.",
        "rejected": "The username {from} was not approved; choose another.",
        "your_username": "your username",
        "reason": " Reason: {reason}",
        "not_saved": "Could not save ({status}).",
        "went_wrong": "Something went wrong; press the button to try again.",
        "not_loaded": "Could not load your username. Reload to try again.",
        "change_title": "Change your username",
        "cancel": "Cancel",
        "again_after": "You can change it again after {days} days.",
        "waiting": "@{name} is waiting for a moderator.",
    },
    "fr": {
        "title": "Choisissez votre nom d'utilisateur",
        "sub": "Les autres voient ce nom. Votre adresse e-mail reste privée.",
        "username": "Nom d'utilisateur",
        "loading": "Chargement…",
        "go_on": "Continuer",
        "not_now": "Plus tard",
        "saving": "Enregistrement…",
        "keep": "Garder @{name}",
        "continue_as": "Continuer avec @{name}",
        "free_instead": "Noms libres :",
        "yours": "C'est votre nom d'utilisateur.",
        "made": (
            "Nous l'avons tiré de votre adresse e-mail. Gardez-le ou saisissez-en un "
            "autre ; les autres le verront quand vous aurez continué."
        ),
        "session_ended": "Votre session a pris fin. ",
        "sign_in_again": "Se reconnecter",
        "hint": "Des lettres, des chiffres, et . _ - entre eux.",
        "checking": "Vérification de @{name}…",
        "slow": "Patientez un peu, puis appuyez sur le bouton pour vérifier à nouveau.",
        "no_check": (
            "Impossible de vérifier pour l'instant ; appuyez sur le bouton pour "
            "réessayer."
        ),
        "free": "@{name} est libre. {note}",
        "available": "@{name} est disponible.",
        "unusable": "Ce nom ne peut pas être utilisé.",
        "renamed": "Un administrateur a changé votre nom d'utilisateur : {to}.",
        "released": (
            "Un administrateur a retiré votre nom d'utilisateur ; choisissez-en un "
            "nouveau."
        ),
        "approved": "Votre nom d'utilisateur {to} a été accepté.",
        "rejected": (
            "Le nom d'utilisateur {from} n'a pas été accepté ; choisissez-en un autre."
        ),
        "your_username": "le vôtre",
        "reason": " Motif : {reason}",
        "not_saved": "L'enregistrement a échoué ({status}).",
        "went_wrong": "Un problème est survenu ; appuyez sur le bouton pour réessayer.",
        "not_loaded": (
            "Impossible de charger votre nom d'utilisateur. Rechargez la page pour "
            "réessayer."
        ),
        "change_title": "Changer votre nom d'utilisateur",
        "cancel": "Annuler",
        "again_after": "Vous pourrez en changer à nouveau après {days} jours.",
        "waiting": "@{name} attend l'avis d'un modérateur.",
    },
}


def texts_for(lang: str) -> dict[str, str]:
    """Every text of the page in *lang*.

    >>> texts_for("fr")["cancel"], texts_for("de")["cancel"]
    ('Annuler', 'Cancel')
    """
    return {**_TEXTS["en"], **_TEXTS.get(lang, {})}
