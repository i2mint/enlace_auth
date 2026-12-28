"""What the sign-in, sign-up and account pages say, in English and French, and the emails.

Plain dictionaries, one per language, so a translation is a reviewable diff and
a missing key falls back to English rather than raising. :func:`pick_lang`
chooses from the request's ``Accept-Language`` (or an explicit ``lang``).

>>> pick_lang("fr-FR,fr;q=0.9,en;q=0.8"), pick_lang("de, en;q=0.5"), pick_lang(None)
('fr', 'en', 'en')
>>> t("fr", "continue")
'Continuer avec mon e-mail'
"""

from __future__ import annotations

from typing import Optional

LANGS = ("en", "fr")

_EN = {
    "outside_title": "Sign-in not completed",
    "outside_again": "Go to the sign-in page",
    "continue": "Continue with email",
    "email": "Email",
    "code": "6-digit code",
    "code_sent": "If this address can sign in here, we sent it a 6-digit code. It works for {minutes} minutes.",
    "verify": "Sign in",
    "other_address": "Use another address",
    "or_password": "Sign in with a password instead",
    "sending": "Sending…",
    "checking": "Checking…",
    "wrong_code": "That code is wrong or has expired. Check the latest email, or ask for a new code.",
    "too_many": "Too many attempts. Wait a while, then try again.",
    "signup_closed": "Sign-up is closed here. Ask the platform admin for an account.",
    "note_open": "New here? Enter your email to create an account. For people aged 15 and over.",
    "note_open_provider": "New here? Continuing creates your account. For people aged 15 and over.",
    "note_invite": "New here? Sign-up here is by invitation.",
    "note_closed": "No account? Accounts are created by the platform admin.",
    "accept": "By continuing you accept the {terms} and the {privacy}.",
    "accept_terms": "By continuing you accept the {terms}.",
    "accept_privacy": "See the {privacy}.",
    "terms": "terms of use",
    "privacy": "privacy notice",
    "provider": "Continue with {name}",
    "link_title": "Finish signing in",
    "link_body": "Press the button to finish signing in in this browser.",
    "link_bad": "This link is invalid, has expired, or was opened in another browser than the one that asked for it. Open it there, or type the code there.",
    "back": "Back to sign in",
    "delete_title": "Delete my account",
    "delete_body": "This deletes your account, your saved data in every app, and every share you are part of. It cannot be undone.",
    "delete_send": "Email me a confirmation code",
    "delete_confirm": "Delete my account for good",
    "delete_sent": "We sent a 6-digit code to {email}. Enter it to confirm.",
    "deleted": "Your account is deleted.",
    "delete_no_answer": "No answer came back, so your account may have been deleted. Reload the page to see.",
    "deleted_partly": "Your account is deleted, but some of its data could not be removed. Please tell the owner of this site.",
    # the sign-in page's password form, and the account page's own card
    "sign_in_title": "Sign in",
    "sign_in_sub": "Access your apps on this platform.",
    # why somebody who is signed in sees that form
    "in_but_sent_back": "You are signed in as {email}, but the page you asked for led back here.",
    "try_page_again": "Try again",
    "sent_back_again": "If it does so again, sign in below, with another account if this one has no access. Deleting this site's cookies in your browser can help too.",
    "several_accounts": "This browser held more than one account here. Sign in again with the one you want to use.",
    "password": "Password",
    "show": "Show",
    "hide": "Hide",
    "show_password": "Show password",
    "hide_password": "Hide password",
    "signing_in": "Signing in…",
    "sign_in_failed": "Sign in failed ({status}).",
    "forgot": "Forgot password?",
    "back_to_apps": "Back to apps",
    "no_answer": "No answer from the server. Please try again.",
    "account_title": "Your account",
    "signed_in_as": "Signed in as {email}",
    "sign_out": "Sign out",
    "sign_out_failed": "Sign out failed ({status}).",
    "sign_out_not_sent": "Sign out did not go through. You may still be signed in: please try again.",
    "sign_out_no_answer": "No answer from the server. You may still be signed in: please try again.",
    "change_title": "Change your password",
    "old_password": "Current password",
    "new_password": "New password",
    "repeat_password": "Confirm new password",
    "change": "Change password",
    "changing": "Saving…",
    "changed": "Password changed.",
    "change_failed": "Change failed ({status}).",
    "change_no_answer": "No answer from the server. Your password may have been changed: sign out, then try the new one.",
    "mismatch": "The two new passwords don't match.",
    "too_short": "Use at least {min} characters.",
    "your_username": "Your username",
    # the forgotten-, new- and shared-password pages
    "go_on": "Continue",
    "failed": "That did not work ({status}).",
    "reset_title": "Reset your password",
    "reset_sub": "We'll email you a link to set a new password.",
    "reset_send": "Email me a reset link",
    "reset_sent": "If that email has an account, a reset link is on its way. Check your inbox (and spam).",
    "reset_refused": "Request failed ({status}).",
    "reset_no_mail": "Ask the admin for a reset link",
    "reset_no_mail_body": "This platform has no email delivery configured, so it can't send you a reset link. Contact the platform admin and they can generate one for you.",
    "reset_bad_title": "Reset link invalid",
    "reset_bad": "This reset link is invalid or expired",
    "reset_bad_body": "Password-reset links expire quickly and work only once. Request a fresh one to continue.",
    "reset_again": "Request a new link",
    "choose_title": "Choose a new password",
    "choose_sub": "Enter a new password for your account.",
    "choose_set": "Set new password",
    "choose_done": "Password updated — you're now signed in.",
    "choose_failed": "Reset failed ({status}).",
    "choose_differ": "The two passwords don't match.",
    "kept_count": "Passkeys still registered on this account:",
    "kept_body": "A new password does not remove them. If one of them may not be yours, tell the people who run this site.",
    "shared_title": "Enter password",
    "shared_sub": "is protected by a shared password.",
    "shared_none_title": "App not found",
    "shared_none": "No such shared app",
    "shared_none_body": "This link points to an app that doesn't exist or isn't protected by a shared password.",
    # signed in, and not let in
    "forbidden_title": "Not available to this account",
    "forbidden_body": "You are signed in as {email}, and this page is not open to that account.",
    "forbidden_nameless": "This page is not open to the account you are signed in with.",
    "other_account": "Sign in with another account",
    "home": "Home",
    # a connector asks for access: what is approved is the same in every language
    "consent_title": "Authorize access",
    "consent_named": "{client} is requesting access to your {connector} data as {email}.",
    "consent_generic": "{client} is requesting access to your data on this platform as {email}.",
    "consent_sends": "Approving sends you, with an access code, to {destination}. Only approve if you started this from that application.",
    "consent_yes": "Approve",
    "consent_no": "Deny",
    "consent_refused_title": "Access denied",
    "consent_refused": "{email} is not authorized to use this connector. Contact the connector owner if you believe this is a mistake.",
    "consent_stale_title": "Authorization expired",
    "consent_stale": "This approval form has expired, was already submitted, or was opened in another sign-in. Nothing was approved by this submission. Go back to the application and connect again.",
    "consent_unavailable_title": "Not available right now",
    "consent_unavailable": "This application has conditions to accept first, and they cannot be read at the moment. Nothing was approved. Try again in a few minutes.",
    "consent_error_title": "Authorization error",
    "consent_error": "Unknown client or redirect URI.",
    "unknown_address": "an unrecognised address",
    # emails
    "mail_reset": (
        "Someone asked to reset the password for your account on {site}.\n\n"
        "Open this link within {minutes} minutes to choose a new password:\n\n"
        "  {link}\n\n"
        "If you didn't request this, ignore this email — your password stays "
        "unchanged."
    ),
    "mail_code_subject": "{code} is your sign-in code",
    "mail_code_body": (
        "Your code to sign in to {site}:\n\n    {code}\n\n"
        "It works for {minutes} minutes, in the browser where you asked for "
        "it. You can also open this link in that browser:\n\n    {link}\n\n"
        "If you did not ask for this, ignore this email: nothing happens "
        "without the code."
    ),
    "mail_refused_subject": "About your sign-in request",
    "mail_refused_body": (
        "Someone asked to sign in to {site} with this address. There is no "
        "account for it, and sign-up there is by invitation only.\n\n"
        "If you expected an account, ask the person who runs the site. If you "
        "did not ask for this, ignore this email."
    ),
    "mail_delete_subject": "{code} confirms deleting your account",
    "mail_delete_body": (
        "Someone signed in to your account on {site} asked to delete it. Enter "
        "this code to confirm:\n\n    {code}\n\n"
        "It works for {minutes} minutes. If this was not you, ignore this "
        "email and change your password: your account stays as it is."
    ),
}

_FR = {
    "outside_title": "Connexion non aboutie",
    "outside_again": "Aller à la page de connexion",
    "continue": "Continuer avec mon e-mail",
    "email": "E-mail",
    "code": "Code à 6 chiffres",
    "code_sent": "Si cette adresse peut se connecter ici, nous lui avons envoyé un code à 6 chiffres. Il est valable {minutes} minutes.",
    "verify": "Se connecter",
    "other_address": "Utiliser une autre adresse",
    "or_password": "Se connecter avec un mot de passe",
    "sending": "Envoi…",
    "checking": "Vérification…",
    "wrong_code": "Ce code est faux ou a expiré. Vérifiez le dernier e-mail reçu, ou demandez un nouveau code.",
    "too_many": "Trop de tentatives. Patientez un moment, puis réessayez.",
    "signup_closed": "Les inscriptions sont fermées ici. Demandez un compte à l'administrateur.",
    "note_open": "Nouveau ? Saisissez votre e-mail pour créer un compte. Réservé aux personnes de 15 ans et plus.",
    "note_open_provider": "Nouveau ? Continuer crée votre compte. Réservé aux personnes de 15 ans et plus.",
    "note_invite": "Nouveau ? L'inscription se fait ici sur invitation.",
    "note_closed": "Pas de compte ? Les comptes sont créés par l'administrateur.",
    "accept": "En continuant, vous acceptez les {terms} et la {privacy}.",
    "accept_terms": "En continuant, vous acceptez les {terms}.",
    "accept_privacy": "Voir la {privacy}.",
    "terms": "conditions d'utilisation",
    "privacy": "politique de confidentialité",
    "provider": "Continuer avec {name}",
    "link_title": "Terminer la connexion",
    "link_body": "Appuyez sur le bouton pour terminer la connexion dans ce navigateur.",
    "link_bad": "Ce lien est invalide, a expiré, ou a été ouvert dans un autre navigateur que celui qui l'a demandé. Ouvrez-le dans le navigateur d'où vient la demande, ou saisissez-y le code.",
    "back": "Retour à la connexion",
    "delete_title": "Supprimer mon compte",
    "delete_body": "Cela supprime votre compte, vos données enregistrées dans chaque application et tous les partages dont vous faites partie. C'est définitif.",
    "delete_send": "M'envoyer un code de confirmation",
    "delete_confirm": "Supprimer définitivement mon compte",
    "delete_sent": "Nous avons envoyé un code à 6 chiffres à {email}. Saisissez-le pour confirmer.",
    "deleted": "Votre compte est supprimé.",
    "delete_no_answer": "Aucune réponse n'est revenue : votre compte a peut-être été supprimé. Rechargez la page pour le savoir.",
    "deleted_partly": "Votre compte est supprimé, mais une partie de ses données n'a pas pu l'être. Prévenez le responsable de ce site.",
    "sign_in_title": "Connexion",
    "sign_in_sub": "Accédez à vos applications sur cette plateforme.",
    "in_but_sent_back": "Le compte {email} est bien connecté, mais la page demandée renvoie ici.",
    "try_page_again": "Réessayer",
    "sent_back_again": "Si cela se répète, connectez-vous ci-dessous, avec un autre compte si celui-ci n'a pas accès. Supprimer les cookies de ce site dans votre navigateur peut aussi aider.",
    "several_accounts": "Ce navigateur avait plusieurs comptes ouverts ici. Connectez-vous de nouveau avec celui que vous voulez utiliser.",
    "password": "Mot de passe",
    "show": "Afficher",
    "hide": "Masquer",
    "show_password": "Afficher le mot de passe",
    "hide_password": "Masquer le mot de passe",
    "signing_in": "Connexion…",
    "sign_in_failed": "La connexion a échoué ({status}).",
    "forgot": "Mot de passe oublié ?",
    "back_to_apps": "Retour aux applications",
    "no_answer": "Pas de réponse du serveur. Veuillez réessayer.",
    "account_title": "Votre compte",
    "signed_in_as": "Connecté en tant que {email}",
    "sign_out": "Se déconnecter",
    "sign_out_failed": "La déconnexion a échoué ({status}).",
    "sign_out_not_sent": "La déconnexion n'a pas abouti. Vous êtes peut-être encore connecté : veuillez réessayer.",
    "sign_out_no_answer": "Pas de réponse du serveur. Vous êtes peut-être encore connecté : veuillez réessayer.",
    "change_title": "Changer votre mot de passe",
    "old_password": "Mot de passe actuel",
    "new_password": "Nouveau mot de passe",
    "repeat_password": "Confirmez le nouveau mot de passe",
    "change": "Changer le mot de passe",
    "changing": "Enregistrement…",
    "changed": "Mot de passe changé.",
    "change_failed": "Le changement a échoué ({status}).",
    "change_no_answer": "Pas de réponse du serveur. Votre mot de passe a peut-être été changé : déconnectez-vous, puis essayez le nouveau.",
    "mismatch": "Les deux nouveaux mots de passe sont différents.",
    "too_short": "Utilisez au moins {min} caractères.",
    "your_username": "Votre nom d'utilisateur",
    "go_on": "Continuer",
    "failed": "Cela n'a pas fonctionné ({status}).",
    "reset_title": "Réinitialiser votre mot de passe",
    "reset_sub": "Nous vous enverrons par e-mail un lien pour choisir un nouveau mot de passe.",
    "reset_send": "M'envoyer un lien",
    "reset_sent": "Si un compte existe pour cette adresse, un lien est en route. Vérifiez votre boîte de réception (et les indésirables).",
    "reset_refused": "La demande a échoué ({status}).",
    "reset_no_mail": "Demandez un lien à l'administrateur",
    "reset_no_mail_body": "Cette plateforme n'envoie pas d'e-mails : elle ne peut donc pas vous envoyer de lien. Adressez-vous à l'administrateur, qui peut en créer un pour vous.",
    "reset_bad_title": "Lien invalide",
    "reset_bad": "Ce lien est invalide ou a expiré",
    "reset_bad_body": "Ces liens expirent vite et ne servent qu'une fois. Demandez-en un nouveau pour continuer.",
    "reset_again": "Demander un nouveau lien",
    "choose_title": "Choisissez un nouveau mot de passe",
    "choose_sub": "Saisissez un nouveau mot de passe pour votre compte.",
    "choose_set": "Enregistrer le mot de passe",
    "choose_done": "Mot de passe changé : vous êtes connecté.",
    "choose_failed": "Le changement a échoué ({status}).",
    "choose_differ": "Les deux mots de passe sont différents.",
    "kept_count": "Clés d'accès encore enregistrées sur ce compte :",
    "kept_body": "Un nouveau mot de passe ne les supprime pas. Si l'une d'elles n'est peut-être pas à vous, prévenez les responsables de ce site.",
    "shared_title": "Saisissez le mot de passe",
    "shared_sub": "est protégée par un mot de passe partagé.",
    "shared_none_title": "Application introuvable",
    "shared_none": "Cette application partagée n'existe pas",
    "shared_none_body": "Ce lien mène à une application qui n'existe pas ou qui n'est pas protégée par un mot de passe partagé.",
    # signed in, and not let in
    "forbidden_title": "Page non ouverte à ce compte",
    "forbidden_body": "Vous êtes connecté en tant que {email}, et cette page n'est pas ouverte à ce compte.",
    "forbidden_nameless": "Cette page n'est pas ouverte au compte avec lequel vous êtes connecté.",
    "other_account": "Se connecter avec un autre compte",
    "home": "Accueil",
    # a connector asks for access: what is approved is the same in every language
    "consent_title": "Autoriser l'accès",
    "consent_named": "{client} demande l'accès à vos données {connector} en tant que {email}.",
    "consent_generic": "{client} demande l'accès à vos données sur cette plateforme en tant que {email}.",
    "consent_sends": "Si vous autorisez, vous serez envoyé, avec un code d'accès, vers {destination}. N'autorisez que si vous êtes à l'origine de cette demande, depuis cette application.",
    "consent_yes": "Autoriser",
    "consent_no": "Refuser",
    "consent_refused_title": "Accès refusé",
    "consent_refused": "{email} n'est pas autorisé à utiliser ce connecteur. Adressez-vous au responsable du connecteur si vous pensez que c'est une erreur.",
    "consent_stale_title": "Autorisation expirée",
    "consent_stale": "Ce formulaire d'autorisation a expiré, a déjà été envoyé, ou a été ouvert sous une autre connexion. Cet envoi n'a rien autorisé. Retournez à l'application et recommencez depuis le début.",
    "consent_unavailable_title": "Indisponible pour le moment",
    "consent_unavailable": "Cette application a des conditions à accepter d'abord, et elles ne peuvent pas être lues pour le moment. Rien n'a été autorisé. Réessayez dans quelques minutes.",
    "consent_error_title": "Erreur d'autorisation",
    "consent_error": "Application ou adresse de retour inconnue.",
    "unknown_address": "une adresse non reconnue",
    "mail_reset": (
        "Une demande de nouveau mot de passe a été faite pour votre compte sur "
        "{site}.\n\n"
        "Ouvrez ce lien dans les {minutes} minutes pour choisir un nouveau mot de "
        "passe :\n\n"
        "  {link}\n\n"
        "Si vous n'avez rien demandé, ignorez cet e-mail : votre mot de passe "
        "reste le même."
    ),
    "mail_code_subject": "{code} est votre code de connexion",
    "mail_code_body": (
        "Votre code pour vous connecter à {site} :\n\n    {code}\n\n"
        "Il est valable {minutes} minutes, dans le navigateur où vous l'avez "
        "demandé. Vous pouvez aussi ouvrir ce lien dans ce navigateur :\n\n"
        "    {link}\n\n"
        "Si vous n'avez rien demandé, ignorez cet e-mail : rien ne se passe "
        "sans le code."
    ),
    "mail_refused_subject": "Votre demande de connexion",
    "mail_refused_body": (
        "Quelqu'un a demandé à se connecter à {site} avec cette adresse. Il "
        "n'existe pas de compte pour elle, et l'inscription s'y fait "
        "uniquement sur invitation.\n\n"
        "Si vous attendiez un compte, adressez-vous à la personne qui gère le "
        "site. Si vous n'avez rien demandé, ignorez cet e-mail."
    ),
    "mail_delete_subject": "{code} confirme la suppression de votre compte",
    "mail_delete_body": (
        "Une personne connectée à votre compte sur {site} a demandé sa "
        "suppression. Saisissez ce code pour confirmer :\n\n    {code}\n\n"
        "Il est valable {minutes} minutes. Si ce n'était pas vous, ignorez cet "
        "e-mail et changez votre mot de passe : votre compte reste intact."
    ),
}

_STRINGS = {"en": _EN, "fr": _FR}

#: What the server answers in English to those pages (a ``detail``), in the others.
_SERVER_FR = {
    "Invalid credentials": "Adresse ou mot de passe incorrect.",
    "This account is disabled. Contact the platform admin.": "Ce compte est désactivé. Adressez-vous à l'administrateur.",
    "This account signs in with a passkey.": "Ce compte se connecte avec une clé d'accès.",
    "Invalid current password": "Le mot de passe actuel est incorrect.",
    "Not authenticated": "Votre session a pris fin. Reconnectez-vous.",
    "This password appears in a known data breach. Choose another.": "Ce mot de passe figure dans une fuite de données connue. Choisissez-en un autre.",
    _EN["no_answer"]: _FR["no_answer"],
    "Could not get a security token. Reload and retry.": "Impossible d'obtenir un jeton de sécurité. Rechargez la page et réessayez.",
    "CSRF check failed": "La vérification de sécurité a échoué. Rechargez la page et réessayez.",
}


_LONG_ENOUGH = "Le mot de passe doit compter au moins {} caractères."
_SLOW_DOWN = "Trop de demandes. Patientez un moment, puis réessayez."
#: What :mod:`enlace_auth.refusals` says of a text on any of those pages.
_HALF_A_CHARACTER = {
    "This holds a character that is not whole. Type it again.": "Un caractère de cette saisie est incomplet. Saisissez-le à nouveau."
}
#: The same for what only some pages can be told, by what they are about. ``{}`` stands
#: for whatever the server says there (a number, a name), in the order it says it.
_SERVER_FR_ABOUT = {
    "passwords": {
        **_HALF_A_CHARACTER,
        "Too many wrong passwords from here. Try again in {} min.": "Trop de mots de passe incorrects envoyés d'ici. Réessayez dans {} min.",
        "Too many requests. Wait a while, then try again.": _SLOW_DOWN,
        "This reset link is invalid, expired, or already used.": "Ce lien est invalide, a expiré, ou a déjà servi.",
        "Password must be at least {} characters.": _LONG_ENOUGH,
        "Invalid password": "Mot de passe incorrect.",
        "User not found": "Ce compte n'existe plus.",
        "Corrupt user record": "Ce compte est illisible. Prévenez l'administrateur.",
        "Unknown app '{}'": "Application inconnue : {}.",
    },
    "email": {
        **_HALF_A_CHARACTER,
        "Too many requests. Wait a while, then try again.": _SLOW_DOWN,
        _EN["wrong_code"]: _FR["wrong_code"],
        _EN["signup_closed"]: _FR["signup_closed"],
        "not a valid email address: {}": "Ce n'est pas une adresse e-mail valable : {}",
        "not a bare email address: {}": "Saisissez l'adresse seule, sans nom ni chevrons : {}",
        "the part before @ {}": "Un caractère avant le @ ne convient pas. Saisissez l'adresse à nouveau.",
        "An admin account is removed by the platform owner, not here.": "Un compte d'administrateur se supprime auprès du responsable de la plateforme, pas ici.",
        "User not found": "Ce compte n'existe plus.",
        "This address cannot be used yet: the account it belonged to is not completely deleted. Contact the platform admin.": "Cette adresse ne peut pas encore servir : le compte auquel elle appartenait n'est pas entièrement supprimé. Adressez-vous à l'administrateur.",
    },
    "passkeys": {
        **_HALF_A_CHARACTER,
        "Request failed ({}).": "La demande a échoué ({}).",
        "Malformed passkey response.": "La réponse de votre appareil est illisible. Réessayez.",
        "This passkey request is not valid. Try again.": "Cette demande n'est pas valable. Réessayez.",
        "This passkey request has expired. Try again.": "Cette demande a expiré. Réessayez.",
        "This passkey request was already used. Try again.": "Cette demande a déjà servi. Réessayez.",
        "The passkey could not be verified ({}).": "La clé d'accès n'a pas pu être vérifiée.",
        "This passkey is already registered.": "Cette clé d'accès est déjà enregistrée.",
        "This account has no passkey yet.": "Ce compte n'a pas encore de clé d'accès.",
        "This account has no passkey for {} yet.": "Ce compte n'a pas encore de clé d'accès pour {}.",
        "This passkey is not registered here.": "Cette clé d'accès n'est pas enregistrée ici.",
        "This passkey belongs to another account.": "Cette clé d'accès est celle d'un autre compte.",
        "This passkey cannot sign in.": "Cette clé d'accès ne permet pas de se connecter.",
        "This passkey is not the one for this confirmation.": "Ce n'est pas la clé d'accès de cette confirmation.",
        "Passkeys are misconfigured here: {}": "Les clés d'accès sont mal configurées ici. Prévenez l'administrateur.",
        "For your safety, sign in again (within {} minutes) to add or remove a passkey.": "Par sécurité, reconnectez-vous (moins de {} minutes avant) pour ajouter ou supprimer une clé d'accès.",
        "This account has a passkey: sign in again with it to add or remove one. On a new device, sign in with the passkey on your phone (scan the code your browser shows).": "Ce compte a une clé d'accès : reconnectez-vous avec elle pour en ajouter ou en supprimer une. Sur un nouvel appareil, connectez-vous avec la clé de votre téléphone (scannez le code que montre votre navigateur).",
        "Add a passkey for signing in first, then this one.": "Ajoutez d'abord une clé d'accès pour vous connecter, puis celle-ci.",
        "Remove this account's purpose-bound passkeys first: this is the passkey that signs in to change them.": "Supprimez d'abord les clés d'accès de ce compte réservées à un usage : c'est avec celle-ci qu'on se connecte pour les changer.",
        "This account must keep its passkeys. Add another one first, or ask the platform admin.": "Ce compte doit garder ses clés d'accès. Ajoutez-en d'abord une autre, ou adressez-vous à l'administrateur.",
        "No such passkey.": "Cette clé d'accès n'existe plus.",
        "This passkey's account no longer exists.": "Le compte de cette clé d'accès n'existe plus.",
        "This confirmation is for another account.": "Cette confirmation est pour un autre compte.",
        "This confirmation request was already used. If nothing came of it, go back to where you were asked and start again.": "Cette demande de confirmation a déjà servi. Si rien ne s'est passé, retournez là où on vous l'a faite et recommencez.",
        "This confirmation request has expired.": "Cette demande de confirmation a expiré.",
        "Not a step-up {}.": "Cette demande de confirmation n'est pas valable.",
    },
    "handles": {
        **_HALF_A_CHARACTER,
        "Too many requests; slow down.": _SLOW_DOWN,
        "Use at least {} characters.": "Utilisez au moins {} caractères.",
        "Use at most {} characters.": "Utilisez au plus {} caractères.",
        "Use only letters a-z, digits, and . _ -": "Utilisez seulement des lettres de a à z, des chiffres, et . _ -",
        "Start and end with a letter or a digit.": "Commencez et finissez par une lettre ou un chiffre.",
        "A dot, dash or underscore cannot follow another one.": "Un point, un tiret ou un tiret bas ne peut pas en suivre un autre.",
        "Use at least one letter.": "Utilisez au moins une lettre.",
        "This name is reserved.": "Ce nom est réservé.",
        "This name is taken.": "Ce nom est déjà pris.",
        "Could not find a free username; try another.": "Aucun nom libre trouvé ; essayez-en un autre.",
        "There is no such account.": "Ce compte n'existe plus.",
        "You changed your username recently. You can change it again in {} day.": "Vous avez changé de nom récemment. Vous pourrez en changer à nouveau dans {} jour.",
        "You changed your username recently. You can change it again in {} days.": "Vous avez changé de nom récemment. Vous pourrez en changer à nouveau dans {} jours.",
        "You changed your username recently. You can change it again in {} day. Until then you can keep @{}.": "Vous avez changé de nom récemment. Vous pourrez en changer à nouveau dans {} jour. D'ici là, vous pouvez garder @{}.",
        "You changed your username recently. You can change it again in {} days. Until then you can keep @{}.": "Vous avez changé de nom récemment. Vous pourrez en changer à nouveau dans {} jours. D'ici là, vous pouvez garder @{}.",
        "A moderator will look at this name before it is public.": "Un modérateur regardera ce nom avant qu'il soit public.",
        "A moderator will look at this name before it is public; you will see the answer here. Until then you keep your current name.": "Un modérateur regardera ce nom avant qu'il soit public ; vous verrez la réponse ici. D'ici là, vous gardez votre nom actuel.",
    },
}


#: What the page of a refused outside sign-in says for each ``detail`` of
#: :mod:`enlace_auth.auth.oauth`: what happened, and what to do about it. ``{provider}``
#: is its name.
_OUTSIDE = {
    "Unknown provider '{}'": (
        "This way to sign in is not available here. Choose another one on the sign-in "
        "page.",
        "Ce moyen de connexion n'est pas disponible ici. Choisissez-en un autre sur la "
        "page de connexion.",
    ),
    "OAuth sign-in failed": (
        "The sign-in with {provider} did not complete. It may have been cancelled or "
        "have taken too long, or {provider} may not have answered. Try again. If it "
        "keeps failing, sign in another way or contact the platform admin.",
        "La connexion avec {provider} n'a pas abouti. Elle a peut-être été annulée ou a "
        "peut-être pris trop de temps, ou {provider} n'a peut-être pas répondu. "
        "Réessayez. Si cela continue, connectez-vous autrement ou adressez-vous à "
        "l'administrateur.",
    ),
    "No email from OAuth provider": (
        "We could not get a verified email address from {provider}. Check in your "
        "{provider} settings that your main address is verified, then try again. If it "
        "is, contact the platform admin.",
        "{provider} ne nous a transmis aucune adresse e-mail vérifiée. Assurez-vous, "
        "dans les réglages de votre compte {provider}, que votre adresse principale est "
        "confirmée, puis réessayez. Si elle l'est, adressez-vous à l'administrateur.",
    ),
    "The OAuth provider has not verified this email address": (
        "{provider} did not tell us that your email address is verified. Check it in "
        "your {provider} settings. If it is verified there, contact the platform admin.",
        "{provider} ne nous a pas indiqué que votre adresse e-mail est vérifiée. "
        "Assurez-vous, dans les réglages de votre compte {provider}, qu'elle est "
        "confirmée. Si elle l'est, adressez-vous à l'administrateur.",
    ),
    "The OAuth provider answered about somebody else": (
        "{provider} gave us two different answers about who you are, so we signed nobody "
        "in. Try again. If it keeps failing, contact the platform admin.",
        "{provider} nous a donné deux réponses différentes sur votre identité : personne "
        "n'a été connecté. Réessayez. Si cela continue, adressez-vous à "
        "l'administrateur.",
    ),
    "The OAuth provider sent an address with a look-alike letter": (
        "Your address at {provider} has a letter that looks like another one, so it "
        "cannot be used here. Sign in another way.",
        "Votre adresse chez {provider} contient une lettre qui ressemble à une autre : "
        "elle ne peut pas servir ici. Connectez-vous autrement.",
    ),
    "This address changes letters when lowercased, so no account can be made for it. "
    "Contact the platform admin.": (
        "No account can be made for your address at {provider}: one of its letters "
        "becomes a different letter in lower case. Contact the platform admin.",
        "Aucun compte ne peut être créé pour votre adresse chez {provider} : une de ses "
        "lettres devient une autre lettre en minuscules. Adressez-vous à "
        "l'administrateur.",
    ),
    "The sign-in provider sent an address that is not a valid email address, so no "
    "account can be made for it.": (
        "{provider} gave an address that is not a valid email address, so no account "
        "can be made for it. Change it there, or sign in another way.",
        "{provider} a donné une adresse e-mail qui n'est pas valable : aucun compte ne "
        "peut être créé pour elle. Modifiez-la chez {provider}, ou connectez-vous "
        "autrement.",
    ),
    "This account is not permitted to register on this platform. Contact the platform "
    "admin.": (
        "Sign-up here is not open to this address. If you already have an account, sign "
        "in the way you did before. If that is what you just did, or if you have none, "
        "contact the platform admin.",
        "L'inscription n'est pas ouverte ici à cette adresse. Si vous avez déjà un "
        "compte, connectez-vous comme avant. Si c'est ce que vous venez de faire, ou si "
        "vous n'en avez pas, adressez-vous à l'administrateur.",
    ),
    "This account cannot be opened with an external sign-in.": (
        "This account cannot be opened with {provider}. Contact the platform admin.",
        "Ce compte ne peut pas être ouvert avec {provider}. Adressez-vous à "
        "l'administrateur.",
    ),
    "This sign-in does not match the identity linked to this account.": (
        "The account of this address is linked to another {provider} account. Sign in "
        "with that one, or contact the platform admin.",
        "Le compte de cette adresse est lié à un autre compte {provider}. Connectez-vous "
        "avec celui-là, ou adressez-vous à l'administrateur.",
    ),
    "This email belongs to a password account. Sign in with your password; an external "
    "sign-in is not linked to it.": (
        "The account of this address has a password, and is not linked to {provider}. "
        "Sign in with your password.",
        "Le compte de cette adresse a un mot de passe, et n'est pas lié à {provider}. "
        "Connectez-vous avec votre mot de passe.",
    ),
    "This account is linked to a different sign-in method.": (
        "The account of this address is not linked to {provider}. Sign in the way you "
        "did before.",
        "Le compte de cette adresse n'est pas lié à {provider}. Connectez-vous comme "
        "avant.",
    ),
    "This sign-in cannot be used for this account. Contact the platform admin.": (
        "This account cannot be opened with {provider}. Contact the platform admin.",
        "Ce compte ne peut pas être ouvert avec {provider}. Adressez-vous à "
        "l'administrateur.",
    ),
    "Sign-in is not possible now. Try again later.": (
        "Sign-in with {provider} is not possible now. Try again later.",
        "La connexion avec {provider} n'est pas possible pour le moment. Réessayez plus "
        "tard.",
    ),
    "Invalid credentials": (
        "This sign-in could not be completed. Sign in again. If it keeps failing, "
        "contact the platform admin.",
        "Cette connexion n'a pas pu aboutir. Reconnectez-vous. Si cela continue, "
        "adressez-vous à l'administrateur.",
    ),
    "This account is disabled. Contact the platform admin.": (
        "This account is disabled. Contact the platform admin.",
        _SERVER_FR["This account is disabled. Contact the platform admin."],
    ),
    "This account signs in with a passkey.": (
        "This account signs in with a passkey. Use your passkey on the sign-in page.",
        "Ce compte se connecte avec une clé d'accès. Utilisez votre clé d'accès sur la "
        "page de connexion.",
    ),
    "This address cannot be used yet: the account it belonged to is not completely "
    "deleted. Contact the platform admin.": (
        "This address cannot be used yet: the account it belonged to is not completely "
        "deleted. Contact the platform admin.",
        "Cette adresse ne peut pas encore servir : le compte auquel elle appartenait "
        "n'est pas entièrement supprimé. Adressez-vous à l'administrateur.",
    ),
}
#: For a refusal that is not in the table.
_OUTSIDE_OTHER = (
    "The sign-in with {provider} was refused. Try again, or sign in another way.",
    "La connexion avec {provider} a été refusée. Réessayez, ou connectez-vous autrement.",
)


def outside_refusal(lang: str, detail: str, *, provider: str) -> str:
    """What to tell a person whose sign-in with *provider* was refused with *detail*.

    >>> outside_refusal("en", "Invalid credentials", provider="GitHub")[:39]
    'This sign-in could not be completed. Si'
    >>> outside_refusal("fr", "something new", provider="GitHub")[:39]
    'La connexion avec GitHub a été refusée.'
    """
    english, french = _OUTSIDE.get(detail, _OUTSIDE_OTHER)
    return (french if lang == "fr" else english).format(provider=provider)


def server_texts(lang: str, *about: str) -> dict[str, str]:
    """The server's own sentences in *lang*: one that is not here is shown as it came.

    *about* adds those of the pages about ``passwords``, ``email``, ``passkeys`` or
    ``handles``; ``{}`` in one stands for what the server fills in.

    >>> server_texts("fr")["Invalid credentials"], server_texts("en", "handles")
    ('Adresse ou mot de passe incorrect.', {})
    >>> server_texts("fr", "handles")["Use at least {} characters."]
    'Utilisez au moins {} caractères.'
    """
    if lang != "fr":
        return {}
    more = (_SERVER_FR_ABOUT[page] for page in about)
    return {k: v for texts in (_SERVER_FR, *more) for k, v in texts.items()}


def pick_lang(accept_language: Optional[str], *, explicit: Optional[str] = None) -> str:
    """The first supported language in *explicit*, else in ``Accept-Language``."""
    if explicit and explicit[:2].lower() in LANGS:
        return explicit[:2].lower()
    for part in (accept_language or "").split(","):
        tag = part.split(";", 1)[0].strip()[:2].lower()
        if tag in LANGS:
            return tag
    return "en"


def t(lang: str, key: str, **values: object) -> str:
    """The *key* string in *lang* (English when missing), formatted with *values*."""
    text = _STRINGS.get(lang, _EN).get(key) or _EN[key]
    return text.format(**values) if values else text


def code_email(
    lang: str, *, code: str, link: str, site: str, minutes: int
) -> tuple[str, str]:
    """``(subject, body)`` of the mail carrying a sign-in code."""
    v = dict(code=code, link=link, site=site, minutes=minutes)
    return t(lang, "mail_code_subject", **v), t(lang, "mail_code_body", **v)


def refused_email(lang: str, *, site: str) -> tuple[str, str]:
    """``(subject, body)`` of the mail to an address the policy does not admit."""
    return t(lang, "mail_refused_subject"), t(lang, "mail_refused_body", site=site)


def delete_email(lang: str, *, code: str, site: str, minutes: int) -> tuple[str, str]:
    """``(subject, body)`` of the mail confirming an account deletion."""
    v = dict(code=code, site=site, minutes=minutes)
    return t(lang, "mail_delete_subject", **v), t(lang, "mail_delete_body", **v)
