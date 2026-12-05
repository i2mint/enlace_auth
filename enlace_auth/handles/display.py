"""Display names: the free-form, non-unique name shown beside a handle.

The handle is ASCII, unique and a lookup key; the display name is what a person
calls themselves ("Thor Whalen", "Zoë", "李雷"), in any script, shared by anyone
who likes. Two layers, as for handles:

- :func:`normalize_display_name` and :func:`display_name_problem`: the rules. Pure.
- :class:`DisplayNames`: account -> name over one ``MutableMapping``. A name is
  shown only while its account's handle is public (an account that has not
  confirmed a handle shows nothing), never prefilled from the email or an
  identity provider's name claim (GDPR Art. 25(2), as for the default handle).

What the rules refuse, and why (see ``misc/docs/research/general/usernames.md``):

- invisible and direction-changing characters (Unicode's default-ignorable code
  points: bidi controls, zero-width characters, the blank "letters" used for empty
  names), except a zero-width joiner or non-joiner between two visible characters
  (Persian, Indic scripts, emoji) and an emoji variation selector after one;
- control, private-use, surrogate and unassigned characters, and line breaks;
- a flood of combining marks on one character (Vietnamese needs two);
- a leading ``@``, and a name that folds to a reserved handle or to another
  account's public handle, so "@thorwhalen" or "Thor Whalen" cannot pose as
  ``@thorwhalen`` (compared with public handles only: comparing with private
  defaults would leak them). Look-alikes from other scripts (Cyrillic ``а``) are
  not caught; show the handle beside the name wherever it appears.

>>> normalize_display_name("  Thor\\u00a0\\u00a0Whalen ")
'Thor Whalen'
>>> display_name_problem("Zoë")
>>> display_name_problem("@thorwhalen")
'A display name cannot start with @.'
"""

from __future__ import annotations

import re
import time
import unicodedata
from collections.abc import Callable, MutableMapping
from typing import Optional

from enlace_auth.handles.core import _ascii_fold, uniqueness_key

__all__ = [
    "DEFAULT_MAX_LENGTH",
    "DisplayNameError",
    "DisplayNames",
    "display_name_problem",
    "normalize_display_name",
]

#: Longest display name, in code points after normalising.
DEFAULT_MAX_LENGTH = 50
#: Most combining marks on one base character.
MAX_MARKS_PER_CHARACTER = 4

# Unicode's Default_Ignorable_Code_Point (DerivedCoreProperties.txt), as ranges.
_DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
# Shown as nothing, though not default-ignorable.
_BLANK = frozenset({0x2800})
_JOINERS = frozenset({0x200C, 0x200D})  # kept between two visible characters
_EMOJI_SELECTORS = frozenset({0xFE0E, 0xFE0F})  # kept after a visible character
_REFUSED_CATEGORIES = frozenset({"Cc", "Co", "Cs", "Cn", "Zl", "Zp"})


def _ignorable(cp: int) -> bool:
    return cp in _BLANK or any(lo <= cp <= hi for lo, hi in _DEFAULT_IGNORABLE)


def _visible(ch: str) -> bool:
    cp = ord(ch)
    return not (
        _ignorable(cp)
        or unicodedata.category(ch)[0] in "ZC"
        or unicodedata.combining(ch)
    )


def normalize_display_name(text: str) -> str:
    """NFC, invisible characters dropped, spaces collapsed and trimmed.

    It does not validate: :func:`display_name_problem` does, on this form.

    >>> normalize_display_name("Ann\\u202eLee\\u200b")   # bidi override, zero width
    'AnnLee'
    >>> normalize_display_name("a\\u200db") == "a\\u200db"   # a joiner between two
    True
    """
    text = unicodedata.normalize("NFC", str(text))
    chars = list(text)
    kept = []
    for i, ch in enumerate(chars):
        cp = ord(ch)
        if cp in _JOINERS:
            before = kept[-1] if kept else ""
            after = next((c for c in chars[i + 1 :] if not _ignorable(ord(c))), "")
            if before and after and _visible(before) and _visible(after):
                kept.append(ch)
            continue
        if cp in _EMOJI_SELECTORS:
            if kept and _visible(kept[-1]):
                kept.append(ch)
            continue
        if _ignorable(cp):
            continue
        kept.append(" " if unicodedata.category(ch) == "Zs" else ch)
    return " ".join(part for part in "".join(kept).split(" ") if part)


def display_name_problem(
    name: str, *, max_length: int = DEFAULT_MAX_LENGTH
) -> Optional[str]:
    """Why *name* (already normalised) cannot be a display name, or ``None``.

    The empty name is fine: it means none.

    >>> display_name_problem("a" * 51)
    'A display name has at most 50 characters.'
    >>> display_name_problem("e" + "\\u0301" * 5)
    'Too many accents on one letter.'
    >>> display_name_problem("Ann\\nLee")
    'A display name cannot contain line breaks or control characters.'
    """
    if not name:
        return None
    if len(name) > max_length:
        return f"A display name has at most {max_length} characters."
    if name.startswith("@"):
        return "A display name cannot start with @."
    if any(unicodedata.category(c) in _REFUSED_CATEGORIES for c in name):
        return "A display name cannot contain line breaks or control characters."
    marks = 0
    for ch in name:
        marks = marks + 1 if unicodedata.combining(ch) else 0
        if marks > MAX_MARKS_PER_CHARACTER:
            return "Too many accents on one letter."
    if not any(_visible(c) for c in name):
        return "A display name needs at least one visible character."
    return None


def _handle_key(name: str) -> str:
    """The handle key *name* reads as: accents dropped, letters and digits only,
    look-alikes folded (``"Thor Whalen"`` and ``"th0r.whalen"`` read as the same)."""
    return uniqueness_key(re.sub(r"[^a-z0-9]", "", _ascii_fold(name.casefold())))


class DisplayNameError(ValueError):
    """A display name was refused; ``message`` is for the person."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class DisplayNames:
    """Account -> display name, over one mapping, shown only beside a public handle.

    :param names: account -> ``{"name", "at"}``
    :param registry: the :class:`~enlace_auth.handles.registry.HandleRegistry`
        whose public handles decide who shows a name and which names would pose
        as someone else
    :param max_length: the longest name, in code points
    :param clock: the time, in epoch seconds

    >>> from enlace_auth.handles.registry import HandleRegistry
    >>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
    >>> _ = reg.claim("thor@example.com", "thorwhalen")
    >>> names = DisplayNames({}, registry=reg)
    >>> names.set("thor@example.com", " Thor  Whalen ")
    'Thor Whalen'
    >>> names.display_name_of("thor@example.com")
    'Thor Whalen'
    >>> _ = reg.ensure("ann@example.com")
    >>> names.set("ann@example.com", "Thor.Whalen")   # poses as @thorwhalen
    Traceback (most recent call last):
    ...
    enlace_auth.handles.display.DisplayNameError: That name is someone else's username.
    """

    def __init__(
        self,
        names: MutableMapping,
        *,
        registry,
        max_length: int = DEFAULT_MAX_LENGTH,
        clock: Callable[[], float] = time.time,
    ):
        self.names = names
        self._registry = registry
        self.max_length = max_length
        self._clock = clock

    def _stored(self, account: str) -> Optional[str]:
        try:
            record = self.names[account]
        except KeyError:
            return None
        name = record.get("name") if isinstance(record, dict) else None
        return name if isinstance(name, str) and name else None

    def own(self, account: str) -> Optional[str]:
        """*account*'s display name, for the account itself (public or not)."""
        return self._stored(account)

    def display_name_of(self, account: str) -> Optional[str]:
        """The display name others see: ``None`` unless the handle is public."""
        if not self._registry.handle_of(account):
            return None
        return self._stored(account)

    def display_names_of(self, accounts) -> dict:
        """``{account: name}`` for each of *accounts* that shows one."""
        out = {}
        for account in dict.fromkeys(accounts):
            name = self.display_name_of(account)
            if name:
                out[account] = name
        return out

    def problem(self, account: str, text: str) -> Optional[str]:
        """Why *account* cannot use *text* (normalised first), or ``None``."""
        name = normalize_display_name(text)
        problem = display_name_problem(name, max_length=self.max_length)
        if problem or not name:
            return problem
        key = _handle_key(name)
        if key in self._registry.policy.reserved_keys:
            return "That name is reserved."
        holder = self._registry.account_of(key) if key else None
        if holder not in (None, account):
            return "That name is someone else's username."
        return None

    def set(self, account: str, text: str) -> str:
        """Set (or, with an empty *text*, clear) *account*'s display name.

        Returns the stored form. Raises :class:`DisplayNameError`.
        """
        name = normalize_display_name(text)
        problem = self.problem(account, name)
        if problem:
            raise DisplayNameError(problem)
        if not name:
            self.release_account(account)
            return ""
        self.names[account] = {"name": name, "at": self._clock()}
        return name

    def release_account(self, account: str) -> int:
        """Forget *account*'s display name (it is being deleted); return 1 or 0."""
        try:
            del self.names[account]
        except KeyError:
            return 0
        return 1
