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
  names) are dropped, except a zero-width joiner or non-joiner between two visible
  characters (Persian, Indic scripts, emoji), a variation selector after a base
  that uses it, and the tags of the three standard subdivision flags; any other format
  character is refused;
- control, private-use, surrogate and unassigned characters, and line breaks;
- a flood of combining marks on one character (Vietnamese needs two), and a name
  that starts with one;
- an ``@`` anywhere (in any width), so a display name never reads as a handle
  reference;
- a name whose visible characters spell another account's public handle
  (separators aside), or a staff word (``admin``, ``support``, ``official``
  ...). Look-alikes are not folded: display names
  are not unique, so a second "John Smith" beside ``@johnsmith`` is fine, and
  "Ali" is not ``all``. Show the handle beside the name wherever it appears;
  that, not this check, is what tells two people apart.

>>> normalize_display_name("  Thor\u00a0\u00a0Whalen ")
'Thor Whalen'
>>> display_name_problem("Zoë")
>>> display_name_problem("@thorwhalen")
'A display name cannot contain @.'
"""

from __future__ import annotations

import bisect
import re
import time
import unicodedata
from collections.abc import Callable, MutableMapping
from typing import Optional

from enlace_auth.handles.core import normalize

__all__ = [
    "DEFAULT_MAX_LENGTH",
    "STAFF_WORDS",
    "DisplayNameError",
    "DisplayNames",
    "display_name_problem",
    "normalize_display_name",
]

#: Longest display name, in code points after normalising.
DEFAULT_MAX_LENGTH = 50
#: Most combining marks on one base character.
MAX_MARKS_PER_CHARACTER = 4
#: Display names that would read as the platform speaking (exact, case-blind).
STAFF_WORDS = frozenset(
    {
        "admin",
        "administrator",
        "moderator",
        "mod",
        "staff",
        "support",
        "official",
        "system",
        "root",
        "security",
        "help desk",
        "helpdesk",
    }
)

_STAFF_SKELETONS = frozenset(re.sub(r"[._-]", "", w) for w in STAFF_WORDS)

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
_IGNORABLE_STARTS = [lo for lo, _ in _DEFAULT_IGNORABLE]
# Shown as nothing, though not default-ignorable.
_BLANK = frozenset({0x2800, 0x16FE4, 0x1D159})
_JOINERS = frozenset({0x200C, 0x200D})  # kept between two visible characters


def _is_tag(cp: int) -> bool:
    return 0xE0020 <= cp <= 0xE007F


_BLACK_FLAG, _CANCEL_TAG = 0x1F3F4, 0xE007F
#: The subdivision flags in the standard emoji set (England, Scotland, Wales).
_FLAG_SUBDIVISIONS = frozenset({"gbeng", "gbsct", "gbwls"})


def _flag_tag_spans(chars: str) -> set:
    """Indices of the tag characters of the standard subdivision flags (black
    flag, ``gbeng``/``gbsct``/``gbwls`` in tag letters, cancel tag). Every other
    tag is dropped: tags render as nothing, so they could hide text in a name."""
    keep: set = set()
    for i, ch in enumerate(chars):
        if ord(ch) != _BLACK_FLAG:
            continue
        run = chars[i + 1 : i + 7]
        letters = "".join(chr(ord(c) - 0xE0000) for c in run[:5] if _is_tag(ord(c)))
        if (
            letters in _FLAG_SUBDIVISIONS
            and len(run) == 6
            and ord(run[5]) == _CANCEL_TAG
        ):
            keep.update(range(i + 1, i + 7))
    return keep


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xF900 <= cp <= 0xFAFF
        or 0x20000 <= cp <= 0x3134F
    )


def _keeps_selector(cp: int, base: str) -> bool:
    """Whether variation selector *cp* belongs after *base*: the emoji and text
    presentation selectors after a symbol or keycap digit, the others after a
    CJK ideograph or a math symbol (where variants are registered)."""
    if not base:
        return False
    cat = unicodedata.category(base)
    if cp in (0xFE0E, 0xFE0F):
        return cat in ("So", "Sm", "Nd") or base in "#*"
    if 0xFE00 <= cp <= 0xFE0D:
        return _is_cjk(base) or cat == "Sm"
    if 0xE0100 <= cp <= 0xE01EF:
        return _is_cjk(base)
    return False


def _is_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


_REFUSED_CATEGORIES = frozenset({"Cc", "Co", "Cs", "Cn", "Zl", "Zp"})


def _ignorable(cp: int) -> bool:
    if cp in _BLANK:
        return True
    i = bisect.bisect_right(_IGNORABLE_STARTS, cp) - 1
    return i >= 0 and cp <= _DEFAULT_IGNORABLE[i][1]


def _is_mark(ch: str) -> bool:
    return unicodedata.category(ch)[0] == "M"


def _visible(ch: str) -> bool:
    return not (_ignorable(ord(ch)) or unicodedata.category(ch)[0] in "ZCM")


def normalize_display_name(text: str) -> str:
    """Invisible characters dropped, spaces collapsed and trimmed, then NFC.

    It does not validate: :func:`display_name_problem` does, on this form. It is
    idempotent, and linear in the length of *text*.

    >>> normalize_display_name("Ann\u202eLee\u200b")   # bidi override, zero width
    'AnnLee'
    >>> normalize_display_name("a\u200db") == "a\u200db"   # a joiner between two
    True
    >>> normalize_display_name("e\u200b\u0301") == "\u00e9"   # NFC after the strip
    True
    """
    chars = unicodedata.normalize("NFC", str(text))
    # the next character that is not dropped, for each position (one backward pass)
    next_kept = [""] * (len(chars) + 1)
    for i in range(len(chars) - 1, -1, -1):
        cp = ord(chars[i])
        dropped = _ignorable(cp) and cp not in _JOINERS
        next_kept[i] = next_kept[i + 1] if dropped else chars[i]
    flag_tags = _flag_tag_spans(chars)
    kept: list = []
    for i, ch in enumerate(chars):
        cp = ord(ch)
        last = kept[-1] if kept else ""
        if cp in _JOINERS:
            if (
                last
                and _visible(last)
                and next_kept[i + 1]
                and _visible(next_kept[i + 1])
            ):
                kept.append(ch)
            continue
        if _is_selector(cp):
            if _keeps_selector(cp, last):
                kept.append(ch)
            continue
        if _is_tag(cp):
            if i in flag_tags:
                kept.append(ch)
            continue
        if _ignorable(cp):
            continue
        kept.append(" " if unicodedata.category(ch) == "Zs" else ch)
    collapsed = " ".join(part for part in "".join(kept).split(" ") if part)
    return unicodedata.normalize("NFC", collapsed)


def _skeleton(name: str) -> str:
    """What *name* reads as: only its visible characters and spaces (joiners,
    selectors and tags show as nothing), NFKC, case-folded, without handle
    separators. "Thor Whalen" keeps its space, so it never reads as a handle;
    "Thor.Whalen" and "thor\u200dwhalen" both read as ``thorwhalen``."""
    folded = normalize(name)  # NFKC first: some characters become spaces or marks
    # a space NFKC put before a mark is a spacing diacritic (‗, ¨), not a gap
    shown = "".join(
        c
        for i, c in enumerate(folded)
        if _visible(c)
        or c == " "
        and not (i + 1 < len(folded) and _is_mark(folded[i + 1]))
    )
    return re.sub(r"[._-]", "", " ".join(shown.split()))


def display_name_problem(
    name: str, *, max_length: int = DEFAULT_MAX_LENGTH
) -> Optional[str]:
    """Why *name* (already normalised) cannot be a display name, or ``None``.

    The empty name is fine: it means none.

    >>> display_name_problem("a" * 51)
    'A display name has at most 50 characters.'
    >>> display_name_problem("e" + "\u0301" * 5)
    'Too many accents on one letter.'
    >>> display_name_problem("Ann\\nLee")
    'A display name cannot contain line breaks or control characters.'
    >>> display_name_problem("Official")
    'That name is reserved.'
    """
    if not name:
        return None
    if len(name) > max_length:
        return f"A display name has at most {max_length} characters."
    if "@" in unicodedata.normalize("NFKC", name):
        return "A display name cannot contain @."
    for ch in name:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cat in _REFUSED_CATEGORIES:
            return "A display name cannot contain line breaks or control characters."
        if cat == "Cf" and not (cp in _JOINERS or _is_tag(cp)):
            return "A display name cannot contain invisible formatting characters."
    if _is_mark(name[0]):
        return "A display name cannot start with an accent."
    marks = 0
    for ch in name:
        marks = marks + 1 if _is_mark(ch) else 0
        if marks > MAX_MARKS_PER_CHARACTER:
            return "Too many accents on one letter."
    if not any(_visible(c) for c in name):
        return "A display name needs at least one visible character."
    if _skeleton(name) in _STAFF_SKELETONS:
        return "That name is reserved."
    return None


class DisplayNameError(ValueError):
    """A display name was refused; ``message`` is for the person."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class DisplayNames:
    """Account -> display name, over one mapping, shown only beside a public handle.

    :param names: account -> ``{"name", "at"}`` (accounts lowercased)
    :param registry: the :class:`~enlace_auth.handles.registry.HandleRegistry`
        whose public handles decide who shows a name and which names would pose
        as someone else
    :param account_exists: whether an account exists; a name is never stored for
        one that does not (a request racing the account's deletion)
    :param max_length: the longest name, in code points
    :param clock: the time, in epoch seconds

    >>> from enlace_auth.handles.registry import HandleRegistry
    >>> reg = HandleRegistry({}, {}, account_exists=lambda a: True)
    >>> _ = reg.claim("thor@example.com", "thorwhalen")
    >>> names = DisplayNames({}, registry=reg)
    >>> names.set("thor@example.com", " Thor  Whalen ")
    'Thor Whalen'
    >>> names.display_name_of("Thor@Example.com")
    'Thor Whalen'
    >>> _ = reg.ensure("ann@example.com")
    >>> names.set("ann@example.com", "ThorWhalen")   # exactly @thorwhalen
    Traceback (most recent call last):
    ...
    enlace_auth.handles.display.DisplayNameError: That name is someone else's username.
    >>> names.set("ann@example.com", "Thor Whalen")  # a shared real name is fine
    'Thor Whalen'
    """

    def __init__(
        self,
        names: MutableMapping,
        *,
        registry,
        account_exists: Callable[[str], bool] = lambda account: True,
        max_length: int = DEFAULT_MAX_LENGTH,
        clock: Callable[[], float] = time.time,
    ):
        self.names = names
        self._registry = registry
        self._account_exists = account_exists
        self.max_length = max_length
        self._clock = clock

    def _stored(self, account: str) -> Optional[str]:
        try:
            record = self.names[str(account).lower()]
        except KeyError:
            return None
        name = record.get("name") if isinstance(record, dict) else None
        return name if isinstance(name, str) and name else None

    def _poses_as_other(self, account: str, name: str) -> bool:
        """Whether *name* reads as another account's public handle (its visible
        characters spell it, separators aside; look-alikes are not folded)."""
        skeleton = _skeleton(name)
        if not skeleton or " " in skeleton:
            return False
        holder = self._registry.account_of(skeleton)
        handle = self._registry.handle_of(holder) if holder else None
        return (
            holder not in (None, account)
            and handle is not None
            and re.sub(r"[._-]", "", handle) == skeleton
        )

    def own(self, account: str) -> Optional[str]:
        """*account*'s display name, for the account itself (public or not)."""
        return self._stored(account)

    def display_name_of(self, account: str) -> Optional[str]:
        """The display name others see: ``None`` unless the handle is public, or
        if the name has since become someone else's handle (checked when shown
        too, since that account may have confirmed it after this name was set)."""
        account = str(account).lower()
        if not self._registry.handle_of(account):
            return None
        name = self._stored(account)
        if name and self._poses_as_other(account, name):
            return None
        return name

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
        if self._poses_as_other(str(account).lower(), name):
            return "That name is someone else's username."
        return None

    def set(
        self, account: str, text: str, *, still: Optional[Callable[[], bool]] = None
    ) -> str:
        """Set (or, with an empty *text*, clear) *account*'s display name.

        Returns the stored form. Raises :class:`DisplayNameError`, also when the account
        is not there, or *still* (whether who asks is still signed in, say) is false:
        both are asked under the registry's lock, which a deletion waits for to remove
        the name.
        """
        account = str(account).lower()
        still = still or (lambda: True)
        name = normalize_display_name(text)
        problem = self.problem(account, name)
        if problem:
            raise DisplayNameError(problem)
        with self._registry.writing():
            if not (self._account_exists(account) and still()):
                raise DisplayNameError("There is no such account.")
            if name:
                self.names[account] = {"name": name, "at": self._clock()}
            else:
                self._forget(account)
            if not self._account_exists(account):  # deleted without waiting for it
                self._forget(account)
                raise DisplayNameError("There is no such account.")
        return name

    def release_account(self, account: str, *, exact: bool = False) -> int:
        """Forget *account*'s display name (it is being deleted); return 1 or 0.

        Names are kept under the account in lower case; with *exact*, that is another
        account's name, and only one under *account* letter for letter goes.
        """
        with self._registry.writing():
            return self._forget(account if exact else str(account).lower())

    def _forget(self, key: str) -> int:
        try:
            del self.names[key]
        except KeyError:
            return 0
        return 1
