"""Screening handles for offensive or misleading names: flag, never refuse.

A name the screen flags is **held for a moderator's review** instead of being
refused (see :meth:`~enlace_auth.handles.registry.HandleRegistry.claim`): word
lists over-match (the Scunthorpe problem), and a refusal would teach people to
spell around the list. The match is narrow on purpose:

- **whole tokens** after removing accents and the look-alike fold, never
  substrings: the name is split on ``._-`` and, separately, on digit runs, and
  each piece, each run of adjacent pieces (for multi-word entries) and the whole
  name are compared to the word lists. So ``sussex`` and ``scunthorpe`` pass,
  while ``sh1t`` and ``big.shit`` are flagged. Entries shorter than three letters
  match only a whole name;
- **a few words that read as the platform speaking** (``admin``, ``official``
  ...), plus any the platform adds (its brand), as a token or at the start or end
  of the name (``officialthor``; ``badminton`` passes);
- **an allowlist** for false positives (``pau``, ``del``: names in some language).

The word lists are LDNOOBW's Latin-script lists (CC-BY-4.0, see
``data/offensive/NOTICE``), pinned in the package. Non-Latin lists are left out:
handles are ASCII. A private default made from an email is never screened (it is
seen by nobody); confirming it is a claim, and is. Only ``0``, ``1`` and ``i``
are folded as look-alikes, as in the uniqueness key: ``fvck`` passes. The screen
is a first filter for admins, not a guarantee.

>>> screen = default_screen()
>>> screen("thorwhalen") is None
True
>>> screen("scunthorpe") is None   # a substring is not a token
True
>>> screen("sh1t")
'a word on the offensive-words list'
>>> screen("official.thor")
'it reads as the platform speaking'
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from importlib.resources import files
from typing import Optional

from enlace_auth.handles.core import _LOOKALIKES, normalize

__all__ = [
    "DEFAULT_ALLOW",
    "DEFAULT_LANGUAGES",
    "DEFAULT_SUBSTRINGS",
    "Screen",
    "default_screen",
    "load_words",
]

#: The LDNOOBW lists shipped (Latin script: handles are ASCII).
DEFAULT_LANGUAGES = ("en", "es", "fr", "de", "it", "pt", "nl")
#: Substrings that read as the platform speaking, flagged anywhere in a name.
DEFAULT_SUBSTRINGS = frozenset(
    {"admin", "moderator", "official", "support", "staff", "security"}
)
#: List entries that are also ordinary name parts in some language.
DEFAULT_ALLOW = frozenset({"pau", "del", "con", "pot", "hol", "gat", "cu", "pis"})

#: What :class:`Screen` returns for each kind of hit (shown to admins, not users).
WORD_HIT = "a word on the offensive-words list"
SUBSTRING_HIT = "it reads as the platform speaking"


def _fold(text: str) -> str:
    """The look-alike fold of the uniqueness key, on one piece of a name, after
    removing accents (``coño`` folds to ``cono``, as people type it)."""
    text = unicodedata.normalize("NFKD", normalize(text))
    text = "".join(c for c in text if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]", "", text).translate(_LOOKALIKES)


#: The most adjacent pieces joined when looking for a multi-word entry (every
#: piece is still checked on its own).
_MAX_RUN = 4
#: List entries shorter than this (folded) match only a whole name: as a token
#: they hit too many real names (``sm.jones``, ``pd.james``).
MIN_TOKEN_LENGTH = 3


def _pieces(handle: str) -> list:
    """The pieces of *handle*: split on separators, and separately on digit runs."""
    name = normalize(handle)
    out = []
    for pattern in (r"[._-]+", r"[._\-0-9]+"):
        out.append([p for p in re.split(pattern, name) if p])
    return out


def _tokens(handle: str) -> set:
    """Every run of adjacent pieces of *handle*, folded and joined (so the
    multi-word entry ``blow job`` matches ``my.blow.job``), plus the whole name."""
    out = set()
    for parts in _pieces(handle):
        folded = [_fold(p) for p in parts]
        for i in range(len(folded)):
            for j in range(i + 1, min(i + _MAX_RUN, len(folded)) + 1):
                out.add("".join(folded[i:j]))
    out.add(_fold(handle))
    return {t for t in out if t}


def _single_tokens(handle: str) -> set:
    return {_fold(p) for parts in _pieces(handle) for p in parts} - {""}


@dataclass(frozen=True)
class Screen:
    """A callable that says why a handle should be reviewed, or ``None``.

    :param words: list entries, matched as whole tokens or runs of adjacent
        tokens (folded on build); entries shorter than :data:`MIN_TOKEN_LENGTH`
        match only the whole name
    :param substrings: matched as a whole token, or at the start or end of the
        name without separators (``officialthor``; ``badminton`` passes)
    :param allow: never flagged, as a list entry or as the whole name (folded)
    """

    words: frozenset = field(default_factory=frozenset)
    substrings: frozenset = field(default_factory=frozenset)
    allow: frozenset = field(default_factory=frozenset)
    short: frozenset = field(default_factory=frozenset, init=False)

    def __post_init__(self):
        def fold(xs):
            return frozenset(f for f in (_fold(x) for x in xs) if f)

        allow = fold(self.allow)
        words = fold(self.words) - allow
        object.__setattr__(self, "allow", allow)
        object.__setattr__(
            self, "words", frozenset(w for w in words if len(w) >= MIN_TOKEN_LENGTH)
        )
        object.__setattr__(
            self, "short", frozenset(w for w in words if len(w) < MIN_TOKEN_LENGTH)
        )
        object.__setattr__(self, "substrings", fold(self.substrings))

    def __call__(self, handle: str) -> Optional[str]:
        whole = _fold(handle)
        if whole in self.allow:
            return None
        if whole in self.short or _tokens(handle) & self.words:
            return WORD_HIT
        if _single_tokens(handle) & self.substrings or any(
            whole.startswith(s) or whole.endswith(s) for s in self.substrings
        ):
            return SUBSTRING_HIT
        return None


def load_words(languages: Iterable[str] = DEFAULT_LANGUAGES) -> frozenset:
    """The shipped list entries of *languages* (one per line, as published)."""
    root = files("enlace_auth.handles") / "data" / "offensive"
    words: set = set()
    for lang in languages:
        text = (root / f"{lang}.txt").read_text(encoding="utf-8")
        words |= {line.strip() for line in text.splitlines() if line.strip()}
    return frozenset(words)


def default_screen(
    *,
    languages: Iterable[str] = DEFAULT_LANGUAGES,
    extra_words: Iterable[str] = (),
    substrings: Iterable[str] = DEFAULT_SUBSTRINGS,
    extra_substrings: Iterable[str] = (),
    allow: Iterable[str] = DEFAULT_ALLOW,
    extra_allow: Iterable[str] = (),
) -> Callable[[str], Optional[str]]:
    """The platform's screen: the shipped lists plus what config adds.

    >>> s = default_screen(extra_substrings=["acme"], extra_allow=["sh1t"])
    >>> s("acme.helpdesk"), s("sh1t")
    ('it reads as the platform speaking', None)
    """
    return Screen(
        words=load_words(languages) | frozenset(extra_words),
        substrings=frozenset(substrings) | frozenset(extra_substrings),
        allow=frozenset(allow) | frozenset(extra_allow),
    )
