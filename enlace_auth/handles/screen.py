"""Screening handles for offensive or misleading names: flag, never refuse.

A name the screen flags is **held for a moderator's review** instead of being
refused (see :meth:`~enlace_auth.handles.registry.HandleRegistry.claim`): word
lists over-match (the Scunthorpe problem), and a refusal would teach people to
spell around the list. The match is narrow on purpose:

- **whole tokens** after the look-alike fold, never substrings: the name is split
  on ``._-`` and, separately, on digit runs, and each piece, as well as the whole
  name without separators, is compared to the word lists. So ``sussex`` and
  ``scunthorpe`` pass, while ``sh1t`` and ``big.shit`` are flagged;
- **a few substrings** that read as the platform speaking (``admin``, ``official``
  ...), plus any the platform adds (its brand);
- **an allowlist** for false positives (``pau``, ``del``: names in some language).

The word lists are LDNOOBW's Latin-script lists (CC-BY-4.0, see
``data/offensive/NOTICE``), pinned in the package. Non-Latin lists are left out:
handles are ASCII. A private default made from an email is never screened (it is
seen by nobody); confirming it is a claim, and is.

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
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from importlib.resources import files
from typing import Optional

from enlace_auth.handles.core import _LOOKALIKES, normalize, uniqueness_key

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
    """The look-alike fold of the uniqueness key, on one piece of a name."""
    return re.sub(r"[^a-z0-9]", "", text).translate(_LOOKALIKES)


def _tokens(handle: str) -> set:
    """The pieces of *handle* compared to the word lists, folded."""
    name = normalize(handle)
    pieces = set(re.split(r"[._-]+", name))
    pieces |= set(re.split(r"[._\-0-9]+", name))
    out = {_fold(p) for p in pieces}
    out.add(uniqueness_key(name))
    return {t for t in out if t}


@dataclass(frozen=True)
class Screen:
    """A callable that says why a handle should be reviewed, or ``None``.

    :param words: list entries, matched as whole tokens (folded on build)
    :param substrings: matched anywhere in the folded name
    :param allow: never flagged, as a token or as the whole name (folded)
    """

    words: frozenset = field(default_factory=frozenset)
    substrings: frozenset = field(default_factory=frozenset)
    allow: frozenset = field(default_factory=frozenset)

    def __post_init__(self):
        def fold(xs):
            return frozenset(f for f in (_fold(normalize(x)) for x in xs) if f)

        object.__setattr__(self, "allow", fold(self.allow))
        object.__setattr__(self, "words", fold(self.words) - self.allow)
        object.__setattr__(self, "substrings", fold(self.substrings))

    def __call__(self, handle: str) -> Optional[str]:
        if _fold(normalize(handle)) in self.allow:
            return None
        if _tokens(handle) & self.words:
            return WORD_HIT
        key = uniqueness_key(handle)
        if any(s in key for s in self.substrings):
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
