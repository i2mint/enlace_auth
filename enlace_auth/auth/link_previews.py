"""Link previews of gated pages: what the sign-in page says about the page asked for.

A chat app that is sent a link fetches it with no session, so for a gated app it is
redirected to the sign-in page and shows "Sign in". An app may list, by name, the pages
whose title, one line and picture anyone may see; the sign-in page then carries those as
Open Graph tags when that page is the one it will return to. The page itself stays
behind the gate: nothing here reads it, and nothing here decides who may open it.

What an app writes at the top of its ``app.toml``, a file of its frontend folder::

    link_previews = "link-previews.json"

and in that file (``path`` is relative to the app, ``image`` to the file)::

    {"site_name": "Demo",
     "pages": [{"path": "play/one.html", "title": "One", "description": "A game.",
                "image": "previews/one.png"}]}

Rules that keep it from opening anything else:

- Everything is read once, at startup, into memory. A request is only ever looked up:
  the path in ``next`` in a dict, the picture's name (a digest of its bytes) in another.
  No request becomes a file path.
- A path not listed gets the sign-in page it always got, so the answer does not say
  whether such a page exists. The query and the fragment are not looked at and never
  shown.
- For a listed page only, the gate also sends a signed-out request that names no type
  (``Accept: */*``, as many crawlers do) to the sign-in page, where it would answer 401.
- An app speaks only for pages the gate itself takes to be that app's (``owns``): what
  it is called says nothing, since another app's route can start with the same words.
- Files are taken only from the app's own frontend folder (links resolved), and a
  picture only when its first bytes say PNG, JPEG or WebP.
- A bad entry is logged and left out; it never stops the platform or takes the others
  along. So whatever goes wrong while reading is caught: a list is no reason not to
  start.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from types import MappingProxyType
from typing import Any, Optional
from urllib.parse import unquote, urlsplit

from enlace_auth.auth.middleware import AccessRule, _longest_prefix

_logger = logging.getLogger(__name__)

#: Where the pictures are served (under ``/auth/``, which the gate leaves open).
IMAGE_ROUTE = "/auth/link-previews"
MAX_PAGES = 500
MAX_TITLE = 120
MAX_DESCRIPTION = 300
MAX_LIST_BYTES = 1_000_000
#: Chat apps skip larger pictures, and every one is held in memory.
MAX_IMAGE_BYTES = 600_000
#: All pictures of the platform together, in each worker; past it a card has no picture.
MAX_IMAGES_BYTES = 40_000_000
#: What a text may not hold: control and direction marks, half and unknown characters.
_REFUSED_CHARACTERS = {"Cc", "Cf", "Cs", "Co", "Cn"}
#: Invisible ones that words and emoji are written with: the soft hyphen, the two
#: joiners, and the tags that flags such as England's are made of.
_ALLOWED_INVISIBLE = {"\u00ad", "\u200c", "\u200d", *map(chr, range(0xE0020, 0xE0080))}


@dataclass(frozen=True)
class PreviewImage:
    """A listed picture: its bytes as read at startup, and what they are."""

    name: str
    media_type: str
    body: bytes = field(repr=False)


@dataclass(frozen=True)
class LinkPreview:
    """What anyone may know about one gated page."""

    title: str
    description: str = ""
    site_name: str = ""
    image: Optional[str] = None


@dataclass(frozen=True)
class LinkPreviews:
    """Every listed page of the platform, by its path, and the pictures by name."""

    pages: Mapping[str, LinkPreview] = field(default_factory=dict)
    images: Mapping[str, PreviewImage] = field(default_factory=dict)

    def for_next(self, next_url: str) -> Optional[LinkPreview]:
        """The preview of the page a sign-in returns to, if an app listed it.

        >>> previews = LinkPreviews(pages={"/demo/one.html": LinkPreview("One")})
        >>> previews.for_next("/demo/one.html?set=a#b").title
        'One'
        >>> previews.for_next("/demo/two.html") is None
        True

        An address on another host is another page, whatever its path:

        >>> previews.for_next("https://x.example.com/demo/one.html") is None
        True
        """
        if not next_url.startswith("/") or next_url.startswith("//"):
            return None
        try:
            return self.pages.get(unquote(urlsplit(next_url).path))
        except ValueError:
            return None


def head_tags(preview: Optional[LinkPreview], *, base_url: Optional[str]) -> str:
    """The ``<head>`` markup of *preview*, every value escaped; ``""`` for none.

    The picture needs an absolute address, so it is left out when the platform's public
    address is not known. It is never taken from the request, whose ``Host`` anyone can
    write. There is no ``og:url``: it would name a page that redirects back here.

    >>> print(head_tags(LinkPreview('A "B" <c>'), base_url=None))
    <meta property="og:type" content="website">
    <meta property="og:title" content="A &quot;B&quot; &lt;c&gt;">
    <meta name="twitter:card" content="summary">
    """
    if preview is None:
        return ""
    image = (
        f"{base_url.rstrip('/')}{IMAGE_ROUTE}/{preview.image}"
        if base_url and preview.image
        else None
    )
    tags = [
        ("property", "og:type", "website"),
        ("property", "og:site_name", preview.site_name),
        ("property", "og:title", preview.title),
        ("property", "og:description", preview.description),
        ("property", "og:image", image),
        ("name", "twitter:card", "summary_large_image" if image else "summary"),
    ]
    return "\n".join(
        f'<meta {kind}="{key}" content="{escape(value)}">'
        for kind, key, value in tags
        if value
    )


def page_owner_check(access_rules: Iterable[AccessRule]) -> Callable[[str, str], bool]:
    """``(app_name, path) -> bool``: does the gate send *path* to sign in for that app?

    The gate's own answer, not one made from the app's name, so an app cannot list a
    page of another one, nor one of the platform's own, whatever it is called.
    """
    rules = list(access_rules)

    def owns(app_name: str, path: str) -> bool:
        if path.split("/")[1].lower() in ("auth", "_admin"):
            return False
        rule = _longest_prefix(path, rules)
        if rule is None or rule.level != "protected:user":
            return False
        # Two apps on one prefix: which of them serves the page is not known here.
        path = rule.prefix.rstrip("/")
        same = {r.app_id for r in rules if r.prefix.rstrip("/") == path}
        return same == {app_name}

    return owns


def load_link_previews(
    apps: Iterable[Any], *, owns: Callable[[str, str], bool]
) -> LinkPreviews:
    """Read the lists of every app in *apps* that sets ``link_previews``.

    ``owns(app_name, path)`` says whether the gate holds *path* to be a page of that app
    that a sign-in opens; a page it is not true of is left out.
    """
    pages: dict[str, LinkPreview] = {}
    images: dict[str, PreviewImage] = {}
    for app in apps:
        listing = getattr(app, "link_previews", None)
        if listing is None:
            continue
        try:
            held = sum(len(image.body) for image in images.values())
            app_pages, app_images = _load_app(
                app, listing, owns=owns, room=MAX_IMAGES_BYTES - held
            )
        except Exception as exc:  # noqa: BLE001 - never a reason not to start
            _logger.error("enlace_auth: no link previews for %r: %s", app.name, exc)
            continue
        pages.update(app_pages)
        images.update(app_images)
    return LinkPreviews(pages=MappingProxyType(pages), images=MappingProxyType(images))


def _load_app(app: Any, name: Any, *, owns: Callable[[str, str], bool], room: int):
    if not isinstance(name, str):
        raise ValueError("link_previews is the name of a file in the frontend folder")
    if not app.frontend_dir:
        raise ValueError("the app has no frontend folder")
    root = Path(app.frontend_dir).resolve(strict=True)
    listing = root / name
    data = json.loads(_read(root, listing, MAX_LIST_BYTES).decode("utf-8"))
    entries = data.get("pages") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f'{name} needs a "pages" list')
    if len(entries) > MAX_PAGES:
        raise ValueError(f"more than {MAX_PAGES} pages listed")
    site_name = _text(data.get("site_name", ""), "site_name", MAX_TITLE)
    pages: dict[str, LinkPreview] = {}
    images: dict[str, PreviewImage] = {}
    for entry in entries:
        try:
            if not isinstance(entry, dict):
                raise ValueError("a page is an object")
            path = _page_path(app.name, entry.get("path"))
            if not owns(app.name, path):
                raise ValueError(f"not a page of this app behind its sign-in: {path}")
            title = _text(entry.get("title"), "title", MAX_TITLE)
            if not title:
                raise ValueError("a page needs a title")
            image = None
            if entry.get("image") is not None:
                image = _load_image(root, listing.parent, entry["image"])
                if image.name not in images and len(image.body) > room:
                    _logger.error(
                        "enlace_auth: the link preview of %s has no picture: all "
                        "pictures together are over %d bytes",
                        path,
                        MAX_IMAGES_BYTES,
                    )
                    image = None
            pages[path] = LinkPreview(
                title=title,
                description=_text(
                    entry.get("description", ""), "description", MAX_DESCRIPTION
                ),
                site_name=site_name,
                image=image and image.name,
            )
            if image and image.name not in images:
                images[image.name] = image
                room -= len(image.body)
        except Exception as exc:  # noqa: BLE001 - one entry never takes the rest along
            _logger.error(
                "enlace_auth: a link preview of %r is left out: %s", app.name, exc
            )
    return pages, images


def _page_path(app_name: str, path: Any) -> str:
    """The address of a page named relative to its app, which it cannot leave.

    >>> _page_path("demo", "play/one.html")
    '/demo/play/one.html'
    >>> _page_path("demo", "")
    '/demo/'
    >>> _page_path("demo", "../other/")
    Traceback (most recent call last):
      ...
    ValueError: not a path inside the app: '../other/'
    """
    if (
        not isinstance(path, str)
        or path.startswith("/")
        or any(c in path for c in "\\?#%:")
        or any(ord(c) < 32 for c in path)
        or any(part in (".", "..") for part in path.split("/"))
        or "//" in path
    ):
        raise ValueError(f"not a path inside the app: {path!r}")
    return f"/{app_name}/{path}"


def _text(value: Any, name: str, longest: int) -> str:
    """*value* on one line, refused when a page could not show it as written.

    >>> _text("  A   game. ", "title", 20)
    'A game.'
    >>> _text("\\u202egnp", "title", 20)
    Traceback (most recent call last):
      ...
    ValueError: title holds a character that cannot be shown
    """
    if not isinstance(value, str):
        raise ValueError(f"{name} is not text")
    value = " ".join(value.split())
    kinds = [unicodedata.category(c) for c in value if c not in _ALLOWED_INVISIBLE]
    blank = bool(value) and all(kind[0] in "MZ" for kind in kinds)
    if blank or not _REFUSED_CHARACTERS.isdisjoint(kinds):
        raise ValueError(f"{name} holds a character that cannot be shown")
    if len(value) > longest:
        raise ValueError(f"{name} is longer than {longest} characters")
    return value


def _read(root: Path, path: Path, most: int) -> bytes:
    """The bytes of *path*, which must be a file under *root* once links are resolved.

    Opened first and checked after, on the open file: a path checked and then opened
    could be another file by then. Not blocking, as opening a pipe would wait.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        opened = os.fstat(f.fileno())
        resolved = path.resolve(strict=True)
        if (
            not stat.S_ISREG(opened.st_mode)
            or not resolved.is_relative_to(root)
            or not os.path.samestat(opened, resolved.stat())
        ):
            raise ValueError(f"not a file in the frontend folder: {path.name}")
        body = f.read(most + 1)
    if len(body) > most:
        raise ValueError(f"{path.name} is larger than {most} bytes")
    return body


def _load_image(root: Path, folder: Path, name: Any) -> PreviewImage:
    if not isinstance(name, str):
        raise ValueError("image is not a path")
    body = _read(root, folder / name, MAX_IMAGE_BYTES)
    kind = _image_kind(body)
    if kind is None:
        raise ValueError(f"not a PNG, JPEG or WebP picture: {name}")
    digest = hashlib.sha256(body).hexdigest()[:32]
    return PreviewImage(f"{digest}.{kind}", f"image/{kind}", body)


def _image_kind(body: bytes) -> Optional[str]:
    if body.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if body.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if body[:4] == b"RIFF" and body[8:12] == b"WEBP":
        return "webp"
    return None
