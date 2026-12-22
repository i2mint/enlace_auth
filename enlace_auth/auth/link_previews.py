"""Link previews of gated pages: what the sign-in page says about the page asked for.

A chat app that is sent a link fetches it with no session, so for a gated app it is
redirected to the sign-in page and shows "Sign in". An app may list, by name, the pages
whose title, one line and picture anyone may see; the sign-in page then carries those as
Open Graph tags when that page is the one it will return to. The page itself stays behind
the gate: nothing here reads it, and nothing here decides who may open it.

What an app writes at the top of its ``app.toml``, a file of its frontend folder::

    link_previews = "link-previews.json"

and in that file (``path`` is relative to the app, ``image`` to the file)::

    {"site_name": "Demo",
     "pages": [{"path": "play/one.html", "title": "One", "description": "A game.",
                "image": "previews/one.png"}]}

Rules that keep it from opening anything else:

- Everything is read once, at startup, into memory. A request is only ever looked up: the
  path in ``next`` in a dict, the picture's name (a digest of its bytes) in another. No
  request becomes a file path.
- A path not listed gets the sign-in page it always got, so the answer does not say whether
  such a page exists. The query and the fragment are not looked at and never shown.
- Files are taken only from the app's own frontend folder (links resolved), and a picture
  only when its first bytes say PNG, JPEG or WebP.
- A bad entry is logged and left out; it never stops the platform or takes the others along.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from types import MappingProxyType
from typing import Any, Optional
from urllib.parse import unquote, urlsplit

_logger = logging.getLogger(__name__)

#: Where the pictures are served (under ``/auth/``, which the gate leaves open).
IMAGE_ROUTE = "/auth/link-previews"
MAX_PAGES = 500
MAX_TITLE = 120
MAX_DESCRIPTION = 300
MAX_LIST_BYTES = 1_000_000
#: Chat apps skip larger pictures, and every one is held in memory.
MAX_IMAGE_BYTES = 600_000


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


def load_link_previews(apps: Iterable[Any]) -> LinkPreviews:
    """Read the lists of every app in *apps* that sets ``link_previews``."""
    pages: dict[str, LinkPreview] = {}
    images: dict[str, PreviewImage] = {}
    for app in apps:
        listing = getattr(app, "link_previews", None)
        if listing is None:
            continue
        try:
            app_pages, app_images = _load_app(app, listing)
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            _logger.error("enlace_auth: no link previews for %r: %s", app.name, exc)
            continue
        pages.update(app_pages)
        images.update(app_images)
    return LinkPreviews(pages=MappingProxyType(pages), images=MappingProxyType(images))


def _load_app(app: Any, name: Any):
    if not isinstance(name, str):
        raise ValueError("link_previews is the name of a file in the frontend folder")
    if not app.frontend_dir:
        raise ValueError("the app has no frontend folder")
    root = Path(app.frontend_dir).resolve(strict=True)
    listing = _inside(root, root / name)
    data = json.loads(_read(listing, MAX_LIST_BYTES).decode("utf-8"))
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
            title = _text(entry.get("title"), "title", MAX_TITLE)
            if not title:
                raise ValueError("a page needs a title")
            image = None
            if entry.get("image") is not None:
                image = _load_image(root, listing.parent, entry["image"])
            pages[path] = LinkPreview(
                title=title,
                description=_text(
                    entry.get("description", ""), "description", MAX_DESCRIPTION
                ),
                site_name=site_name,
                image=image and image.name,
            )
            if image:
                images[image.name] = image
        except (OSError, ValueError, TypeError) as exc:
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
    if not isinstance(value, str):
        raise ValueError(f"{name} is not text")
    value = " ".join(value.split())
    if len(value) > longest:
        raise ValueError(f"{name} is longer than {longest} characters")
    return value


def _inside(root: Path, path: Path) -> Path:
    """*path* with its links resolved, which must be a file under *root*."""
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError(f"not a file in the frontend folder: {path.name}")
    return resolved


def _read(path: Path, most: int) -> bytes:
    with path.open("rb") as f:
        body = f.read(most + 1)
    if len(body) > most:
        raise ValueError(f"{path.name} is larger than {most} bytes")
    return body


def _load_image(root: Path, folder: Path, name: Any) -> PreviewImage:
    if not isinstance(name, str):
        raise ValueError("image is not a path")
    body = _read(_inside(root, folder / name), MAX_IMAGE_BYTES)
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
