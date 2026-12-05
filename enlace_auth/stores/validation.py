"""Key sanitization for user-supplied store keys.

Blocks the standard path-traversal attack surface: ``..`` segments, backslashes,
null bytes, control characters, absolute paths, URL-encoded variants, and empty
or ``.`` path segments (``a//b``, ``a/./b`` and ``a/`` all name ``a/b``'s or
``a``'s file once a filesystem path is built from them). Keys
that survive sanitization are still filesystem-safe and can be composed into a
prefix without risk of escaping the tenant namespace.
"""

from urllib.parse import unquote

_BAD_SEGMENTS = ("..", "\\", "\x00")

#: The longest path segment, in UTF-8 bytes, a filesystem holds (NAME_MAX on
#: Linux): a longer one would make the file backend raise ENAMETOOLONG (a 500).
MAX_SEGMENT_BYTES = 255

# URL-encoded forms of ``..``, ``/``, ``\``, ``%`` that attackers use to slip
# traversal past naive validators.
_ENCODED_MARKERS = ("%2e", "%2f", "%5c", "%00", "%25")


def sanitize_key(key: str, *, prefix: bool = False) -> str:
    """Return ``key`` unchanged if safe for use as a store path component.

    Raises ``ValueError`` with a specific reason if the key is unsafe. The goal
    is fail-fast: we want the caller to see exactly why a key was rejected, not
    a silently rewritten value.

    No key may alias another: an empty or ``.`` segment is refused, since a
    filesystem path collapses it. With ``prefix=True`` (a listing prefix, never a
    key) one trailing ``/`` is allowed.

    >>> sanitize_key("notes/a")
    'notes/a'
    >>> sanitize_key("a//b")
    Traceback (most recent call last):
    ...
    ValueError: key has an empty path segment ('a//b' would alias another key)
    >>> sanitize_key("notes/", prefix=True)
    'notes/'
    """
    if not isinstance(key, str):
        raise ValueError(f"key must be a string, got {type(key).__name__}")
    if not key:
        raise ValueError("key must be non-empty")
    if len(key) > 1024:
        raise ValueError("key is too long (max 1024 chars)")

    lowered = key.lower()
    for marker in _ENCODED_MARKERS:
        if marker in lowered:
            raise ValueError(
                f"key contains URL-encoded marker '{marker}' — "
                "decode and sanitize before passing in"
            )

    # Decode once as a defence in depth; if the decoded form differs, the
    # caller was trying something clever. Compare case-insensitively so the
    # check doesn't reject plain percent-less keys that happened to round-trip.
    decoded = unquote(key)
    if decoded != key:
        raise ValueError("key contains percent-encoding")

    for seg in _BAD_SEGMENTS:
        if seg in key:
            raise ValueError(f"key contains disallowed substring '{seg!r}'")

    if key.startswith("/") or key.startswith("."):
        raise ValueError("key must not start with '/' or '.'")

    segments = key.split("/")
    if prefix and len(segments) > 1 and segments[-1] == "":
        segments = segments[:-1]  # "notes/" lists under notes
    for seg in segments:
        if seg in ("", "."):
            what = "an empty" if seg == "" else "a '.'"
            raise ValueError(
                f"key has {what} path segment ({key!r} would alias another key)"
            )
        if len(seg.encode("utf-8", "surrogatepass")) > MAX_SEGMENT_BYTES:
            raise ValueError(f"key has a path segment over {MAX_SEGMENT_BYTES} bytes")

    for ch in key:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"key contains control character U+{code:04X}")

    return key
