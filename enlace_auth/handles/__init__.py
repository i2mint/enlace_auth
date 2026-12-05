"""Handles (usernames): the public, unique, case-insensitive name of an account.

The email stays the account's private key; the handle is what other people and
apps see ("by @thorwhalen"). Three layers, imported one way:

- :mod:`~enlace_auth.handles.core`: the rules (normal form, validity, reserved
  names, the default from an email, suggestions). Pure; no web or storage imports.
- :mod:`~enlace_auth.handles.registry`: :class:`HandleRegistry`, which account holds
  which handle, over two ``MutableMapping`` s, unique under a lock.
- :mod:`~enlace_auth.handles.screen`: :func:`default_screen`, which flags a
  chosen name for an admin's review (offensive words as whole tokens, names that
  read as the platform speaking). Pure.
- :mod:`~enlace_auth.handles.display`: :class:`DisplayNames`, the free-form,
  non-unique name shown beside a handle, and its rules.
- :mod:`~enlace_auth.handles.directory`: :class:`HandleDirectory`, the read-only
  view every app gets at ``request.state.handles`` (set by
  :class:`HandleDirectoryMiddleware`).
- :mod:`~enlace_auth.handles.routes`: ``/auth/handles/*`` for the browser.

An app's server shows "by <handle>" with ``request.state.handles.handle_of(owner)``,
where *owner* is the ``request.state.user_id`` it stored; it never sends emails to
the browser. See ``misc/docs/research/general/usernames.md`` for the rules' sources.
"""

from enlace_auth.handles.core import (
    DEFAULT_POLICY,
    RESERVED,
    HandlePolicy,
    base_from_email,
    candidates,
    handle_problem,
    normalize,
    suggestions,
    uniqueness_key,
)
from enlace_auth.handles.directory import HandleDirectory, HandleDirectoryMiddleware
from enlace_auth.handles.display import (
    DisplayNameError,
    DisplayNames,
    display_name_problem,
    normalize_display_name,
)
from enlace_auth.handles.registry import (
    HandleError,
    HandleRegistry,
    file_lock,
    make_handle_registry,
)
from enlace_auth.handles.screen import Screen, default_screen

__all__ = [
    "DEFAULT_POLICY",
    "DisplayNameError",
    "DisplayNames",
    "HandleDirectory",
    "HandleDirectoryMiddleware",
    "HandleError",
    "HandlePolicy",
    "HandleRegistry",
    "RESERVED",
    "Screen",
    "base_from_email",
    "candidates",
    "default_screen",
    "display_name_problem",
    "file_lock",
    "handle_problem",
    "make_handle_registry",
    "normalize",
    "normalize_display_name",
    "suggestions",
    "uniqueness_key",
]
