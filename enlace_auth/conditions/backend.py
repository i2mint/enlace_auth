"""What an app's own backend asks about conditions: ``request.state.conditions``.

The gate asks by path. Some things have no path of their own (an item that a person
made, a button that uses their data), and only the app knows what they need::

    from fastapi import Depends
    from enlace_auth.conditions import require_conditions, require_purposes

    @app.post("/summary", dependencies=[Depends(require_purposes("notes.ai"))])
    def summarize(): ...

What is missing is answered as the gate answers it: a browser is sent to the page that
asks, anything else gets 403 ``conditions_required`` with the page's address. The gate
writes that answer itself, in place of the app's own 403 (:meth:`HereAndNow.instead`),
so an app never handles the signed question.

**Asked each time.** A condition declared with ``mode = "per_use"`` is accepted for one
act, and :func:`require_use` lets that act through once::

    from enlace_auth.conditions import require_use

    @app.post("/albums/{id}/publish")
    def publish(id: int, request: Request):
        ...  # whatever may refuse for another reason comes first
        require_use(request, "notes.publish", action=f"publish:{id}")
        ...  # the right is used up: do it

The page that sent the request opens ``accept_url`` with ``&next=`` and its own address
added, and sends its request again when the person is back. The right lasts an hour, for
that person and that ``action`` alone. The action is an id (letters, digits and
``:._/-``). The person reads it on the page that asks, it is kept with the answer, and
it can be read in the address of that page: name nobody in it. A plain HTML form will
not do: it gets the refusal as JSON, and nothing sends it again.

An app without FastAPI calls ``request.state.conditions.require("notes.ai")``, and
answers with the ``status_code`` and the ``headers`` of the
:class:`~fastapi.HTTPException` it raises (Starlette's too, which that one extends). By
those headers the gate knows the answer for the one to replace: an app that catches the
refusal and goes on, or refuses for a reason of its own, is left alone. So a handler of
``HTTPException`` that an app writes must pass ``exc.headers`` on, or nobody is asked.
"""

from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Iterable
from typing import TYPE_CHECKING, Callable, Optional

from fastapi import HTTPException
from starlette.requests import HTTPConnection

if TYPE_CHECKING:
    from enlace_auth.conditions.service import AppConditions, Refusal

_logger = logging.getLogger("enlace_auth")

#: What each kind of refusal is answered with.
STATUS = {"pending": 403, "sign_in": 401, "unavailable": 503}
#: How an app names the act that something is asked for: an id, and no free text.
_ACTION = re.compile(r"[A-Za-z0-9:._/-]{1,200}")
#: What a refusal's exception carries, for the gate alone, which takes it out.
_REFUSAL_HEADER = "x-conditions-refusal"
_SAID = {
    "pending": "There are conditions to accept first",
    "sign_in": "Not authenticated",
    "unavailable": "What must be accepted here cannot be read now",
}


class HereAndNow:
    """The conditions of one app, for whoever made one request.

    The account is the one the gate let in: a backend cannot ask about somebody else.
    """

    def __init__(
        self,
        conditions: AppConditions,
        *,
        app: str,
        email: Optional[str],
        method: Optional[str] = None,
    ):
        self._conditions = conditions
        self._app = app
        self._email = email
        #: Of the request; ``None`` for a websocket.
        self._method = method
        #: What :meth:`require` refused, by what its exception carries.
        self._refusals: dict[bytes, Refusal] = {}

    def require(self, *conditions: str, kind: Optional[str] = None) -> None:
        """Raise, unless this person accepted all of *conditions*, as they stand now.

        Each is one that the app's rules name, or its own (``<app>.<name>``), and of
        *kind* when that is given. Anything else is a mistake in the app: it is logged,
        and the request is refused (503).
        """
        if not conditions:
            raise TypeError("require takes the ids of the conditions, at least one")
        self._unless(
            lambda: self._conditions.missing(
                self._app, conditions, email=self._email, kind=kind
            )
        )

    def require_use(self, *conditions: str, action: str) -> None:
        """Raise, unless this person accepted all of *conditions* for this one *action*
        and has not done it yet. From here on they have: call it last, just before.

        Each is the app's own, and asked each time (``mode = "per_use"``). *action* is
        the same whenever the same thing is asked for: ``"publish:42"``, of letters,
        digits and ``:._/-``. The person reads it, and it is part of an address. Not in
        answer to a GET, which a browser sends again as it likes: that is a mistake in
        the app, logged and refused (503) like the others.
        """
        if not conditions:
            raise TypeError("require_use takes the ids of the conditions, at least one")
        self._unless(lambda: self._claim(conditions, action))

    def _claim(self, conditions: tuple[str, ...], action: str) -> Optional[Refusal]:
        from enlace_auth.conditions.service import Refusal

        if self._method in (None, "GET", "HEAD", "OPTIONS"):
            _logger.error(
                "enlace_auth: %r requires %s for one act, in answer to a %s: only a "
                "request that changes something (a POST, say) can use up a right",
                self._app,
                ", ".join(conditions),
                self._method or "websocket",
            )
            return Refusal("unavailable")
        if not isinstance(action, str) or not _ACTION.fullmatch(action):
            _logger.error(
                "enlace_auth: %r names an act by %r", self._app, _ACTION.pattern
            )
            return Refusal("unavailable")
        return self._conditions.claim(
            self._app, conditions, action=action, email=self._email
        )

    def _unless(self, missing: Callable[[], Optional[Refusal]]) -> None:
        """Raise the refusal that *missing* gives, if it gives one."""
        from enlace_auth.conditions.service import Refusal

        try:
            refusal = missing()
        except Exception:  # noqa: BLE001 - fail closed
            _logger.exception("conditions of %r could not be checked", self._app)
            refusal = Refusal("unavailable")
        if refusal is None:
            return
        if refusal.kind not in STATUS:
            refusal = Refusal("unavailable")
        mark = secrets.token_hex(8)  # an app cannot copy it from another request
        self._refusals[mark.encode()] = refusal
        raise HTTPException(
            STATUS[refusal.kind],
            _SAID[refusal.kind],
            headers={_REFUSAL_HEADER: mark},
        )

    def instead(self, headers: Iterable[tuple[bytes, bytes]]) -> Optional[Refusal]:
        """What to answer in place of an answer of the app's with these *headers*: the
        refusal that :meth:`require` raised, when that is what the app answers with."""
        name = _REFUSAL_HEADER.encode()
        marks = (value for key, value in headers if key.lower() == name)
        return next(filter(None, map(self._refusals.get, marks)), None)

    def passed_over(self, status: int) -> bool:
        """Whether *status* is that of a refusal here, so that an answer without the
        mark may be one whose headers an app's own handler left out."""
        return any(STATUS[r.kind] == status for r in self._refusals.values())


def without_mark(headers: Iterable[tuple[bytes, bytes]]) -> list:
    """*headers* as they may leave the platform."""
    return [h for h in headers if h[0].lower() != _REFUSAL_HEADER.encode()]


def _requiring(conditions: tuple[str, ...], *, kind: Optional[str], name: str):
    if not conditions or not all(isinstance(c, str) and c for c in conditions):
        raise TypeError(f"{name} takes the ids of the conditions, at least one")

    def required(connection: HTTPConnection) -> None:
        _here(connection, conditions).require(*conditions, kind=kind)

    return required


def _here(connection: HTTPConnection, conditions: tuple[str, ...]) -> HereAndNow:
    """``connection.state.conditions``, or a refusal where there is none."""
    here = getattr(connection.state, "conditions", None)
    if here is None:  # nothing came through the gate in this process
        _logger.error(
            "enlace_auth: an app requires %s, but the gate says nothing about "
            "conditions here: refused. [auth.conditions] is off, or the app runs "
            "in a process of its own, which only path rules cover",
            ", ".join(conditions),
        )
        raise HTTPException(STATUS["unavailable"], _SAID["unavailable"])
    return here


def require_use(request: HTTPConnection, *conditions: str, action: str) -> None:
    """Go on only if whoever asks accepted all of *conditions* for this one *action*,
    and use that up (:meth:`HereAndNow.require_use`).

    A call and not a dependency: only the route knows what the act is about, and that
    nothing else keeps it from being done. In an ``async`` route, call it in a thread
    (``run_in_threadpool``): it waits its turn, and writes.
    """
    _here(request, conditions).require_use(*conditions, action=action)


def require_conditions(*conditions: str) -> Callable[[HTTPConnection], None]:
    """A FastAPI dependency: whoever asks has accepted all of *conditions*.

    >>> require_conditions()
    Traceback (most recent call last):
    ...
    TypeError: require_conditions takes the ids of the conditions, at least one
    """
    return _requiring(conditions, kind=None, name="require_conditions")


def require_purposes(*purposes: str) -> Callable[[HTTPConnection], None]:
    """A FastAPI dependency: whoever asks agrees, now, to these uses of their data.

    Like :func:`require_conditions`, for conditions declared with ``kind = "purpose"``
    and no other: those can always be taken back, so the answer is looked up at each
    request. Put it where the data is *used*, not only where it is collected.
    """
    return _requiring(purposes, kind="purpose", name="require_purposes")
