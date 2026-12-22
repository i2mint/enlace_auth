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

An app without FastAPI calls ``request.state.conditions.require("notes.ai")``, and
answers with the ``status_code`` of the
:class:`~fastapi.HTTPException` it raises (Starlette's too, which that one extends).
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Callable, Optional

from fastapi import HTTPException
from starlette.requests import HTTPConnection

if TYPE_CHECKING:
    from enlace_auth.conditions.service import AppConditions, Refusal

_logger = logging.getLogger("enlace_auth")

#: What each kind of refusal is answered with.
STATUS = {"pending": 403, "sign_in": 401, "unavailable": 503}
_SAID = {
    "pending": "There are conditions to accept first",
    "sign_in": "Not authenticated",
    "unavailable": "What must be accepted here cannot be read now",
}


class HereAndNow:
    """The conditions of one app, for whoever made one request.

    The account is the one the gate let in: a backend cannot ask about somebody else.
    """

    def __init__(self, conditions: AppConditions, *, app: str, email: Optional[str]):
        self._conditions = conditions
        self._app = app
        self._email = email
        #: Why this request was refused, once :meth:`require` did.
        self.refusal: Optional[Refusal] = None

    def require(self, *conditions: str, kind: Optional[str] = None) -> None:
        """Raise, unless this person accepted all of *conditions*, as they stand now.

        Each is one that the app's rules name, or its own (``<app>.<name>``), and of
        *kind* when that is given. Anything else is a mistake in the app: it is logged,
        and the request is refused (503).
        """
        from enlace_auth.conditions.service import Refusal

        if not conditions:
            raise TypeError("require takes the ids of the conditions, at least one")
        try:
            refusal = self._conditions.missing(
                self._app, conditions, email=self._email, kind=kind
            )
        except Exception:  # noqa: BLE001 - fail closed
            _logger.exception("conditions of %r could not be checked", self._app)
            refusal = Refusal("unavailable")
        if refusal is None:
            return
        if refusal.kind not in STATUS:
            refusal = Refusal("unavailable")
        self.refusal = refusal
        raise HTTPException(STATUS[refusal.kind], _SAID[refusal.kind])

    def instead(self, status: int) -> Optional[Refusal]:
        """What to answer in place of the app's own *status*: the refusal that
        :meth:`require` raised, when this is the answer it led to."""
        refusal = self.refusal
        if refusal is not None and STATUS[refusal.kind] == status:
            return refusal
        return None


def _requiring(conditions: tuple[str, ...], *, kind: Optional[str], name: str):
    if not conditions or not all(isinstance(c, str) and c for c in conditions):
        raise TypeError(f"{name} takes the ids of the conditions, at least one")

    def required(connection: HTTPConnection) -> None:
        here = getattr(connection.state, "conditions", None)
        if here is None:  # off, or a request that did not come through the gate
            _logger.error(
                "enlace_auth: an app requires %s, but [auth.conditions] is off here: "
                "refused",
                ", ".join(conditions),
            )
            raise HTTPException(STATUS["unavailable"], _SAID["unavailable"])
        here.require(*conditions, kind=kind)

    return required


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
