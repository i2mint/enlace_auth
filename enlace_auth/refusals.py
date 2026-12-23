"""What a request is told when its body is not one that a route takes: where, and why.

FastAPI's own answer (a 422) also repeats the value it refused. That value may be a
password, and it may be one that is no JSON (``NaN``, ``1e999``, half a character), and
then the refusal is a 500. A route of :class:`RefusalRoute` leaves it out:

>>> from fastapi.exceptions import RequestValidationError
>>> e = RequestValidationError(
...     [{"type": "string_type", "loc": ("body", "label"), "msg": "Not a string",
...       "input": float("nan"), "ctx": {}}], body={"label": float("nan")})
>>> without_the_value(e).errors()
[{'type': 'string_type', 'loc': ('body', 'label'), 'msg': 'Not a string'}]

It is the class of the routes and not a handler of the platform, so that it holds for a
router included in any app, and changes nothing for the routes of anybody else.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute

__all__ = ["RefusalRoute", "without_the_value"]


def _as_json(part: Any) -> Any:
    """``part`` of a refusal, with half a character (``"\\ud800"``) spelled out."""
    if not isinstance(part, str):
        return part
    return part.encode("utf-8", "backslashreplace").decode("utf-8")


def without_the_value(error: RequestValidationError) -> RequestValidationError:
    """The same refusal, saying neither the value (``input``, ``ctx``) nor the body."""
    return RequestValidationError(
        [
            {
                "type": e["type"],
                "loc": tuple(_as_json(part) for part in e["loc"]),
                "msg": _as_json(e["msg"]),
            }
            for e in error.errors()
        ]
    )


class RefusalRoute(APIRoute):
    """A route whose refusal of a request does not repeat what was sent."""

    def get_route_handler(self) -> Callable:
        handler = super().get_route_handler()

        async def answer(request: Request):
            try:
                return await handler(request)
            except RequestValidationError as e:
                raise without_the_value(e) from None

        return answer
