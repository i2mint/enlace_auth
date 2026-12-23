"""What a request is told when its body is not one that a route takes: where, and why.

FastAPI's own answer (a 422) also repeats the value it refused. That value may be a
password, and it may be one that is no JSON (``NaN``, ``1e999``), which makes a 500 of the
refusal. A route of :class:`RefusalRoute` leaves it out:

>>> from fastapi.exceptions import RequestValidationError
>>> e = RequestValidationError(
...     [{"type": "string_type", "loc": ("body", "label"), "msg": "Not a string",
...       "input": float("nan"), "ctx": {}}], body={"label": float("nan")})
>>> without_the_value(e).errors()
[{'type': 'string_type', 'loc': ('body', 'label'), 'msg': 'Not a string'}]

It also refuses half a character (``"\\ud800"``), which JSON can write and no answer
can: where it was taken, it was a 500, and once stored, one for every later reader.

It is the class of the routes and not a handler of the platform, so that it holds for a
router included in any app, and changes nothing for the routes of anybody else.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute

__all__ = ["RefusalRoute", "without_the_value"]


def _reason(error: Mapping[str, Any]) -> str:
    """The message of *error*. The one about an address goes on to say what is wrong
    with it, and may quote it whole: that part (``reason``) is left out.

    >>> _reason({"msg": "not a valid email address: 'x' at 1 of 'x.io'",
    ...          "ctx": {"reason": "'x' at 1 of 'x.io'"}})
    'not a valid email address'
    """
    said, why = error["msg"], (error.get("ctx") or {}).get("reason")
    return said.removesuffix(why).rstrip(": ") if isinstance(why, str) else said


def without_the_value(error: RequestValidationError) -> RequestValidationError:
    """The same refusal, saying neither the value (``input``, ``ctx``) nor the body."""
    said = RequestValidationError(
        [
            {"type": e["type"], "loc": e["loc"], "msg": _reason(e)}
            for e in error.errors()
        ]
    )
    for name, value in vars(error).items():
        if name.startswith("endpoint_"):  # which route it was, for a log
            setattr(said, name, value)
    return said


class _WholeText(Request):
    """A request whose JSON holds no half of a character."""

    async def json(self) -> Any:
        given = await super().json()
        try:
            json.dumps(given, ensure_ascii=False).encode()
        except UnicodeEncodeError:
            raise HTTPException(
                status_code=422,
                detail="This holds a character that is not whole. Type it again.",
            ) from None
        return given


class RefusalRoute(APIRoute):
    """A route whose refusal of a request does not repeat what was sent."""

    def get_route_handler(self) -> Callable:
        handler = super().get_route_handler()

        async def answer(request: Request):
            try:
                return await handler(_WholeText(request.scope, request.receive))
            except RequestValidationError as e:
                raise without_the_value(e) from None

        return answer
