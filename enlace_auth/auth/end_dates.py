"""The body of a request that gives access until a date: no unknown name in it.

A misspelled ``expires_at`` that is ignored gives access for ever, and answers 200. So a
name that means nothing is refused, but for those of a record as it was read, which a
client may send back whole: each body says which these are (``read_back``).

>>> class Body(EndDateBody):
...     read_back = frozenset({"owner", "active"})
>>> Body.model_validate({"expires_at": "2027-06-01", "owner": "ann@x.io"})
Body(expires_at='2027-06-01')
>>> Body.model_validate({"expires": "2027-06-01"})
Traceback (most recent call last):
...
fastapi.exceptions.HTTPException: 422: Not a name that this takes: 'expires'
"""

from __future__ import annotations

from typing import Any, ClassVar, Union

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, model_validator

__all__ = ["EndDateBody"]

#: How many unknown names a refusal repeats, and how much of each.
_NAMES_SHOWN, _NAME_LENGTH = 3, 40


class EndDateBody(BaseModel):
    """What a request that makes a share, a share link or a grant may say."""

    model_config = ConfigDict(extra="forbid")

    #: What the record says beside what its maker chose: accepted, and never used.
    read_back: ClassVar[frozenset[str]] = frozenset()

    # A date ("YYYY-MM-DD", end of day UTC) or full ISO-8601 timestamp, or the epoch
    # seconds of a record; null / omitted means never.
    expires_at: Union[float, str, None] = None

    @model_validator(mode="before")
    @classmethod
    def _without_what_is_read_back(cls, body: Any) -> Any:
        """An HTTPException, not pydantic's own refusal: that one repeats the value, and
        one that is no JSON (``NaN``) would make a 500 of it."""
        if not isinstance(body, dict):
            return body
        unknown = [n for n in body if n not in cls.model_fields.keys() | cls.read_back]
        if unknown:
            shown = ", ".join(ascii(n[:_NAME_LENGTH]) for n in unknown[:_NAMES_SHOWN])
            raise HTTPException(422, f"Not a name that this takes: {shown}")
        if body.get("active", True) is not True:
            raise HTTPException(
                422,
                "This cannot be made inactive: remove it instead, or leave `active` "
                "out to give it a new end date",
            )
        return {n: value for n, value in body.items() if n in cls.model_fields}
