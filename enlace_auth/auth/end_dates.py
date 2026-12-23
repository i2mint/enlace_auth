"""The body of a request that gives access until a date: no unknown name in it.

A misspelled ``expires_at`` that is ignored gives access for ever, and answers 200. So a
name that means nothing is refused, but for those of a record as it was read, which a
client may send back whole.

>>> EndDateBody.model_validate({"expires_at": "2027-06-01", "owner": "ann@x.io"})
EndDateBody(expires_at='2027-06-01')
>>> EndDateBody.model_validate({"expires": "2027-06-01"})  # doctest: +ELLIPSIS
Traceback (most recent call last):
...
pydantic_core._pydantic_core.ValidationError: 1 validation error for EndDateBody...
"""

from __future__ import annotations

from typing import Annotated, Any, ClassVar, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = ["EndDateBody"]


class EndDateBody(BaseModel):
    """What a request that makes a share, a share link or a grant may say."""

    model_config = ConfigDict(extra="forbid")

    #: What a record says beside what its maker chose: accepted, and never read.
    read_back: ClassVar[frozenset[str]] = frozenset(
        "id app_id owner grantee email access created_at granted_at granted_by "
        "active".split()
    )

    # A date ("YYYY-MM-DD", end of day UTC) or full ISO-8601 timestamp, or the epoch
    # seconds of a record; null / omitted means never.
    expires_at: Union[Annotated[float, Field(allow_inf_nan=False)], str, None] = None

    @model_validator(mode="before")
    @classmethod
    def _without_what_is_read_back(cls, body: Any) -> Any:
        if not isinstance(body, dict):
            return body
        ignored = cls.read_back - cls.model_fields.keys()
        return {name: value for name, value in body.items() if name not in ignored}
