"""``/_admin/api/papers``: an agreement that was signed on paper, recorded by an admin.

The file stays with the admin: the dashboard sends the hash of it, the day it was signed
and which agreement it is. The ledger keeps those, with who recorded it (as it names
everybody, never by an address) and when. Nothing here changes or removes a paper, since
a ledger is only added to.

Agreements alone. A consent to a use of somebody's data (``kind = "purpose"``) is theirs
to give: an admin does not turn it on for them here.
"""

from __future__ import annotations

import logging
from datetime import date
from typing import Any, Iterable, MutableMapping, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from enlace_auth.admin.routes import admin_check, existing_account
from enlace_auth.conditions.service import AppConditions
from enlace_auth.refusals import RefusalRoute

_logger = logging.getLogger("enlace_auth")
#: A paper cannot be corrected, so a year typed short ("0026") is not let through.
_OLDEST = date(1900, 1, 1)


class _PaperBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    condition: str = Field(max_length=200)
    version: int
    #: The day on the paper, as ``YYYY-MM-DD``.
    signed_on: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    file_sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")


def make_papers_router(
    conditions: AppConditions,
    *,
    user_store: MutableMapping,
    admin_emails: Iterable[str],
) -> APIRouter:
    """The router over the papers of a platform whose *conditions* can be read.

    A paper is recorded while the ledger's lock is held, which a deletion takes to
    forget an account once its record is gone: either the deletion finds the paper, or
    the account is not there any more and the paper is refused.
    """
    from enlace_conditions import NotAcceptable, UnreadableLedger, paper_ref

    router = APIRouter(prefix="/_admin/api/papers", route_class=RefusalRoute)
    answers, registry = conditions.answers, conditions.registry
    require_admin = admin_check(admin_emails)
    admins = frozenset(e.lower() for e in admin_emails)

    def _versions(name: str) -> list[int]:
        """The versions of an agreement that are in force, or once were."""
        condition = registry.get(name)
        if condition is None or (condition.kind, condition.mode) != (
            "agreement",
            "once",
        ):
            return []
        now = answers.now()
        return [v.version for v in condition.versions if v.effective_from <= now]

    def _title(name: str, version: int) -> Optional[str]:
        try:
            return registry.show(name, version, locale="en")["title"]
        except KeyError:  # taken out since
            return None

    def _papers(account: str) -> list[dict[str, Any]]:
        by_name = {conditions.subject(e): e for e in user_store if e.lower() in admins}
        return [
            {
                "condition": paper.fact.condition,
                "title": _title(paper.fact.condition, paper.fact.version),
                "version": paper.fact.version,
                "signed_on": paper.fact.at[:10],
                "file": paper.fact.evidence_ref,
                "recorded_at": paper.fact.recorded_at,
                # None for who is no admin now, or recorded it on the command line.
                "recorded_by": by_name.get(paper.fact.actor),
                "counts": paper.counts,
            }
            for paper in answers.papers(conditions.subject(account))
        ]

    def _unavailable() -> HTTPException:
        _logger.exception("enlace_auth: the papers of an account cannot be read")
        return HTTPException(
            status_code=503, detail="What this account signed cannot be read now"
        )

    @router.get("")
    def agreements(request: Request) -> dict[str, Any]:
        """The agreements that a paper can be for, with their versions, newest last."""
        require_admin(request)
        found = [
            {
                "condition": name,
                "versions": [
                    {"version": v, "title": _title(name, v)} for v in versions
                ],
            }
            for name in sorted(registry)
            if (versions := _versions(name))
        ]
        return {"agreements": found}

    @router.get("/{email}")
    def papers(email: str, request: Request) -> dict[str, Any]:
        """The papers of an account. Of what it accepted elsewhere, nothing."""
        require_admin(request)
        account = existing_account(email, user_store)
        try:
            return {"email": account, "papers": _papers(account)}
        except (UnreadableLedger, OSError):
            raise _unavailable() from None

    @router.post("/{email}")
    def record(email: str, body: _PaperBody, request: Request) -> dict[str, Any]:
        """Record a signed paper. The same one again changes nothing."""
        require_admin(request)
        if body.version not in _versions(body.condition):
            raise HTTPException(422, "There is no such agreement to record a paper for")
        try:
            signed_on = date.fromisoformat(body.signed_on)
        except ValueError:
            raise HTTPException(422, "There is no such day") from None
        if signed_on < _OLDEST:
            raise HTTPException(422, "The year of the signature is not complete")
        if signed_on > answers.now().date():
            raise HTTPException(422, "The day of the signature has not come yet (UTC)")
        try:
            with conditions.lock():
                account = existing_account(email, user_store)
                _papers(
                    account
                )  # what cannot be read is not added to: it would not count
                answers.record_offline(
                    conditions.subject(account),
                    condition=body.condition,
                    version=body.version,
                    signed_at=body.signed_on,
                    evidence_ref=paper_ref(body.file_sha256),
                    actor=conditions.subject(request.state.user_email),
                )
                return {"ok": True, "email": account, "papers": _papers(account)}
        except NotAcceptable:
            raise HTTPException(
                422, "This account cannot sign that agreement"
            ) from None
        except (UnreadableLedger, OSError):
            raise _unavailable() from None

    return router
