"""``/_admin/api/papers``: an agreement that was signed on paper, recorded by an admin.

The file stays with the admin: the dashboard sends the hash of it, the day it was signed
and which agreement it is. The ledger keeps those, with who recorded it (as it names
everybody, never by an address) and when. Nothing here changes or removes a paper, since
a ledger is only added to.

Agreements alone, and only those that stay once accepted. What a person may take back is
theirs to give, a consent to a use of their data (``kind = "purpose"``) first of all: an
admin does not turn it on for them here.
"""

from __future__ import annotations

import logging
from datetime import date, datetime, timezone
from typing import Any, Iterable, MutableMapping, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from enlace_auth.admin.routes import account_key, admin_check, existing_account
from enlace_auth.conditions.service import AppConditions
from enlace_auth.emails import account_spellings
from enlace_auth.refusals import RefusalRoute

_logger = logging.getLogger("enlace_auth")
#: A paper cannot be corrected, so a year typed short ("0026") is not let through.
_OLDEST = datetime(1900, 1, 1, tzinfo=timezone.utc)


class _PaperBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    condition: str = Field(max_length=200)
    version: int
    #: The day on the paper, as ``YYYY-MM-DD``.
    signed_on: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    file_sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    #: ``account_made_at`` of the account whose papers were looked at, as it was said.
    account_made_at: str = Field(max_length=64)


def make_papers_router(
    conditions: AppConditions,
    *,
    user_store: MutableMapping,
    admin_emails: Iterable[str],
) -> APIRouter:
    """The router over the papers of a platform whose *conditions* can be read.

    A paper is recorded while the ledger's lock is held, which a deletion takes to
    forget an account once its record is gone: either the deletion finds the paper, or
    the account is not there any more. One made since with the same address is told
    apart by when it was made.
    """
    from enlace_conditions import NotAcceptable, UnreadableLedger, paper_ref

    router = APIRouter(prefix="/_admin/api/papers", route_class=RefusalRoute)
    answers, registry = conditions.answers, conditions.registry
    require_admin = admin_check(admin_emails)
    admins = sorted({e.lower() for e in admin_emails})

    def _versions(name: str) -> dict[int, Optional[date]]:
        """The versions of an agreement that are in force, or once were, each with the
        day it came into force (``None`` when its file names none)."""
        condition = registry.get(name)
        if (
            condition is None
            or (condition.kind, condition.mode) != ("agreement", "once")
            or condition.revocable
        ):
            return {}
        return {
            v.version: None if v.effective_from < _OLDEST else v.effective_from.date()
            for v in condition.versions
            if v.effective_from <= answers.now()
        }

    def _title(name: str, version: int) -> Optional[str]:
        try:
            return registry.show(name, version, locale="en")["title"]
        except KeyError:  # taken out since
            return None

    def _account(email: str) -> tuple[str, str]:
        """The account that *email* names, and when it was made, or 404."""
        account = existing_account(email, user_store)
        record = user_store.get(account)
        made_at = record.get("created_at") if isinstance(record, dict) else None
        return account, str(made_at or "")

    def _shown(account: str, made_at: str) -> dict[str, Any]:
        """An account with its papers."""
        by_name = {conditions.subject(account_key(e, user_store)): e for e in admins}
        papers = [
            {
                "condition": paper.condition,
                "title": _title(paper.condition, paper.version),
                "version": paper.version,
                "signed_on": paper.at[:10],
                "file": paper.evidence_ref,
                "recorded_at": paper.recorded_at,
                # None for who is no admin now, or recorded it on the command line.
                "recorded_by": by_name.get(paper.actor),
            }
            for paper in answers.papers(conditions.subject(account))
        ]
        return {"email": account, "account_made_at": made_at, "papers": papers}

    def _unavailable() -> HTTPException:
        _logger.exception("enlace_auth: the papers of an account cannot be read")
        return HTTPException(
            status_code=503, detail="What this account signed cannot be read now"
        )

    def _check_day(body: _PaperBody, *, in_force_from: Optional[date]) -> None:
        """Refuse a day on which nobody can have signed those words."""
        try:
            signed_on = date.fromisoformat(body.signed_on)
        except ValueError:
            raise HTTPException(422, "There is no such day") from None
        if signed_on < _OLDEST.date():
            raise HTTPException(422, "The year of the signature is not complete")
        if signed_on > answers.now().date():
            raise HTTPException(422, "The day of the signature has not come yet (UTC)")
        if in_force_from and signed_on < in_force_from:
            raise HTTPException(
                422,
                f"Version {body.version} was not in force before {in_force_from} (UTC)",
            )

    @router.get("")
    def agreements(request: Request) -> dict[str, Any]:
        """The agreements that a paper can be for, with their versions, newest last."""
        require_admin(request)
        found = [
            {
                "condition": name,
                "versions": [
                    {
                        "version": v,
                        "title": _title(name, v),
                        "in_force_from": since and since.isoformat(),
                    }
                    for v, since in versions.items()
                ],
            }
            for name in sorted(registry)
            if (versions := _versions(name))
        ]
        return {"agreements": found}

    @router.get("/{email}")
    def papers(email: str, request: Request) -> dict[str, Any]:
        """The papers of an account, and nothing of what it answered itself."""
        require_admin(request)
        try:
            return _shown(*_account(email))
        except (UnreadableLedger, OSError):
            raise _unavailable() from None

    @router.post("/{email}")
    def record(email: str, body: _PaperBody, request: Request) -> dict[str, Any]:
        """Record a signed paper. The same one again changes nothing (not ``new``)."""
        me = account_key(require_admin(request), user_store)
        versions = _versions(body.condition)
        if body.version not in versions:
            raise HTTPException(422, "There is no such agreement to record a paper for")
        _check_day(body, in_force_from=versions[body.version])
        try:
            with conditions.lock():
                account, made_at = _account(email)
                if account.lower() in {me.lower(), *account_spellings(me)}:
                    raise HTTPException(
                        422, "Another admin records your paper, or accept on the page"
                    )
                if made_at != body.account_made_at:
                    raise HTTPException(
                        409, "This account was made since: look at its papers again"
                    )
                subject, file = conditions.subject(account), paper_ref(body.file_sha256)
                # What cannot be read is not added to: it would not count.
                same = [
                    paper
                    for paper in answers.papers(subject)
                    if paper.evidence_ref == file
                ]
                for paper in same:  # one file: signed once, with one version's words
                    if paper.at[:10] != body.signed_on or (
                        paper.condition == body.condition
                        and paper.version != body.version
                    ):
                        raise HTTPException(
                            409,
                            f"This file is recorded already: {paper.condition}, "
                            f"version {paper.version}, signed on {paper.at[:10]}",
                        )
                known = any(paper.condition == body.condition for paper in same)
                if not known:
                    answers.record_offline(
                        subject,
                        condition=body.condition,
                        version=body.version,
                        signed_at=body.signed_on,
                        evidence_ref=file,
                        actor=conditions.subject(me),
                    )
                return {"ok": True, "new": not known, **_shown(account, made_at)}
        except NotAcceptable:
            raise HTTPException(
                422, "This account cannot sign that agreement"
            ) from None
        except (UnreadableLedger, OSError):
            raise _unavailable() from None

    return router
