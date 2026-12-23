"""What must be accepted before a connector gets a token.

``[auth.oauth_server.resource_conditions]`` names conditions for a connector's resource
URL. The authorization server (:mod:`enlace_auth.auth.oauth_server`) asks
:class:`ConnectorConditions` before it shows its consent page, and again at each token
it gives. The browser is sent to the page that asks, and back; a program is told to
authorize again, which brings its person to that page.

The gate cannot do this: a connector's requests carry a token and no session, so nobody
is there to accept anything.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import TYPE_CHECKING, Mapping, Optional

from enlace_auth.resource_policy import normalize_resource, parse_resource_conditions

if TYPE_CHECKING:
    from enlace_auth.conditions.service import AppConditions, Refusal

_logger = logging.getLogger("enlace_auth")


class ConnectorConditions:
    """The conditions of a platform's connectors, by resource.

    A mistake in them (a condition that nobody declared, say) is logged at the start,
    and shuts that connector and no other.
    """

    def __init__(self, conditions: AppConditions, resources: Mapping[str, list[str]]):
        self._conditions = conditions
        self._resources = parse_resource_conditions(resources)
        for resource, ids in self._resources.items():
            for condition in ids:
                if problem := conditions.why_not_asked(condition):
                    _logger.error(
                        "enlace_auth: the connector %s asks for %s. It is shut.",
                        resource,
                        problem,
                    )

    @property
    def resources(self) -> frozenset[str]:
        """The connectors that ask for something. Another resource, or one of these
        written otherwise, asks for nothing, so the server authorizes listed ones only.
        """
        return frozenset(self._resources)

    def refusal(self, email: str, resource: str) -> Optional[Refusal]:
        """``None`` when *email* accepted what *resource* asks for, else why not."""
        from enlace_auth.conditions.service import Refusal

        name = normalize_resource(resource)
        ids = self._resources.get(name)
        if ids is None:
            return None
        try:
            return self._conditions.missing_of(name, ids, email=email)
        except Exception:  # noqa: BLE001 - fail closed
            _logger.exception("conditions of the connector %s: cannot be checked", name)
            return Refusal("unavailable")

    def page(self, refusal: Refusal, going: str) -> str:
        """The address of the page that asks, and sends the person on to *going*."""
        from enlace_auth.conditions.service import CONDITIONS_PATH, LONGEST_ASK

        sealed = self._conditions.seal(replace(refusal.ask, next=going))
        if len(sealed) > LONGEST_ASK:  # they accept, and connect again themselves
            sealed = self._conditions.seal(refusal.ask)
        return f"{CONDITIONS_PATH}?ask={sealed}"
