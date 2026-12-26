"""Conditions to accept before an app opens: the gate's third answer.

Off unless ``[auth.conditions] enabled``. The gate says yes, no, or "yes, once you
accept these". What a condition is, who accepted what and which are still to accept is
the ``enlace_conditions`` package (imported on first use, and only when this is on);
this package is what a platform adds: the settings, who is asking, and the pages.

- :mod:`enlace_auth.conditions.service`: from ``[auth.conditions]`` to the check that
  the gate makes, and the signed question it sends a visitor to the page with;
- :mod:`enlace_auth.conditions.routes`: ``/auth/conditions`` and what it posts to;
- :mod:`enlace_auth.conditions.pages`: the two pages;
- :mod:`enlace_auth.conditions.backend`: what an app's own code asks,
  :func:`require_conditions`, :func:`require_purposes` and :func:`require_use`;
- :mod:`enlace_auth.conditions.admin`: agreements signed on paper.
"""

from enlace_auth.conditions.backend import (
    require_conditions,
    require_purposes,
    require_use,
)

__all__ = ["require_conditions", "require_purposes", "require_use"]
