"""Per-user features and release rings: "feature X is for ring R".

An app names its features and who gets each, in its ``app.toml``::

    [features]
    camera_describe = "family"              # a ring
    studio_daw = ["family", "@alpha_crew"]  # an audience: rings, @groups, emails, "*"
    experiment = true                       # the platform's default ring
    retired = false                         # nobody (a kill switch)

and the platform names its rings once, innermost first, in ``platform.toml``::

    [auth]
    default_ring = "family"
    [auth.rings]
    owner = ["@admins"]
    family = ["@family"]
    alpha = []            # inner rings only, until members are named
    beta = []
    everyone = ["*"]      # every signed-in account

A ring contains every ring above it, so ``"alpha"`` admits owner, family and alpha.
Membership has one source: rings are written in terms of ``[auth.groups]``
(:mod:`enlace_auth.groups`) and emails, so moving a person is one edit and moving a
feature outward is one word.

Semantics, chosen to fail closed:

- a feature an app does not declare is off;
- an empty audience (``[]``, ``false``) admits nobody (unlike ``allowed_users``,
  where an empty list admits every account);
- an unknown ring or group in an ``app.toml`` matches nobody and is reported
  (:func:`parse_features` returns the problems); in ``platform.toml`` it is an error
  (:func:`parse_rings` raises), as every malformed group is;
- a visitor with no account (anonymous, shared password) has no features.

**The seam for later audiences** (a canary percentage, a paid tier, a per-feature
grant): an entry ``kind:value`` (``pct:10``, ``tier:pro``) is decided by
``resolvers[kind](value, principal, key)``, where ``key`` is ``(app, feature)`` so a
canary can hash per feature (each experiment gets its own slice, not the same users
every time). An entry with no resolver matches nobody, and :func:`parse_features`
reports it, as it does a value that the resolver's own ``problem(value, key)`` (if it
has one) finds wrong. One that reads something for each answer can have
``once(principal)`` too: the resolver for one request, which may remember what it read.
The platform's resolvers are assembled in one place,
:func:`enlace_auth.plugin.feature_resolvers`, which the gate and the CLI share. One
ships: ``accepted:<condition>``, for who accepted it and has not taken it back
(:class:`enlace_auth.conditions.service.Accepted`, with ``[auth.conditions]`` on). The
others are named in ``platform.toml``, never in an ``app.toml``, since they are code
that runs in the gate's own process and is told who asks::

    [auth.feature_resolvers]
    tier = "acme_billing.features:has_tier"     # module:object, installed there

They are imported once, at start (:func:`load_resolvers`). One that cannot be used
admits nobody, and the log says why. A resolver answers ``True`` or it admits nobody:
anything else (a coroutine, a count) is no answer. It is asked at each request to an
app with such a feature, in the event loop: it must be quick, and keep what it reads.
Any app may write its kind, and so learn its answer about whoever visits: one meant for
some apps only looks at ``key[0]``, and says so in ``problem``.

The entries of an audience are alternatives: ``["family", "accepted:notes.ai"]`` is on
for the family, and for whoever accepted ``notes.ai``.

Pure functions and one dataclass, no web imports, so the config model, the
middleware, the CLI and the tests read features the same way.
"""

from __future__ import annotations

import inspect
import logging
import pkgutil
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Optional

from enlace_auth.emails import account_spellings, bare_address_problem
from enlace_auth.groups import GROUP_PREFIX, RESERVED_GROUPS, is_group_ref

__all__ = [
    "ANY_ACCOUNT",
    "DEFAULT_RINGS",
    "Principal",
    "Resolver",
    "admits",
    "enabled_features",
    "load_resolvers",
    "parse_features",
    "parse_resolver_names",
    "parse_rings",
]

_logger = logging.getLogger("enlace_auth")

#: every signed-in account
ANY_ACCOUNT = "*"
#: the rings a platform has when ``[auth.rings]`` is absent: the admins, then everyone
DEFAULT_RINGS: Mapping[str, tuple[str, ...]] = {
    "owner": (GROUP_PREFIX + "admins",),
    "everyone": (ANY_ACCOUNT,),
}
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_KIND_RE = re.compile(r"^([a-z][a-z0-9_]*):(.+)$")
_KIND_NAME_RE = re.compile(r"[a-z][a-z0-9_]*")
_OBJECT_RE = re.compile(r"[\w.]+:[\w.]+")
#: kinds that enlace_auth decides itself: a platform cannot name another resolver
BUILT_IN_KINDS = frozenset({"accepted"})


@dataclass(frozen=True)
class Principal:
    """Who is asking: an email (``None`` for no account) and its group names.

    ``groups`` is exactly ``request.state.user_groups`` (``[auth.groups]`` names
    plus ``"admins"``), so ``@x`` in an audience matches exactly when
    ``allowed_users = ["@x"]`` would.
    """

    email: Optional[str] = None
    groups: frozenset = field(default_factory=frozenset)

    @classmethod
    def from_state(cls, state) -> "Principal":
        """From a request's ``state`` (a dict or an object with attributes)."""
        get = (
            state.get
            if isinstance(state, Mapping)
            else (lambda k, d=None: getattr(state, k, d))
        )
        return cls(get("user_email"), frozenset(get("user_groups") or ()))


#: ``(value, principal, (app, feature)) -> bool``, for an entry ``kind:value``
Resolver = Callable[[str, Principal, tuple], bool]


def parse_resolver_names(raw: Mapping[str, str]) -> dict[str, str]:
    """Validate ``[auth.feature_resolvers]`` (``{kind: "module:object"}``), or
    ``ValueError`` naming the entry. Nothing is imported.

    >>> parse_resolver_names({"tier": "acme_billing.features:has_tier"})
    {'tier': 'acme_billing.features:has_tier'}
    >>> parse_resolver_names({"accepted": "acme:yes"})
    Traceback (most recent call last):
    ...
    ValueError: [auth.feature_resolvers] 'accepted' is built in: choose another name
    """
    for kind, name in raw.items():
        where = f"[auth.feature_resolvers] {kind!r}"
        if not _KIND_NAME_RE.fullmatch(kind):
            raise ValueError(
                f"{where}: a kind is lowercase letters, digits and '_', and starts "
                "with a letter"
            )
        if kind in BUILT_IN_KINDS:
            raise ValueError(f"{where} is built in: choose another name")
        if not _OBJECT_RE.fullmatch(name):
            raise ValueError(f"{where}: {name!r} is not written 'module:object'")
    return dict(raw)


class _Unusable:
    """In the place of a resolver that cannot be used: it admits nobody, and says why
    of every entry that names it."""

    def __init__(self, why: str):
        self._why = why

    def __call__(self, value, principal, key=()) -> bool:
        return False

    def problem(self, value, key=()) -> str:
        return self._why


def load_resolvers(names: Mapping[str, str]) -> dict[str, Resolver]:
    """The resolvers of ``[auth.feature_resolvers]``, imported: ``{kind: resolver}``.

    It never raises for what a module does. One that is missing, breaks while it is
    imported, or could give no answer is logged and admits nobody.

    >>> tier = load_resolvers({"tier": "no_such_package:has_tier"})["tier"]
    >>> tier("pro", Principal("ann@x.io"), ("notes", "studio"))
    False
    >>> tier.problem("pro")
    'its resolver no_such_package:has_tier cannot be imported (ModuleNotFoundError)'
    """
    out: dict[str, Resolver] = {}
    for kind, name in names.items():
        try:
            found = pkgutil.resolve_name(name)
            why = _no_resolver(found)
        except (Exception, SystemExit) as error:  # noqa: BLE001 - a script exits
            _logger.debug("enlace_auth: %s", name, exc_info=True)
            why = f"cannot be imported ({type(error).__name__})"
        if why:
            why = f"its resolver {name} {why}"
            _logger.error("enlace_auth: [auth.feature_resolvers] %r: %s", kind, why)
            found = _Unusable(why)
        out[kind] = found
    return out


def _no_resolver(found: object) -> Optional[str]:
    """Why *found* could never answer as a resolver does; ``None`` when it could."""
    if not callable(found):
        return "is not callable"
    if inspect.isclass(found):
        return "is a class: name an instance of it"
    if any(
        inspect.iscoroutinefunction(f)
        for f in (found, getattr(found, "__call__", None))
    ):
        return "is async: a resolver answers at once"
    try:
        inspect.signature(found).bind("value", Principal(), ("app", "feature"))
    except TypeError:
        return "is not called with (value, principal, key)"
    except ValueError:  # no signature to look at (C code)
        pass
    return None


def _entry_problem(entry: object, groups: Mapping[str, object]) -> Optional[str]:
    """Why *entry* cannot stand in a ring (``None`` when it can)."""
    if not isinstance(entry, str):
        return f"{entry!r} is not a string"
    if entry == ANY_ACCOUNT:
        return None
    if is_group_ref(entry):
        name = entry[len(GROUP_PREFIX) :]
        if name in groups or name in RESERVED_GROUPS:
            return None
        known = ", ".join("@" + g for g in sorted([*groups, *RESERVED_GROUPS]))
        return f"{entry!r} names no group in [auth.groups] (known: {known})"
    if problem := bare_address_problem(entry.strip()):
        return f"{entry!r} is {problem} (a ring lists @groups, emails and '*')"
    return None


def parse_rings(
    raw: Optional[Mapping[str, object]], *, groups: Mapping[str, object] = {}
) -> dict[str, tuple[str, ...]]:
    """Validate ``[auth.rings]`` into ``{ring: audience}``, each audience containing
    every ring above it (innermost first), or ``ValueError`` naming the entry.

    ``None`` (the table absent) gives :data:`DEFAULT_RINGS`.

    >>> raw = {"owner": ["@admins"], "family": ["@family"], "alpha": []}
    >>> rings = parse_rings({**raw, "everyone": ["*"]}, groups={"family": ["a@x.io"]})
    >>> rings["alpha"]
    ('@admins', '@family')
    >>> rings["everyone"]
    ('@admins', '@family', '*')
    """
    if raw is None:
        return dict(DEFAULT_RINGS)
    if not isinstance(raw, Mapping):
        raise ValueError(f"[auth.rings] must be a table of lists, got {raw!r}")
    out: dict[str, tuple[str, ...]] = {}
    inner: list[str] = []
    for name, members in raw.items():
        where = f"[auth.rings] {name!r}"
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise ValueError(
                f"{where}: a ring name is lowercase letters, digits, '-' and '_'"
            )
        if isinstance(members, (str, bytes)) or not isinstance(members, (list, tuple)):
            raise ValueError(
                f"{where} must be a list of @groups, emails or '*', got {members!r}"
            )
        for entry in members:
            if problem := _entry_problem(entry, groups):
                raise ValueError(f"{where}: {problem}")
        inner.extend(e.strip() for e in members if e.strip() not in inner)
        out[name] = tuple(inner)
    return out


def parse_features(
    raw: object,
    *,
    rings: Mapping[str, tuple[str, ...]],
    default_ring: Optional[str] = None,
    where: str = "[features]",
    kinds: Iterable[str] = (),
    app: str = "",
) -> tuple[dict[str, tuple[str, ...]], list[str]]:
    """An app's ``[features]`` as ``{feature: audience}``, plus the problems found.

    A value is a ring name, a list of entries (ring names, ``@group``, emails,
    ``"*"``, ``kind:value``), ``true`` (the default ring) or ``false`` (nobody).
    A ``kind:value`` whose kind is not in *kinds* is reported. Given as the resolvers
    wired (``{kind: resolver}``), so is a value its resolver has a ``problem`` with,
    for *app*.
    Never raises on an app's own table: a bad value admits nobody and is reported,
    so one app's typo cannot stop the platform (the ``allowed_users`` rule).

    >>> rings = parse_rings({"owner": ["@admins"], "family": ["@family"]},
    ...                     groups={"family": ["ann@x.io"]})
    >>> feats, problems = parse_features(
    ...     {"cam": "family", "daw": ["owner", "bob@x.io"], "x": "nope"}, rings=rings)
    >>> feats["cam"], feats["daw"], feats["x"]
    (('@admins', '@family'), ('@admins', 'bob@x.io'), ())
    >>> problems
    ["[features] 'x': 'nope' names no ring in [auth.rings] (known: owner, family)"]
    """
    problems: list[str] = []
    if raw is None:
        return {}, problems
    if not isinstance(raw, Mapping):
        return {}, [f"{where} must be a table, got {raw!r}; no feature is on"]
    default_ring = default_ring or next(iter(rings), None)
    kinds = kinds if isinstance(kinds, Mapping) else dict.fromkeys(kinds)
    out: dict[str, tuple[str, ...]] = {}
    for feature, value in raw.items():
        at = f"{where} {feature!r}"
        if value is True:
            value = [default_ring] if default_ring else []
        elif value is False:
            value = []
        elif isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            problems.append(f"{at}: {value!r} is not a ring, a list or a boolean")
            out[str(feature)] = ()
            continue
        audience: list[str] = []
        for entry in value:
            expanded = _feature_entry(
                entry,
                rings,
                at=at,
                problems=problems,
                kinds=kinds,
                key=(app, str(feature)),
            )
            audience.extend(e for e in expanded if e not in audience)
        out[str(feature)] = tuple(audience)
    return out, problems


def _feature_entry(
    entry, rings, *, at: str, problems: list, kinds: Mapping, key: tuple
) -> list[str]:
    """One ``[features]`` list entry as audience entries (a ring expands)."""
    if not isinstance(entry, str) or not entry.strip():
        problems.append(f"{at}: {entry!r} is not a ring, @group, email or '*'")
        return []
    entry = entry.strip()
    if m := _KIND_RE.match(entry):
        kind, value = m.groups()
        if kind not in kinds:
            wrong = f"no resolver for {kind!r} is wired"
        else:
            problem_of = getattr(kinds[kind], "problem", None)
            try:
                wrong = problem_of(value, key) if problem_of else None
            except Exception as e:  # noqa: BLE001 - it is asked again at each request
                wrong = f"its resolver failed ({type(e).__name__})"
        if wrong:
            problems.append(f"{at}: {entry!r}: {wrong}; it admits nobody")
        return [entry]
    if entry == ANY_ACCOUNT or is_group_ref(entry):
        return [entry]
    if "@" in entry:  # an email
        if problem := bare_address_problem(entry):
            problems.append(f"{at}: {entry!r} is {problem}")
            return []
        return [entry]
    if entry in rings:
        return list(rings[entry])
    known = ", ".join(rings) or "none"
    problems.append(f"{at}: {entry!r} names no ring in [auth.rings] (known: {known})")
    return []


def admits(
    audience: Iterable[str],
    principal: Principal,
    *,
    key: tuple = (),
    resolvers: Mapping[str, Resolver] = {},
) -> bool:
    """Whether *audience* (a parsed one: no ring names left) admits *principal*.

    No email (no account) is admitted by nothing. ``@x`` is a group of the
    principal, ``*`` any account, an email compares in every spelling
    (case, Unicode and punycode domain), ``kind:value`` asks ``resolvers[kind]``
    (absent: no). Only ``True`` is a yes. A resolver that raises admits nobody (fail
    closed), and the log names its kind and the error's type.

    >>> ann = Principal("Ann@x.io", frozenset({"family"}))
    >>> admits(("@family",), ann), admits(("ann@x.io",), ann)
    (True, True)
    >>> admits(("*",), Principal())
    False
    >>> yes = {"pct": lambda value, principal, key: True}
    >>> admits(("pct:10",), ann), admits(("pct:10",), ann, resolvers=yes)
    (False, True)
    """
    if not principal.email:
        return False
    spellings: Optional[set] = None
    for entry in audience:
        if entry == ANY_ACCOUNT:
            return True
        if is_group_ref(entry):
            if entry[len(GROUP_PREFIX) :] in principal.groups:
                return True
            continue
        if m := _KIND_RE.match(entry):
            try:
                resolver = resolvers.get(m.group(1))
                if resolver is not None:
                    if resolver(m.group(2), principal, key) is True:
                        return True
            except Exception as error:  # noqa: BLE001 - fail closed, never break a request
                _logger.warning(
                    "enlace_auth: the resolver of %r failed (%s) for %r: it admits "
                    "nobody",
                    m.group(1),
                    type(error).__name__,
                    key,
                )
            continue
        if spellings is None:
            spellings = {s.lower() for s in account_spellings(principal.email)}
        if any(s.lower() in spellings for s in account_spellings(entry)):
            return True
    return False


class _OneReading(dict):
    """*resolvers* while the features of one request are worked out: one that has
    ``once(principal)`` is asked for a resolver that may remember what it read."""

    def __init__(self, resolvers: Mapping[str, Resolver], principal: Principal):
        super().__init__()
        self._resolvers, self._principal = resolvers, principal

    def get(self, kind, default=None):
        if kind not in self:
            resolver = self._resolvers.get(kind, default)
            once = getattr(resolver, "once", None)
            self[kind] = once(self._principal) if once else resolver
        return self[kind]


def enabled_features(
    features: Mapping[str, Iterable[str]],
    principal: Principal,
    *,
    app: str = "",
    resolvers: Mapping[str, Resolver] = {},
) -> frozenset:
    """The names of *features* (``{feature: audience}``) that admit *principal*.

    >>> feats = {"cam": ("@family",), "daw": ("@admins",)}
    >>> sorted(enabled_features(feats, Principal("a@x.io", frozenset({"family"}))))
    ['cam']
    """
    resolvers = _OneReading(resolvers, principal)
    return frozenset(
        name
        for name, audience in features.items()
        if admits(audience, principal, key=(app, name), resolvers=resolvers)
    )
