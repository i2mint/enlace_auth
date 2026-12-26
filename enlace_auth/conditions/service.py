"""From ``[auth.conditions]`` to the check that the gate makes for each request.

Conditions only ever narrow: :meth:`AppConditions.check` is asked once the gate has let
the request through, so nobody learns that an app has conditions who may not open it.
What cannot be read (the package missing, a broken file, no key) shuts the apps that
have rules, and no other.

There is no route that takes a path and says what it asks for. The gate signs what it
asks of this person, here and now (an :class:`Ask`), and the page reads that.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
from collections import ChainMap
from dataclasses import dataclass
from functools import cache
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, ContextManager, Iterable, Mapping, Optional

from enlace_auth.auth.cookies import sign_cookie, verify_cookie
from enlace_auth.locks import file_lock, thread_lock

_logger = logging.getLogger("enlace_auth")

CONDITIONS_PATH = "/auth/conditions"
#: A signed question longer than this is asked without where a no is told, then
#: without where they were going too.
LONGEST_ASK = 8_000
_SALT = "conditions-ask"


@dataclass(frozen=True)
class Refusal:
    """Why conditions keep a request out.

    ``kind`` is ``pending`` (there is something to accept: ``pending``, and ``ask`` to
    do it with), ``sign_in`` (nobody is signed in to accept it), ``unclear`` (the path
    can be read in two ways) or ``unavailable`` (what is asked cannot be worked out).
    """

    kind: str
    pending: tuple[dict, ...] = ()
    ask: Optional["Ask"] = None


@dataclass(frozen=True)
class Ask:
    """What the gate asked of one person: signed, so the page asks that and no more.

    ``who`` tells whether it was asked of a given subject, and nothing else: the
    question is part of an address, which ends up in logs and histories.
    """

    who: str
    app: str
    require: tuple[str, ...]
    offer: tuple[str, ...] = ()
    #: Where they were going; ``None`` for a request that no person can be sent back to.
    next: Optional[str] = None
    #: For a connector: that it is, its name, and where a no is told to the application.
    for_connector: bool = False
    connector: Optional[str] = None
    not_now: Optional[str] = None
    #: The one act that what is asked each time is accepted for.
    action: Optional[str] = None


class AppConditions:
    """The conditions of a platform's apps. Built by :func:`load_conditions`."""

    def __init__(
        self,
        *,
        tables: Mapping[str, Any],
        make: Callable[[Callable], Any] = None,
        registry: Any = None,
        ledger: Any = None,
        subject_of: Optional[Callable[[str], str]] = None,
        signing_key: str,
        ask_ttl: int = 3600,
        problem: Optional[str] = None,
        lock: Optional[Callable[[], ContextManager]] = None,
    ):
        #: Held from reading what somebody answered to writing what follows.
        self.lock = lock or thread_lock()
        #: Why nothing can be read (then ``ledger`` is ``None``).
        self.problem = problem
        self.registry = registry
        self.ledger = ledger
        self._subject_of = subject_of
        self._key = signing_key
        self._ask_ttl = ask_ttl
        #: For each app with rules, what decides for it; ``None`` when it is shut.
        self._apps = {
            app: None if table is None else make(_rules_of(table))
            for app, table in tables.items()
        }
        #: What each app's rules can make somebody accept.
        self._named = {
            app: _rules_of(tables[app]).shown if decides else frozenset()
            for app, decides in self._apps.items()
        }
        self._make = make
        #: To record and to ask about answers, whatever the app.
        self.answers = None if make is None else make(_no_rules)
        if self.answers is not None:  # the ledger as they read it: one way to count
            self.ledger = self.answers.ledger

    @property
    def apps(self) -> frozenset[str]:
        """The apps that have rules."""
        return frozenset(self._apps)

    def named_by(self, app: str) -> frozenset[str]:
        """The conditions that *app*'s own rules ask for, or offer beside one they ask
        for: an offer alone is never shown."""
        return self._named.get(app, frozenset())

    def subject(self, email: str) -> str:
        """The name the ledger knows an account by: a keyed hash, never the address.

        *email* is the account's key exactly as it is stored: two accounts may have
        addresses that read the same (:mod:`enlace_auth.emails`).
        """
        return self._subject_of(email)

    def in_force(self, condition: str) -> str:
        """*condition* with its version in force now, as an account keeps the terms it
        was made under: ``platform.terms@3``.

        Without a version that can be told, the name alone, and the log says why. The
        account's date still tells which one it was, once the condition can be read.
        """
        declared = None if self.registry is None else self.registry.get(condition)
        version = None if declared is None else declared.current(self.answers.now())
        if version is not None:
            return f"{condition}@{version.version}"
        if self.registry is None:
            why = f"[auth.conditions] {self.problem}"
        elif declared is None:
            why = "no condition is declared by that name"
        else:
            why = "none of its versions is in force yet"
        _logger.error(
            "enlace_auth: the version of %r, the terms of sign-up, is not known: %s",
            condition,
            why,
        )
        return condition

    def check_terms(self, condition: str, *, url: Optional[str]) -> None:
        """Say at the start what is wrong with *condition* as the terms of sign-up,
        which are read at *url*. Sign-up goes on: what an account keeps is a note."""
        self.in_force(condition)
        declared = None if self.registry is None else self.registry.get(condition)
        wrong = []
        if declared is not None and (declared.kind, declared.mode) != (
            "agreement",
            "once",
        ):
            wrong.append(f"it is a {declared.kind}, asked {declared.mode}, not terms")
        if not url:
            wrong.append("without terms_url, the sign-in page names no terms")
        for problem in wrong:
            _logger.error(
                "enlace_auth: [auth.signup] terms_condition %r: %s", condition, problem
            )

    @property
    def lists_papers(self) -> bool:
        """Whether the installed ``enlace_conditions`` can list what was signed on
        paper. An older one cannot, and everything else goes on without."""
        return hasattr(self.answers, "papers")

    # --- the gate

    def check(
        self,
        app: str,
        *,
        mounts: Iterable[str],
        path: str,
        normalized: str,
        email: Optional[str],
    ) -> Optional[Refusal]:
        """``None`` when the request may go on, else why not.

        ``path`` is the request's, ``normalized`` the one the gate matched. ``mounts``
        are all the prefixes the app may be served under: which one the router took is
        not known here, so a rule holds when the path is under it from any of them.
        """
        if app not in self._apps:
            return None
        conditions = self._apps[app]
        if conditions is None:
            return Refusal("unavailable")
        asked = "\n".join(_under(mounts, path, normalized))
        return self._refusal(app, conditions, asked, email=email)

    def missing(
        self,
        app: str,
        conditions: Iterable[str],
        *,
        email: Optional[str],
        kind: Optional[str] = None,
    ) -> Optional[Refusal]:
        """``None`` when *email* accepted all of these *conditions*, else why not.

        For the code of *app*, which may ask for what its rules name and for what it
        owns, and learns nothing of any other condition.
        """
        conditions = tuple(dict.fromkeys(conditions))
        for condition in conditions:
            if problem := self._not_for(app, condition, kind=kind):
                _logger.error("enlace_auth: %r requires %s", app, problem)
                return Refusal("unavailable")
        return self.missing_of(app, conditions, email=email)

    def missing_of(
        self, asking: str, conditions: tuple[str, ...], *, email: Optional[str]
    ) -> Optional[Refusal]:
        """:meth:`missing`, for what the platform itself asks in the name of *asking*:
        any condition there is."""
        for condition in conditions:
            if problem := self.why_not_asked(condition):
                _logger.error("enlace_auth: %r requires %s", asking, problem)
                return Refusal("unavailable")
        from enlace_conditions import PathRules

        asked = PathRules(require=conditions)
        return self._refusal(asking, self._make(lambda _: asked), "/", email=email)

    def claim(
        self,
        app: str,
        conditions: Iterable[str],
        *,
        action: str,
        email: Optional[str],
    ) -> Optional[Refusal]:
        """``None`` when *email* accepted all of these *conditions* for this *action*,
        and the right to it, which this uses up; else why not.

        For the code of *app*, about conditions of its own that are asked each time. No
        right is used up unless all of them are there: the act was not done. (Each has
        its own hour: one that ends between the two takes the other with it.)
        """
        from enlace_conditions import PathRules

        conditions = tuple(dict.fromkeys(conditions))
        for condition in conditions:
            if problem := self._not_for(app, condition, kind=None, mode="per_use"):
                _logger.error("enlace_auth: %r requires %s", app, problem)
                return Refusal("unavailable")
        asked = self._make(lambda _: PathRules(require=conditions))
        if not email:
            return self._refusal(app, asked, "/", email=None)

        def look() -> tuple[list, Optional[Refusal]]:
            rights = self.rights(self.subject(email), action)
            uses = [rights[c] for c in conditions if c in rights]
            how = dict(email=email, action=action, uses=uses)
            return uses, self._refusal(app, asked, "/", **how)

        # The lock is everybody's: whoever has nothing to use up does not wait for it.
        if refusal := look()[1]:
            return refusal
        with self.lock():
            uses, refusal = look()
            if refusal is not None:
                return refusal
            for use in uses:
                mine = dict(subject=use.subject, action=action)
                if self.answers.claim_use(use.use_ref, **mine) is None:
                    return Refusal("unavailable")  # its time was over just now
        return None

    def rights(self, subject: str, action: Optional[str] = None) -> dict[str, Any]:
        """What *subject* accepted for one act (this *action*, or any) and has not done,
        by condition. Only what counts for the words in force now."""
        uses = self.answers.open_uses(subject, action=action)
        return {use.condition: use for use in uses}

    def accept_for(self, subject: str, action: str, *, condition: str, **shown) -> None:
        """Record that *subject* accepted *condition* for one *action*. Under the lock,
        once :meth:`rights` said that there is none yet."""
        try:
            self.answers.clear_uses()
        except Exception:  # noqa: BLE001 - what is over is not in anybody's way
            _logger.exception("enlace_auth: rights that are over cannot be removed")
        use_ref = self.answers.mint_use(subject, condition, action=action)
        self.answers.accept(subject, condition=condition, use_ref=use_ref, **shown)

    def why_not_asked(self, condition: str, *, mode: str = "once") -> Optional[str]:
        """Why nobody could be asked for *condition*, once for all or each time;
        ``None`` when they can."""
        if self.ledger is None:
            return f"{condition}, but [auth.conditions] {self.problem}"
        declared = self.registry.get(condition)
        if declared is None:
            return f"{condition}, and no condition is declared by that name"
        if declared.mode != mode:
            return (
                f"{condition}, which is asked each time: only require_use asks for it"
                if mode == "once"
                else f"{condition} each time, but it is asked once: use require"
            )
        if declared.current(self.answers.now()) is None:
            return f"{condition}, and none of its versions is in force yet"
        return None

    def _not_for(
        self, app: str, condition: str, *, kind: Optional[str], mode: str = "once"
    ) -> Optional[str]:
        """Why the code of *app* cannot require *condition*; ``None`` when it can."""
        if self.ledger is None:
            return self.why_not_asked(condition)
        declared = self.registry.get(condition)
        if declared is None:
            return f"{condition}, but no condition with that id is declared"
        if condition not in self.named_by(app) and declared.owner != app:
            return (
                f"{condition}, which is not its own, and no rule of it asks for it "
                "(an offer with nothing to accept beside it does not count)"
            )
        if kind is not None and declared.kind != kind:
            return f"{condition} as a {kind}, but it is declared as {declared.kind}"
        return self.why_not_asked(condition, mode=mode)

    def _refusal(
        self, app, conditions, asked: str, *, email, action=None, uses=()
    ) -> Optional[Refusal]:
        """What *conditions* answer to whoever has the account *email*, or to nobody.
        For one *action*, *uses* are the rights to it."""
        subject = self.subject(email) if email else None
        act = {} if action is None else {"action": action, "uses": uses}
        decision = conditions.decide(subject, asked, allowed=True, **act)
        if decision.outcome == "allow":
            return None
        if decision.outcome == "pending":
            return Refusal(
                "pending",
                pending=tuple(decision.to_dict()["pending"]),
                ask=Ask(
                    who=self._mark(subject),
                    app=app,
                    require=tuple(p.condition for p in decision.pending),
                    offer=tuple(p.condition for p in decision.offered),
                    action=action,
                ),
            )
        if decision.code == "sign_in":
            return Refusal("sign_in")
        if decision.code == "unclear_path":
            return Refusal("unclear")
        _logger.error("enlace_auth: conditions of %r: %s", app, decision.reasons)
        return Refusal("unavailable")

    # --- the question sent to the page

    def seal(self, ask: Ask) -> str:
        """The question as a signed text, for the page's address."""
        return sign_cookie(json.dumps(vars(ask)), self._key, salt=_SALT)

    def unseal(self, token: object) -> Optional[Ask]:
        """The question that was sealed; ``None`` for anything else, or too old."""
        if not isinstance(token, str) or not token:
            return None
        text = verify_cookie(token, self._key, max_age=self._ask_ttl, salt=_SALT)
        if text is None:
            return None
        given = json.loads(text)
        given = {k: tuple(v) if isinstance(v, list) else v for k, v in given.items()}
        try:
            return Ask(**given)
        except TypeError:  # sealed by another version, which said more or less
            return None

    def _mark(self, subject: str, nonce: Optional[str] = None) -> str:
        nonce = nonce or secrets.token_hex(8)
        said = f"{_SALT}:{nonce}:{subject}".encode()
        return f"{nonce}.{hmac.new(self._key.encode(), said, sha256).hexdigest()}"

    def was_asked(self, ask: Ask, subject: str) -> bool:
        """Whether *ask* was put to *subject*."""
        nonce = ask.who.partition(".")[0]
        return hmac.compare_digest(ask.who, self._mark(subject, nonce))


class Accepted:
    """The audience ``accepted:<condition>`` of an app's ``[features]``.

    It admits an account while what it accepted counts: asked at each request, so
    taking it back turns the feature off from the next one on. Whatever cannot be read
    admits nobody.

    An app may name only what its own rules can show. Nobody could accept another one
    there, and an app's own file is not to learn what its visitors
    accepted somewhere else: the rules are the platform's to write.
    """

    def __init__(self, conditions: AppConditions):
        self._conditions = conditions

    def __call__(self, condition: str, principal, key: tuple = ()) -> bool:
        return self.once(principal)(condition, principal, key)

    def once(self, principal) -> Callable[..., bool]:
        """This resolver for one request of *principal*: what they accepted is read
        when it is first asked for, and once, however many features ask."""
        from enlace_conditions import is_accepted

        conditions, answers = self._conditions, self._conditions.answers
        subject = conditions.subject(principal.email)

        @cache
        def standing() -> Mapping[str, Any]:
            try:
                return conditions.ledger.standing(subject)
            except Exception as error:  # noqa: BLE001 - whatever it is, nobody is in
                _logger.error(
                    "enlace_auth: what an account accepted cannot be read (%s: %s); "
                    "its accepted: features are off",
                    type(error).__name__,
                    error,
                )
                return {}

        def accepted(condition: str, _principal, key: tuple = ()) -> bool:
            if self.problem(condition, key) is not None:
                return False
            return is_accepted(
                conditions.registry[condition],
                standing().get(condition),
                now=answers.now(),
                restricted=answers.restricted(subject),
            )

        return accepted

    def problem(self, condition: str, key: tuple = ()) -> Optional[str]:
        """Why *condition* could never admit anybody to the ``(app, feature)`` of *key*;
        ``None`` when it could."""
        conditions = self._conditions
        if conditions.ledger is None:
            return f"[auth.conditions] {conditions.problem}"
        declared = conditions.registry.get(condition)
        if declared is None:
            return f"no condition is declared as {condition}"
        if declared.mode != "once":
            return f"{condition} is asked each time, which a feature cannot do"
        app = key[0] if key else ""
        if condition not in conditions.named_by(app):
            return (
                f"no usable rule of {app!r} asks for {condition}, or offers it beside "
                "one it asks for"
            )
        return None


def ledger_folder(store_root) -> Path:
    """Where a platform whose stores are at *store_root* keeps what was accepted."""
    return Path(store_root).expanduser() / "conditions"


def _subject_key(cfg) -> bytes:
    """The key that names accounts in the ledger; ``ValueError`` without a good one."""
    key = os.environ.get(cfg.subject_key_env, "")
    if len(key) < 32:
        raise ValueError(
            f"needs a key of at least 32 characters in {cfg.subject_key_env}"
        )
    return key.encode()


def make_forgetter(
    cfg, *, store_root, lock: Optional[Callable[[], ContextManager]] = None
) -> Callable[[str], int]:
    """``forget(email)`` for an account that is deleted: how many answers it had.

    It works from the ledger that is there, whether or not conditions are on now: what
    was accepted last month is erased all the same. When it cannot be (no key, no
    package), it raises, and the deletion says so; ``enlace-auth forget-conditions``
    does it later. A record made with another key cannot be found.

    It waits for an answer that is being recorded, and one that comes later finds its
    session gone (:func:`~.routes.make_conditions_router`): end the sessions first. It
    goes by the address: somebody who makes the account again before this ran is asked
    everything once more. *lock* is that of the :class:`AppConditions` in this process,
    if there is one.
    """
    folder = ledger_folder(store_root)
    lock = lock or file_lock(folder, folder=True)

    def forget(email: str) -> int:
        if not folder.exists():
            return 0
        import enlace_conditions as ec

        subject = ec.subject_of(_subject_key(cfg))(email)
        ledger = ec.Ledger(ec.JsonFolder(folder))
        with lock():
            try:
                answered = len(ledger.standing(subject))
            except Exception:  # noqa: BLE001 - unreadable facts are removed all the same
                answered = 1
            ledger.forget(subject, facts=not cfg.keep_facts)
        return answered

    return forget


def _under(mounts: Iterable[str], path: str, normalized: str) -> list[str]:
    """The ways to read *path*, each from where the app may be mounted.

    A rule holds when any of them is under it: what an app behind makes of ``%2F``, a
    double slash, a ``;`` or a capital is not known here, and each reading only adds.

    >>> _under(["/notes"], "/notes/Packs;v=1/x", "/notes/Packs;v=1/x")
    ['/packs/x', '/packs;v=1/x']
    >>> _under(["/", "/notes"], "/notes/a", "/notes/a")
    ['/a', '/notes/a']
    """
    from enlace_auth.auth.middleware import _path_spellings

    readings = _path_spellings(path) | {normalized.lower()}
    starts = {mount.rstrip("/").lower() for mount in mounts}
    return sorted(
        {
            r[len(start) :] or "/"
            for r in readings
            for start in starts
            if f"{r}/".startswith(f"{start}/")
        }
    )


def _no_rules(_path: str):
    from enlace_conditions import PathRules

    return PathRules()


def _rules_of(table: Mapping[str, Any]) -> Callable[[str], Any]:
    """The rules of one app, for all the readings of a path at once (one to a line)."""
    from enlace_conditions import PathRules, RuleError, Rules

    lowered = {prefix.lower(): ids for prefix, ids in table.items()}
    if len(lowered) < len(table):
        raise RuleError("two rules differ only by capitals")
    rules = Rules.from_table(lowered)

    def of(readings: str):
        found = [rules(path) for path in readings.split("\n")]
        require = tuple(dict.fromkeys(c for r in found for c in r.require))
        return PathRules(
            require=require,
            offer=tuple(
                dict.fromkeys(c for r in found for c in r.offer if c not in require)
            ),
            why=tuple(dict.fromkeys(w for r in found for w in r.why)),
        )

    of.ids = rules.ids()
    at = [rules(prefix) for prefix in lowered]
    of.shown = frozenset(c for r in at if r.require for c in (*r.require, *r.offer))
    return of


class _Unwritten(ChainMap):
    """A store as it is, whose changes are kept here and never written to it."""

    def __init__(self, store):
        super().__init__({}, store)

    def keys_under(self, prefix: str):
        written, store = self.maps
        return {
            *store.keys_under(prefix),
            *(k for k in written if k.startswith(prefix)),
        }


def load_conditions(
    cfg, *, app_names, store_root, signing_key: str, read_only: bool = False
) -> Optional[AppConditions]:
    """What ``[auth.conditions]`` says, or ``None`` when it is off.

    It never stops the platform. When something is wrong, the error is logged and every
    app with rules is shut (503) until it is put right. With ``read_only`` nothing is
    written to the ledger's folder, not even what reading it works out: a file made
    there by another system user could shut the server out.
    """
    if not cfg.enabled:
        return None
    for app in sorted(set(cfg.rules) - set(app_names)):
        _logger.error(
            "enlace_auth: [auth.conditions.rules] names %r, which is no app here: "
            "check the name, or the app it was meant for asks for nothing.",
            app,
        )

    def shut(problem: object) -> AppConditions:
        _logger.error(
            "enlace_auth: [auth.conditions] %s. The apps with rules are shut.", problem
        )
        return AppConditions(
            tables=dict.fromkeys(cfg.rules),
            signing_key=signing_key,
            ask_ttl=cfg.ask_ttl_seconds,
            problem=str(problem),
        )

    try:
        key = _subject_key(cfg)
    except ValueError as error:
        return shut(error)
    try:
        import enlace_conditions as ec
    except ImportError:
        return shut("is on but enlace_conditions is not installed")
    try:
        registry = ec.Registry.from_sources(
            {owner: Path(folder).expanduser() for owner, folder in cfg.sources.items()}
        )
    except Exception as error:  # noqa: BLE001 - whatever a file holds, only these shut
        return shut(error)
    folder = ec.JsonFolder(ledger_folder(store_root))
    ledger = ec.Ledger(_Unwritten(folder) if read_only else folder)
    return AppConditions(
        tables={
            app: table if _usable(app, table, registry) else None
            for app, table in cfg.rules.items()
        },
        make=lambda rules: ec.Conditions(registry=registry, ledger=ledger, rules=rules),
        registry=registry,
        ledger=ledger,
        subject_of=ec.subject_of(key),
        signing_key=signing_key,
        ask_ttl=cfg.ask_ttl_seconds,
        lock=file_lock(ledger_folder(store_root), folder=True),
    )


def _usable(app: str, table: Mapping[str, Any], registry) -> bool:
    """Whether an app's rules can be applied as written; if not, it is said."""
    problem = None
    try:
        ids = _rules_of(table).ids
    except ValueError as error:  # RuleError, or UnclearPath for a '..' in a prefix
        problem = str(error)
    else:
        if unknown := sorted(ids - set(registry)):
            problem = f"no condition is declared as {', '.join(unknown)}"
        elif each := sorted(c for c in ids if registry[c].mode != "once"):
            problem = f"{', '.join(each)}: asked each time, which a rule cannot do"
    if problem:
        _logger.error(
            "enlace_auth: [auth.conditions.rules.%s] %s. The app is shut.", app, problem
        )
    return problem is None
