"""Deterministic replay of *tool* execution, not just model output.

Why this module exists
----------------------
Recording Grok's HTTP responses makes the *model* reproducible. It does nothing
for the tools an agent calls. Replayed naively, an agent that sent an email
during recording sends that email **again** during replay — every CI run, for
every developer, for free. Model-response replay alone is therefore unsafe for
any agent that touches the outside world.

Tapewright separates the two layers:

* :class:`Cassette` (in ``core``) records model HTTP interactions.
* :class:`ToolLedger` (here) records tool *invocations*: name, arguments,
  projected result, timing, error state, and the order they happened in.

In replay modes the ledger answers a tool call from the recording instead of
executing the real function. Nothing the agent does during replay can reach the
outside world through a recorded tool.

The projection problem
----------------------
A tool's real return value may be anything — an ``Order`` dataclass, a file
handle, a list of ``datetime`` objects. A cassette has to hold something
JSON-shaped *and* stable enough that replay produces byte-identical values.

``default_projection`` solves this conservatively: JSON-native values are kept,
``dataclasses`` and pydantic-style ``model_dump()`` objects are expanded,
``datetime``/``Decimal``/``UUID``/``Path`` become strings, and anything else is
recorded as an opaque ``{"$type": ..., "repr": ...}`` marker **with a warning**,
because an opaque marker cannot be replayed as a usable object. Override with
``project=`` on :meth:`tapewright.grok.tool_call` when a tool returns something
structural.

Scope and limits
----------------
Permissions: the ledger records what a tool was *asked* to do and what it
*returned*. It does not sandbox the tool body. In replay the body never runs, so
there is nothing to sandbox; in live modes the body runs exactly as it would
without tapewright. This is a record/replay guarantee, not a security sandbox —
see ``docs/tool-replay.md``.
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import decimal
import enum
import hashlib
import json
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import (
    CassetteError,
    ConfigError,
    LedgerTransitionTimeout,
    StaleLedgerError,
    TapewrightError,
)

LEDGER_VERSION = 1

#: Modes in which tool bodies are executed for real.
LIVE_MODES = frozenset({"record", "live", "passthrough"})
#: Modes in which tool results come from the ledger.
REPLAY_MODES = frozenset({"replay", "once"})

_JSON_NATIVE = (bool, int, float, str, type(None))


class ReentrantTransitionError(TapewrightError):
    """A transition was requested from the thread that is already inside one.

    Raised *before* any lock is taken, so a nested transition fails immediately
    with a message naming the cause instead of blocking forever.

    Phase 4.11 (F-48-04). The previous build serialised admissions on a single
    non-reentrant ``threading.Condition``. A second acquisition on the same
    thread blocked at ``with self._admission:`` -- i.e. *before* the configured
    ``timeout`` was ever armed -- so ``begin_transition(timeout=0.5)`` nested in
    another transition, or called from a ``mode_provider`` that a call was
    evaluating under that same lock, hung indefinitely. The timeout was
    documented as protection and was structurally unreachable on those paths.

    This is a ``TapewrightError`` rather than a ``LedgerTransitionTimeout``
    because the two say different things: a timeout means "someone else held the
    lock for too long"; this means "this thread already holds it and waiting can
    never help". Retrying is the right response to the first and never to the
    second.
    """

    code = "reentrant_transition"


class ToolReplayError(CassetteError):
    """A tool was invoked at replay time in a way the recording cannot satisfy.

    Raised instead of executing the tool. The distinction matters: a tool that
    is refused is a failed test; a tool that runs is an email in someone's inbox.
    """

    code = "tool_replay_error"

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(
            message,
            hint=hint
            or (
                "The agent took a tool path the recording never saw. Re-record with "
                "TAPEWRIGHT_MODE=record once you have confirmed the new behaviour. "
                "The real tool was NOT executed."
            ),
        )


# ---------------------------------------------------------------------------
# Result projection
# ---------------------------------------------------------------------------


class OpaqueResult(str):
    """A JSON-safe marker for a tool result tapewright could not represent.

    It is a ``str`` subclass so it lands in the cassette as a plain string, but
    it behaves as a *sentinel* otherwise: replaying it returns the sentinel, not
    the original object, so nobody mistakes it for a usable value.
    """

    __slots__ = ()


def default_projection(value: Any) -> Any:
    """Best-effort conversion of an arbitrary tool result to JSON-safe data.

    Returns the projected value. Callers that need to know whether anything was
    lossy should use :func:`project_with_warnings`.
    """
    projected, _ = project_with_warnings(value)
    return projected


def project_with_warnings(value: Any) -> tuple[Any, list[str]]:
    """Project ``value`` to JSON-safe data, collecting lossy conversions.

    The second element lists human-readable warnings, one per value that could
    not be represented faithfully. An empty list means replay is exact.
    """
    warnings: list[str] = []
    return _project(value, path="$", warnings=warnings), warnings


def _project(value: Any, *, path: str, warnings: list[str], _depth: int = 0) -> Any:
    if _depth > 40:
        warnings.append(f"{path}: nesting deeper than 40 levels, truncated")
        return {"$type": "truncated", "path": path}
    if isinstance(value, _JSON_NATIVE):
        return value
    if isinstance(value, enum.Enum):
        return _project(value.value, path=path, warnings=warnings, _depth=_depth + 1)
    if isinstance(value, (bytes, bytearray)):
        warnings.append(f"{path}: bytes are recorded as an opaque marker")
        return {"$type": type(value).__name__, "len": len(value)}
    if isinstance(value, (_dt.datetime, _dt.date, _dt.time)):
        return value.isoformat()
    if isinstance(value, (decimal.Decimal, uuid.UUID, Path)):
        return str(value)
    if isinstance(value, (frozenset, set)):
        try:
            items = sorted(value)
        except TypeError:
            items = list(value)
        return [_project(i, path=f"{path}[]", warnings=warnings, _depth=_depth + 1) for i in items]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        as_dict = dataclasses.asdict(value)
        return {
            k: _project(v, path=f"{path}.{k}", warnings=warnings, _depth=_depth + 1)
            for k, v in as_dict.items()
        }
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        try:
            return _project(dump(), path=path, warnings=warnings, _depth=_depth + 1)
        except Exception:  # pragma: no cover - defensive
            pass
    if isinstance(value, Mapping):
        return {
            str(k): _project(v, path=f"{path}.{k}", warnings=warnings, _depth=_depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _project(v, path=f"{path}[{i}]", warnings=warnings, _depth=_depth + 1)
            for i, v in enumerate(value)
        ]
    warnings.append(
        f"{path}: {type(value).__name__} cannot be replayed faithfully; "
        "recorded as an opaque marker (pass project= to control this)"
    )
    return {
        "$type": f"{type(value).__module__}.{type(value).__qualname__}",
        "repr": repr(value)[:500],
    }


# ---------------------------------------------------------------------------
# Ledger entries
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class ToolCall:
    """One recorded tool invocation.

    ``arguments`` and ``result`` are already projected and redacted; they are
    JSON-safe by construction. ``ok`` records whether the tool raised, so replay
    can raise the same class of failure instead of silently returning a value.
    """

    name: str
    arguments: dict[str, Any]
    result: Any
    ok: bool = True
    error: str | None = None
    error_type: str | None = None
    duration_ms: int | None = None
    signature: str = ""

    def to_dict(self) -> dict[str, Any]:
        raw: dict[str, Any] = {
            "name": self.name,
            "arguments": self.arguments,
            "ok": self.ok,
            "result": self.result,
        }
        if self.signature:
            raw["signature"] = self.signature
        if self.error is not None:
            raw["error"] = self.error
        if self.error_type is not None:
            raw["error_type"] = self.error_type
        if self.duration_ms is not None:
            raw["duration_ms"] = self.duration_ms
        return raw

    def scrubbed(self, redactor: Any) -> ToolCall:
        """A copy with the redaction policy re-applied to every text field.

        Covers ``arguments``, ``result`` **and** ``error``. The error field was
        the one missing from the record-time path and from `scrub`, so a secret
        quoted in an exception message survived both.
        """
        arguments = redactor.value(self.arguments)
        result = redactor.value(self.result)
        error = redactor.value(self.error) if self.error is not None else None
        return ToolCall(
            name=self.name,
            arguments=arguments if isinstance(arguments, dict) else self.arguments,
            result=result,
            ok=self.ok,
            error=error if isinstance(error, str) else self.error,
            error_type=self.error_type,
            duration_ms=self.duration_ms,
            signature=self.signature,
        )

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ToolCall:
        try:
            name = str(raw["name"])
        except (KeyError, TypeError) as exc:
            raise CassetteError(f"malformed tool call: {exc}") from exc
        arguments = raw.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise CassetteError(f"tool call {name!r} has non-object arguments")
        return cls(
            name=name,
            arguments=dict(arguments),
            result=raw.get("result"),
            ok=bool(raw.get("ok", True)),
            error=raw.get("error"),
            error_type=raw.get("error_type"),
            duration_ms=raw.get("duration_ms"),
            signature=str(raw.get("signature") or ""),
        )


def signature_for(name: str, arguments: Mapping[str, Any]) -> str:
    """Stable digest of ``(name, arguments)`` used for drift diagnostics."""
    payload = json.dumps(
        {"name": name, "arguments": arguments}, sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _safe_key_parts(name: str, arguments: Mapping[str, Any], extra: tuple[Any, ...]) -> str:
    """Canonical rendering of a call for matching, using the *redacted* arguments."""
    payload = {"name": name, "arguments": arguments, "extra": list(extra)}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


@dataclass(slots=True)
class LedgerReport:
    """What happened to the ledger during one session — for assertions and CLI.

    Two different questions live here, and 0.2.1 answered only the first while
    calling it the second:

    * did every call the agent *made* come from the recording?
    * was the recording used *to the end*, or did the agent silently skip a call?

    An agent that drops its confirmation email replays two of three calls
    perfectly. It is not a faithful replay of the workflow, and 0.2.1 said it was.
    The two are now separate properties, and ``fully_replayed`` means both.
    """

    calls: int = 0
    replayed: int = 0
    executed: int = 0
    unmatched: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: Names of calls that ran live and raised. A swallowed error means the run
    #: did not faithfully reproduce the recording, so it is not a full replay.
    failed: list[str] = field(default_factory=list)
    #: Recorded calls available to the ledger in total. ``None`` means "not
    #: tracked", which is how a hand-built report stays compatible.
    entries: int | None = None
    #: Recordings the session actually consumed.
    consumed: int | None = None
    #: Names of recorded calls the session never reached, in recording order.
    unconsumed_calls: list[str] = field(default_factory=list)

    # -- completeness -------------------------------------------------------
    @property
    def all_invoked_calls_replayed(self) -> bool:
        """Every call the agent made was served from the recording.

        Says nothing about the calls the agent did *not* make.
        """
        return self.replayed == self.calls

    @property
    def all_recorded_calls_consumed(self) -> bool:
        """The recording was used to the end; nothing recorded was skipped."""
        if self.entries is None or self.consumed is None:
            return False
        return self.consumed >= self.entries

    @property
    def unconsumed(self) -> int:
        """How many recorded calls the session never reached."""
        if self.entries is None or self.consumed is None:
            return 0
        return max(0, self.entries - self.consumed)

    @property
    def unconsumed_names(self) -> list[str]:
        """The names of the recorded calls the session never reached."""
        return list(self.unconsumed_calls)

    @property
    def vacuous(self) -> bool:
        """Nothing was recorded, so "everything was consumed" proves nothing."""
        return self.entries == 0

    @property
    def fully_replayed(self) -> bool:
        """The strict property: a complete, faithful, non-vacuous replay.

        Each term rules out a different way of reporting success wrongly:

        * ``calls > 0`` — an agent that called no tools proves nothing;
        * ``all_invoked_calls_replayed`` — every call came from the recording;
        * ``executed == 0`` — nothing ran live;
        * ``not unmatched`` — no call was refused;
        * ``not failed`` — no live call raised and was swallowed;
        * ``all_recorded_calls_consumed`` — the recording was not skipped.

        The last term is the 0.2.2 addition. A recording with zero tool calls is a
        legitimate answer to "did anything run live?", so it is exposed through
        :attr:`vacuous` rather than by giving this property two meanings.
        """
        return (
            self.calls > 0
            and self.all_invoked_calls_replayed
            and self.executed == 0
            and not self.unmatched
            and not self.failed
            and self.all_recorded_calls_consumed
        )

    # Kept as a readable alias; the old attribute name was ``has_unmatched``-shaped
    # in documentation but never existed, so this is additive.
    @property
    def has_unmatched_calls(self) -> bool:
        return bool(self.unmatched)

    @property
    def has_unconsumed_recorded_calls(self) -> bool:
        return self.unconsumed > 0

    @property
    def has_live_executions(self) -> bool:
        return self.executed > 0

    def summary(self) -> str:
        if not self.calls and not self.entries:
            return "no tool calls"
        text = f"{self.calls} tool call(s): {self.replayed} replayed, {self.executed} executed"
        if self.unmatched:
            text += f", {len(self.unmatched)} unrecorded"
        if self.unconsumed:
            text += f", {self.unconsumed} not replayed"
        return text

    def digest(self) -> dict[str, Any]:
        """JSON-safe snapshot, for artifacts and ``tapewright inspect --json``."""
        return {
            "calls": self.calls,
            "replayed": self.replayed,
            "executed": self.executed,
            "entries": self.entries,
            "consumed": self.consumed,
            "unconsumed": self.unconsumed,
            "unconsumed_calls": list(self.unconsumed_calls),
            "all_invoked_calls_replayed": self.all_invoked_calls_replayed,
            "all_recorded_calls_consumed": self.all_recorded_calls_consumed,
            "fully_replayed": self.fully_replayed,
            "unmatched": list(self.unmatched),
            "failed": list(self.failed),
            "warnings": list(self.warnings),
        }


class ToolLedger:
    """Ordered tool-call log with record and replay semantics.

    Replay is **positional and strict**, the same contract as model replay: the
    *n*-th tool call must match the *n*-th recorded call. Different tool, or
    different arguments, is an error naming both, never a silent answer.
    """

    def __init__(
        self,
        mode: str,
        *,
        redactor: Callable[[object], object] | None = None,
        projection: Callable[[Any], Any] | None = None,
        entries: list[ToolCall] | None = None,
        mode_provider: Callable[[], str] | None = None,
        epoch: int = 0,
        epoch_provider: Callable[[], int] | None = None,
    ) -> None:
        if mode not in LIVE_MODES | REPLAY_MODES:
            raise ConfigError(f"unknown ledger mode {mode!r}")
        self._initial_mode = mode
        # F-11 residual: a caller can hold this handle across a mode switch on the
        # owning tape. A ledger that captured ``mode`` forever then kept executing
        # side-effecting tools for real while the tape, its logs and every
        # assertion said "replay". The tape supplies the live values so the mode
        # is never a stale copy; ``epoch`` is bumped on every switch so a handle
        # can tell that it outlived its tape's mode.
        self._mode_provider = mode_provider
        self._epoch = epoch
        self._epoch_provider = epoch_provider
        self._redact = redactor or (lambda value: value)
        self._project_raw = projection or default_projection
        self._entries: list[ToolCall] = list(entries or [])
        self._cursor = 0
        # Calls recorded in this session. Kept separately from ``_pending`` so
        # that autosave (which drains pending into the cassette) cannot make
        # recorded calls invisible to assertions mid-run.
        self._session: list[ToolCall] = []
        # The report knows how many recordings exist, so it can tell "the agent
        # replayed everything it called" from "the agent skipped part of the
        # recording". Live modes leave these as the recorded count too; they are
        # only meaningful in replay, where `consumed` tracks the cursor.
        self.report = LedgerReport(
            entries=len(self._entries),
            consumed=0,
            unconsumed_calls=[e.name for e in self._entries],
        )
        self._sealed_keys: set[str] | None = None
        # Guards the replay cursor, the recorded/served lists, and the admission
        # bookkeeping below. Without it a race is invisible today (the GIL does
        # not switch between the cursor read and write) but nothing guarantees
        # that on every interpreter, and a doubled tick is a wrong answer that
        # verification cannot catch when all the arguments are identical.
        self._lock = threading.Lock()
        # -- admission control (F11) ------------------------------------------
        # The linearisation contract, stated precisely:
        #
        #   * A call is ADMITTED while holding ``_admission`` and the mode it
        #     observes there is the mode the call runs under.
        #   * A live admission holds one lease for the duration of the tool body.
        #   * ``begin_transition`` sets ``_transitioning``, which blocks *new*
        #     admissions, then waits on ``_idle`` until every live lease is
        #     released, and only then lets the caller flip mode+epoch.
        #
        # Consequences, each one tested:
        #
        #   * a call admitted after a replay transition cannot execute a live
        #     body, because admission is refused while ``_transitioning``;
        #   * a transition to replay does not *return* while a live body is
        #     running, so ``set_mode`` returning means no live execution remains;
        #   * a call admitted *before* the transition follows the documented
        #     policy: it completes as a live call (it already passed the
        #     admission gate) and the transition waits for it. Aborting a tool
        #     mid-flight is not something a record/replay library may do to
        #     user code.
        #
        # The lock order is ``_admission`` -> ``_lock`` and never the reverse.
        #
        # Phase 4.11 (F-48-04). ``_admission`` is still one non-reentrant
        # condition, because the *state* it guards genuinely needs one mutex.
        # What changed is that no public path blocks on it without a bound and
        # no caller-controlled callback runs while it is held:
        #
        #   * every acquisition goes through :meth:`_admit`/:meth:`_enter_transition`,
        #     which detect same-thread re-entry via ``_owner_tid`` and raise
        #     :class:`ReentrantTransitionError` instead of blocking;
        #   * the mode is read *before* the lock is taken, so ``mode_provider``
        #     and ``epoch_provider`` run outside the critical section;
        #   * the remaining acquisitions use ``acquire(timeout=...)`` so a
        #     contended acquire cannot hang, and ``wait_for(..., timeout=...)``
        #     covers the state-driven waits.
        #
        # ``_owner_tid`` is the id of the thread inside the critical section, or
        # ``None``. It is read and written only while the condition is held, so
        # it needs no separate lock.
        self._admission = threading.Condition(threading.Lock())
        self._live_leases = 0
        self._transitioning = False
        self._owner_tid: int | None = None

    # -- replay-time state ---------------------------------------------------
    @property
    def mode(self) -> str:
        """The *current* mode of the owning tape, never a stale snapshot.

        Read through a provider when one was supplied. A ledger built directly
        (``ToolLedger("replay")``, which is public API) keeps its own mode.
        """
        if self._mode_provider is not None:
            return str(self._mode_provider())
        return self._initial_mode

    @property
    def epoch(self) -> int:
        """Bumped by the owning tape on every mode switch."""
        if self._epoch_provider is not None:
            return int(self._epoch_provider())
        return self._epoch

    def _assert_not_stale(self) -> None:
        """Refuse a call through a handle that predates a mode switch.

        Holding a ledger across ``set_mode`` is not supported, and silently
        continuing is the dangerous option: the failure it produces is a *live
        side effect during a replay*. If the mode merely changed shape and the
        caller did not keep the handle, nothing observable changes; if it did,
        the error names the fix and no tool runs.
        """
        if self._epoch_provider is None:
            return
        current = self._epoch_provider()
        if current != self._epoch:
            raise StaleLedgerError(self._epoch, current)

    # -- admission control (F11, hardened in Phase 4.11 for F-48-04) ---------
    @contextmanager
    def _enter_admission(self, *, timeout: float | None = None) -> Iterator[None]:
        """Take the admission lock, failing rather than blocking forever.

        Two protections, and they answer different questions:

        * **same-thread re-entry** (`ReentrantTransitionError`). A thread that
          already owns ``_admission`` and tries to take it again would block in
          ``lock.acquire()`` -- before any ``wait(timeout=...)`` could run -- and
          hang forever. Detected by comparing ``_owner_tid`` with the current
          thread id, *before* acquiring.
        * **contention** (`LedgerTransitionTimeout`). Another thread holding the
          lock too long is a real possibility (a tool body that never returns).
          ``acquire(timeout=...)`` bounds it; ``None`` means wait indefinitely,
          which is only used by internal paths with no caller-supplied timeout.

        The invariants this preserves: admission state changes stay atomic, a
        lease can never be registered after admission closed, and no transition
        can observe a mismatched (leases, transitioning) pair, because both are
        only ever read or written while this lock is held.
        """
        me = threading.get_ident()
        if self._owner_tid == me:
            raise ReentrantTransitionError(
                "the same thread re-entered the ledger's admission lock",
                hint=(
                    "A transition, a tool call or a mode_provider callback was issued "
                    "from inside another transition or from inside mode_provider. "
                    "Nothing observable was changed. Issue transitions between tool "
                    "calls, and keep mode_provider free of ledger calls."
                ),
            )
        acquired = self._admission.acquire(timeout=-1 if timeout is None else timeout)
        if not acquired:
            raise LedgerTransitionTimeout(timeout if timeout is not None else 0.0)
        self._owner_tid = me
        try:
            yield
        finally:
            self._owner_tid = None
            self._admission.release()

    def _admit(self, *, timeout: float = 30.0) -> str:
        """Admit one call and return the mode it must run under.

        Returns the mode the call must run under, read **before** the lock is
        taken so ``mode_provider`` never executes under ``_admission``. Raises
        inside the lock if the call must be refused.
        """
        # Outside the critical section: caller-supplied callbacks.
        observed = self.mode
        self._assert_not_stale()
        with self._enter_admission(timeout=timeout):
            if self._transitioning:
                raise TapewrightError(
                    "a tool call was admitted while the tape was changing mode",
                    hint=(
                        "set_mode() is waiting for in-flight tool calls to finish. A call "
                        "issued concurrently with a mode change cannot be given a "
                        "consistent record/replay guarantee. Issue mode changes between "
                        "tool calls, not during one."
                    ),
                )
            if observed in LIVE_MODES:
                self._live_leases += 1
        return observed

    def _release(self, mode: str) -> None:
        if mode not in LIVE_MODES:
            return
        with self._enter_admission():
            self._live_leases -= 1
            if self._live_leases == 0:
                self._admission.notify_all()

    # -- admission control (F11) ---------------------------------------------
    @contextmanager
    def begin_transition(self, *, timeout: float = 30.0) -> Iterator[None]:
        """Block new admissions, then wait for live executions to drain.

        Yielding inside this block is what makes a mode change linearisable: the
        caller flips ``mode``/``epoch`` while no live body can start and none is
        still running. Used by ``Tapewright.set_mode``.

        ``timeout`` bounds every wait this method performs, and -- since Phase
        4.11 -- also bounds the lock acquisition itself. Before that change the
        first thing this method did was block on ``with self._admission:``, so on
        the paths where the calling thread already owned that lock (a nested
        transition, ``set_mode`` inside a transition, a transitioning
        ``mode_provider``) the timeout was never armed and the call hung for
        ever. Those paths now raise :class:`ReentrantTransitionError` immediately.

        A timeout that expires raises :class:`LedgerTransitionTimeout` rather
        than proceeding, because proceeding would be exactly the race this
        method exists to close.
        """
        me = threading.get_ident()
        if self._owner_tid == me:
            raise ReentrantTransitionError(
                "a mode transition was started from inside another transition",
                hint=(
                    "begin_transition(), set_mode() and a transition-triggering "
                    "mode_provider must not be nested on one thread. Nothing "
                    "observable was changed. Issue the mode change between tool calls."
                ),
            )
        with self._enter_admission(timeout=timeout):
            deadline = time.monotonic() + timeout
            if self._transitioning:
                # Two concurrent transitions serialise rather than interleave;
                # the second waits for the first to finish completely. A plain
                # same-thread re-entry here is impossible: `_owner_tid` above
                # already rejected it.
                while self._transitioning:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not self._admission.wait(timeout=remaining):
                        raise LedgerTransitionTimeout(timeout)
            self._transitioning = True
            try:
                remaining = max(0.0, deadline - time.monotonic())
                if not self._admission.wait_for(lambda: self._live_leases == 0, timeout=remaining):
                    raise LedgerTransitionTimeout(timeout)
                yield
            finally:
                self._transitioning = False
                self._admission.notify_all()

    # -- replay-time state ---------------------------------------------------
    @property
    def replaying(self) -> bool:
        return self.mode in REPLAY_MODES

    @property
    def cursor(self) -> int:
        return self._cursor

    @property
    def recorded(self) -> list[ToolCall]:
        """Calls that were already on disk when this session started."""
        return list(self._entries)

    def entries(self) -> list[ToolCall]:
        """Every known call: on-disk entries followed by this session's.

        This is what assertions want — after a record run the interesting calls
        are the ones just made, not the ones that were already there.
        """
        return [*self._entries, *self._session]

    def pending(self) -> list[ToolCall]:
        """Calls recorded this session that are not yet persisted."""
        return list(self._session)

    def finalize(self) -> None:
        """Move this session's calls into the durable base after a save."""
        self._entries.extend(self._session)
        self._session.clear()

    def seal(self) -> None:
        """Freeze the recorded call set; later replay of an unrecorded key fails."""
        self._sealed_keys = {e.signature for e in self._entries if e.signature}

    def rewind(self) -> None:
        self._cursor = 0

    # -- main entry point ----------------------------------------------------
    def call(
        self,
        name: str,
        arguments: Mapping[str, Any],
        body: Callable[[], Any],
        *,
        extra_key: tuple[Any, ...] = (),
    ) -> Any:
        """Invoke ``body`` or answer from the recording.

        ``body`` is only ever called in live modes. In replay modes it is not
        called at all — that is the entire point of this module.
        """
        # F11: admission is the linearisation point. The mode observed here is the
        # mode the call runs under, and a live call holds a lease until its body
        # returns so a concurrent transition cannot complete underneath it.
        #
        # Phase 4.11 (F-48-04): `_admit` reads `self.mode` *before* taking the
        # lock. Evaluating it inside -- as the previous build did -- ran
        # `mode_provider`, a caller-supplied callback, while `_admission` was
        # held, so a provider that touched the ledger deadlocked the thread that
        # was calling it. The mode is still the admission decision: it is read
        # once, immediately before admission, and the call runs under exactly
        # that value.
        mode = self._admit()

        try:
            safe_args = self._redact(dict(arguments))
            if not isinstance(safe_args, dict):  # pragma: no cover - defensive
                safe_args = dict(arguments)
            self.report.calls += 1

            if mode in LIVE_MODES:
                return self._execute(name, arguments, safe_args, body, extra_key=extra_key)

            entry = self._next_entry(name, safe_args, extra_key)
            self.report.replayed += 1
            if not entry.ok:
                raise _replayed_error(entry)
            return _restore(entry.result)
        finally:
            # Released on every path: a raising tool body, a redaction failure, a
            # projection failure and a replay mismatch all reach this. A leaked
            # lease would make every later set_mode wait for its timeout.
            self._release(mode)

    # -- live ----------------------------------------------------------------
    def _execute(
        self,
        name: str,
        arguments: Mapping[str, Any],
        safe_args: dict[str, Any],
        body: Callable[[], Any],
        *,
        extra_key: tuple[Any, ...],
    ) -> Any:
        started = _monotonic_ms()
        try:
            result = body()
        except Exception as exc:
            self.report.executed += 1
            self.report.failed.append(name)
            # The message can carry a credential: an upstream 401 usually quotes
            # the key, a URL error often embeds it, and a chained exception quotes
            # its cause. It must pass through the same redaction as any other
            # recorded string, or the cassette leaks what the arguments do not.
            self._record(
                ToolCall(
                    name=name,
                    arguments=safe_args,
                    result=None,
                    ok=False,
                    error=self._redact_text(_describe_exception(exc)),
                    error_type=type(exc).__name__,
                    duration_ms=_monotonic_ms() - started,
                    signature=signature_for(name, safe_args),
                )
            )
            raise
        self.report.executed += 1
        projected = self._project_raw(result)
        safe_result = self._redact(projected)
        self._record(
            ToolCall(
                name=name,
                arguments=safe_args,
                result=safe_result,
                ok=True,
                duration_ms=_monotonic_ms() - started,
                signature=signature_for(name, safe_args),
            )
        )
        return result

    def _redact_text(self, text: str) -> str:
        """Redact a free-text diagnostic using the same policy as structured data.

        ``self._redact`` operates on values, so wrapping the string keeps one
        code path for both shapes — a different rule set for exception messages
        would be exactly the kind of divergence that caused the leak.
        """
        scrubbed = self._redact(text)
        return scrubbed if isinstance(scrubbed, str) else text

    def _record(self, entry: ToolCall) -> None:
        with self._lock:
            self._session.append(entry)

    # -- replay --------------------------------------------------------------
    def _next_entry(
        self, name: str, safe_args: dict[str, Any], extra_key: tuple[Any, ...]
    ) -> ToolCall:
        if self._sealed_keys is not None:
            sig = signature_for(name, safe_args)
            if sig not in self._sealed_keys:
                known = sorted({e.name for e in self._entries}) or ["(none)"]
                raise ToolReplayError(
                    f"sealed recording has no entry for tool {name!r} with these arguments"
                    f"\n  recorded tools: {', '.join(known)}",
                    hint=(
                        "A sealed cassette contains exactly the tool calls made when it "
                        "was recorded. A new call means the agent took a different path. "
                        "Re-record with TAPEWRIGHT_MODE=record to accept it. The real "
                        "tool was NOT executed."
                    ),
                )
        with self._lock:
            index = self._cursor
            if index >= len(self._entries):
                self.report.unmatched.append(name)
                raise ToolReplayError(
                    f"tool {name!r} was called but nothing is recorded for step {index + 1} "
                    f"({len(self._entries)} recorded tool call(s))",
                )
            recorded = self._entries[index]
            self._cursor = index + 1
            self.report.consumed = self._cursor
            self.report.unconsumed_calls = [e.name for e in self._entries[self._cursor :]]
        if recorded.name != name:
            self.report.unmatched.append(name)
            raise ToolReplayError(
                f"tool mismatch at step {index + 1}: recording has {recorded.name!r}, "
                f"agent called {name!r}"
            )
        expected = _safe_key_parts(recorded.name, recorded.arguments, extra_key)
        actual = _safe_key_parts(name, safe_args, extra_key)
        if expected != actual:
            self.report.unmatched.append(name)
            raise ToolReplayError(
                f"arguments for tool {name!r} differ from the recording at step {index + 1}:"
                f"\n  recorded: {json.dumps(recorded.arguments, sort_keys=True, default=str)}"
                f"\n  actual:   {json.dumps(safe_args, sort_keys=True, default=str)}"
            )
        return recorded


def _describe_exception(exc: BaseException) -> str:
    """A diagnostic string that keeps the useful part and drops nothing secret.

    ``str(exc)`` alone loses the cause of a wrapped failure, which is usually the
    interesting part (``httpx`` wraps the real reason). Chained causes are
    appended, bounded in depth and length so a pathological chain cannot bloat a
    cassette. Redaction happens at the call site, on the whole string.
    """
    parts = [f"{type(exc).__name__}: {exc}"]
    seen: set[int] = set()
    cause = exc.__cause__ or exc.__context__
    depth = 0
    while cause is not None and depth < 3 and id(cause) not in seen:
        seen.add(id(cause))
        parts.append(f"caused by {type(cause).__name__}: {cause}")
        cause = cause.__cause__ or cause.__context__
        depth += 1
    text = " | ".join(parts)
    return text if len(text) <= 2000 else text[:1997] + "..."


def _monotonic_ms() -> int:
    import time

    return int(time.monotonic() * 1000)


def _restore(value: Any) -> Any:
    """Turn ledger data back into a value. Deep-copied so callers cannot mutate it."""
    if isinstance(value, dict) and "$type" in value and "repr" in value:
        return OpaqueResult(f"<unreplayable {value['$type']}: {value['repr']}>")
    if isinstance(value, dict):
        return {k: _restore(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_restore(v) for v in value]
    return value


class RecordedToolError(TapewrightError):
    """Replay of a tool call that raised when it was recorded.

    Raised so a test can assert the agent's error path still works, without the
    failure being confused with a tapewright configuration problem.
    """

    code = "recorded_tool_error"

    def __init__(self, name: str, error_type: str | None, error: str | None) -> None:
        kind = error_type or "Exception"
        detail = error or "no message recorded"
        super().__init__(
            f"tool {name!r} raised when recorded: {detail}",
            hint=(
                "This is the recorded failure being replayed, not a live error. "
                "It is raised with class RecordedToolError; the original type was "
                f"{kind}."
            ),
        )
        self.tool = name
        self.original_type = kind
        #: The text the *model* saw when this failure was recorded. That string
        #: already contains the exception type (``"ValueError: kaboom"``), so a
        #: caller reconstructing the tool output must not prepend the type again:
        #: doing so produced ``"ValueError: tool 'x' raised when recorded: ..."``
        #: on replay against ``"ValueError: kaboom"`` at record time. The
        #: transcripts then differed, the next request's cache key changed, and
        #: replaying a recorded tool failure failed with CacheMissError instead of
        #: exercising the agent's error path.
        self.recorded_output: str = detail


def audit(entries: list[ToolCall]) -> list[str]:
    """Static checks on a recorded tool ledger. Returns human-readable findings.

    Heuristics, not verdicts: whether a tool is *safe* to replay cannot be
    decided from its name. These say "look here" rather than pass/fail a build.
    """
    findings: list[str] = []
    counts: dict[str, int] = {}
    for index, entry in enumerate(entries, start=1):
        counts[entry.name] = counts.get(entry.name, 0) + 1
        if not entry.ok and entry.error_type is None:
            findings.append(
                f"step {index}: tool {entry.name!r} failed but recorded no error type; "
                "replay can reproduce the failure but not its class"
            )
        if _looks_opaque(entry.result):
            findings.append(
                f"step {index}: tool {entry.name!r} returned a value tapewright could not "
                "represent; replay hands the agent an OpaqueResult instead of usable data"
            )
        if entry.ok and entry.duration_ms is None:
            findings.append(
                f"step {index}: tool {entry.name!r} recorded no duration "
                "(normal for entries written by hand or by an older version)"
            )
    for name, count in sorted(counts.items()):
        if count > 1:
            findings.append(
                f"tool {name!r} appears {count} times; replay matches calls positionally, "
                "so order matters — confirm the sequence is intended"
            )
    return findings


def _looks_opaque(value: Any) -> bool:
    if isinstance(value, dict):
        if "$type" in value and "repr" in value:
            return True
        return any(_looks_opaque(item) for item in value.values())
    if isinstance(value, list):
        return any(_looks_opaque(item) for item in value)
    return False


def _replayed_error(entry: ToolCall) -> RecordedToolError:
    return RecordedToolError(entry.name, entry.error_type, entry.error)


__all__ = [
    "LEDGER_VERSION",
    "LIVE_MODES",
    "REPLAY_MODES",
    "LedgerReport",
    "OpaqueResult",
    "RecordedToolError",
    "ToolCall",
    "ToolLedger",
    "ToolReplayError",
    "audit",
    "default_projection",
    "project_with_warnings",
    "signature_for",
]
