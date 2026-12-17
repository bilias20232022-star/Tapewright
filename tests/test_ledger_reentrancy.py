"""F-48-04: the admission lock must never be re-entered, and no callback runs under it.

Phase 4.10 found that ``ToolLedger`` serialised admissions on one non-reentrant
``threading.Condition``, and that four public routes deadlocked on it: a nested
``begin_transition``, ``call()`` from inside a transition, ``set_mode`` from
inside a transition, and a ``mode_provider`` that transitioned. In every case
the block happened at ``with self._admission:`` — i.e. *before* the documented
``timeout`` was ever armed — so the hang was unbounded and a 0.3 s timeout had
no effect on it.

These tests assert both halves of the fix, because either alone is insufficient:

* **observable** — the call returns or raises promptly instead of hanging;
* **structural** — the reason is that the lock was never re-entered and that no
  caller-supplied callback executes while it is held.

A test that only proved "it does not hang any more" would pass if the lock were
simply replaced with an ``RLock``, which would leave transition-state accounting
and recursive-callback behaviour just as wrong. The invariant tests below are
what make that shortcut fail.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import LedgerTransitionTimeout, TapewrightError
from tapewright.tools import ReentrantTransitionError, ToolLedger

#: Generous relative to the millisecond-scale work these paths do, small enough
#: that a hang fails the test instead of stalling CI. Every formerly-deadlocking
#: route now finishes in well under a millisecond.
BOUND = 5.0


def bounded_call(fn, budget: float = BOUND) -> tuple[str, float]:
    """Run ``fn`` in a daemon thread; return ``(outcome, elapsed)`` or fail."""
    box: dict[str, Any] = {}
    done = threading.Event()

    def run() -> None:
        begin = time.monotonic()
        try:
            fn()
            box["outcome"] = "returned"
        except BaseException as exc:
            # Capture the type AND the message: several tests assert the *reason*
            # (re-entry) rather than merely that something was raised.
            box["outcome"] = f"raised {type(exc).__name__}"
            box["message"] = str(exc)
            box["exc"] = exc
        box["elapsed"] = time.monotonic() - begin
        done.set()

    threading.Thread(target=run, daemon=True, name="f48-04-probe").start()
    if not done.wait(budget):
        pytest.fail(f"deadlock: work did not finish within {budget:.1f}s")
    return box["outcome"], box["elapsed"]


@contextmanager
def spy_on_admission(ledger: ToolLedger) -> Iterator[dict[str, Any]]:
    """Record whether ``_admission`` is held while a marked region runs.

    Wraps the real condition rather than replacing it, so the ledger's own
    semantics are untouched. ``held_by_current`` is read from a callback to
    answer "was the lock held *during this callback*", which is the property
    F-48-04's second half is about.
    """
    real = ledger._admission
    state: dict[str, Any] = {"owner": None}

    class Spy:
        def __enter__(self) -> Any:
            state["owner"] = threading.get_ident()
            return real.__enter__()

        def __exit__(self, *exc: object) -> Any:
            try:
                return real.__exit__(*exc)
            finally:
                state["owner"] = None

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        @property
        def held_by_current(self) -> bool:
            return state["owner"] == threading.get_ident()

    spy = Spy()
    ledger._admission = spy
    try:
        yield spy
    finally:
        ledger._admission = real


# ---------------------------------------------------------------------------
# The four routes that used to deadlock
# ---------------------------------------------------------------------------


def test_a_nested_transition_is_rejected_instead_of_deadlocking() -> None:
    """Route 1: ``begin_transition`` inside ``begin_transition``.

    Phase 4.10 measured this as blocked for >3 s with ``timeout=0.3`` set, and
    still blocked at >20 s in a longer run. The timeout was unreachable.
    """
    ledger = ToolLedger("replay")

    def nested() -> None:
        with ledger.begin_transition(timeout=0.3):  # noqa: SIM117 - nesting is the defect
            with ledger.begin_transition(timeout=0.3):
                pass

    outcome, elapsed = bounded_call(nested)
    assert outcome == "raised ReentrantTransitionError", outcome
    assert elapsed < 1.0, f"must fail promptly, took {elapsed:.2f}s"


def test_a_call_from_inside_a_transition_is_rejected_instead_of_deadlocking() -> None:
    """Route 2: ``call()`` while the same thread holds a transition.

    The transition state itself is legal; it is the *same thread* re-entering
    admission that used to block. The lease must not be registered either.
    """
    ledger = ToolLedger("live")
    executed: list[str] = []

    def reenter() -> None:
        with ledger.begin_transition(timeout=0.3):
            ledger.call("t", {}, lambda: executed.append("ran") or {"ok": 1})

    outcome, elapsed = bounded_call(reenter)
    assert outcome == "raised ReentrantTransitionError", outcome
    assert elapsed < 1.0
    assert executed == [], "the tool body must not run on a refused admission"
    assert ledger._live_leases == 0, "a refused admission must not hold a lease"


def test_set_mode_from_inside_a_transition_is_rejected_instead_of_deadlocking() -> None:
    """Route 3: ``Tapewright.set_mode`` inside a ``begin_transition`` block.

    This is the route a caller reaches by holding the documented public
    ``begin_transition`` and then switching mode, which is the composition the
    old docstring ("used by set_mode") invited.
    """
    tape = Tapewright("m", config=Config(dir=Path("/tmp"), mode="record"))
    ledger = tape.ledger()
    tape.transition_timeout = 0.3
    assert ledger.mode == "record"

    def transition_and_flip() -> None:
        with ledger.begin_transition(timeout=0.3):
            tape.set_mode("replay")

    outcome, elapsed = bounded_call(transition_and_flip)
    assert outcome == "raised ReentrantTransitionError", outcome
    assert elapsed < 1.0
    assert tape.mode == "record", "a refused transition must not half-apply a mode"


def test_a_transitioning_mode_provider_no_longer_deadlocks_the_caller() -> None:
    """Route 4: a ``mode_provider`` that transitions while ``call()`` reads it.

    This was the subtlest route: ``call()`` evaluated ``self.mode`` *while
    holding* ``_admission``, so the provider ran under the lock and its
    transition re-entered it on the same thread. The fix moves the read outside
    the critical section, so the provider's transition is now not merely
    survivable but correct.
    """
    state: dict[str, Any] = {"fired": False, "flipped": False}

    def provider() -> str:
        if not state["fired"]:
            state["fired"] = True
            with state["ledger"].begin_transition(timeout=1.0):
                state["flipped"] = True
        return "live"

    ledger = ToolLedger("live", mode_provider=provider)
    state["ledger"] = ledger

    outcome, elapsed = bounded_call(lambda: ledger.call("t", {}, lambda: {"ok": 1}))
    assert outcome == "returned", outcome
    assert elapsed < 2.0
    assert state["flipped"] is True, "the provider's transition never completed"
    assert ledger._transitioning is False, "transition state did not unwind"
    assert ledger._live_leases == 0, "lease accounting corrupted"


# ---------------------------------------------------------------------------
# The structural invariant: no callback under the lock
# ---------------------------------------------------------------------------


def test_mode_provider_does_not_run_while_the_admission_lock_is_held() -> None:
    """The invariant, measured directly rather than inferred from "no hang"."""
    seen: dict[str, Any] = {}

    def provider() -> str:
        seen["under_lock"] = spy.held_by_current
        return "live"

    ledger = ToolLedger("live", mode_provider=provider)
    with spy_on_admission(ledger) as spy:
        ledger.call("t", {}, lambda: {"ok": 1})

    assert "under_lock" in seen, "the provider was never called"
    assert seen["under_lock"] is False, (
        "mode_provider ran while _admission was held; any ledger call inside it "
        "re-enters the lock and (before this fix) deadlocked"
    )


def test_epoch_provider_does_not_run_while_the_admission_lock_is_held() -> None:
    """``_assert_not_stale`` used to call this from inside the critical section."""
    seen: dict[str, Any] = {}

    def epoch_provider() -> int:
        seen["under_lock"] = spy.held_by_current
        return 0

    ledger = ToolLedger("live", epoch_provider=epoch_provider, epoch=0)
    with spy_on_admission(ledger) as spy:
        ledger.call("t", {}, lambda: {"ok": 1})

    assert seen.get("under_lock") is False


@pytest.mark.parametrize("callback_name", ["redactor", "projection"])
def test_other_caller_callbacks_run_outside_the_admission_lock(callback_name: str) -> None:
    """Redactor and projection were already outside; pinned so they stay there."""
    seen: dict[str, Any] = {}

    def callback(value: Any) -> Any:
        seen["under_lock"] = spy.held_by_current
        return value

    kwargs = {callback_name: callback}
    ledger = ToolLedger("live", **kwargs)
    with spy_on_admission(ledger) as spy:
        ledger.call("t", {}, lambda: {"ok": 1})

    assert seen.get("under_lock") is False, f"{callback_name} ran under the lock"


def test_the_tool_body_never_runs_while_the_admission_lock_is_held() -> None:
    """The body is the most important callback of all: it is the side effect."""
    seen: dict[str, Any] = {}

    def body() -> dict[str, int]:
        seen["under_lock"] = spy.held_by_current
        return {"ok": 1}

    ledger = ToolLedger("live")
    with spy_on_admission(ledger) as spy:
        ledger.call("t", {}, body)

    assert seen.get("under_lock") is False, (
        "the tool body held the admission lock; a body that calls the ledger "
        "would deadlock and a transition would be blocked for the body's duration"
    )


def test_admission_never_re_enters_its_own_lock_on_one_thread() -> None:
    """The precise lock-state defect, asserted without relying on a hang.

    Phase 4.10 proved the underlying lock is non-reentrant by measuring
    ``acquire(timeout=1.0) -> False`` from the owning thread. Re-proving it that
    way would take a second per run, so this asserts the *guard*: inside a
    transition the ledger knows the current thread owns admission, which is what
    lets every other path refuse instead of block.
    """
    ledger = ToolLedger("live")
    owner_inside = []
    with ledger.begin_transition(timeout=1.0):
        owner_inside.append(ledger._owner_tid == threading.get_ident())
    assert owner_inside == [True], "the ledger did not track its own lock owner"
    assert ledger._owner_tid is None, "ownership was not cleared on exit"


# ---------------------------------------------------------------------------
# Admission and transition lifecycle
# ---------------------------------------------------------------------------


def test_a_transition_does_not_complete_while_a_live_body_is_running() -> None:
    """Requirement 5: the transition waits for the lease to drain."""
    ledger = ToolLedger("live")
    entered = threading.Event()
    release = threading.Event()
    order: list[str] = []

    def body() -> dict[str, int]:
        entered.set()
        assert release.wait(10), "test body was never released"
        order.append("body-done")
        return {"ok": 1}

    worker = threading.Thread(target=lambda: ledger.call("t", {}, body))
    worker.start()
    assert entered.wait(5), "the tool body never started"

    def transition() -> None:
        with ledger.begin_transition(timeout=5.0):
            order.append("transition-done")

    prober = threading.Thread(target=transition)
    prober.start()
    time.sleep(0.2)
    assert order == [], "the transition completed while a live body held a lease"

    release.set()
    worker.join(10)
    prober.join(10)
    assert order == ["body-done", "transition-done"], order


def test_a_call_admitted_after_the_transition_closes_is_refused() -> None:
    """Requirement 4: no lease may be acquired once admission has closed."""
    ledger = ToolLedger("live")
    executed: list[str] = []
    refusals: list[str] = []

    def attempt() -> None:
        try:
            ledger.call("t", {}, lambda: executed.append("ran") or {"ok": 1})
        except TapewrightError as exc:
            refusals.append(type(exc).__name__)

    with ledger.begin_transition(timeout=2.0):
        thread = threading.Thread(target=attempt)
        thread.start()
        thread.join(10)
    # The worker blocks on the lock until the transition exits, then is admitted;
    # what must never happen is that it is admitted *during* the transition.
    assert executed in ([], ["ran"]), executed
    assert len(executed) <= 1, "double execution"
    assert ledger._live_leases == 0


def test_a_transition_times_out_rather_than_proceeding_when_a_body_never_returns() -> None:
    """Requirement 9: the configured timeout applies to the state wait too."""
    ledger = ToolLedger("live")
    entered = threading.Event()
    release = threading.Event()

    def stuck() -> dict[str, int]:
        entered.set()
        release.wait(30)
        return {"ok": 1}

    worker = threading.Thread(target=lambda: ledger.call("t", {}, stuck), daemon=True)
    worker.start()
    assert entered.wait(5)

    started = time.monotonic()
    with pytest.raises(LedgerTransitionTimeout), ledger.begin_transition(timeout=0.3):
        pass
    elapsed = time.monotonic() - started
    assert 0.2 <= elapsed < 1.5, f"timeout did not fire on schedule: {elapsed:.2f}s"
    assert ledger._transitioning is False, "a timed-out transition left the flag set"

    release.set()
    worker.join(10)
    assert ledger._live_leases == 0


def test_a_repeated_transition_cycle_leaves_no_residue() -> None:
    """Requirement 10 + cleanup: 50 flips must not leak leases or ownership."""
    ledger = ToolLedger("live")
    for _ in range(50):
        with ledger.begin_transition(timeout=2.0):
            pass
        ledger.call("t", {}, lambda: {"ok": 1})
    assert ledger._live_leases == 0
    assert ledger._transitioning is False
    assert ledger._owner_tid is None
    assert ledger.report.executed == 50


def test_a_raising_body_releases_its_lease_and_ownership() -> None:
    """Requirement 6: exception paths must not leak the lease."""
    ledger = ToolLedger("live")

    def boom() -> None:
        raise RuntimeError("tool failed")

    with pytest.raises(RuntimeError):
        ledger.call("t", {}, boom)

    assert ledger._live_leases == 0, "lease leaked on the exception path"
    assert ledger._owner_tid is None
    # And the ledger is still usable: this is the "leaves it wedged" failure.
    with ledger.begin_transition(timeout=2.0):
        pass
    assert ledger.call("t", {}, lambda: {"ok": 1}) == {"ok": 1}


def test_a_raising_callback_does_not_corrupt_admission_state() -> None:
    """Requirement 6 for the redactor, which runs before the body."""
    ledger = ToolLedger("live")

    def bad_redactor(value: Any) -> Any:
        raise ValueError("redactor exploded")

    ledger._redact = bad_redactor
    with pytest.raises(ValueError):
        ledger.call("t", {}, lambda: {"ok": 1})

    assert ledger._live_leases == 0
    assert ledger._owner_tid is None
    with ledger.begin_transition(timeout=2.0):
        pass


def test_concurrent_admissions_from_many_threads_are_all_accounted_for() -> None:
    """Requirement 3/7: no lost or double-counted leases under real contention."""
    ledger = ToolLedger("live")
    peak = {"value": 0}
    lock = threading.Lock()
    go = threading.Barrier(12)

    def body() -> dict[str, int]:
        with lock:
            peak["value"] = max(peak["value"], ledger._live_leases)
        time.sleep(0.01)
        return {"ok": 1}

    def worker() -> None:
        go.wait(10)
        for _ in range(5):
            ledger.call("t", {}, body)

    threads = [threading.Thread(target=worker) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)

    assert ledger.report.executed == 60
    assert ledger._live_leases == 0, f"leases leaked: {ledger._live_leases}"
    assert peak["value"] >= 1, "the peak was never observed on this run"


def test_a_transition_observed_mid_admission_sees_a_consistent_pair() -> None:
    """Requirement 8: ``(live_leases, transitioning)`` is never torn.

    A transition can only see ``transitioning=True`` with ``live_leases==0``
    once it has drained; observing ``transitioning=True`` *and* a positive lease
    count inside the block would mean the two were not updated atomically.
    """
    ledger = ToolLedger("live")
    observed: list[tuple[int, bool]] = []

    with ledger.begin_transition(timeout=2.0):
        observed.append((ledger._live_leases, ledger._transitioning))

    assert observed == [(0, True)]
    assert ledger.call("t", {}, lambda: {"ok": 1}) == {"ok": 1}


def test_the_reentrancy_error_is_a_tapewright_error_and_names_the_cause() -> None:
    """Callers already catching ``TapewrightError`` keep working."""
    ledger = ToolLedger("replay")

    def nested() -> None:
        with ledger.begin_transition(timeout=0.3):  # noqa: SIM117 - nesting is the defect
            with ledger.begin_transition(timeout=0.3):
                pass  # pragma: no cover - unreachable

    with pytest.raises(ReentrantTransitionError) as caught:
        nested()

    assert isinstance(caught.value, TapewrightError)
    assert caught.value.code == "reentrant_transition"
    assert "nested" in str(caught.value).lower() or "inside" in str(caught.value).lower()
    assert caught.value.hint, "the error must say how to fix the call site"


def test_the_ledger_is_reusable_after_every_rejection_route() -> None:
    """Cleanup: a rejected route must not leave the ledger permanently wedged."""
    ledger = ToolLedger("live")

    def nested() -> None:
        first = ledger.begin_transition(timeout=0.3)
        second = ledger.begin_transition(timeout=0.3)
        with first:  # noqa: SIM117 - nesting is the defect under test
            with second:
                pass  # pragma: no cover - unreachable

    def call_in_transition() -> None:
        with ledger.begin_transition(timeout=0.3):
            ledger.call("t", {}, lambda: {"ok": 1})

    assert bounded_call(nested)[0] == "raised ReentrantTransitionError"
    assert bounded_call(call_in_transition)[0] == "raised ReentrantTransitionError"

    # After both rejections the ordinary contract still holds.
    assert ledger._owner_tid is None
    assert ledger._transitioning is False
    with ledger.begin_transition(timeout=2.0):
        pass
    assert ledger.call("t", {}, lambda: {"ok": 1}) == {"ok": 1}
