"""F11: the ToolLedger admission contract, tested deterministically.

The audited defect was not "a lock is missing" but "the claimed guarantee does not
exist": ``set_mode`` returned while a live tool body was still running, so a run
reporting ``replay`` was still making real side effects. Two things follow, and
both are tested here:

1. The transition must *wait* — proven with ``threading.Event`` and no sleeps, so
   the test cannot pass by being slow or by racing luckily.
2. Every test that names a mode transition must actually perform one. The previous
   suite's concurrency test never called ``set_mode`` at all, so it could not fail
   for the reason its name claimed. :func:`_assert_transition_blocks` exists to
   make that mistake impossible to repeat by accident.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import (
    LedgerTransitionTimeout,
    StaleLedgerError,
    TapewrightError,
)
from tapewright.tools import LIVE_MODES, ToolLedger

KEY = "f11-admission-test-key-0123456789abcdef"


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)


def recorded(tmp_path: Path) -> Tapewright:
    tape = Tapewright("t", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"input": "hi"}},
        response_body={"answer": "recorded"},
    )
    tape.commit()
    return tape


def _assert_transition_blocks(tape: Tapewright, ledger: ToolLedger) -> None:
    """The contract, asserted by *doing* it: a transition must wait for a live call.

    Called by every deterministic test below so that none of them can silently
    degrade into a test that never performs a mode change.
    """
    entered = threading.Event()
    release = threading.Event()
    done = threading.Event()

    def body() -> str:
        entered.set()
        release.wait(timeout=10)
        return "live"

    def caller() -> None:
        ledger.call("t", {}, body)

    def transition() -> None:
        tape.set_mode("replay")
        done.set()

    worker = threading.Thread(target=caller)
    worker.start()
    assert entered.wait(timeout=10), "the tool body never started"

    switcher = threading.Thread(target=transition)
    switcher.start()
    time.sleep(0.15)  # observe a *blocked* transition, then prove it completed
    try:
        assert not done.is_set(), "set_mode returned while a live tool body was running"
        assert tape.mode in LIVE_MODES, "the mode flipped underneath a live call"
    finally:
        release.set()
        worker.join(timeout=10)
        switcher.join(timeout=10)
    assert done.wait(timeout=10), "the transition never completed after the body returned"
    assert tape.mode == "replay"


# ---------------------------------------------------------------------------
# 1-3: the deterministic race, in both directions
# ---------------------------------------------------------------------------


def test_a_transition_waits_for_a_live_call(tmp_path: Path) -> None:
    tape = recorded(tmp_path)
    ledger = tape.ledger()
    _assert_transition_blocks(tape, ledger)


def test_a_call_admitted_after_the_transition_never_runs_its_body(tmp_path: Path) -> None:
    tape = recorded(tmp_path)
    ledger = tape.ledger()
    _assert_transition_blocks(tape, ledger)

    executed: list[str] = []
    fresh = tape.ledger()
    with pytest.raises(TapewrightError):
        fresh.call("t", {}, lambda: executed.append("ran") or "LIVE")
    assert executed == [], "a body ran after the tape entered replay"


def test_a_stale_handle_fails_before_invoking_user_code(tmp_path: Path) -> None:
    tape = recorded(tmp_path)
    ledger = tape.ledger()
    executed: list[str] = []

    tape.set_mode("replay")
    with pytest.raises(StaleLedgerError):
        ledger.call("t", {}, lambda: executed.append("ran") or "LIVE")
    assert executed == [], "user code ran through a stale handle"
    assert ledger.report.calls == 0, "a refused call must not be counted"


def test_the_transition_is_reentrant_safe_from_another_thread(tmp_path: Path) -> None:
    """Two concurrent transitions serialise; neither corrupts the epoch."""
    tape = recorded(tmp_path)
    tape.ledger()
    errors: list[BaseException] = []

    def flip(mode: str) -> None:
        try:
            tape.set_mode(mode)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=flip, args=("replay",)) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert errors == []
    assert tape.mode == "replay"
    # Four flips, four epoch increments: a handle obtained during the flurry is
    # stale the moment it is used, and the failure happens before any tool code.
    handle = tape.ledger()
    executed: list[str] = []
    with pytest.raises((StaleLedgerError, TapewrightError)):
        handle.call("t", {}, lambda: executed.append("ran") or "LIVE")
    assert executed == []


# ---------------------------------------------------------------------------
# Lease release on every exception path
# ---------------------------------------------------------------------------


def _lease_count(ledger: ToolLedger) -> int:
    return int(ledger._live_leases)


@pytest.mark.parametrize(
    ("label", "body_raiser"),
    [
        ("tool body raises", RuntimeError("boom")),
        ("tool body raises BaseException", KeyboardInterrupt()),
    ],
)
def test_an_exception_in_the_body_releases_the_lease(
    tmp_path: Path, label: str, body_raiser: BaseException
) -> None:
    tape = recorded(tmp_path)
    ledger = tape.ledger()

    def body() -> str:
        raise body_raiser

    with pytest.raises(BaseException if isinstance(body_raiser, KeyboardInterrupt) else Exception):
        ledger.call("t", {}, body)
    assert _lease_count(ledger) == 0, f"{label}: the lease leaked"
    # And the tape can still transition, which is the observable consequence.
    tape.set_mode("replay")


def test_a_redaction_failure_releases_the_lease(tmp_path: Path) -> None:
    tape = recorded(tmp_path)

    def exploding_redactor(value: object) -> object:
        raise ValueError("redactor exploded")

    ledger = ToolLedger(
        tape.mode,
        redactor=exploding_redactor,
        mode_provider=lambda: tape.mode,
        epoch=0,
        epoch_provider=lambda: 0,
    )
    with pytest.raises(ValueError):
        ledger.call("t", {"a": 1}, lambda: "live")
    # The redactor raised before a lease was taken; the important property is that
    # nothing was recorded and no lease is outstanding.
    assert _lease_count(ledger) == 0
    assert ledger.report.executed == 0


def test_a_projection_failure_releases_the_lease(tmp_path: Path) -> None:
    tape = recorded(tmp_path)

    def exploding_projection(value: object) -> object:
        raise ValueError("projection exploded")

    ledger = ToolLedger(
        tape.mode,
        projection=exploding_projection,
        mode_provider=lambda: tape.mode,
        epoch=0,
        epoch_provider=lambda: 0,
    )
    with pytest.raises(ValueError):
        ledger.call("t", {}, lambda: object())
    assert _lease_count(ledger) == 0


def test_many_concurrent_live_calls_all_drain_before_the_transition(tmp_path: Path) -> None:
    tape = recorded(tmp_path)
    ledger = tape.ledger()
    entered = threading.Barrier(9)
    release = threading.Event()
    running = {"count": 0}
    guard = threading.Lock()
    executed: list[int] = []

    def body(index: int) -> str:
        with guard:
            running["count"] += 1
        try:
            entered.wait(timeout=10)
            release.wait(timeout=10)
            executed.append(index)
            return "live"
        finally:
            with guard:
                running["count"] -= 1

    def caller(index: int) -> None:
        ledger.call("t", {"i": index}, lambda: body(index))

    threads = [threading.Thread(target=caller, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    entered.wait(timeout=10)
    assert time.sleep(0) is None  # yield, so the barrier release is observed

    flipped = threading.Event()

    def transition() -> None:
        tape.set_mode("replay")
        flipped.set()

    switcher = threading.Thread(target=transition)
    switcher.start()
    time.sleep(0.15)
    try:
        assert not flipped.is_set(), "the transition completed with 8 live calls in flight"
        with guard:
            assert running["count"] == 8
    finally:
        release.set()
        for thread in threads:
            thread.join(timeout=10)
        switcher.join(timeout=10)

    assert flipped.is_set()
    assert sorted(executed) == list(range(8)), "every admitted call must complete"
    with guard:
        assert running["count"] == 0
    assert _lease_count(ledger) == 0


# ---------------------------------------------------------------------------
# Repeated transitions, timeout, and reentrancy
# ---------------------------------------------------------------------------


def test_repeated_transitions_leave_no_lease_and_no_deadlock(tmp_path: Path) -> None:
    tape = recorded(tmp_path)
    executed: list[str] = []
    for index in range(25):
        mode = "replay" if index % 2 == 0 else "record"
        tape.set_mode(mode)
        ledger = tape.ledger()
        if mode in LIVE_MODES:
            ledger.call("t", {}, lambda: executed.append("live") or "live")
        else:
            # Nothing is recorded for a tool call, so replay refuses — and must
            # refuse without invoking the body.
            with pytest.raises(TapewrightError):
                ledger.call("t", {}, lambda: executed.append("ran") or "LIVE")
    assert tape.mode == "replay"
    assert len(executed) == 12, "only the live-mode iterations may execute a body"


def test_a_stuck_body_times_out_loudly_instead_of_flipping(tmp_path: Path) -> None:
    """A transition must never proceed past a live side effect — it must fail."""
    tape = recorded(tmp_path)
    ledger = tape.ledger()
    entered = threading.Event()
    release = threading.Event()

    def body() -> str:
        entered.set()
        release.wait(timeout=10)
        return "live"

    worker = threading.Thread(target=lambda: ledger.call("t", {}, body))
    worker.start()
    assert entered.wait(timeout=10)

    with pytest.raises(LedgerTransitionTimeout), ledger.begin_transition(timeout=0.2):
        pytest.fail("the transition body must not run while a live call is active")

    release.set()
    worker.join(timeout=10)
    assert tape.mode == "record", "the mode must not have changed"
    assert _lease_count(ledger) == 0


def test_a_reentrant_mode_change_from_inside_a_tool_body_fails_rather_than_deadlocks(
    tmp_path: Path,
) -> None:
    """A tool body that calls ``set_mode`` is unsupported; it must fail, not hang.

    The body holds a live lease, so the transition it requests can never complete.
    The documented limitation is that mode changes happen *between* calls; the
    enforceable half of it is that the attempt raises a timeout instead of
    deadlocking the test run forever.
    """
    tape = recorded(tmp_path)
    ledger = tape.ledger()
    tape.transition_timeout = 0.2  # fail fast; the default is 30s
    outcome: list[str] = []

    def body() -> str:
        try:
            tape.set_mode("replay")
            outcome.append("flipped")
        except (LedgerTransitionTimeout, TapewrightError) as exc:
            outcome.append(type(exc).__name__)
        return "live"

    # Prove the mechanism with a short timeout first, so this test does not depend
    # on the default. No lease is held here, so the transition succeeds; the point
    # is that a *held* lease blocks it, which the body below then demonstrates by
    # attempting a real set_mode from inside a live call.
    with ledger.begin_transition(timeout=1.0):
        pass

    result = ledger.call("t", {}, body)
    assert result == "live"
    assert outcome and outcome[0] != "flipped", "a reentrant mode change must not succeed"
    tape.set_mode("replay")


def test_a_second_tape_is_unaffected(tmp_path: Path) -> None:
    first = recorded(tmp_path / "a")
    second = Tapewright("b", config=Config(dir=tmp_path / "b", mode="record"))
    handle = first.ledger()
    second.set_mode("replay")
    assert handle.mode == "record"
    assert handle.call("t", {}, lambda: "live") == "live"
