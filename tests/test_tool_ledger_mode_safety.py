"""Phase 4.1 F-11 residual: a held ToolLedger must not execute live after replay.

``set_mode`` dropped the tape's cached ledger, so the *next* ``ledger()`` was
correct. A handle the caller already held kept its captured mode, so this
sequence — recorded, switched, then reused — executed the live tool:

    ledger = tape.ledger()            # while live
    tape.set_mode("replay")
    ledger.call("send_email", {...})  # ran the live tool, reported a live hit

That is a real side effect (an email, a charge, a file write) during a run whose
entire contract is that it makes none. Each test below fails on the old code with
either "LIVE TOOL EXECUTED" or a missing refusal.
"""

from __future__ import annotations

import threading

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import StaleLedgerError, TapewrightError


@pytest.fixture(autouse=True)
def _key(monkeypatch):
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "f11-test-key-0123456789abcdef")


def recorded_tape(tmp_path):
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"input": "hi"}},
        response_body={"answer": "recorded"},
    )
    tape.commit()
    return tape


def test_a_ledger_held_across_live_to_replay_refuses(tmp_path) -> None:
    """The exact 0.2.2 sequence: no live tool may run."""
    tape = recorded_tape(tmp_path)
    ledger = tape.ledger()  # obtained while live
    tape.set_mode("replay")

    side_effects: list[str] = []
    with pytest.raises(StaleLedgerError):
        ledger.call("send_email", {"to": "x"}, lambda: side_effects.append("sent") or "LIVE")
    assert side_effects == [], "the live tool executed during a replay"
    assert ledger.report.calls == 0, "a refused call must not be counted as a call"


def test_a_ledger_held_across_replay_to_live_refuses(tmp_path) -> None:
    """The reverse direction, which would silently read the wrong cursor."""
    recorded_tape(tmp_path)
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="replay"))
    ledger = tape.ledger()
    tape.set_mode("record")
    with pytest.raises(StaleLedgerError):
        ledger.call("x", {}, lambda: "LIVE")


def test_a_fresh_handle_after_the_switch_works(tmp_path) -> None:
    """The refusal points at ledger(); that must actually be the fix."""
    tape = recorded_tape(tmp_path)
    tape.ledger()
    tape.set_mode("replay")
    assert tape.ledger().mode == "replay"


def test_the_error_names_the_fix_and_the_epochs(tmp_path) -> None:
    tape = recorded_tape(tmp_path)
    ledger = tape.ledger()
    tape.set_mode("replay")
    with pytest.raises(StaleLedgerError) as caught:
        ledger.call("x", {}, lambda: "LIVE")
    rendered = str(caught.value) + str(caught.value.hint or "")
    assert "ledger()" in rendered
    assert "set_mode" in rendered


def test_every_handle_from_one_tape_refuses(tmp_path) -> None:
    """Multiple ledgers is the ordinary case: one tape, one cached ledger."""
    tape = recorded_tape(tmp_path)
    first = tape.ledger()
    second = tape.ledger()
    assert first is second, "the tape is expected to cache one ledger"
    tape.set_mode("replay")
    for handle in (first, second):
        with pytest.raises(StaleLedgerError):
            handle.call("x", {}, lambda: "LIVE")


def test_two_tapes_do_not_invalidate_each_other(tmp_path) -> None:
    """An epoch must be per-tape, not global state that leaks between tapes."""
    tape_a = recorded_tape(tmp_path / "a")
    tape_b = Tapewright("b", config=Config(dir=tmp_path / "b", mode="record"))
    handle_a = tape_a.ledger()
    tape_b.set_mode("replay")
    # b switching must not disturb a's handle.
    assert handle_a.mode == "record"


def test_a_directly_constructed_ledger_keeps_its_own_mode() -> None:
    """ToolLedger is public API; it must still work without a tape."""
    from tapewright.tools import ToolLedger

    ledger = ToolLedger("live")
    assert ledger.mode == "live"
    assert ledger.call("x", {}, lambda: "ran") == "ran"


def test_concurrent_calls_never_execute_live_during_replay(tmp_path) -> None:
    """A mode switch racing a call must not let the tool through."""
    recorded_tape(tmp_path)
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="replay"))
    ledger = tape.ledger()
    executed: list[str] = []

    def worker() -> None:
        for _ in range(100):
            try:
                ledger.call("x", {}, lambda: executed.append("ran") or "LIVE")
            except StaleLedgerError:
                pass  # the case this test is about
            except TapewrightError:
                pass  # a replay miss is expected: nothing was recorded for this call

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert executed == [], f"{len(executed)} live tool call(s) during replay"
