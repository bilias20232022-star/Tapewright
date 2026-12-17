"""A-03: replay completeness must distinguish "all calls replayed" from
"all recorded calls consumed".

In 0.2.1 ``fully_replayed`` was true when an agent replayed two of three recorded
calls and silently skipped the third. ``unmatched`` only counts calls the agent
*made* that were not recorded; nothing counted recordings that were never used, so
a dropped side effect looked like a faithful replay.

The 0.2.2 contract, now explicit:

``all_invoked_calls_replayed``
    every call the agent made was answered from the recording.
``all_recorded_calls_consumed``
    the recording was used to the end -- nothing was skipped.
``fully_replayed``
    both of the above, with at least one call, no live execution, no unmatched
    call, and no failed call. It is the strict property, and it is the one a test
    asserting "this workflow replayed faithfully" should use.

A recording with zero tool calls is a legitimate answer to "did anything run
live?" and is exposed by ``vacuous`` rather than by making ``fully_replayed``
mean two different things.
"""

from __future__ import annotations

import contextlib

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.tools import LedgerReport, ToolLedger, ToolReplayError


def redactor():
    return Config().redactor().value


def _explode() -> None:
    raise AssertionError("the tool body must never run during replay")


def record_three(*, path=None) -> ToolLedger:
    ledger = ToolLedger(mode="record", redactor=redactor())
    ledger.call("charge", {"n": 1}, lambda: {"ok": 1})
    ledger.call("charge", {"n": 2}, lambda: {"ok": 1})
    ledger.call("notify", {"to": "ops"}, lambda: {"ok": 1})
    ledger.seal()
    return ledger


# ---------------------------------------------------------------------------
# The core distinction
# ---------------------------------------------------------------------------


def test_all_three_replayed_is_fully_replayed() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    for name, args in (("charge", {"n": 1}), ("charge", {"n": 2}), ("notify", {"to": "ops"})):
        replay.call(name, args, _explode)

    assert replay.report.all_invoked_calls_replayed is True
    assert replay.report.all_recorded_calls_consumed is True
    assert replay.report.fully_replayed is True


def test_skipping_a_recorded_call_is_not_fully_replayed() -> None:
    """The A-03 regression, at the ledger level."""
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    replay.call("charge", {"n": 1}, _explode)
    replay.call("charge", {"n": 2}, _explode)
    # `notify` is skipped entirely.

    assert replay.report.all_invoked_calls_replayed is True, "both calls served fine"
    assert replay.report.all_recorded_calls_consumed is False, "`notify` was never used"
    assert replay.report.fully_replayed is False


def test_the_unconsumed_count_is_visible() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    replay.call("charge", {"n": 1}, _explode)

    assert replay.report.unconsumed == 2


def test_the_unconsumed_names_are_visible() -> None:
    """A report that only counts cannot say *what* vanished from the workflow."""
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    replay.call("charge", {"n": 1}, _explode)

    assert replay.report.unconsumed_names == ["charge", "notify"]


def test_the_digest_exposes_the_new_fields() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    replay.call("charge", {"n": 1}, _explode)

    digest = replay.report.digest()
    assert digest["all_invoked_calls_replayed"] is True
    assert digest["all_recorded_calls_consumed"] is False
    assert digest["fully_replayed"] is False
    assert digest["unconsumed"] == 2


def test_the_summary_names_the_shortfall() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    replay.call("charge", {"n": 1}, _explode)

    assert "2 not replayed" in replay.report.summary() or "2 unconsumed" in replay.report.summary()


# ---------------------------------------------------------------------------
# The full matrix from the brief
# ---------------------------------------------------------------------------


def test_an_extra_unexpected_call_is_reported() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    for name, args in (("charge", {"n": 1}), ("charge", {"n": 2}), ("notify", {"to": "ops"})):
        replay.call(name, args, _explode)
    with pytest.raises(ToolReplayError):
        replay.call("refund", {"n": 1}, _explode)

    assert replay.report.unmatched == ["refund"]
    assert replay.report.all_recorded_calls_consumed is True
    assert replay.report.fully_replayed is False


def test_a_reordered_call_is_refused_and_not_fully_replayed() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    with pytest.raises(ToolReplayError):
        replay.call("notify", {"to": "ops"}, _explode)

    assert replay.report.all_recorded_calls_consumed is False
    assert replay.report.fully_replayed is False


def test_changed_arguments_are_refused() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    with pytest.raises(ToolReplayError):
        replay.call("charge", {"n": 999}, _explode)
    assert replay.report.fully_replayed is False


def test_zero_recorded_calls_is_vacuously_complete() -> None:
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=[])
    report = replay.report
    assert report.calls == 0
    assert report.all_recorded_calls_consumed is True
    assert report.vacuous is True
    assert report.fully_replayed is False, "nothing was proven"


def test_zero_invoked_calls_against_a_recording_is_not_a_replay() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    report = replay.report
    assert report.calls == 0
    assert report.all_recorded_calls_consumed is False
    assert report.unconsumed == 3
    assert report.fully_replayed is False


def test_a_partial_replay_reports_partial() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    replay.call("charge", {"n": 1}, _explode)
    assert replay.report.replayed == 1
    assert replay.report.all_invoked_calls_replayed is True
    assert replay.report.all_recorded_calls_consumed is False


def test_a_replayed_tool_failure_counts_as_replayed() -> None:
    """A recorded exception is a faithful replay, not a failure of the replay."""
    ledger = ToolLedger(mode="record", redactor=redactor())
    with contextlib.suppress(AssertionError):
        ledger.call("charge", {"n": 1}, _explode)
    ledger.seal()

    replay = ToolLedger(mode="replay", redactor=redactor(), entries=ledger.pending())
    with pytest.raises(Exception):  # the recorded failure is re-raised
        replay.call("charge", {"n": 1}, _explode)
    assert replay.report.replayed == 1
    assert replay.report.all_recorded_calls_consumed is True


def test_live_execution_mixed_with_replay_is_not_fully_replayed() -> None:
    recorded = record_three()
    replay = ToolLedger(mode="replay", redactor=redactor(), entries=recorded.pending())
    replay.call("charge", {"n": 1}, _explode)
    # A direct live execution is simulated by counting it, as a live-mode call would.
    replay.report.executed += 1
    assert replay.report.fully_replayed is False


# ---------------------------------------------------------------------------
# The public workflow, not a hand-built report
# ---------------------------------------------------------------------------


def test_public_replay_workflow_reports_a_skipped_recording(tmp_path) -> None:
    """The bug arises from call-consumption state, so drive the real API."""
    from tapewright.config import Config as Cfg

    config = Cfg(dir=tmp_path, mode="record")
    tape = Tapewright("c", config=config)
    ledger = tape.ledger()
    ledger.call("charge", {"n": 1}, lambda: {"ok": 1})
    ledger.call("notify", {"to": "ops"}, lambda: {"ok": 1})
    ledger.seal()
    tape.commit(provenance={"api": "x", "model": "m"})

    replay_tape = Tapewright("c", config=config.with_mode("replay"))
    replay_ledger = replay_tape.ledger()
    replay_ledger.call("charge", {"n": 1}, _explode)

    report = replay_ledger.report
    assert report.all_invoked_calls_replayed is True
    assert report.all_recorded_calls_consumed is False
    assert report.fully_replayed is False
    assert report.unconsumed_names == ["notify"]


def test_a_hand_built_report_still_supports_the_old_boolean() -> None:
    """Backward compatibility: the constructor keeps its original fields."""
    report = LedgerReport(calls=1, replayed=1, executed=0, entries=1, consumed=1)
    assert report.fully_replayed is True
