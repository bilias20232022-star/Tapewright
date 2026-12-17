"""`fully_replayed` must mean what it says.

Regression suite for the 0.2.1 finding: the property was

    return self.calls > 0 and self.executed == 0

A run where the single tool call failed to match the recording produced
``calls=1, replayed=0, unmatched=['x'], executed=0``. Nothing ran live, so the
second clause was true, and the property reported a complete replay. The only
thing it actually measured was "at least one call happened and no tool body ran",
which is not the same claim.

These tests build each report state explicitly and assert the property against the
semantics documented on it, rather than against the old expression.
"""

from __future__ import annotations

import pytest

from tapewright.tools import LedgerReport, ToolLedger


def report(**kwargs) -> LedgerReport:
    return LedgerReport(**kwargs)


# ---------------------------------------------------------------------------
# The states that must be True
# ---------------------------------------------------------------------------


def test_a_complete_replay_is_fully_replayed():
    # `entries`/`consumed` are explicit: 0.2.2 added "the recording was used to
    # the end" as a condition, so a report that omits them is not claiming it.
    assert report(calls=3, replayed=3, executed=0, entries=3, consumed=3).fully_replayed


def test_a_single_replayed_call_is_fully_replayed():
    assert report(calls=1, replayed=1, executed=0, entries=1, consumed=1).fully_replayed


def test_a_replay_that_skips_a_recording_is_not_fully_replayed():
    """0.2.2: three calls recorded, two replayed, both served correctly."""
    partial = report(calls=2, replayed=2, executed=0, entries=3, consumed=2)
    assert partial.all_invoked_calls_replayed is True
    assert partial.all_recorded_calls_consumed is False
    assert partial.fully_replayed is False


# ---------------------------------------------------------------------------
# The state the bug allowed through
# ---------------------------------------------------------------------------


def test_a_failed_replay_is_not_fully_replayed():
    """The exact shape the old expression accepted.

    calls=1, replayed=0, unmatched=['x'], executed=0 -> the old property said True.
    Every call was refused, so nothing was replayed.
    """
    assert not report(calls=1, replayed=0, executed=0, unmatched=["x"]).fully_replayed


def test_a_missing_recorded_entry_is_not_fully_replayed():
    assert not report(calls=1, replayed=0, executed=0, unmatched=["missing"]).fully_replayed


def test_a_mixed_replay_is_not_fully_replayed():
    assert not report(calls=3, replayed=2, executed=0, unmatched=["x"]).fully_replayed


def test_a_live_execution_is_not_fully_replayed():
    assert not report(calls=2, replayed=1, executed=1).fully_replayed


def test_a_swallowed_tool_error_is_not_fully_replayed():
    """A live call that raised means the run diverged, even though it "worked"."""
    assert not report(calls=1, replayed=0, executed=1, failed=["charge"]).fully_replayed


def test_zero_calls_is_not_fully_replayed():
    """An agent that called no tools proves nothing about tool replay."""
    assert not report().fully_replayed
    assert not report(calls=0, replayed=0, executed=0).fully_replayed


# ---------------------------------------------------------------------------
# The counter that drives it is actually maintained
# ---------------------------------------------------------------------------


def test_replayed_is_counted_on_a_replay():
    ledger = ToolLedger("record")
    ledger.call("f", {}, lambda: 1)
    replay = ToolLedger("replay", entries=ledger.entries())
    replay.call("f", {}, lambda: 1)
    assert replay.report.calls == 1
    assert replay.report.replayed == 1
    assert replay.report.fully_replayed


def test_an_unmatched_call_is_recorded_in_the_report():
    ledger = ToolLedger("record")
    ledger.call("f", {"n": 1}, lambda: 1)
    replay = ToolLedger("replay", entries=ledger.entries())
    with pytest.raises(Exception):
        replay.call("f", {"n": 2}, lambda: 1)
    assert replay.report.unmatched
    assert not replay.report.fully_replayed


def test_an_extra_call_past_the_recording_is_not_a_full_replay():
    ledger = ToolLedger("record")
    ledger.call("f", {}, lambda: 1)
    replay = ToolLedger("replay", entries=ledger.entries())
    replay.call("f", {}, lambda: 1)
    with pytest.raises(Exception):
        replay.call("f", {}, lambda: 1)
    assert replay.report.unmatched
    assert not replay.report.fully_replayed


def test_a_live_failure_is_counted():
    ledger = ToolLedger("live")
    with pytest.raises(RuntimeError):
        ledger.call("f", {}, lambda: (_ for _ in ()).throw(RuntimeError("nope")))
    assert ledger.report.failed == ["f"]
    assert ledger.report.executed == 1
    assert not ledger.report.fully_replayed


# ---------------------------------------------------------------------------
# The digest mirrors the property
# ---------------------------------------------------------------------------


def test_the_digest_reports_the_same_verdict():
    state = report(calls=1, replayed=0, executed=0, unmatched=["x"])
    assert state.digest()["fully_replayed"] is False
    assert state.digest()["unmatched"] == ["x"]


def test_the_digest_exposes_failed_calls():
    state = report(calls=1, executed=1, failed=["charge"])
    assert state.digest()["failed"] == ["charge"]


def test_the_summary_mentions_unmatched_calls():
    state = report(calls=2, replayed=1, executed=0, unmatched=["x"])
    assert "unrecorded" in state.summary()
