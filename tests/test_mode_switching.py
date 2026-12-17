"""F-11: ``set_mode`` must validate immediately and never leave a live ledger.

Two failure modes, both silent:

* an unvalidated mode string (``"replay "``, ``"Replay"``) was stored verbatim, so
  every later comparison against ``"replay"`` was false and the tape silently
  behaved like a live one;
* a ledger captured its mode at construction. A caller that built the ledger and
  then switched to replay kept a *live* ledger, so a side-effecting tool ran for
  real while the tape, the logs and the test reporter all said "replay".

The second is the dangerous one: it turns a test that appears offline into one
that sends an email or charges a card. These tests prove it with a counter and
with a sentinel that records whether the tool body ever ran.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from tapewright.config import MODES, Config
from tapewright.core import Tapewright, TapewrightError


@pytest.fixture
def tape(tmp_path: Path):
    return Tapewright("modes", config=replace(Config.from_env(), dir=tmp_path))


# --------------------------------------------------------------------------
# validation happens immediately
# --------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["replay ", "Replay", "RECORD", "", "dry-run", "none"])
def test_an_unknown_mode_is_rejected_at_the_call_site(tape: Tapewright, bad: str) -> None:
    before = tape._mode
    with pytest.raises(TapewrightError) as excinfo:
        tape.set_mode(bad)
    assert "not a tapewright mode" in str(excinfo.value)
    # The message names the valid options, so a typo is self-correcting.
    for mode in MODES:
        assert mode in str(excinfo.value)
    assert tape._mode == before, "a rejected mode must not be stored"


@pytest.mark.parametrize("mode", list(MODES))
def test_every_documented_mode_is_accepted(tape: Tapewright, mode: str) -> None:
    tape.set_mode(mode)
    assert tape._mode == mode
    assert tape.config.mode == mode


def test_a_rejected_mode_leaves_a_working_ledger_alone(tape: Tapewright) -> None:
    tape.set_mode("replay")
    ledger = tape.ledger()
    with pytest.raises(TapewrightError):
        tape.set_mode("nonsense")
    assert tape.ledger() is ledger, "a rejected switch must not disturb the ledger"
    assert ledger.mode == "replay"


# --------------------------------------------------------------------------
# the sentinel: a live tool body must never run after switching to replay
# --------------------------------------------------------------------------


def test_switching_to_replay_stops_an_already_built_live_tool(tape: Tapewright) -> None:
    """The exact sequence the finding describes, with a sentinel for the body."""
    tape.set_mode("live")
    calls = {"executed": 0}

    def charge_card(amount: int) -> str:
        calls["executed"] += 1
        return f"charged {amount}"

    live_ledger = tape.ledger()
    assert live_ledger.mode == "live"

    # The caller now decides this must not touch the network or the card.
    tape.set_mode("replay")

    # The *old* ledger object still exists. Whatever happens next, the tool body
    # must not run through the tape's own ledger, and a fresh one must be replayed.
    assert tape.ledger() is not live_ledger, "the stale ledger must be discarded"
    assert tape.ledger().mode == "replay"

    with pytest.raises(Exception) as excinfo:
        tape.ledger().call("charge_card", {"amount": 100}, lambda: charge_card(100))
    assert "charge_card" in str(excinfo.value) or "record" in str(excinfo.value).lower()
    assert calls["executed"] == 0, "a live tool body ran after switching to replay"


def test_switching_to_record_keeps_the_tool_executing(tape: Tapewright) -> None:
    """The guard must not over-correct: record mode still calls the tool."""
    tape.set_mode("live")
    calls = {"executed": 0}

    def side_effect(value: str) -> str:
        calls["executed"] += 1
        return f"did {value}"

    tape.ledger()
    tape.set_mode("record")
    result = tape.ledger().call("side_effect", {"value": "thing"}, lambda: side_effect("thing"))
    assert calls["executed"] == 1
    assert result == "did thing" or "thing" in str(result)


def test_a_mode_switch_between_calls_is_honoured(tape: Tapewright) -> None:
    """Switch mid-session: the second call must not use the first mode."""
    tape.set_mode("live")
    calls: list[str] = []

    def probe() -> str:
        calls.append("live")
        return "live-result"

    tape.ledger().call("probe", {}, probe)
    assert calls == ["live"]

    tape.set_mode("replay")
    with pytest.raises(Exception):
        tape.ledger().call("probe", {}, probe)
    assert calls == ["live"], "the tool ran again after switching to replay"


# --------------------------------------------------------------------------
# the ledger's own mode reporting
# --------------------------------------------------------------------------


def test_a_fresh_ledger_reports_the_current_mode(tape: Tapewright) -> None:
    for mode in ("record", "live", "replay"):
        tape.set_mode(mode)
        assert tape.ledger().mode == mode


def test_repeated_switching_does_not_leak_ledgers(tape: Tapewright) -> None:
    for _ in range(5):
        tape.set_mode("replay")
        first = tape.ledger()
        tape.set_mode("record")
        assert tape.ledger() is not first
