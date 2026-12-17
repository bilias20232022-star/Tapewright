"""Assertions over the recorded call graph, and the pytest integration."""

from __future__ import annotations

from pathlib import Path

import pytest

import tapewright
from tapewright import Config, Flag, Snapshots
from tapewright.core import Interaction, extract_tool_calls, response_text
from tapewright.transport import FakeTransport, Response

from .conftest import function_call, message


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module drives `tapewright.grok`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


def snapshots(*bodies: dict) -> Snapshots:
    return Snapshots(
        [
            Interaction(cache_key=str(i), request={"i": i}, response_body=b)
            for i, b in enumerate(bodies)
        ]
    )


def test_counts_tool_calls_by_name():
    snap = snapshots(function_call("lookup_order", {"id": "1"}), function_call("refund", {}))
    assert snap.calls("lookup_order") == 1
    assert snap.calls("refund") == 1
    assert snap.calls("nope") == 0


def test_reads_tool_arguments_as_objects():
    snap = snapshots(function_call("refund", {"amount": 42, "reason": "expired"}))
    assert snap.tool_args("refund") == [{"amount": 42, "reason": "expired"}]


def test_survives_malformed_tool_arguments():
    body = function_call("refund", {})
    body["output"][0]["arguments"] = "{not json"
    snap = snapshots(body)
    assert snap.tool_args("refund") == [{"__unparsed__": "{not json"}]


def test_json_path_lookup_and_glob():
    snap = snapshots({"output": [{"type": "message", "content": [{"text": "hi"}]}]})
    assert snap.first("output[0].type") == "message"
    assert snap.first("output[0].content[0].text") == "hi"
    assert snap.first("missing.path") is None
    assert snap.has_path("output[0].content[0].text")
    assert snap.has_path("output[*].content[*].text")
    assert not snap.has_path("output[9].text")


def test_invalid_path_raises():
    snap = snapshots({"a": 1})
    with pytest.raises(tapewright.TapewrightError, match="invalid list index"):
        snap.first("a[x]")


def test_text_joins_assistant_messages():
    snap = snapshots(message("one"), message("two"))
    assert snap.text() == "one\ntwo"


def test_flag_pass_and_fail_messages():
    snap = snapshots(function_call("lookup_order", {}))
    ok = Flag("looks up the order", lambda s: s.calls("lookup_order") == 1)
    bad = Flag("calls refund", lambda s: s.calls("refund") == 1)
    assert ok.evaluate(snap) == (True, "")
    passed, detail = bad.evaluate(snap)
    assert passed is False and detail == ""


def test_flag_can_return_explanation_string():
    snap = snapshots(message("x"))
    flag = Flag("must mention policy", lambda s: "missing" if "policy" not in s.text() else True)
    passed, detail = flag.evaluate(snap)
    assert passed is False and detail == "missing"


def test_flag_exception_is_a_failure_not_a_crash():
    snap = snapshots(message("x"))
    flag = Flag("explodes", lambda s: 1 / 0)
    passed, detail = flag.evaluate(snap)
    assert passed is False and "ZeroDivisionError" in detail


def test_invalid_severity():
    with pytest.raises(ValueError):
        Flag("x", lambda s: True, severity="fatal")


def test_extract_tool_calls_supports_chat_completions():
    body = {
        "choices": [
            {
                "message": {
                    "tool_calls": [{"id": "c1", "function": {"name": "f", "arguments": '{"a":1}'}}]
                }
            }
        ]
    }
    assert extract_tool_calls(body)[0]["name"] == "f"
    assert response_text(body) == ""


def test_decorator_records_on_first_run_and_replays_after(
    tmp_path: Path, monkeypatch, repo: Path, live_key
):
    tapes = tmp_path / "tapes"
    transport = FakeTransport(
        {"/responses": [Response(200, message("first"), {}), Response(200, message("second"), {})]}
    )
    calls: list[str] = []

    def run(mode: str) -> str:
        tapewright.grok.configure(
            api_key="k", transport=transport, config=Config(dir=tapes, mode=mode), cwd=repo
        )

        @tapewright.test(
            cassette="decorated",
            config=Config(dir=tapes, mode=mode),
            check=Flag("two calls recorded", lambda t: t.count == 2),
        )
        def flow() -> str:
            result = tapewright.grok.ask("hi")
            calls.append(result)
            tapewright.grok.ask("again")
            return result

        return flow()

    assert run("record") == "first"
    assert (tapes / "decorated.tape.json").exists()
    assert run("replay") == "first"
    assert calls == ["first", "first"]
    assert len(transport.requests) == 2  # replay made no further requests


def test_decorator_reports_flag_failures_as_pytest_failures(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("TAPEWRIGHT_MODE", "replay")
    tapes = tmp_path / "tapes"
    tapes.mkdir()
    Tape = tapewright.Tapewright("flagged", config=Config(dir=tapes, mode="record"))
    Tape.record(request={"a": 1}, response_body=message("hello"))
    Tape.commit()

    tapewright.grok.configure(config=Config(dir=tapes, mode="replay"))

    @tapewright.test(cassette="flagged", check=Flag("impossible", lambda t: False))
    def flow() -> None:
        return None

    with pytest.raises(tapewright.TestFailure, match="impossible"):
        flow()


def test_blocked_makes_network_use_fail():
    @tapewright.blocked
    def offline_test():
        # A fake transport does not touch HttpTransport, so this passes...
        return "ok"

    assert offline_test() == "ok"

    from tapewright.transport import HttpTransport

    @tapewright.blocked
    def attempt():
        HttpTransport().post_json("/responses", {}, {})

    with pytest.raises(tapewright.TapewrightError, match="network access"):
        attempt()


def test_wrap_then_replay_across_processes(tmp_path: Path, monkeypatch, repo: Path):
    """The two-process flow the docs promise: record in one run, replay in another."""
    tapes = tmp_path / "tapes"
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, message("first"), {}),
                Response(200, message("second"), {}),
            ]
        }
    )
    monkeypatch.setenv("XAI_API_KEY", "test-only")

    recorder = tapewright.grok.wrap(
        "twice", dir=tapes, mode="record", transport=transport, cwd=repo
    )
    assert [recorder.ask("one"), recorder.ask("two")] == ["first", "second"]
    recorder.tape.commit()
    assert (tapes / "twice.tape.json").exists()

    tapes_before = transport.requests[:]
    replay_client = tapewright.grok.wrap("twice", dir=tapes, mode="replay", cwd=repo)
    monkeypatch.setattr(
        replay_client,
        "_transport",
        FakeTransport({}),  # any network use would explode
    )
    assert [replay_client.ask("one"), replay_client.ask("two")] == ["first", "second"]
    assert transport.requests == tapes_before  # replay did not touch the transport


def test_fail_helper_raises_a_clear_test_failure():
    with pytest.raises(tapewright.TestFailure, match="once"):
        tapewright.fail(False, "must be called once")
    tapewright.fail(True, "never raised")


def test_all_flags_are_evaluated_even_when_the_first_fails(tmp_path: Path, live_key):
    """One failing flag must not hide the others: report them together."""
    tapes = tmp_path / "tapes"
    transport = FakeTransport({"/responses": [Response(200, message("one"), {})]})
    tapewright.grok.configure(
        api_key="k", transport=transport, config=Config(dir=tapes, mode="record")
    )

    @tapewright.test(
        cassette="multi",
        config=Config(dir=tapes, mode="record"),
        check=[
            Flag("first is impossible", lambda t: False),
            Flag("second is impossible too", lambda t: (False, "because")),
        ],
    )
    def flow():
        return tapewright.grok.ask("hi")

    with pytest.raises(tapewright.TestFailure) as excinfo:
        flow()
    text = str(excinfo.value)
    assert "first is impossible" in text and "second is impossible too" in text


def test_warning_severity_does_not_fail_the_test(tmp_path: Path, capsys, live_key):
    tapes = tmp_path / "tapes"
    transport = FakeTransport({"/responses": [Response(200, message("x"), {})]})
    tapewright.grok.configure(
        api_key="k", transport=transport, config=Config(dir=tapes, mode="record")
    )

    @tapewright.test(
        cassette="warnonly",
        config=Config(dir=tapes, mode="record"),
        check=[Flag("advisory", lambda t: False, severity="warn")],
    )
    def flow():
        return tapewright.grok.ask("hi")

    assert flow() == "x"
    assert "WARNING" in capsys.readouterr().out


def test_test_body_exception_still_propagates(tmp_path: Path):
    @tapewright.test(cassette="boom", config=Config(dir=tmp_path, mode="record"))
    def flow():
        raise RuntimeError("agent exploded")

    with pytest.raises(RuntimeError, match="agent exploded"):
        flow()


def test_decorator_with_tape_argument_reuses_the_cassette(tmp_path: Path):
    recorded = tapewright.Tapewright("shared", config=Config(dir=tmp_path, mode="record"))
    recorded.record(request={"q": 1}, response_body=message("answer"))
    recorded.commit()

    tape = tapewright.Tapewright("shared", config=Config(dir=tmp_path, mode="replay"))
    seen = {}

    @tapewright.test(tape=tape, check=Flag("one step", lambda t: t.count == 1))
    def flow():
        seen["mode"] = tape.mode
        return tape.replay(tape.key_for({"q": 1})).response_body

    assert flow()["output"][0]["content"][0]["text"] == "answer"
    assert seen["mode"] == "replay"


def test_stale_cassette_is_reported_as_a_notice(tmp_path: Path, capsys):
    tape = tapewright.Tapewright("stale", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"q": 1}, response_body=message("a"))
    tape.record(request={"q": 2}, response_body=message("b"))
    tape.commit()

    @tapewright.test(cassette="stale", config=Config(dir=tmp_path, mode="replay"))
    def flow():
        replay_tape = tapewright.Tapewright("stale", config=Config(dir=tmp_path, mode="replay"))
        replay_tape.replay(replay_tape.key_for({"q": 1}))
        return "done"

    assert flow() == "done"
    assert "never replayed" in capsys.readouterr().out
