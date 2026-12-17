"""Tool-ledger tests: the guarantee that replay cannot repeat a side effect.

These are the tests that matter most in this repository. Model-response replay
is a caching problem; tool replay is a *safety* problem. Every test here asserts
something about whether the outside world was touched.
"""

from __future__ import annotations

import dataclasses
import datetime
import decimal
import json
import os
import shutil
import tempfile
import time
import uuid
from pathlib import Path

import pytest

import tapewright
from tapewright import Config
from tapewright.errors import CassetteError
from tapewright.grok import GrokClient
from tapewright.grok import tool_call as module_tool_call
from tapewright.tools import (
    LedgerReport,
    OpaqueResult,
    RecordedToolError,
    ToolCall,
    ToolLedger,
    ToolReplayError,
    default_projection,
    project_with_warnings,
    signature_for,
)
from tapewright.transport import FakeTransport, Response


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


TOOL = {
    "type": "function",
    "name": "send_email",
    "description": "Send an email",
    "parameters": {
        "type": "object",
        "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
        "required": ["to", "body"],
    },
}


def function_call(name: str, args: dict, call_id: str = "call_1") -> dict:
    return {
        "id": f"resp_{call_id}",
        "output": [
            {
                "type": "function_call",
                "name": name,
                "call_id": call_id,
                "arguments": json.dumps(args),
            }
        ],
    }


def text_response(text: str = "done", call_id: str = "call_9") -> dict:
    return {
        "id": f"resp_{call_id}",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text}],
            }
        ],
    }


@pytest.fixture
def side_effects() -> list[str]:
    return []


@pytest.fixture
def send_email(side_effects: list[str]):
    def _send(to: str, body: str) -> dict:
        side_effects.append(f"email:{to}")
        return {"status": "sent", "to": to, "body": body}

    return _send


def client(tmp_path: Path, mode: str, responses: list | None = None, **kwargs) -> GrokClient:
    transport = (
        FakeTransport({"/responses": responses or []})
        if responses is not None
        else FakeTransport({})
    )
    return GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode=mode),
        transport=transport,
        **kwargs,
    )


# ---------------------------------------------------------------------------
# The defining guarantee
# ---------------------------------------------------------------------------


def test_replay_does_not_re_execute_a_side_effecting_tool(tmp_path, send_email, side_effects):
    """The defining test of this repository.

    Record an agent that sends an email. Replay it. The email must be sent
    exactly once in total — during recording — and zero times in replay.
    """
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    assert rec.tool_call("send an email", {"send_email": send_email}, declarations=[TOOL]) == "done"
    assert side_effects == ["email:a@b.c"], "recording must execute the tool once"

    side_effects.clear()  # fresh world for the replay
    rep = client(tmp_path, "replay")
    assert rep.tool_call("send an email", {"send_email": send_email}, declarations=[TOOL]) == "done"
    assert side_effects == [], "replay must not execute the tool"


def test_replay_works_with_a_tool_that_would_raise_if_called(tmp_path):
    """Even a tool that raises when called is never called during replay."""

    def never_call(**kwargs):
        raise AssertionError("tool body executed during replay")

    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "x@y.z", "body": "b"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": lambda **kw: {"ok": True}}, declarations=[TOOL])
    rep = client(tmp_path, "replay")
    assert rep.tool_call("go", {"send_email": never_call}, declarations=[TOOL]) == "done"


def test_replayed_result_matches_the_recorded_result(tmp_path, send_email):
    """The value handed back to the model is byte-identical to the recording."""
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL])
    tape = rec.tape
    recorded = tape.ledger().entries()[0]
    assert recorded.result == {"status": "sent", "to": "a@b.c", "body": "hi"}
    assert recorded.ok is True
    assert recorded.duration_ms is not None


def test_full_agent_roundtrip_is_byte_identical(tmp_path, send_email):
    """Record and replay produce the same final answer and the same call graph."""
    responses = [
        Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}, "c1"), {}),
        Response(200, text_response("all sent", "c2"), {}),
    ]
    rec = client(tmp_path, "record", responses)
    first = rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL])

    rep = client(tmp_path, "replay")
    second = rep.tool_call("go", {"send_email": send_email}, declarations=[TOOL])
    assert first == second == "all sent"


# ---------------------------------------------------------------------------
# Strictness: unrecorded calls must fail, never execute
# ---------------------------------------------------------------------------


def test_unrecorded_tool_call_is_refused_not_executed(tmp_path, send_email, side_effects):
    """An agent that takes a new tool path during replay must be stopped."""
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL])

    side_effects.clear()
    # Same recordings, fresh ledger: only one call is recorded, so a second
    # invocation at replay time has nothing to answer from.
    ledger = ToolLedger("replay", entries=rec.tape.ledger().entries())
    ledger.call(
        "send_email", {"to": "a@b.c", "body": "hi"}, lambda: send_email(to="a@b.c", body="hi")
    )
    with pytest.raises(ToolReplayError, match="nothing is recorded for step 2"):
        ledger.call(
            "send_email", {"to": "a@b.c", "body": "hi"}, lambda: send_email(to="a@b.c", body="hi")
        )
    assert side_effects == [], "a refused call must not execute"


def test_tool_name_mismatch_names_both_tools(tmp_path):
    ledger = ToolLedger(
        "replay", entries=[ToolCall(name="send_email", arguments={"to": "a"}, result={})]
    )
    with pytest.raises(ToolReplayError) as excinfo:
        ledger.call("delete_database", {"to": "a"}, lambda: None)
    assert "send_email" in str(excinfo.value)
    assert "delete_database" in str(excinfo.value)


def test_argument_mismatch_shows_a_diff(tmp_path):
    ledger = ToolLedger(
        "replay",
        entries=[ToolCall(name="send_email", arguments={"to": "a@b.c", "body": "hi"}, result={})],
    )
    with pytest.raises(ToolReplayError) as excinfo:
        ledger.call("send_email", {"to": "attacker@evil.example", "body": "hi"}, lambda: None)
    message = str(excinfo.value)
    assert "a@b.c" in message
    assert "attacker@evil.example" in message
    assert "recorded:" in message and "actual:" in message


def test_sealed_ledger_refuses_an_unrecorded_signature(tmp_path, send_email):
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL])
    rep = client(tmp_path, "replay")
    ledger = rep.tape.ledger()
    ledger.seal()
    with pytest.raises(ToolReplayError, match="sealed"):
        ledger.call("send_email", {"to": "different@b.c", "body": "hi"}, lambda: None)


# ---------------------------------------------------------------------------
# Error replay
# ---------------------------------------------------------------------------


def test_a_tool_error_is_replayed_as_a_recorded_failure(tmp_path):
    """A tool that raised during recording must raise again, not return junk."""

    def boom(**kwargs):
        raise RuntimeError("SMTP is down")

    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    # The loop feeds the error back to the model; recording the failure is the
    # point, so the model is allowed to give up on the next round.
    assert rec.tool_call("go", {"send_email": boom}, declarations=[TOOL]) == "done"
    entry = rec.tape.ledger().entries()[0]
    assert entry.ok is False
    assert entry.error_type == "RuntimeError"
    assert "SMTP is down" in entry.error

    ledger = client(tmp_path, "replay").tape.ledger()
    with pytest.raises(RecordedToolError) as excinfo:
        ledger.call("send_email", {"to": "a@b.c", "body": "hi"}, lambda: None)
    assert excinfo.value.original_type == "RuntimeError"
    assert "SMTP is down" in str(excinfo.value)


def test_recorded_tool_error_is_distinguishable_from_replay_error():
    assert RecordedToolError.code != ToolReplayError.code


# ---------------------------------------------------------------------------
# Projection
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Order:
    order_id: str
    total: float
    placed: datetime.datetime


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1, 1),
        (1.5, 1.5),
        (True, True),
        (None, None),
        ("text", "text"),
        (decimal.Decimal("1.50"), "1.50"),
        (datetime.date(2026, 12, 11), "2026-12-11"),
        (Path("/tmp/x"), str(Path("/tmp/x"))),  # str(), not a literal: Windows uses backslashes
        ({"a": 1}, {"a": 1}),
        ([1, 2], [1, 2]),
        ((1, 2), [1, 2]),
        ({3, 1}, [1, 3]),
    ],
)
def test_projection_of_json_native_and_simple_types(value, expected):
    assert default_projection(value) == expected


def test_projection_expands_dataclasses():
    order = Order("A-1", 10.0, datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
    projected = default_projection(order)
    assert projected == {"order_id": "A-1", "total": 10.0, "placed": "2026-01-01T00:00:00+00:00"}
    assert json.loads(json.dumps(projected)) == projected


def test_projection_of_uuid_is_a_string():
    value = uuid.UUID("12345678-1234-5678-1234-567812345678")
    assert default_projection(value) == str(value)


def test_projection_warns_on_unrepresentable_values():
    class Opaque:
        def __repr__(self) -> str:
            return "<opaque>"

    projected, warnings = project_with_warnings({"handle": Opaque()})
    assert warnings, "an opaque value must produce a warning"
    assert "Opaque" in warnings[0]
    assert projected["handle"]["$type"].endswith("Opaque")


def test_bytes_are_recorded_as_a_marker_not_guessed():
    projected, warnings = project_with_warnings(b"binary")
    assert projected["$type"] == "bytes"
    assert projected["len"] == 6
    assert warnings


def test_opaque_results_replay_as_an_explicit_sentinel():
    """A value we could not represent must not come back looking usable."""
    opaque, _ = project_with_warnings(object())
    restored = ToolLedger("replay", entries=[ToolCall(name="t", arguments={}, result=opaque)])
    out = restored.call("t", {}, lambda: None)
    assert isinstance(out, OpaqueResult)
    assert "unreplayable" in str(out)


def test_custom_projection_is_honoured(tmp_path, send_email):
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )

    def project(value):
        return {"tiny": True}

    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL], project=project)
    assert rec.tape.ledger().entries()[0].result == {"tiny": True}


def test_deep_nesting_is_truncated_not_crashing():
    deep: dict = {}
    node = deep
    for _ in range(60):
        node["child"] = {}
        node = node["child"]
    projected, warnings = project_with_warnings(deep)
    assert warnings
    assert "truncated" in json.dumps(projected)


def test_cyclic_structures_are_bounded_by_depth():
    loop: dict = {}
    loop["self"] = loop
    _projected, warnings = project_with_warnings(loop)
    assert warnings


# ---------------------------------------------------------------------------
# Ledger mechanics
# ---------------------------------------------------------------------------


def test_report_counts_replayed_and_executed(tmp_path):
    ledger = ToolLedger("record")
    ledger.call("a", {"x": 1}, lambda: 1)
    ledger.call("b", {"x": 2}, lambda: 2)
    assert ledger.report.executed == 2
    assert ledger.report.replayed == 0
    assert not ledger.report.fully_replayed

    replay = ToolLedger("replay", entries=ledger.entries())
    replay.call("a", {"x": 1}, lambda: 1)
    replay.call("b", {"x": 2}, lambda: 2)
    assert replay.report.replayed == 2
    assert replay.report.executed == 0
    assert replay.report.fully_replayed
    assert "replayed" in replay.report.summary()


def test_empty_report_summary():
    assert LedgerReport().summary() == "no tool calls"


def test_unknown_mode_is_rejected():
    with pytest.raises(Exception, match="unknown ledger mode"):
        ToolLedger("bogus")


def test_redaction_applies_to_tool_arguments_before_storage(tmp_path):
    from tapewright.redact import Redactor

    redactor = Redactor(())
    ledger = ToolLedger("record", redactor=redactor.value)
    ledger.call("login", {"password": "hunter2", "user": "me"}, lambda: {"ok": True})
    stored = ledger.entries()[0].arguments
    assert stored["password"] == "[REDACTED]"
    assert stored["user"] == "me"


def test_redaction_applies_to_tool_results(tmp_path):
    from tapewright.redact import Redactor

    ledger = ToolLedger("record", redactor=Redactor(()).value)
    ledger.call("fetch", {}, lambda: {"api_key": "sk-secret", "data": 1})
    assert ledger.entries()[0].result["api_key"] == "[REDACTED]"


def test_signature_is_stable_and_order_independent():
    a = signature_for("t", {"x": 1, "y": 2})
    b = signature_for("t", {"y": 2, "x": 1})
    assert a == b
    assert signature_for("t", {"x": 1}) != a


def test_tool_call_dict_roundtrip():
    entry = ToolCall(
        name="t",
        arguments={"a": 1},
        result={"b": 2},
        ok=False,
        error="boom",
        error_type="E",
        duration_ms=5,
    )
    raw = entry.to_dict()
    assert ToolCall.from_dict(raw) == entry
    assert json.loads(json.dumps(raw)) == raw


def test_malformed_tool_call_entry_is_rejected():
    with pytest.raises(CassetteError, match="malformed tool call"):
        ToolCall.from_dict({"arguments": {}})


def test_non_object_arguments_are_rejected():
    with pytest.raises(CassetteError, match="non-object arguments"):
        ToolCall.from_dict({"name": "t", "arguments": [1, 2]})


# ---------------------------------------------------------------------------
# Cassette integration
# ---------------------------------------------------------------------------


def test_tool_calls_are_persisted_and_reloaded(tmp_path, send_email):
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL], max_rounds=2)
    raw = json.loads((tmp_path / "tapes" / "default.tape.json").read_text(encoding="utf-8"))
    assert raw["schema_version"] == 2
    assert len(raw["body"]["tool_calls"]) == 1
    assert raw["body"]["tool_calls"][0]["name"] == "send_email"


def test_schema_v1_cassette_loads_and_refuses_tool_replay(tmp_path, send_email):
    """Old cassettes keep working for model replay; tools fail closed, not open."""
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL])
    path = tmp_path / "tapes" / "default.tape.json"
    document = json.loads(path.read_text(encoding="utf-8"))

    # Downgrade the document to schema 1 by dropping the tool ledger.
    from tapewright.core import checksum

    document["schema_version"] = 1
    document["body"].pop("tool_calls", None)
    document["checksum"] = checksum(document["body"])
    path.write_text(json.dumps(document), encoding="utf-8")

    rep = client(tmp_path, "replay")
    with pytest.raises(ToolReplayError):
        rep.tool_call("go", {"send_email": send_email}, declarations=[TOOL])


def test_unsupported_schema_version_is_refused_with_guidance(tmp_path):
    path = tmp_path / "future.tape.json"
    path.write_text(
        json.dumps(
            {"format": "tapewright.cassette", "schema_version": 99, "checksum": "x", "body": {}}
        ),
        encoding="utf-8",
    )
    from tapewright.core import Cassette

    with pytest.raises(CassetteError, match="schema 99") as excinfo:
        Cassette.load(path)
    assert "supports 1, 2" in str(excinfo.value)


def test_tool_ledger_participates_in_the_checksum(tmp_path, send_email):
    """Editing a recorded tool result by hand must break verification."""
    from tapewright.core import Cassette
    from tapewright.errors import CassetteIntegrityError

    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL])
    path = tmp_path / "tapes" / "default.tape.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["tool_calls"][0]["result"]["to"] = "attacker@evil.example"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(CassetteIntegrityError):
        Cassette.load(path)


def test_autosave_persists_tool_calls_after_each_call(tmp_path, send_email):
    rec = client(
        tmp_path,
        "record",
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}),
            Response(200, text_response(), {}),
        ],
    )
    rec.tool_call("go", {"send_email": send_email}, declarations=[TOOL])
    on_disk = json.loads((tmp_path / "tapes" / "default.tape.json").read_text(encoding="utf-8"))
    assert on_disk["body"]["tool_calls"], "tool calls must be written immediately, not at exit"


def test_module_level_tool_call_works(tmp_path, monkeypatch, send_email):
    """The one-liner API must route tools through the ledger too."""
    import tapewright.grok as grok_module

    monkeypatch.setenv("XAI_API_KEY", "k")
    grok_module.reset()
    try:
        grok_module.wrap(
            "tapes",
            dir=tmp_path,
            mode="record",
            transport=FakeTransport(
                {
                    "/responses": [
                        Response(
                            200, function_call("send_email", {"to": "a@b.c", "body": "hi"}), {}
                        ),
                        Response(200, text_response(), {}),
                    ]
                }
            ),
        )
        assert module_tool_call("go", {"send_email": send_email}, declarations=[TOOL]) == "done"
    finally:
        grok_module.reset()


# ---------------------------------------------------------------------------
# Provenance honesty
# ---------------------------------------------------------------------------


def test_every_committed_cassette_declares_its_provenance():
    """No committed cassette may be anonymous.

    The project ships two sample cassettes. They were produced with a scripted
    transport, not by calling Grok, and they say so. This test exists so that
    stays true: a cassette with no provenance, or one that claims a real model
    without meaning it, fails the build.
    """
    import json as jsonlib
    import subprocess

    root = Path(__file__).resolve().parents[1]
    tracked = subprocess.run(
        ["git", "ls-files", "*.tape.json"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if tracked.returncode != 0:  # not a git checkout (e.g. an sdist)
        pytest.skip("not a git working tree")
    cassettes = [root / line for line in tracked.stdout.split() if line]
    assert cassettes, "the repository should ship at least one sample cassette"
    for path in cassettes:
        raw = jsonlib.loads(path.read_text(encoding="utf-8"))
        provenance = (raw.get("body", {}).get("meta") or {}).get("provenance")
        rel = path.relative_to(root)
        assert provenance, f"{rel} has no provenance block"
        assert provenance.get("model"), f"{rel} does not record which model answered"
        assert provenance.get("api"), f"{rel} does not record which endpoint was used"
        if str(provenance.get("model", "")).startswith("simulated"):
            assert provenance.get("note"), (
                f"{rel} claims a simulated model but carries no note explaining why; "
                "a reader must be able to tell it is not a real Grok recording"
            )


def test_the_readme_says_the_samples_are_simulated():
    text = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "simulated" in text.lower(), (
        "the README must tell readers that the shipped cassettes are simulated, "
        "otherwise 'offline demo' reads as 'recorded from Grok'"
    )


def test_the_side_effect_demo_succeeds_and_prints_its_checks():
    """Run the shipped demonstration as a test, so it cannot rot.

    examples/04_side_effect_demo.py is the project's headline evidence. If it
    ever regresses, this fails rather than the demo quietly printing FAIL lines.
    """
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    completed = subprocess.run(
        [sys.executable, str(root / "examples" / "04_side_effect_demo.py")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=root,
        check=False,
        # Inherit the environment (Windows needs SYSTEMROOT etc. to start Python
        # at all) and blank only the key, which is what the demo must prove it does
        # not need.
        env={**os.environ, "XAI_API_KEY": "", "PYTHONPATH": str(root / "src")},
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "FAIL" not in completed.stdout
    assert "the outbox still has exactly one row" in completed.stdout
    assert "1 replayed, 0 executed" in completed.stdout


def test_blocked_works_as_a_context_manager_and_a_decorator():
    """Both forms must arm the same guard; the demo depends on the first."""
    from tapewright.transport import HttpTransport

    with (
        tapewright.blocked(),
        pytest.raises(tapewright.TapewrightError, match="network access"),
    ):
        HttpTransport(client=object()).post_json("/x", {}, {})

    @tapewright.blocked
    def guarded():
        return HttpTransport(client=object()).post_json("/x", {}, {})

    with pytest.raises(tapewright.TapewrightError, match="network access"):
        guarded()


def test_the_guard_is_lifted_after_the_block():
    """A context manager that forgot to restore the method would poison later tests."""
    from tapewright.transport import HttpTransport

    original = HttpTransport.post_json
    with tapewright.blocked():
        assert HttpTransport.post_json is not original
    assert HttpTransport.post_json is original

    with pytest.raises(RuntimeError, match="body raised"), tapewright.blocked():
        raise RuntimeError("body raised")
    assert HttpTransport.post_json is original, "an exception must not leave the guard armed"


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------


def test_concurrent_replays_never_serve_the_same_recorded_call_twice():
    """A doubled tick is a wrong answer that argument checking cannot catch.

    When every call has identical arguments, verification cannot distinguish a
    raced cursor from a correct one: the only symptom is one result served twice
    and another never served.

    The race has to be forced to be tested. `_YieldingEntries` yields the GIL at
    the moment the cursor reads the recording, which is exactly the window the
    lock closes. Without the lock this test fails with roughly half the calls
    duplicated; with it, zero. (Verified by removing the lock.)
    """
    import threading

    class _YieldingEntries(list):
        def __getitem__(self, index):  # type: ignore[override]
            time.sleep(0)  # hand control to another thread right here
            return super().__getitem__(index)

    ledger = ToolLedger("record")
    for i in range(50):
        ledger.call("tick", {}, lambda i=i: {"tick": i})

    replayed = ToolLedger("replay", entries=ledger.entries())
    replayed._entries = _YieldingEntries(replayed._entries)  # type: ignore[assignment]

    served: list[int] = []
    errors: list[str] = []
    lock = threading.Lock()

    def replay_one() -> None:
        try:
            result = replayed.call("tick", {}, lambda: "LIVE")
        except Exception as exc:
            with lock:
                errors.append(f"{type(exc).__name__}: {exc}")
            return
        with lock:
            served.append(result["tick"])

    threads = [threading.Thread(target=replay_one) for _ in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors, errors[:3]
    assert len(served) == 50
    duplicates = len(served) - len(set(served))
    assert duplicates == 0, f"{duplicates} recorded call(s) served more than once"
    assert sorted(served) == list(range(50)), "a recorded call was skipped"


def test_concurrent_records_are_all_kept():
    import threading

    ledger = ToolLedger("record")
    threads = [
        threading.Thread(target=ledger.call, args=(f"t{i}", {"i": i}, lambda i=i: {"i": i}))
        for i in range(50)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(ledger.entries()) == 50


def test_the_offline_demo_succeeds_with_no_api_key():
    """Run examples/03_offline_demo.py as a test, so it cannot rot.

    The demo records a call from a client that presents a credential, so it
    needs a replay key (see ``04_side_effect_demo``). When the credential
    policy tightened, this example kept the old shape: no key and a replay
    client that dropped the credential, which turned the demo into a
    ``ReplayKeyRequiredError`` and then into a cache miss. The CI cassette
    job runs this file; that job was the only thing watching it.
    """
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    # The demo leaves a freshly recorded cassette behind, seeded at import time
    # from the committed one. Run it against a scratch copy so this test does
    # not rewrite the sample cassette in the checkout.
    with tempfile.TemporaryDirectory() as scratch:
        demo_dir = Path(scratch) / "examples"
        shutil.copytree(
            root / "examples",
            demo_dir,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        completed = subprocess.run(
            [sys.executable, str(demo_dir / "03_offline_demo.py")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=root,
            check=False,
            # Inherit the environment and blank only the key, which is what the
            # demo must prove it does not need.
            env={**os.environ, "XAI_API_KEY": "", "PYTHONPATH": str(root / "src")},
        )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "FAIL" not in completed.stdout
    assert "interactions replayed: 2" in completed.stdout
