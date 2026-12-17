"""Behavioural diff: comparing two recordings of the same agent."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import Config
from tapewright.cli import main
from tapewright.core import Cassette, Interaction
from tapewright.diff import compare
from tapewright.grok import GrokClient
from tapewright.tools import ToolCall, audit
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
    "name": "lookup_order",
    "description": "Look up an order",
    "parameters": {"type": "object", "properties": {"order_id": {"type": "string"}}},
}


def interaction(
    body: dict, text: str = "ok", *, path: str = "/responses", status: int = 200
) -> Interaction:
    return Interaction(
        cache_key="k" * 8,
        request={"path": path, "body": body},
        response_body={
            "id": "resp_1",
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": text}],
                }
            ],
        },
        status=status,
    )


def test_identical_recordings_have_no_changes():
    a = [interaction({"model": "grok-4.7", "input": "hi"})]
    b = [interaction({"model": "grok-4.7", "input": "hi"})]
    result = compare(a, b)
    assert result.identical
    assert result.summary() == "no behavioural changes"


def test_volatile_metadata_does_not_count_as_a_change():
    a = [interaction({"model": "m", "input": "hi", "created_at": "2026-01-01"})]
    b = [interaction({"model": "m", "input": "hi", "created_at": "2026-12-11"})]
    assert compare(a, b).identical


def test_model_text_change_is_reported():
    result = compare(
        [interaction({"model": "m"}, "approved")], [interaction({"model": "m"}, "denied")]
    )
    assert not result.identical
    assert any("model text changed" in c.summary for c in result.changes)
    change = next(c for c in result.changes if "model text" in c.summary)
    assert change.before == "approved" and change.after == "denied"


def test_model_call_count_change_is_reported():
    result = compare(
        [interaction({"model": "m"})], [interaction({"model": "m"}), interaction({"model": "m"})]
    )
    assert any("model call count changed" in c.summary for c in result.changes)
    assert result.left_model_calls == 1 and result.right_model_calls == 2


def test_endpoint_change_is_reported():
    left = [interaction({"model": "m"}, path="/responses")]
    right = [interaction({"model": "m"}, path="/chat/completions")]
    result = compare(left, right)
    assert any("endpoint changed" in c.summary for c in result.changes)


def test_request_field_change_is_reported():
    left = [interaction({"model": "grok-4.7", "input": "a"})]
    right = [interaction({"model": "grok-4.8", "input": "a"})]
    result = compare(left, right)
    assert any("'model' changed" in c.summary for c in result.changes)


def test_status_change_is_reported():
    left = [interaction({"model": "m"}, status=200)]
    right = [interaction({"model": "m"}, status=500)]
    result = compare(left, right)
    assert any("status changed" in c.summary for c in result.changes)


def test_tool_sequence_change_is_reported():
    left = [ToolCall(name="lookup", arguments={}, result=1)]
    right = [ToolCall(name="refund", arguments={}, result=1)]
    result = compare([], [], left_tools=left, right_tools=right)
    kinds = {c.summary for c in result.changes}
    assert any("tool sequence changed" in k for k in kinds)
    assert any("tool changed" in k for k in kinds)


def test_tool_argument_change_is_reported():
    left = [ToolCall(name="lookup", arguments={"id": "1"}, result={"x": 1})]
    right = [ToolCall(name="lookup", arguments={"id": "2"}, result={"x": 1})]
    result = compare([], [], left_tools=left, right_tools=right)
    assert any("arguments for 'lookup' changed" in c.summary for c in result.changes)


def test_tool_result_change_is_reported():
    left = [ToolCall(name="lookup", arguments={}, result={"status": "paid"})]
    right = [ToolCall(name="lookup", arguments={}, result={"status": "refunded"})]
    result = compare([], [], left_tools=left, right_tools=right)
    assert any("result of 'lookup' changed" in c.summary for c in result.changes)


def test_tool_success_change_is_reported():
    left = [ToolCall(name="lookup", arguments={}, result=None, ok=True)]
    right = [
        ToolCall(name="lookup", arguments={}, result=None, ok=False, error="boom", error_type="E")
    ]
    result = compare([], [], left_tools=left, right_tools=right)
    assert any("success changed" in c.summary for c in result.changes)


def test_diff_serialises_to_json():
    result = compare([interaction({"model": "m"}, "a")], [interaction({"model": "m"}, "b")])
    payload = json.loads(json.dumps(result.to_dict()))
    assert payload["identical"] is False
    assert payload["changes"]
    assert "summary" in payload["changes"][0]


def test_of_kind_filters():
    result = compare([interaction({"model": "m"}, "a")], [interaction({"model": "m"}, "b")])
    assert result.of_kind("model")
    assert not result.of_kind("tool")


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


def build(path: Path, order: str, text: str) -> Path:
    cassette = GrokClient(
        api_key="k",
        config=Config(dir=path.parent, mode="record"),
        transport=FakeTransport(
            {
                "/responses": [
                    Response(
                        200,
                        {
                            "id": "r1",
                            "output": [
                                {
                                    "type": "function_call",
                                    "name": "lookup_order",
                                    "call_id": "c1",
                                    "arguments": json.dumps({"order_id": order}),
                                }
                            ],
                        },
                        {},
                    ),
                    Response(
                        200,
                        {
                            "id": "r2",
                            "output": [
                                {
                                    "type": "message",
                                    "role": "assistant",
                                    "content": [{"type": "output_text", "text": text}],
                                }
                            ],
                        },
                        {},
                    ),
                ]
            }
        ),
    )
    cassette.tool_call(
        "go", {"lookup_order": lambda order_id: {"id": order_id}}, declarations=[TOOL]
    )
    produced = path.parent / "default.tape.json"
    produced.rename(path)
    return path


def test_cli_diff_reports_and_exits_nonzero(tmp_path, capsys):
    left = build(tmp_path / "left.tape.json", "4821", "approved")
    right = build(tmp_path / "right.tape.json", "4822", "denied")
    assert main(["diff", str(left), str(right)]) == 1
    out = capsys.readouterr().out
    assert "model calls: 2 -> 2" in out
    assert "arguments for" in out


def test_cli_diff_identical_exits_zero(tmp_path, capsys):
    left = build(tmp_path / "a.tape.json", "1", "same")
    right = build(tmp_path / "b.tape.json", "1", "same")
    assert main(["diff", str(left), str(right)]) == 0
    assert "no behavioural changes" in capsys.readouterr().out


def test_cli_diff_json(tmp_path, capsys):
    left = build(tmp_path / "a.tape.json", "1", "x")
    right = build(tmp_path / "b.tape.json", "2", "y")
    main(["diff", str(left), str(right), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["identical"] is False
    assert payload["changes"]


def test_cli_tools_lists_and_audits(tmp_path, capsys):
    path = build(tmp_path / "t.tape.json", "4821", "ok")
    assert main(["tools", str(path)]) == 0
    out = capsys.readouterr().out
    assert "lookup_order" in out
    assert "tool calls:   1" in out


def test_cli_tools_json(tmp_path, capsys):
    path = build(tmp_path / "t.tape.json", "4821", "ok")
    main(["tools", str(path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool_calls"][0]["name"] == "lookup_order"
    assert "findings" in payload


def test_cli_tools_strict_exits_nonzero_on_findings(tmp_path, capsys):
    cassette = Cassette(
        path=tmp_path / "x.tape.json",
        interactions=[],
        tool_calls=[
            ToolCall(name="search", arguments={}, result={"$type": "weird", "repr": "<x>"}),
        ],
    )
    cassette.save()
    assert main(["tools", str(tmp_path / "x.tape.json"), "--strict"]) == 1
    assert "audit:" in capsys.readouterr().out


def test_cli_tools_on_a_model_only_cassette(tmp_path, capsys):
    cassette = Cassette(path=tmp_path / "m.tape.json", interactions=[interaction({"model": "m"})])
    cassette.save()
    assert main(["tools", str(tmp_path / "m.tape.json")]) == 0
    assert "no tool calls" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# audit()
# ---------------------------------------------------------------------------


def test_audit_clean_ledger_has_no_findings():
    entries = [ToolCall(name="lookup", arguments={}, result={"a": 1}, duration_ms=3)]
    assert audit(entries) == []


def test_audit_flags_an_unrepresentable_result():
    entries = [
        ToolCall(name="t", arguments={}, result={"$type": "x", "repr": "<y>"}, duration_ms=1)
    ]
    findings = audit(entries)
    assert any("OpaqueResult" in f for f in findings)


def test_audit_flags_repeated_tools():
    entries = [
        ToolCall(name="lookup", arguments={"i": 1}, result=1, duration_ms=1),
        ToolCall(name="lookup", arguments={"i": 2}, result=2, duration_ms=1),
    ]
    assert any("appears 2 times" in f for f in audit(entries))


def test_audit_flags_a_failure_without_a_type():
    entries = [ToolCall(name="t", arguments={}, result=None, ok=False, error="boom")]
    assert any("no error type" in f for f in audit(entries))


def test_audit_flags_missing_duration():
    entries = [ToolCall(name="t", arguments={}, result=1)]
    assert any("no duration" in f for f in audit(entries))


def test_audit_accepts_an_empty_ledger():
    assert audit([]) == []


@pytest.mark.parametrize("bad", [{"$type": "a", "repr": "b"}, [{"$type": "a", "repr": "b"}]])
def test_audit_detects_opaque_values_nested_anywhere(bad):
    entries = [ToolCall(name="t", arguments={}, result={"nested": bad}, duration_ms=1)]
    assert audit(entries)
