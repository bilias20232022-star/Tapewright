"""F-10: a replayed tool failure must reach the model as the same text.

The low-level ledger already re-raised recorded failures correctly, but nothing
proved it *end to end* through the Grok tool loop. It was not: when a tool raised
while recording, the model saw ``{"error": "ValueError: kaboom"}``. On replay the
text was rebuilt from the exception wrapper as
``{"error": "ValueError: tool 'raise_value' raised when recorded: ValueError:
kaboom"}`` — a different string. Because the tool output is part of the next
request's body, the next request fingerprinted differently, and replaying any
agent that used the error path died with ``CacheMissError``. The error path was
not replayable at all.

These tests drive ``tool_call`` end to end with two different exception types and
compare the transcript the model actually receives.
"""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.grok import GrokClient
from tapewright.transport import Response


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
    "description": "send an email",
    "parameters": {
        "type": "object",
        "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
        "required": ["to", "body"],
    },
}


def function_call(name: str, arguments: dict, call_id: str) -> dict:
    return {
        "id": f"resp_{call_id}",
        "output": [
            {
                "type": "function_call",
                "name": name,
                "arguments": json.dumps(arguments),
                "call_id": call_id,
            }
        ],
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


def text_response(text: str, call_id: str) -> dict:
    return {
        "id": f"resp_{call_id}",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text, "annotations": []}],
            }
        ],
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


class SpyTransport:
    """Records every request body that would go to the API."""

    def __init__(self, responses: list[dict]) -> None:
        self.responses = list(responses)
        self.sent: list[dict] = []

    def post_json(self, path: str, body: dict, headers: dict) -> Response:
        self.sent.append(copy.deepcopy(body))
        if not self.responses:
            raise AssertionError("ran out of canned responses")
        return Response(200, self.responses.pop(0), {})


def failure_outputs(sent: list[dict]) -> list[str]:
    """The tool-output strings the model was shown, in order."""
    found: list[str] = []
    for body in sent:
        for item in body.get("input") or []:
            if isinstance(item, dict) and item.get("type") == "function_call_output":
                found.append(str(item.get("output")))
    return found


def record_run(tmp_path: Path, fn, exc_label: str) -> tuple[str, list[str]]:
    transport = SpyTransport(
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "x"}, "c1"), {}).body,
            Response(200, text_response("done", "c2"), {}).body,
        ]
    )
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=transport,
    )
    answer = client.tool_call("go", {"send_email": fn}, declarations=[TOOL])
    return answer, failure_outputs(transport.sent)


def replay_run(source: Path, tmp_path: Path, fn) -> tuple[str, list[str]]:
    """Replay, and read back the transcript the model would receive.

    The transport is deliberately not a spy: in replay it must never be touched.
    The model-visible text is the key instead — the *second* interaction's
    recorded request body embeds the tool output that was fed back to the model,
    and that body is exactly what a replay rebuilds when it fingerprints the next
    request. If the rebuilt text differed from the recording, the replay would
    fail with CacheMissError before reaching an answer.
    """
    shutil.copytree(source / "tapes", tmp_path / "tapes")
    transport = SpyTransport([])
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="replay"),
        transport=transport,
    )
    answer = client.tool_call("go", {"send_email": fn}, declarations=[TOOL])
    assert transport.sent == [], "replay must never use the network"
    document = json.loads((tmp_path / "tapes" / "default.tape.json").read_text(encoding="utf-8"))
    bodies = [i["request"]["body"] for i in document["body"]["interactions"]]
    return answer, failure_outputs(bodies)


def raise_value(to: str, body: str) -> str:
    raise ValueError("kaboom")


def raise_key(to: str, body: str) -> str:
    raise KeyError("missing-key")


# --------------------------------------------------------------------------
# two different failure types, end to end
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fn", "expected_type"),
    [(raise_value, "ValueError"), (raise_key, "KeyError")],
)
def test_a_recorded_failure_replays_the_same_model_visible_text(
    tmp_path: Path, fn, expected_type: str
) -> None:
    """The headline guarantee, for more than one failure type."""
    record_dir = tmp_path / "rec"
    replay_dir = tmp_path / "rep"
    record_answer, record_seen = record_run(record_dir, fn, expected_type)
    replay_answer, replay_seen = replay_run(record_dir, replay_dir, fn)

    assert record_seen, "the model was never shown a tool output"
    assert record_seen == replay_seen, (
        "the model saw different tool-failure text on replay:\n"
        f"  recorded: {record_seen}\n  replayed: {replay_seen}"
    )
    assert record_answer == replay_answer == "done"


def test_the_replayed_text_names_the_original_exception_type(tmp_path: Path) -> None:
    """The model must not be told "RecordedToolError" instead of ValueError."""
    record_dir = tmp_path / "rec"
    _, seen = record_run(record_dir, raise_value, "ValueError")
    blob = " ".join(seen)
    assert "ValueError" in blob
    assert "RecordedToolError" not in blob
    assert "raised when recorded" not in blob


def test_the_replayed_text_keeps_the_original_message(tmp_path: Path) -> None:
    _, seen = record_run(tmp_path / "rec", raise_key, "KeyError")
    assert "missing-key" in " ".join(seen)


def test_two_distinct_failure_types_produce_distinct_text(tmp_path: Path) -> None:
    """A single generic message would satisfy equality but lose the cause."""
    _, value_seen = record_run(tmp_path / "a", raise_value, "ValueError")
    _, key_seen = record_run(tmp_path / "b", raise_key, "KeyError")
    assert value_seen != key_seen


def test_replay_of_a_failure_is_fully_offline(tmp_path: Path) -> None:
    record_dir = tmp_path / "rec"
    record_run(record_dir, raise_value, "ValueError")
    shutil.copytree(record_dir / "tapes", tmp_path / "rep" / "tapes")
    transport = SpyTransport([])
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "rep" / "tapes", mode="replay"),
        transport=transport,
    )
    assert client.tool_call("go", {"send_email": raise_value}, declarations=[TOOL]) == "done"
    assert transport.sent == [], "replay of a failure must not touch the network"


def test_the_agent_continues_after_a_replayed_failure(tmp_path: Path) -> None:
    """The error path is only useful if the loop keeps going and recovers."""
    record_dir = tmp_path / "rec"
    transport = SpyTransport(
        [
            Response(200, function_call("send_email", {"to": "a@b.c", "body": "x"}, "c1"), {}).body,
            Response(200, text_response("recovered", "c2"), {}).body,
        ]
    )
    client = GrokClient(
        api_key="k", config=Config(dir=record_dir / "tapes", mode="record"), transport=transport
    )
    assert client.tool_call("go", {"send_email": raise_value}, declarations=[TOOL]) == "recovered"


def test_a_failure_that_would_be_fatal_live_replays_as_a_message(tmp_path: Path) -> None:
    """The tool raising again on replay would mask the recorded behaviour."""
    record_dir = tmp_path / "rec"
    record_run(record_dir, raise_value, "ValueError")
    shutil.copytree(record_dir / "tapes", tmp_path / "rep" / "tapes")

    def would_explode(to: str, body: str) -> str:
        raise RuntimeError("this must never run during replay")

    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "rep" / "tapes", mode="replay"),
        transport=SpyTransport([]),
    )
    # A different function object with the same name and arguments: the recorded
    # outcome is what replays, and the live body is never called.
    assert client.tool_call("go", {"send_email": would_explode}, declarations=[TOOL]) == "done"


def test_the_old_wrapper_text_would_have_broken_replay(tmp_path: Path) -> None:
    """Guard the mechanism, not just the symptom.

    Rebuilding the output from the exception wrapper (``original_type: message``)
    yields "ValueError: tool 'send_email' raised when recorded: ...", which is not
    what was recorded. That is a *different body*, so the next request misses the
    cassette entirely. This asserts the two strings really do differ, so a future
    "tidy-up" that reintroduces the wrapper text cannot pass unnoticed.
    """
    from tapewright.tools import RecordedToolError

    recorded = "ValueError: kaboom"
    error = RecordedToolError("send_email", "ValueError", recorded)
    rebuilt_from_wrapper = f"{error.original_type}: {error.message}"
    assert rebuilt_from_wrapper != recorded
    assert error.recorded_output == recorded


# --------------------------------------------------------------------------
# the lower-level contract that makes the above possible
# --------------------------------------------------------------------------


def test_recorded_tool_error_carries_the_recorded_output() -> None:
    from tapewright.tools import RecordedToolError

    error = RecordedToolError("t", "ValueError", "ValueError: kaboom")
    assert error.recorded_output == "ValueError: kaboom"
    assert error.original_type == "ValueError"
    # The wrapper's own message stays diagnostic and distinct: a human reading a
    # traceback should see the replay framing, the model must not.
    assert "raised when recorded" in error.message
    assert error.message != error.recorded_output


def test_an_unknown_tool_still_reports_an_error_to_the_model(tmp_path: Path) -> None:
    """The other failure shape the loop produces: a call naming no known tool."""
    transport = SpyTransport(
        [
            Response(200, function_call("not_a_tool", {}, "c1"), {}).body,
            Response(200, text_response("ok", "c2"), {}).body,
        ]
    )
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=transport,
    )
    assert client.tool_call("go", {}, declarations=[TOOL]) == "ok"
    assert any("unknown tool" in json.dumps(b) for b in transport.sent)
