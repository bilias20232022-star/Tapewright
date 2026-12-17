"""Every request must state its server-side retention posture.

Regression suite for the 0.2.1 finding: `ask()` sent ``store: false``, but the
tool-calling path did not. The first request in a tool loop omitted the field
entirely, and the continuation sent ``previous_response_id`` with no ``store``.

Upstream, ``store`` **defaults to true** and "new responses will be stored for 30
days" (xAI Responses API reference). Omitting it therefore opted *into*
retention — the opposite of what the documentation described — and it did so on
exactly the requests that carry a user's tool results.

These tests capture the bodies the client actually sends and assert on them. They
cannot prove what xAI does with a stored response; they prove what we ask for.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import Config, ConfigError
from tapewright.grok import GrokClient


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


def tool_call_turn() -> dict:
    return {
        "id": "r1",
        "output": [
            {
                "type": "function_call",
                "name": "lookup",
                "call_id": "c1",
                "arguments": json.dumps({"q": "x"}),
            }
        ],
    }


def final_turn() -> dict:
    return {
        "id": "r2",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "done"}],
            }
        ],
    }


class Spy:
    """Records every request body, then replays a scripted sequence."""

    def __init__(self, responses: list[dict]) -> None:
        self.responses = responses
        self.bodies: list[dict] = []

    def post_json(self, path, body, headers):
        from tapewright.transport import Response

        self.bodies.append(dict(body))
        item = self.responses[min(len(self.bodies) - 1, len(self.responses) - 1)]
        return Response(200, item, {})


def client(tmp_path: Path, spy: Spy, **kwargs) -> GrokClient:
    return GrokClient(
        api_key="k", config=Config(dir=tmp_path, mode="live"), transport=spy, **kwargs
    )


# ---------------------------------------------------------------------------
# No request may omit the field
# ---------------------------------------------------------------------------


def test_ask_states_store_explicitly(tmp_path):
    spy = Spy([final_turn()])
    client(tmp_path, spy).ask("hello")
    assert "store" in spy.bodies[0], "omitting store opts into 30-day retention"
    assert spy.bodies[0]["store"] is False


def test_the_first_tool_call_request_states_store(tmp_path):
    """The regression: this body had no `store` key at all."""
    spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path, spy).tool_call("go", {"lookup": lambda q: {"q": q}})
    assert "store" in spy.bodies[0]


def test_the_tool_continuation_states_store(tmp_path):
    """The regression: this body had previous_response_id and no `store`."""
    spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path, spy).tool_call("go", {"lookup": lambda q: {"q": q}})
    assert "store" in spy.bodies[1]


def test_every_request_in_the_loop_states_store(tmp_path):
    spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path, spy).tool_call("go", {"lookup": lambda q: {"q": q}})
    assert all("store" in body for body in spy.bodies), spy.bodies


# ---------------------------------------------------------------------------
# The two postures
# ---------------------------------------------------------------------------


def test_the_default_posture_keeps_history_client_side(tmp_path):
    spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path, spy).tool_call("go", {"lookup": lambda q: {"q": q}})
    assert spy.bodies[0]["store"] is False
    assert spy.bodies[1]["store"] is False
    assert "previous_response_id" not in spy.bodies[1]


def test_the_client_posture_resends_the_transcript(tmp_path):
    """Without server state, the continuation must carry the whole exchange."""
    spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path, spy).tool_call("go", {"lookup": lambda q: {"q": q}})
    continuation = spy.bodies[1]["input"]
    assert len(continuation) > 1
    kinds = {item.get("type") for item in continuation if isinstance(item, dict)}
    assert "function_call" in kinds or "function_call_output" in kinds
    assert any(
        isinstance(i, dict) and i.get("type") == "function_call_output" for i in continuation
    )


def test_the_server_posture_references_the_previous_response(tmp_path):
    spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path, spy, server_side_state="previous_response_id").tool_call(
        "go", {"lookup": lambda q: {"q": q}}
    )
    continuation = spy.bodies[1]
    assert continuation["previous_response_id"] == "r1"
    assert continuation["store"] is True, "referencing stored state requires storing it"
    assert all(i.get("type") == "function_call_output" for i in continuation["input"])


def test_the_server_posture_also_states_store_on_the_first_request(tmp_path):
    spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path, spy, server_side_state="previous_response_id").tool_call(
        "go", {"lookup": lambda q: {"q": q}}
    )
    assert spy.bodies[0]["store"] is True


def test_the_two_postures_send_different_amounts_of_context(tmp_path):
    """Confirms the tradeoff is real: server state costs fewer input tokens."""
    client_spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path / "a", client_spy).tool_call("go", {"lookup": lambda q: {"q": q}})

    server_spy = Spy([tool_call_turn(), final_turn()])
    client(tmp_path / "b", server_spy, server_side_state="previous_response_id").tool_call(
        "go", {"lookup": lambda q: {"q": q}}
    )

    assert len(server_spy.bodies[1]["input"]) < len(client_spy.bodies[1]["input"])


# ---------------------------------------------------------------------------
# Bad configuration is refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["server", "auto", "True", "", "previous_response"])
def test_an_unknown_posture_is_refused(tmp_path, value):
    with pytest.raises(ConfigError, match="server_side_state"):
        GrokClient(api_key="k", server_side_state=value)


def test_the_posture_is_discoverable():
    """A caller must be able to tell which posture is in force."""
    assert GrokClient(api_key="k").server_side_state == "client"
