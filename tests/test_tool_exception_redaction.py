"""Secrets in tool exceptions must not reach the cassette.

Regression suite for the 0.2.1 finding: `ToolLedger._execute` recorded
``error=f"{type(exc).__name__}: {exc}"`` without passing it through redaction,
while the arguments and result of the same call were redacted. A 401 quoting the
key, a URL error embedding it, or a chained exception quoting its cause therefore
landed on disk verbatim.

Every secret below is fake and deliberately shaped like the real thing so the
pattern rules have something realistic to match.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import Config
from tapewright.grok import GrokClient
from tapewright.tools import ToolLedger
from tapewright.transport import FakeTransport, Response


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


REPLAY_KEY = "tool-redaction-test-key-0123456789abcdef"


@pytest.fixture(autouse=True)
def _replay_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """A key, because these cassettes legitimately carry a credential."""
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", REPLAY_KEY)


# Fake, non-functional values. Sized and prefixed to match real formats.
FAKE_API_KEY = "sk-proj-FAKE1234567890abcdefghijklmnop"
FAKE_BEARER = "Bearer FAKEbearerTOKEN1234567890abcdef"
FAKE_EMAIL = "victim@example.com"
FAKE_GITHUB = "ghp_" + "A" * 36

TOOL = {
    "type": "function",
    "name": "charge",
    "description": "charge a card",
    "parameters": {"type": "object", "properties": {}},
}


def _tool_call_response(call_id: str = "c1") -> Response:
    return Response(
        200,
        {
            "id": "r1",
            "output": [
                {"type": "function_call", "name": "charge", "call_id": call_id, "arguments": "{}"}
            ],
        },
        {},
    )


def _final_response(text: str = "done") -> Response:
    return Response(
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
    )


def _run_agent(tmp_path: Path, tool) -> str:
    """Record one tool call whose body is ``tool``; return the cassette text.

    A replay key is required. When the tool result carries a credential the agent
    feeds it back to the model on the next round, so the *request* body contains a
    whole-masked credential and an unkeyed cache key could not distinguish two of
    them (A-4.4-02). Keyed mode records the same cassette with the same
    redaction — this helper exists to test redaction, not key publication — so a
    key is configured rather than weakening the fixture.
    """
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path, mode="record"),
        transport=FakeTransport(
            {"/responses": [_tool_call_response(), _final_response("recovered")]}
        ),
    )
    client.tool_call("go", {"charge": tool}, declarations=[TOOL])
    return (tmp_path / "default.tape.json").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The four shapes of leak
# ---------------------------------------------------------------------------


def test_a_fake_api_key_in_an_exception_message_is_redacted(tmp_path):
    def charge():
        raise RuntimeError(f"401 unauthorized: key={FAKE_API_KEY}")

    stored = _run_agent(tmp_path, charge)
    assert FAKE_API_KEY not in stored
    assert "401 unauthorized" in stored, "the safe part of the diagnostic must survive"


def test_a_fake_bearer_token_in_an_exception_message_is_redacted(tmp_path):
    def charge():
        raise RuntimeError(f"upstream rejected header Authorization: {FAKE_BEARER}")

    stored = _run_agent(tmp_path, charge)
    assert FAKE_BEARER not in stored
    assert "Authorization" in stored


def test_an_email_in_an_exception_message_is_redacted(tmp_path):
    def charge():
        raise ValueError(f"no billing account for {FAKE_EMAIL}")

    stored = _run_agent(tmp_path, charge)
    assert FAKE_EMAIL not in stored
    assert "no billing account" in stored


def test_a_secret_in_a_nested_exception_is_redacted(tmp_path):
    """`str(exc)` alone loses the cause, which is usually where the secret is."""

    def charge():
        try:
            raise RuntimeError(f"token rotated: {FAKE_GITHUB}")
        except RuntimeError as cause:
            raise ValueError("retry failed") from cause

    stored = _run_agent(tmp_path, charge)
    assert FAKE_GITHUB not in stored
    assert "retry failed" in stored, "the outer message must still be recorded"
    assert "caused by" in stored, "the chain must be preserved for debugging"


def test_a_secret_in_tool_arguments_is_redacted(tmp_path):
    """Arguments were already redacted before 0.2.1; this pins the behaviour."""

    def charge():
        return {"ok": True}

    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path, mode="record"),
        transport=FakeTransport({"/responses": [_tool_call_response(), _final_response()]}),
    )
    client.tape.ledger().call("charge", {"api_key": FAKE_API_KEY}, charge)
    client.tape.commit(provenance={"api": "https://api.x.ai/v1", "model": "simulated"})
    stored = (tmp_path / "default.tape.json").read_text(encoding="utf-8")
    assert FAKE_API_KEY not in stored


def test_a_secret_in_a_tool_result_is_redacted(tmp_path):
    def charge():
        return {"receipt": FAKE_API_KEY, "customer": FAKE_EMAIL}

    stored = _run_agent(tmp_path, charge)
    assert FAKE_API_KEY not in stored
    assert FAKE_EMAIL not in stored


# ---------------------------------------------------------------------------
# The diagnostic must remain useful
# ---------------------------------------------------------------------------


def test_the_error_type_and_message_structure_are_preserved(tmp_path):
    """Redaction must not destroy the information that makes an error actionable."""

    def charge():
        raise PermissionError(f"403 for account 1042 using {FAKE_API_KEY}")

    _run_agent(tmp_path, charge)
    raw = json.loads((tmp_path / "default.tape.json").read_text(encoding="utf-8"))
    entry = raw["body"]["tool_calls"][0]
    assert entry["ok"] is False
    assert entry["error_type"] == "PermissionError"
    assert entry["error"].startswith("PermissionError: 403 for account 1042")
    assert "[REDACTED]" in entry["error"]


def test_the_recorded_failure_still_replays_as_a_failure(tmp_path):
    """Redacting the message must not turn a recorded failure into a success."""

    def charge():
        raise RuntimeError(f"boom {FAKE_API_KEY}")

    _run_agent(tmp_path, charge)
    ledger = ToolLedger("replay", entries=_reload_entries(tmp_path))
    with pytest.raises(Exception) as excinfo:
        ledger.call("charge", {}, lambda: "live")
    assert FAKE_API_KEY not in str(excinfo.value)


def _reload_entries(tmp_path: Path):
    from tapewright.core import Cassette

    return Cassette.load(tmp_path / "default.tape.json").tool_calls


def test_a_long_exception_chain_is_bounded(tmp_path):
    """A pathological chain must not bloat the cassette."""

    def charge():
        cause: BaseException | None = None
        for index in range(40):
            try:
                raise RuntimeError(f"layer {index}") from cause
            except RuntimeError as exc:
                cause = exc
        raise RuntimeError("top") from cause

    stored = _run_agent(tmp_path, charge)
    raw = json.loads(stored)
    assert len(raw["body"]["tool_calls"][0]["error"]) <= 2000


def test_redaction_can_be_disabled_explicitly(tmp_path):
    """An operator who turned it off should get the raw message — and know it."""

    def charge():
        raise RuntimeError(f"key={FAKE_API_KEY}")

    ledger = ToolLedger("live")
    with pytest.raises(RuntimeError):
        ledger.call("charge", {}, charge)
    # No redactor injected -> nothing masked. That is the documented default of
    # ToolLedger itself; the recorder always injects the configured one.
    assert FAKE_API_KEY in (ledger.entries()[0].error or "")
