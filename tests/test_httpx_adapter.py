"""Recording a third-party httpx-based SDK (the OpenAI SDK) through tapewright.

This is the claim the README used to make vaguely ("works with the official SDK
patterns"). These tests make it specific and executable: an SDK that owns its
own ``httpx.Client`` can be recorded by handing it a ``HttpxRecorder``
transport, and replay then needs no network at all.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tapewright import Config
from tapewright.core import Tapewright
from tapewright.errors import CacheMissError, TapewrightError
from tapewright.httpx_adapter import HttpxRecorder

httpx = pytest.importorskip("httpx")

RESPONSE_BODY = {
    "id": "resp_1",
    "output": [
        {
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "recorded answer"}],
        }
    ],
}


def answer_text(response: object) -> str:
    """The assistant's text, however this openai version exposes it.

    ``Response.output_text`` is a convenience property, and it is absent from
    some 1.99.x releases (1.99.2, for one) even though the Responses API itself
    parses correctly. This test is about record/replay, not about which
    convenience accessor a given SDK patch ships, so read the text from the
    parsed structure when the property is missing. Depending on the property
    would have meant excluding a working release for a cosmetic reason.
    """
    text = getattr(response, "output_text", None)
    if isinstance(text, str):
        return text
    parts: list[str] = []
    for item in getattr(response, "output", None) or []:
        for content in getattr(item, "content", None) or []:
            value = getattr(content, "text", None)
            if isinstance(value, str):
                parts.append(value)
    return "".join(parts)


class CountingTransport:
    """Stands in for the network: counts calls and returns a canned response."""

    def __init__(self, body: dict | None = None, status: int = 200) -> None:
        self.calls: list[str] = []
        self.body = body if body is not None else RESPONSE_BODY
        self.status = status

    def handle_request(self, request):
        self.calls.append(f"{request.method} {request.url.path}")
        return httpx.Response(
            self.status,
            json=self.body,
            request=httpx.Request("POST", request.url),
        )


def tape(tmp_path: Path, mode: str) -> Tapewright:
    return Tapewright("sdk", config=Config(dir=tmp_path / "tapes", mode=mode))


def post(transport: HttpxRecorder, body: dict, path: str = "/v1/responses"):
    request = httpx.Request("POST", f"https://api.x.ai{path}", json=body)
    return transport.handle_request(request)


# ---------------------------------------------------------------------------
# Record
# ---------------------------------------------------------------------------


def test_record_forwards_to_the_upstream_and_stores_the_response(tmp_path):
    inner = CountingTransport()
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=inner)
    response = post(recorder, {"model": "grok-4.7", "input": "hi"})
    assert response.status_code == 200
    assert response.json()["id"] == "resp_1"
    assert inner.calls == ["POST /v1/responses"]
    cassette = json.loads((tmp_path / "tapes" / "sdk.tape.json").read_text(encoding="utf-8"))
    assert len(cassette["body"]["interactions"]) == 1
    assert cassette["body"]["meta"]["provenance"]["style"] == "httpx-sdk"


def test_record_keys_on_the_parsed_request_body(tmp_path):
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=CountingTransport())
    post(recorder, {"model": "grok-4.7", "input": "hi"})
    keys = recorder.tape.cache_keys()
    assert len(keys) == 1
    interaction = recorder.tape.snapshots(scope="all")._interactions[0]
    assert interaction.request["body"] == {"model": "grok-4.7", "input": "hi"}


def test_error_responses_are_not_recorded_as_success(tmp_path):
    inner = CountingTransport(body={"error": {"message": "nope"}}, status=500)
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=inner)
    response = post(recorder, {"model": "m", "input": "x"})
    assert response.status_code == 500
    assert recorder.tape.cache_keys() == [], "a failed call must not become a replayable success"


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------


def test_replay_needs_no_network_at_all(tmp_path):
    inner = CountingTransport()
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=inner)
    post(recorder, {"model": "grok-4.7", "input": "hi"})

    inner.calls.clear()
    replay = HttpxRecorder(tape(tmp_path, "replay"), inner=inner)
    response = post(replay, {"model": "grok-4.7", "input": "hi"})
    assert response.json() == RESPONSE_BODY
    assert inner.calls == [], "replay must not touch the upstream transport"


def test_replay_of_an_unrecorded_request_fails_closed(tmp_path):
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=CountingTransport())
    post(recorder, {"model": "grok-4.7", "input": "hi"})

    replay = HttpxRecorder(tape(tmp_path, "replay"))
    with pytest.raises(CacheMissError):
        post(replay, {"model": "grok-4.7", "input": "something else"})


def test_a_recorded_error_status_is_raised_on_replay(tmp_path):
    """A 4xx that was recorded during a record run stays an error."""
    tape_obj = tape(tmp_path, "record")
    recorder = HttpxRecorder(tape_obj, inner=CountingTransport())
    post(recorder, {"model": "m", "input": "ok"})
    # Manually store a failure beside it, as a real recording could.
    tape_obj.record(
        request={
            "method": "POST",
            "path": "/v1/responses",
            "body": {"model": "m", "input": "bad"},
        },
        response_body={"error": {"message": "invalid"}},
        status=400,
    )
    replay = HttpxRecorder(tape(tmp_path, "replay"))
    with pytest.raises(TapewrightError):
        post(replay, {"model": "m", "input": "bad"})


def test_replaying_twice_uses_two_recorded_steps(tmp_path):
    """Positional replay means two identical calls consume two entries."""
    tape_obj = tape(tmp_path, "record")
    recorder = HttpxRecorder(tape_obj, inner=CountingTransport())
    post(recorder, {"model": "m", "input": "same"})
    post(recorder, {"model": "m", "input": "same"})

    replay = HttpxRecorder(tape(tmp_path, "replay"))
    assert post(replay, {"model": "m", "input": "same"}).status_code == 200
    assert post(replay, {"model": "m", "input": "same"}).status_code == 200
    with pytest.raises(CacheMissError):
        post(replay, {"model": "m", "input": "same"})


# ---------------------------------------------------------------------------
# Honest limits
# ---------------------------------------------------------------------------


def test_a_non_json_body_is_not_recorded_and_is_refused_on_replay(tmp_path):
    """Multipart uploads are outside the recorded boundary, and say so."""
    request = httpx.Request(
        "POST",
        "https://api.x.ai/v1/files",
        content=b"--boundary\r\nnot json\r\n--boundary--",
        headers={"content-type": "multipart/form-data; boundary=boundary"},
    )
    replay = HttpxRecorder(tape(tmp_path, "replay"))
    with pytest.raises(TapewrightError, match="non-JSON body"):
        replay.handle_request(request)


def test_a_non_json_body_is_passed_through_when_recording(tmp_path):
    inner = CountingTransport()
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=inner)
    request = httpx.Request(
        "POST",
        "https://api.x.ai/v1/audio/transcriptions",
        content=b"--b\r\nraw\r\n--b--",
        headers={"content-type": "multipart/form-data; boundary=b"},
    )
    assert recorder.handle_request(request).status_code == 200
    assert inner.calls == ["POST /v1/audio/transcriptions"]
    assert recorder.tape.cache_keys() == []


def test_get_requests_bypass_the_recorder(tmp_path):
    """The SDK does GETs (models list, response retrieval); leave them alone."""
    inner = CountingTransport()
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=inner)
    request = httpx.Request("GET", "https://api.x.ai/v1/models")
    recorder.handle_request(request)
    assert inner.calls == ["GET /v1/models"]
    assert recorder.tape.cache_keys() == []


def test_redaction_applies_to_sdk_requests(tmp_path, monkeypatch):
    """A bearer token in a body must not reach the cassette."""
    # The recorded body carries a load-bearing credential, so recording it needs
    # a replay key (N6). Redaction is what this test pins.
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "test-replay-key-0123456789abcdef")
    recorder = HttpxRecorder(tape(tmp_path, "record"), inner=CountingTransport())
    post(recorder, {"model": "m", "input": "hi", "api_key": "xai-super-secret-value-123456"})
    stored = json.dumps(
        json.loads((tmp_path / "tapes" / "sdk.tape.json").read_text(encoding="utf-8"))
    )
    assert "xai-super-secret-value-123456" not in stored
    assert "[REDACTED]" in stored


def test_the_recorder_is_a_context_manager(tmp_path):
    recorder = HttpxRecorder(tape(tmp_path, "replay"))
    with recorder as entered:
        assert entered is recorder


# ---------------------------------------------------------------------------
# With the real OpenAI SDK, if it is installed
# ---------------------------------------------------------------------------


def test_openai_sdk_records_and_replays(tmp_path, monkeypatch):
    """The headline claim, executed against the actual SDK.

    ``importorskip`` made this test vanish exactly where it mattered: a CI cell
    with no ``openai`` installed reported green while the only test that proves
    the SDK integration can work collected zero tests. The dependency is in the
    ``dev`` extra, so a developer running the suite is expected to have it. Set
    ``TAPEWRIGHT_REQUIRE_SDK=0`` to run without it deliberately.
    """
    if os.environ.get("TAPEWRIGHT_REQUIRE_SDK", "1") != "0":
        try:
            import openai
        except ImportError as exc:  # pragma: no cover - depends on the environment
            pytest.fail(
                "the SDK integration test is part of the suite: install the dev "
                f"extra (`pip install -e .[dev]`) or set TAPEWRIGHT_REQUIRE_SDK=0 ({exc})"
            )
    else:  # pragma: no cover - opt-out path
        openai = pytest.importorskip("openai")

    # Phase 4.7: every OpenAI SDK call carries `Authorization: Bearer <key>`.
    # A credential header cannot be distinguished by an unkeyed digest -- that is
    # the defect Phase 4.6 reproduced -- so an SDK cassette now requires a replay
    # key. Set one here for the same reason a real team must set one.
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "sdk-integration-test-key-0123456789")
    inner = CountingTransport()
    recording = HttpxRecorder(tape(tmp_path, "record"), inner=inner)
    sdk = openai.OpenAI(
        api_key="k",
        base_url="https://api.x.ai/v1",
        http_client=httpx.Client(transport=recording),
    )
    first = sdk.responses.create(model="grok-4.7", input="ping")
    assert answer_text(first) == "recorded answer"
    assert inner.calls == ["POST /v1/responses"]

    inner.calls.clear()
    replay = HttpxRecorder(tape(tmp_path, "replay"), inner=inner)
    sdk2 = openai.OpenAI(
        api_key="k",
        base_url="https://api.x.ai/v1",
        http_client=httpx.Client(transport=replay),
    )
    second = sdk2.responses.create(model="grok-4.7", input="ping")
    assert answer_text(second) == "recorded answer"
    assert inner.calls == [], "the replayed SDK call must not reach the network"


# ---------------------------------------------------------------------------
# The declared openai constraint, kept honest
# ---------------------------------------------------------------------------


def test_the_declared_openai_constraint_matches_reality():
    """The pin must exclude exactly the releases that are actually broken.

    0.2.2 declared ``openai!=1.99.*`` after finding that 1.99.0 cannot be
    imported (``ResponseReasoningSummaryDoneEvent`` is missing from
    ``openai.types.responses``). Six later 1.99 patches are fine, and excluding
    them refused real upgrades to dodge one bad release. This test pins the
    narrowed constraint so a future edit cannot silently widen it again, and
    checks that the excluded version is named *precisely* rather than by glob.
    """
    from pathlib import Path

    try:  # Python 3.11+
        import tomllib
    except ModuleNotFoundError:  # 3.10
        import tomli as tomllib  # type: ignore[no-redef]

    root = Path(__file__).resolve().parents[1]
    with (root / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)
    dev = project["project"]["optional-dependencies"]["dev"]
    constraint = next(item for item in dev if item.startswith("openai>="))

    assert "!=1.99.0" in constraint, constraint
    assert "1.99.*" not in constraint, "the whole 1.99 line must not be excluded"
    # The floor is the first release with a working `.responses`; 1.65 and below
    # cannot construct one. Raising it would drop supported releases; lowering it
    # would promise something that does not work.
    assert constraint.startswith("openai>=1.66"), constraint
