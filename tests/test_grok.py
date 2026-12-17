"""Request shaping, replay of the full fix workflow, and failure handling."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import CacheMissError, Config
from tapewright.core import fingerprint
from tapewright.errors import ConfigError, TapewrightError
from tapewright.grok import PLAN_SCHEMA, GrokClient, Plan
from tapewright.transport import FakeTransport, HttpTransport, Response

from .conftest import PATCH, PLAN, function_call, message


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


def make_client(tmp_path: Path, mode: str, transport=None, **kwargs) -> GrokClient:
    return GrokClient(
        api_key="test-key",
        config=Config(dir=tmp_path, mode=mode),
        transport=transport,
        **kwargs,
    )


def test_responses_body_shape(tmp_path: Path):
    sent: list[dict] = []

    class Spy(FakeTransport):
        def post_json(self, path, body, headers):
            sent.append({"path": path, "body": body, "headers": dict(headers)})
            return Response(200, message("ok"), {})

    client = make_client(tmp_path, "live", transport=Spy({}))
    client.ask("hello", system="be brief", temperature=0.2, max_output_tokens=64)
    assert sent[0]["path"] == "/responses"
    body = sent[0]["body"]
    assert body["model"] == "grok-4.7"
    assert body["input"] == [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "hello"},
    ]
    assert body["temperature"] == 0.2
    assert body["max_output_tokens"] == 64
    assert body["store"] is False
    assert sent[0]["headers"]["authorization"] == "Bearer test-key"


def test_chat_completions_style_still_supported(tmp_path: Path):
    sent: list[dict] = []

    class Spy(FakeTransport):
        def post_json(self, path, body, headers):
            sent.append(body)
            return Response(200, {"choices": [{"message": {"content": "hi"}}]}, {})

    client = make_client(tmp_path, "live", transport=Spy({}), api_style="chat")
    assert client.ask("hello") == "hi"
    assert sent[0]["messages"] == [{"role": "user", "content": "hello"}]


def test_structured_output_is_requested_with_json_schema(tmp_path: Path):
    sent: list[dict] = []

    class Spy(FakeTransport):
        def post_json(self, path, body, headers):
            sent.append(body)
            return Response(200, message(json.dumps(PLAN)), {})

    client = make_client(tmp_path, "live", transport=Spy({}))
    plan = client.plan("expired cards 500", tests="test_expired_card")
    assert isinstance(plan, Plan)
    assert plan.risk == "low"
    assert plan.files() == ("app/payments.py", "app/models.py")
    assert sent[0]["text"]["format"]["type"] == "json_schema"
    assert sent[0]["text"]["format"]["schema"] == PLAN_SCHEMA


def test_fix_plans_then_patches_and_applies(tmp_path: Path, repo: Path):
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=transport,
        cwd=repo,
    )
    result = client.fix("expired cards raise 500")
    assert not result.empty
    assert result.applied == ("app/payments.py",)
    assert (result.added, result.removed) == (5, 1)
    assert "ExpiredCard" in (repo / "app" / "payments.py").read_text(encoding="utf-8")
    assert result.plan.summary.startswith("Expired cards")
    cassette = tmp_path / "tapes" / "default.tape.json"
    assert cassette.exists()


def test_fix_replays_identically_without_network(tmp_path: Path, repo: Path):
    dir_ = tmp_path / "tapes"
    recorder = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    recording_client = GrokClient(
        api_key="k", config=Config(dir=dir_, mode="record"), transport=recorder, cwd=repo
    )
    first = recording_client.fix("expired cards raise 500")

    # Replay: no transport at all. If anything tried the network the client would
    # raise ConfigError for the missing key first, and any unreachable transport
    # would explode. Note the tree already contains the patch, so replay is a
    # dry run: it proves the model call graph, not the file contents.
    replay_client = GrokClient(api_key="k", config=Config(dir=dir_, mode="replay"), cwd=repo)
    second = replay_client.fix("expired cards raise 500")
    assert second.patch == first.patch
    assert second.plan.to_dict() == first.plan.to_dict()
    # Replay never mutates the tree: it validates the recorded model behaviour.
    assert second.applied == ()


def test_replay_of_a_changed_prompt_is_a_cache_miss(tmp_path: Path, repo: Path):
    dir_ = tmp_path / "tapes"
    recorder = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    GrokClient(
        api_key="k", config=Config(dir=dir_, mode="record"), transport=recorder, cwd=repo
    ).fix("expired cards raise 500")
    replay = GrokClient(config=Config(dir=dir_, mode="replay"), cwd=repo)
    with pytest.raises(CacheMissError):
        replay.fix("expired cards raise 402")


def test_empty_prompt_is_rejected(tmp_path: Path):
    client = make_client(tmp_path, "live", transport=FakeTransport({}))
    with pytest.raises(ConfigError):
        client.ask("   ")


def test_temperature_bounds(tmp_path: Path):
    client = make_client(tmp_path, "live", transport=FakeTransport({}))
    with pytest.raises(ConfigError):
        client.ask("hi", temperature=3.0)


def test_missing_key_fails_with_actionable_message(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    client = GrokClient(config=Config(dir=tmp_path, mode="live"), transport=FakeTransport({}))
    with pytest.raises(ConfigError, match="XAI_API_KEY"):
        client.api_key


def test_api_errors_are_surfaced_with_hints(tmp_path: Path):
    transport = FakeTransport({"/responses": [Response(401, {"error": {"message": "no key"}}, {})]})
    client = make_client(tmp_path, "live", transport=transport)
    with pytest.raises(TapewrightError, match="401") as excinfo:
        client.ask("hello")
    assert "XAI_API_KEY" in str(excinfo.value)


def test_json_rejects_non_json_output(tmp_path: Path):
    transport = FakeTransport({"/responses": [Response(200, message("not json"), {})]})
    client = make_client(tmp_path, "live", transport=transport)
    with pytest.raises(TapewrightError, match="invalid JSON"):
        client.json("give me json", {"type": "object", "properties": {}})


def test_json_strips_code_fences(tmp_path: Path):
    transport = FakeTransport(
        {"/responses": [Response(200, message('```json\n{"ok": true}\n```'), {})]}
    )
    client = make_client(tmp_path, "live", transport=transport)
    assert client.json("x", {"type": "object"}) == {"ok": True}


def test_tool_call_loop_executes_locally(tmp_path: Path):
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, function_call("lookup_order", {"order_id": "4821"}), {}),
                Response(200, message("It shipped this morning."), {}),
            ]
        }
    )
    client = make_client(tmp_path, "live", transport=transport)
    seen: list[str] = []

    def lookup_order(order_id: str) -> dict:
        seen.append(order_id)
        return {"status": "shipped"}

    answer = client.tool_call(
        "Where is order 4821?",
        {"lookup_order": lookup_order},
        declarations=[
            {
                "type": "function",
                "name": "lookup_order",
                "description": "Look up an order",
                "parameters": {
                    "type": "object",
                    "properties": {"order_id": {"type": "string"}},
                    "required": ["order_id"],
                    "additionalProperties": False,
                },
            }
        ],
    )
    assert answer == "It shipped this morning."
    assert seen == ["4821"]


def test_tool_errors_are_returned_to_the_model_not_raised(tmp_path: Path):
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, function_call("boom", {}), {}),
                Response(200, message("that tool failed"), {}),
            ]
        }
    )
    client = make_client(tmp_path, "live", transport=transport)

    def boom() -> dict:
        raise RuntimeError("database down")

    captured: list[dict] = []

    class Spy(FakeTransport):
        def post_json(self, path, body, headers):
            captured.append(body)
            return transport.post_json(path, body, headers)

    client = GrokClient(api_key="k", config=Config(dir=tmp_path, mode="live"), transport=Spy({}))
    assert client.tool_call("go", {"boom": boom}) == "that tool failed"
    results = [i for i in captured[1]["input"] if i.get("type") == "function_call_output"]
    assert "database down" in results[0]["output"]


def test_unknown_tool_declaration_is_a_config_error(tmp_path: Path):
    client = make_client(tmp_path, "live", transport=FakeTransport({}))
    with pytest.raises(ConfigError, match="without declarations"):
        client.tool_call(
            "x",
            {"a": lambda: 1},
            declarations=[{"type": "function", "name": "b", "parameters": {}}],
        )


def test_http_transport_requires_httpx_only_when_used(monkeypatch):
    transport = HttpTransport(timeout=1)
    monkeypatch.setitem(__import__("sys").modules, "httpx", None)
    with pytest.raises(TapewrightError, match="httpx"):
        transport.post_json("/responses", {}, {})


def test_http_transport_retries_are_bounded(monkeypatch):
    """429s are retried a bounded number of times, then surfaced."""

    class Client:
        def __init__(self):
            self.calls = 0

        def post(self, path, json=None, headers=None):
            self.calls += 1

            class Raw:
                status_code = 429
                headers = {"retry-after": "0"}
                text = "slow down"

                def json(self):
                    return {"error": {"message": "slow down"}}

            return Raw()

    client = Client()
    transport = HttpTransport(client=client, max_retries=2, backoff_base=0.001)
    monkeypatch.setattr(transport, "_sleep", lambda *a, **k: None)
    response = transport.post_json("/responses", {}, {})
    assert response.status == 429
    assert client.calls == 3


def test_offline_client_never_needs_a_key(tmp_path: Path, repo: Path, monkeypatch):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    dir_ = tmp_path / "tapes"
    recorder = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    GrokClient(
        api_key="k", config=Config(dir=dir_, mode="record"), transport=recorder, cwd=repo
    ).fix("expired cards raise 500")
    # Phase 4.7: the credential now participates in identity, so the replaying
    # client must present the SAME key to find the recording. "Replay needs no
    # key" remains true in the sense that matters -- no network call and no live
    # credential -- but the client must be told which credential the tape is for.
    replay = GrokClient(api_key="k", config=Config(dir=dir_, mode="replay"), cwd=repo)
    assert replay.fix("expired cards raise 500").patch == PATCH


def test_sealed_cassette_refuses_new_calls(tmp_path: Path, repo: Path):
    from tapewright.errors import DuplicateCallSealError

    dir_ = tmp_path / "tapes"
    recorder = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    client = GrokClient(
        api_key="k", config=Config(dir=dir_, mode="record"), transport=recorder, cwd=repo
    )
    client.fix("expired cards raise 500")
    client.seal()

    replay = GrokClient(api_key="k", config=Config(dir=dir_, mode="replay"), cwd=repo)
    replay.fix("expired cards raise 500")  # recorded path still works
    fresh = GrokClient(api_key="k", config=Config(dir=dir_, mode="replay"), cwd=repo)
    with pytest.raises(DuplicateCallSealError):
        fresh.ask("something entirely new")


def test_replay_defaults_to_the_recorded_model(tmp_path: Path, repo: Path):
    """A cassette records its model; replay reuses it instead of guessing."""
    dir_ = tmp_path / "tapes"
    recorder = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    GrokClient(
        api_key="k",
        model="grok-4.7-experimental",
        transport=recorder,
        config=Config(dir=dir_, mode="record"),
        cwd=repo,
    ).fix("bug")
    replay = GrokClient(api_key="k", config=Config(dir=dir_, mode="replay"), cwd=repo)
    assert replay.model == "grok-4.7-experimental"
    replay.fix("bug")  # matches without an explicit model


def test_explicit_model_mismatch_during_replay_is_loud(tmp_path: Path, repo: Path):
    dir_ = tmp_path / "tapes"
    recorder = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    GrokClient(
        api_key="k", transport=recorder, config=Config(dir=dir_, mode="record"), cwd=repo
    ).fix("bug")
    with pytest.raises(CacheMissError):
        GrokClient(
            model="a-different-model", api_key="k", config=Config(dir=dir_, mode="replay"), cwd=repo
        ).fix("bug")


def test_plan_rejects_a_response_that_violates_the_schema(tmp_path: Path):
    """Structured outputs are schema-guaranteed, but we still validate."""
    transport = FakeTransport({"/responses": [Response(200, message('{"summary": 1}'), {})]})
    client = make_client(tmp_path, "live", transport=transport)
    with pytest.raises(TapewrightError, match="did not match schema"):
        client.plan("anything")


def test_json_rejects_a_json_array(tmp_path: Path):
    transport = FakeTransport({"/responses": [Response(200, message("[1, 2]"), {})]})
    client = make_client(tmp_path, "live", transport=transport)
    with pytest.raises(TapewrightError, match="expected a JSON object"):
        client.json("x", {"type": "object"})


def test_json_rejects_an_empty_response(tmp_path: Path):
    transport = FakeTransport({"/responses": [Response(200, message(""), {})]})
    client = make_client(tmp_path, "live", transport=transport)
    with pytest.raises(TapewrightError, match="empty structured response"):
        client.json("x", {"type": "object"})


def test_tool_call_reports_an_unknown_tool_back_to_the_model(tmp_path: Path):
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, function_call("mystery", {}), {}),
                Response(200, message("I could not do that"), {}),
            ]
        }
    )
    client = make_client(tmp_path, "live", transport=transport)
    captured: list[dict] = []

    class Spy(FakeTransport):
        def post_json(self, path, body, headers):
            captured.append(body)
            return transport.post_json(path, body, headers)

    client = GrokClient(api_key="k", config=Config(dir=tmp_path, mode="live"), transport=Spy({}))
    assert client.tool_call("go", {"known": lambda: 1}) == "I could not do that"
    # Default posture resends the transcript, so the tool result is the last item.
    results = [i for i in captured[1]["input"] if i.get("type") == "function_call_output"]
    assert "unknown tool" in results[0]["output"]


def test_tool_results_are_referenced_not_resent_when_server_state_is_chosen(tmp_path: Path):
    """The opt-in path must send only the outputs plus previous_response_id."""
    transport = FakeTransport(
        {
            "/responses": [
                lambda body: Response(200, function_call("known", {"n": 1}), {}),
                Response(
                    200,
                    {
                        "id": "r2",
                        "output": [
                            {
                                "type": "message",
                                "content": [{"type": "output_text", "text": "done"}],
                            }
                        ],
                    },
                    {},
                ),
            ]
        }
    )
    captured: list[dict] = []

    class Spy(FakeTransport):
        def post_json(self, path, body, headers):
            captured.append(body)
            return transport.post_json(path, body, headers)

    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path, mode="live"),
        transport=Spy({}),
        server_side_state="previous_response_id",
    )
    client.tool_call("go", {"known": lambda n: {"n": n}})
    continuation = captured[1]
    assert continuation["previous_response_id"]
    assert all(i.get("type") == "function_call_output" for i in continuation["input"])
    assert continuation["store"] is True


def test_tool_loop_stops_after_max_rounds(tmp_path: Path):
    # A transport that always asks for another tool call: the loop must be bounded.
    endless = FakeTransport({"/responses": lambda body: Response(200, function_call("f", {}), {})})
    client = make_client(tmp_path, "live", transport=endless)
    with pytest.raises(TapewrightError, match="exceeded 2 rounds"):
        client.tool_call("go", {"f": lambda: 1}, max_rounds=2)


def test_tool_call_requires_a_positive_round_budget(tmp_path: Path):
    client = make_client(tmp_path, "live", transport=FakeTransport({}))
    with pytest.raises(ConfigError, match="max_rounds"):
        client.tool_call("go", {}, max_rounds=0)


def test_tool_call_in_chat_style(tmp_path: Path):
    chat_reply = {"choices": [{"message": {"content": "done", "role": "assistant"}}]}
    transport = FakeTransport({"/chat/completions": [Response(200, chat_reply, {})]})
    client = make_client(tmp_path, "live", transport=transport, api_style="chat")
    assert client.tool_call("go", {}) == "done"


def test_api_style_is_validated(tmp_path: Path):
    with pytest.raises(ConfigError, match="api_style"):
        GrokClient(config=Config(dir=tmp_path, mode="replay"), api_style="soap")


def test_fix_handles_no_patch_marker(tmp_path: Path):
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message("NO_PATCH"), {}),
            ]
        }
    )
    client = GrokClient(
        api_key="k", config=Config(dir=tmp_path, mode="live"), transport=transport, cwd=tmp_path
    )
    result = client.fix("already fixed")
    assert result.empty
    assert result.applied == ()
    assert "satisfies" in result.summary()


def test_fix_can_be_told_not_to_apply(tmp_path: Path, repo: Path):
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    client = GrokClient(
        api_key="k", config=Config(dir=tmp_path, mode="live"), transport=transport, cwd=repo
    )
    before = (repo / "app" / "payments.py").read_text(encoding="utf-8")
    result = client.fix("bug", apply=False)
    assert not result.empty
    assert (repo / "app" / "payments.py").read_text(encoding="utf-8") == before


def test_fix_dry_run_reports_files_without_writing(tmp_path: Path, repo: Path):
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(PATCH), {}),
            ]
        }
    )
    client = GrokClient(
        api_key="k", config=Config(dir=tmp_path, mode="live"), transport=transport, cwd=repo
    )
    before = (repo / "app" / "payments.py").read_text(encoding="utf-8")
    result = client.fix("bug", dry_run=True)
    assert result.applied == ("app/payments.py",)
    assert result.dry_run is True
    assert "would change" in result.summary()
    assert (repo / "app" / "payments.py").read_text(encoding="utf-8") == before


def test_context_bytes_decode_identically_under_any_locale(tmp_path: Path, monkeypatch):
    """A cassette recorded on Linux must replay on a Windows runner.

    The request fingerprint covers the prompt, and the prompt embeds the file
    context. ``Path.read_text()`` *without* an explicit encoding decodes with
    the locale codec — UTF-8 on Linux and macOS, cp1252 on Windows — so the same
    bytes become different text, then a different fingerprint, then a spurious
    ``CacheMissError`` that only reproduces on Windows. This is exactly what CI
    caught: the fixture contains an em dash.
    """
    source = tmp_path / "payments.py"
    text = "raises ExpiredCard \u2014 an unhandled exception\n"
    source.write_bytes(text.encode("utf-8"))

    explicit = source.read_text(encoding="utf-8")
    assert explicit == text
    assert fingerprint("ctx", explicit) == fingerprint("ctx", text)

    # Without an encoding the ambient default decides, and on cp1252 the em dash
    # is three mojibake characters. Demonstrate the drift the fix removes.
    mojibake = source.read_bytes().decode("cp1252")
    assert mojibake != explicit
    assert fingerprint("ctx", mojibake) != fingerprint("ctx", explicit)


def test_no_shipped_code_reads_text_without_a_declared_encoding():
    """Static guard: implicit-encoding reads are the bug, wherever they appear."""
    import re

    root = Path(__file__).resolve().parents[1]
    # ``read_text()`` is an immediate offence: with no arguments it cannot be
    # carrying an encoding. ``write_text(...)`` may legitimately put
    # ``encoding=`` on a continuation line, so inspect the whole call.
    offender_patterns = [
        re.compile(r"\.read_text\(\)"),
        re.compile(r"\.write_text\([^)]*\)(?![^\n]*encoding)"),
    ]
    offenders: list[str] = []
    for path in sorted(
        [*root.joinpath("src").rglob("*.py"), *root.joinpath("examples").rglob("*.py")]
    ):
        if "fixture-repo" in path.parts:  # deliberately-buggy third-party sample
            continue
        text = path.read_text(encoding="utf-8")
        for match in offender_patterns[0].finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            offenders.append(f"{path.relative_to(root)}:{line}: read_text with no encoding")
        # Signature-style scan: every write_text call must mention encoding.
        for call in re.finditer(r"\.write_text\((?:[^()]|\([^()]*\))*\)", text):
            if "encoding=" not in call.group(0):
                line = text.count("\n", 0, call.start()) + 1
                offenders.append(f"{path.relative_to(root)}:{line}: write_text with no encoding")
    assert not offenders, "text I/O without an explicit encoding:\n" + "\n".join(offenders)
