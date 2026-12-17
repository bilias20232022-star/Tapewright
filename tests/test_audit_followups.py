"""Regressions found by the post-0.2.2 audit of the public paths.

Each test names the failure it prevents; the audit's candidates were reproduced
against the released code before any fix was written, so these tests are pinned
to the behaviour that was observed, not to an aspiration.

They cover the boundaries a reviewer reaches for first: the CLI reading a
malformed cassette, the HTTPX adapter's fidelity for non-JSON responses, the
decorator's rebuilt client, and integrity-preserving appends.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import grok as grok_module
from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import (
    Cassette,
    Tapewright,
    checksum,
    extract_tool_calls,
    response_text,
)
from tapewright.errors import CassetteError, CassetteIntegrityError, ConfigError
from tapewright.grok import GrokClient
from tapewright.integrity import verify_document
from tapewright.redact import Redactor
from tapewright.test import _install_tape
from tapewright.transport import FakeTransport, Response
from tapewright.unidiff import PatchError, apply_patch


def document(body: dict, *, fingerprint_version: int = 0) -> dict:
    return {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "fingerprint_version": fingerprint_version,
        "checksum": checksum(body),
        "body": body,
    }


def write(path: Path, body: dict, **extra) -> Path:
    path.write_text(json.dumps({**document(body), **extra}, indent=2), encoding="utf-8")
    return path


def interaction(request: dict, response: dict | None = None) -> dict:
    return {
        "cache_key": "k" * 64,
        "request": request,
        "response": {"status": 200, "headers": {}, "body": response or {"output": []}},
    }


# ---------------------------------------------------------------------------
# Malformed cassette envelopes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_body", ["x", 7, [1, 2]])
def test_load_rejects_a_non_object_body(tmp_path: Path, bad_body) -> None:
    """``body: "x"`` used to raise AttributeError from ``body.get``; ``body: []``
    silently loaded as a cassette with no interactions."""
    path = tmp_path / "bad.tape.json"
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(bad_body),
                "body": bad_body,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CassetteError, match="malformed cassette body"):
        Cassette.load(path)


@pytest.mark.parametrize("bad_interactions", [7, "nope", {"a": 1}])
def test_load_rejects_a_non_list_interactions_field(tmp_path: Path, bad_interactions) -> None:
    body = {"meta": {}, "interactions": bad_interactions}
    path = write(tmp_path / "bad.tape.json", body)
    with pytest.raises(CassetteError, match="interactions"):
        Cassette.load(path)


def test_load_rejects_a_non_object_meta_field(tmp_path: Path) -> None:
    """``meta: "x"`` used to be silently replaced by ``{}``, erasing whatever the
    file claimed about its own provenance."""
    path = write(tmp_path / "bad.tape.json", {"meta": "x", "interactions": []})
    with pytest.raises(CassetteError, match="meta"):
        Cassette.load(path)


def test_inspect_does_not_crash_on_a_non_object_request_body(tmp_path: Path) -> None:
    path = write(
        tmp_path / "c.tape.json",
        {"interactions": [interaction({"path": "/v1/responses", "body": ["x"]})]},
    )
    assert main(["inspect", str(path)]) == 0
    assert main(["inspect", str(path), "--json"]) == 0


def test_diff_reports_a_body_shape_change_instead_of_raising(tmp_path: Path) -> None:
    left = write(
        tmp_path / "left.tape.json",
        {
            "interactions": [interaction({"path": "/v1/responses", "body": ["x"]})],
        },
    )
    right = write(
        tmp_path / "right.tape.json",
        {
            "interactions": [interaction({"path": "/v1/responses", "body": {"model": "m"}})],
        },
    )
    assert main(["diff", str(left), str(right)]) == 1


# ---------------------------------------------------------------------------
# Malformed response payloads
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"choices": "not-a-list"},
        {"choices": [None]},
        {"choices": [{"message": None}]},
        {"choices": [{"message": {"content": 7}}]},
        {"output": "not-a-list"},
    ],
)
def test_response_text_tolerates_malformed_payloads(body: dict) -> None:
    """``choices`` as a string reached ``(choice or {}).get`` and raised
    AttributeError from ``inspect``."""
    assert response_text(body) == ""


def test_extract_tool_calls_skips_malformed_entries() -> None:
    assert extract_tool_calls({"choices": [{"message": {"tool_calls": "x"}}]}) == []
    assert extract_tool_calls({"choices": [{"message": {"tool_calls": [None]}}]}) == []


# ---------------------------------------------------------------------------
# HTTPX adapter: non-JSON response fidelity
# ---------------------------------------------------------------------------


class PlainTextTransport:
    def handle_request(self, request):
        import httpx

        return httpx.Response(200, content=b"not json", headers={"content-type": "text/plain"})

    def close(self) -> None:
        pass


def test_non_json_response_round_trips_byte_for_byte(tmp_path: Path) -> None:
    import httpx

    tape = Tapewright("sdk", config=Config(dir=tmp_path / "tapes", mode="record"))
    request = httpx.Request("POST", "https://api.x.ai/v1/responses", json={"model": "m"})
    first = HttpxRecorderForTest(tape, inner=PlainTextTransport()).handle_request(request)
    assert first.headers["content-type"] == "text/plain"
    stored = json.loads((tmp_path / "tapes" / "sdk.tape.json").read_text(encoding="utf-8"))
    body = stored["body"]["interactions"][0]["response"]["body"]
    assert "__tapewright_raw__" in body, "the raw bytes must survive the round trip"

    replay_tape = Tapewright("sdk", config=Config(dir=tmp_path / "tapes", mode="replay"))
    second = HttpxRecorderForTest(replay_tape).handle_request(request)
    assert second.content == b"not json"
    assert second.headers["content-type"] == "text/plain"


# Imported lazily: httpx is an optional dependency of this test module.
def HttpxRecorderForTest(tape, *, inner=None):
    from tapewright.httpx_adapter import HttpxRecorder

    return HttpxRecorder(tape, inner=inner)


# ---------------------------------------------------------------------------
# The decorator's rebuilt client
# ---------------------------------------------------------------------------


def test_decorator_restores_the_recorded_style_and_base_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A chat-style cassette replayed through a rebuilt client used to compute
    the *responses* key and fail with CacheMissError."""
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "test-replay-key")
    monkeypatch.setenv("XAI_API_KEY", "test-key")

    def handler(body):
        return Response(200, {"choices": [{"message": {"content": "chat-ok"}}]}, {})

    recorded = GrokClientForTest(
        api_key="test-key",
        api_style="chat",
        base_url="https://other.example/v1",
        transport=FakeTransport({"/chat/completions": [handler]}),
        config=Config(dir=tmp_path, mode="record"),
    )
    assert recorded.ask("hi") == "chat-ok"

    tape = Tapewright("default", config=Config(dir=tmp_path, mode="replay"))
    previous = grok_module._default_client
    grok_module._default_client = None
    try:
        _install_tape(tape)
        client = grok_module._default_client
        assert client is not None
        assert client.api_style == "chat"
        assert client.base_url == "https://other.example/v1"
        assert client.ask("hi") == "chat-ok"
    finally:
        grok_module._default_client = previous


def GrokClientForTest(**kwargs):
    from tapewright.grok import GrokClient

    return GrokClient(**kwargs)


# ---------------------------------------------------------------------------
# Integrity-preserving appends
# ---------------------------------------------------------------------------


def test_appending_to_a_signed_cassette_without_the_key_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rewrite recomputes the checksum, so the stored MAC would no longer
    describe the bytes. Dropping it silently downgrades a signed file."""
    monkeypatch.setenv("TAPEWRIGHT_MAC_KEY", "k" * 64)
    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"path": "/x", "body": {"a": 1}}, response_body={"ok": 1})
    path = tape.path
    before = path.read_bytes()
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY")
    appender = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(CassetteIntegrityError, match="silently drop its MAC"):
        appender.record(request={"path": "/y", "body": {"a": 2}}, response_body={"ok": 2})
    assert path.read_bytes() == before
    assert json.loads(before)["mac"]["algorithm"] == "hmac-sha256"


def test_appending_with_the_key_resigns_the_cassette(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAPEWRIGHT_MAC_KEY", "k" * 64)
    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"path": "/x", "body": {"a": 1}}, response_body={"ok": 1})
    path = tape.path
    first_mac = json.loads(path.read_text(encoding="utf-8"))["mac"]["value"]
    appender = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    appender.record(request={"path": "/y", "body": {"a": 2}}, response_body={"ok": 2})
    document = json.loads(path.read_text(encoding="utf-8"))
    assert len(document["body"]["interactions"]) == 2
    assert document["mac"]["value"] != first_mac
    assert verify_document(document, key=b"k" * 64).authentic


# ---------------------------------------------------------------------------
# CLI shape checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", ["[]", "null", '"x"', "{}"])
def test_sign_check_refuses_a_file_that_is_not_a_cassette(tmp_path: Path, payload: str) -> None:
    path = tmp_path / "not-a-cassette.json"
    path.write_text(payload, encoding="utf-8")
    assert main(["sign", "--check", str(path)]) == 1


# ---------------------------------------------------------------------------
# Patch headers
# ---------------------------------------------------------------------------


def test_hunk_with_a_lying_new_start_is_rejected(tmp_path: Path) -> None:
    """Placement follows the old side, so a header claiming line 99 for a hunk
    that can only land at line 1 is a lie, not harmless metadata."""
    root = tmp_path / "ws"
    root.mkdir()
    (root / "f.txt").write_text("a\n")
    with pytest.raises(PatchError, match="new_start"):
        apply_patch(root, "--- a/f.txt\n+++ b/f.txt\n@@ -1,1 +99,1 @@\n-a\n+b\n")


def test_git_shaped_multi_hunk_patch_still_applies(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    (root / "f.txt").write_text("a\nb\nc\nd\n")
    patch = "--- a/f.txt\n+++ b/f.txt\n@@ -1,2 +1,3 @@\n a\n+x\n b\n@@ -3,2 +4,3 @@\n c\n+y\n d\n"
    assert apply_patch(root, patch) == ["f.txt"]
    assert (root / "f.txt").read_text() == "a\nx\nb\nc\ny\nd\n"


def test_git_shaped_deletion_at_end_of_file_still_applies(tmp_path: Path) -> None:
    """A deletion names the line after the removed block, so deleting the last
    three of ten lines is ``+7,0`` -- not ``+0,0``."""
    root = tmp_path / "ws"
    root.mkdir()
    (root / "f.txt").write_text("a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n")
    patch = "--- a/f.txt\n+++ b/f.txt\n@@ -8,3 +7,0 @@\n-h\n-i\n-j\n"
    assert apply_patch(root, patch) == ["f.txt"]
    assert (root / "f.txt").read_text() == "a\nb\nc\nd\ne\nf\ng\n"


# ---------------------------------------------------------------------------
# Redaction of bare userinfo
# ---------------------------------------------------------------------------


def test_bare_username_userinfo_is_masked_and_reported() -> None:
    """``https://alice@host/x`` carries the wire credential ``alice:`` -- the
    same octets ``https://alice:@host/x`` produces -- so leaving it verbatim
    contradicts the identity model's equivalence rule."""
    redactor = Redactor([])
    assert redactor.text("https://alice@host/x") == "https://[REDACTED]@host/x"
    assert redactor.findings("https://alice@host/x")


def test_bare_username_userinfo_does_not_touch_prose() -> None:
    redactor = Redactor([])
    assert redactor.text("contact alice@host") == "contact alice@host"
    assert redactor.text("mailto:alice@host") == "mailto:alice@host"


# ---------------------------------------------------------------------------
# Documentation and structural consistency
# ---------------------------------------------------------------------------


def test_transport_docstring_matches_the_retry_constants() -> None:
    from tapewright.transport import HttpTransport

    docstring = HttpTransport.__doc__ or ""
    assert "429/5xx" not in docstring
    assert "429" in docstring


def test_depth_walker_and_measurer_agree_at_the_limit() -> None:
    from tapewright.depth import MAX_NESTING_DEPTH, check_depth, depth_of, walk_depth

    def nest(n: int):
        value = {"x": 1}
        for _ in range(n):
            value = {"a": value}
        return value

    tree = nest(MAX_NESTING_DEPTH - 1)
    assert depth_of(tree) == MAX_NESTING_DEPTH
    assert (
        max(depth for node, depth in walk_depth(tree) if isinstance(node, (dict, list)))
        == MAX_NESTING_DEPTH
    )
    check_depth(tree, where="test")
    with pytest.raises(CassetteError):
        check_depth(nest(MAX_NESTING_DEPTH), where="test")
    with pytest.raises(CassetteError):
        list(walk_depth(nest(MAX_NESTING_DEPTH)))


@pytest.mark.parametrize("timeout", [float("nan"), float("inf"), float("-inf"), 0, -1])
def test_config_rejects_a_non_finite_or_non_positive_timeout(timeout: float) -> None:
    with pytest.raises(ConfigError, match="timeout"):
        Config(mode="live", timeout=timeout)


def test_tool_call_accepts_already_parsed_arguments(tmp_path: Path) -> None:
    """The Responses API sends ``arguments`` as a JSON string, but a cassette
    may carry an already parsed object. ``json.loads`` raised TypeError out of
    the loop, aborting the agent run instead of passing the arguments through."""
    responses = [
        Response(
            200,
            {"output": [{"type": "function_call", "name": "f", "arguments": {"a": 1}}]},
            {},
        ),
        Response(
            200,
            {
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "done"}],
                    }
                ]
            },
            {},
        ),
    ]
    client = GrokClient(
        api_key="test-key",
        transport=FakeTransport({"/responses": responses}),
        config=Config(dir=tmp_path, mode="live"),
    )
    assert (
        client.tool_call(
            "go",
            {"f": lambda a: a},
            declarations=[{"name": "f", "parameters": {"type": "object"}}],
        )
        == "done"
    )
