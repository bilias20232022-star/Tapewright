"""Regression tests for Phase 2 remediation (post-audit).

These tests pin the concrete failures found during the independent audit so the
same mistakes do not return.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import Cassette, Interaction, checksum
from tapewright.errors import CassetteError
from tapewright.redact import DEFAULT_REDACTIONS, Redactor


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


def _cli(*args: str) -> object:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as exc:  # pragma: no cover - defensive
            code = exc.code
    return type(
        "R", (), {"returncode": int(code), "stdout": out.getvalue(), "stderr": err.getvalue()}
    )()


def _cassette(path: Path, *, secret: str = "SUPERSECRET", signed: bool = False) -> Path:
    doc = {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "body": {
            "meta": {},
            "interactions": [
                {
                    "cache_key": "a" * 64,
                    "request": {
                        "path": "/v1/responses",
                        "body": {"model": "grok", "api_key": secret},
                    },
                    "response": {"status": 200, "headers": {}, "body": {"output": []}},
                }
            ],
        },
    }
    doc["checksum"] = checksum(doc["body"])
    if signed:
        from tapewright.integrity import sign_document

        sign_document(doc, b"test-key")
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# F-01 / F-02: URL fragment and encoded-parameter redaction
# ---------------------------------------------------------------------------


def test_fragment_credentials_are_redacted_and_detected() -> None:
    redactor = Redactor(DEFAULT_REDACTIONS)
    text = "https://host/callback#access_token=SECRET123&token_type=Bearer&expires_in=3600"
    sanitized = redactor.text(text)
    assert "SECRET123" not in sanitized
    assert "token_type=Bearer" in sanitized
    findings = redactor.findings(text)
    assert any("access_token" in f.kind for f in findings)
    assert "SECRET123" not in " ".join(str(f) for f in findings)


def test_query_and_fragment_credentials_are_both_redacted() -> None:
    redactor = Redactor(DEFAULT_REDACTIONS)
    text = "https://host/cb?code=SECRET1&state=ok#access_token=SECRET2"
    sanitized = redactor.text(text)
    assert "SECRET1" not in sanitized
    assert "SECRET2" not in sanitized
    assert "state=ok" in sanitized


def test_percent_encoded_nested_url_is_sanitized() -> None:
    redactor = Redactor(DEFAULT_REDACTIONS)
    text = "https://host/path?next=https%3A%2F%2Fother%2Fx%3Ftoken%3DSECRET"
    sanitized = redactor.text(text)
    assert "SECRET" not in sanitized
    findings = redactor.findings(text)
    assert findings


def test_double_encoded_param_name_is_sanitized() -> None:
    redactor = Redactor(DEFAULT_REDACTIONS)
    text = "https://host/path?%2561pi_key=SECRET"
    sanitized = redactor.text(text)
    assert "SECRET" not in sanitized


def test_describe_request_mismatch_sanitizes_fragment_and_encoded_nested_url() -> None:
    from tapewright.core import describe_request_mismatch

    fragment = describe_request_mismatch(
        {"path": "/v1/responses#access_token=SECRET123", "body": {"input": []}},
        "c.tape.json",
    )
    assert "SECRET123" not in fragment
    assert "[REDACTED]" in fragment

    nested = describe_request_mismatch(
        {"path": "/v1/responses?next=https%3A%2F%2Fother%2Fx%3Ftoken%3DSECRET", "body": {}},
        "c.tape.json",
    )
    assert "SECRET" not in nested


# ---------------------------------------------------------------------------
# F-03: ancestor-symlink / symlinked write path hardening
# ---------------------------------------------------------------------------


def _require_symlinks(tmp_path: Path) -> None:
    probe = tmp_path / "_probe_target"
    probe.write_text("x")
    link = tmp_path / "_probe_link"
    try:
        link.symlink_to(probe)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")


def test_scrub_refuses_symlinked_ancestor_directory(tmp_path: Path) -> None:
    _require_symlinks(tmp_path)
    real = tmp_path / "real"
    (real / "sub").mkdir(parents=True)
    cassette = _cassette(real / "sub" / "c.tape.json")
    link_parent = tmp_path / "link_parent"
    link_parent.symlink_to(real)

    result = _cli("scrub", str(link_parent / "sub" / "c.tape.json"))

    assert result.returncode != 0
    # The real file is still scrubbed only if we followed the link; refusal must keep it intact.
    assert "SUPERSECRET" in cassette.read_text()


def test_save_refuses_symlinked_ancestor_directory(tmp_path: Path) -> None:
    _require_symlinks(tmp_path)
    real = tmp_path / "real"
    (real / "sub").mkdir(parents=True)
    link_parent = tmp_path / "link_parent"
    link_parent.symlink_to(real)

    cassette = Cassette(path=link_parent / "sub" / "c.tape.json")
    cassette.interactions.append(
        Interaction(
            cache_key="a" * 64, request={"path": "/v1", "body": {}}, response_body={"output": []}
        )
    )

    with pytest.raises(CassetteError):
        cassette.save()
    assert not (real / "sub" / "c.tape.json").exists()


# ---------------------------------------------------------------------------
# F-04: sign must not follow symlinks
# ---------------------------------------------------------------------------


def test_sign_refuses_symlinked_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _require_symlinks(tmp_path)
    monkeypatch.setenv("TAPEWRIGHT_MAC_KEY", "test-secret-key-1234567890abcdef")
    real = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    link.symlink_to(real)
    original = real.read_text()

    result = _cli("sign", str(link))

    assert result.returncode != 0
    assert link.is_symlink()
    assert real.read_text() == original
    assert "SUPERSECRET" in real.read_text()


def test_sign_file_refuses_symlinked_target(tmp_path: Path) -> None:
    _require_symlinks(tmp_path)
    from tapewright.integrity import sign_file

    real = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    link.symlink_to(real)
    original = real.read_text()

    with pytest.raises(CassetteError):
        sign_file(link, b"test-key")

    assert link.is_symlink()
    assert real.read_text() == original


# ---------------------------------------------------------------------------
# F-05: response headers must be redacted and scanned
# ---------------------------------------------------------------------------


def test_scrubbed_interaction_redacts_sensitive_headers() -> None:
    redactor = Redactor(DEFAULT_REDACTIONS)
    interaction = Interaction(
        cache_key="a" * 64,
        request={"path": "/v1/responses", "body": {"model": "grok"}},
        response_body={"output": []},
        headers={"set-cookie": "session=SECRET123; Path=/", "x-request-id": "ok"},
    )
    scrubbed = interaction.scrubbed(redactor)
    assert "SECRET123" not in str(scrubbed.headers)
    assert scrubbed.headers["x-request-id"] == "ok"


def test_lint_detects_sensitive_headers(tmp_path: Path) -> None:
    doc = {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "body": {
            "meta": {},
            "interactions": [
                {
                    "cache_key": "a" * 64,
                    "request": {"path": "/v1/responses", "body": {"model": "grok"}},
                    "response": {
                        "status": 200,
                        "headers": {"set-cookie": "session=SECRET123; Path=/"},
                        "body": {"output": []},
                    },
                }
            ],
        },
    }
    doc["checksum"] = checksum(doc["body"])
    path = tmp_path / "c.tape.json"
    path.write_text(json.dumps(doc), encoding="utf-8")

    result = _cli("lint", str(path))

    assert result.returncode != 0
    assert "SECRET123" not in result.stdout
    assert "SECRET123" not in result.stderr


# ---------------------------------------------------------------------------
# F-06: chat-mode tool loop must preserve conversation context
# ---------------------------------------------------------------------------


def test_chat_tool_loop_preserves_full_conversation() -> None:
    from tapewright import Tapewright
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport, Response

    responses = [
        Response(
            status=200,
            body={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call1",
                                    "type": "function",
                                    "function": {"name": "lookup", "arguments": '{"id":1}'},
                                }
                            ],
                        }
                    }
                ]
            },
            headers={},
        ),
        Response(
            status=200,
            body={"choices": [{"message": {"role": "assistant", "content": "done"}}]},
            headers={},
        ),
    ]

    ft = FakeTransport({"/": list(responses)})
    client = GrokClient(
        api_key="fake",
        model="grok-test",
        transport=ft,
        api_style="chat",
        config=Config(mode="live"),
        tape=Tapewright("t", config=Config(mode="live")),
    )

    result = client.tool_call(
        "find order 1",
        {"lookup": lambda id: {"id": id, "status": "ok"}},
        declarations=[
            {
                "name": "lookup",
                "description": "d",
                "parameters": {
                    "type": "object",
                    "properties": {"id": {"type": "integer"}},
                    "required": ["id"],
                },
            }
        ],
        system="you are helpful",
    )

    assert result == "done"
    assert len(ft.requests) == 2
    followup = ft.requests[1][1]
    roles = [m.get("role") for m in followup["messages"]]
    assert roles == ["system", "user", "assistant", "tool"]
    assert followup["messages"][0]["content"] == "you are helpful"
    assert followup["messages"][1]["content"] == "find order 1"


# ---------------------------------------------------------------------------
# F-09: unconsumed report consistency
# ---------------------------------------------------------------------------


def test_unconsumed_calls_list_matches_count_before_first_replay() -> None:
    from tapewright.tools import ToolCall, ToolLedger

    entries = [
        ToolCall(name="lookup", arguments={"id": 1}, result={"ok": True}),
        ToolCall(name="charge", arguments={"id": 1}, result={"ok": True}),
    ]
    ledger = ToolLedger("replay", entries=entries)
    report = ledger.report
    assert report.unconsumed == 2
    assert report.unconsumed_calls == ["lookup", "charge"]
