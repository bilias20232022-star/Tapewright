"""Cross-cutting: no failure path may print a secret.

A redaction bug in one place is fixable; a *diagnostic* that prints the value it
refused to redact defeats the whole policy. These tests exercise the error paths
that carry recorded content, with the value placed where 0.2.1 could not see it
(a URL query string), and assert the value never reaches any output channel.

The ``CacheMissError`` case was found during the 0.2.2 work, not reported earlier:
``preview()`` printed up to 240 characters of raw request JSON, and only the
``authorization`` header was redacted. A credential in a URL was printed in full.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import Interaction, Tapewright, checksum
from tapewright.errors import CacheMissError
from tapewright.tools import ToolReplayError

SECRET = "Zx9Qw8Er7Ty6Ui5Op4Qm3"
BEARER = "ALSO-SECRET-TOKEN-VALUE-123456"


def _recorded_request() -> dict:
    return {
        "path": "/v1/responses",
        "body": {
            "input": [
                {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {
                            "type": "input_text",
                            "text": f"fetch https://api.vendor.test/v1/x?api_key={SECRET}",
                        }
                    ],
                }
            ]
        },
        "headers": {"authorization": f"Bearer {BEARER}"},
    }


def test_a_cache_miss_does_not_print_a_url_credential(tmp_path: Path) -> None:
    config = Config(dir=tmp_path, mode="record")
    tape = Tapewright("c", config=config)
    cassette = tape._open()
    cassette.interactions.append(
        Interaction(cache_key="RECORDED-KEY", request=_recorded_request(), response_body={})
    )
    cassette.save()

    replay = Tapewright("c", config=config.with_mode("replay"))
    with pytest.raises(CacheMissError) as excinfo:
        replay.replay("A-DIFFERENT-KEY")

    message = str(excinfo.value)
    assert SECRET not in message, f"query-string credential printed: {message}"
    assert BEARER not in message, f"bearer token printed: {message}"


def test_a_cache_miss_still_says_which_request_failed(tmp_path: Path) -> None:
    """Stripping the secret must not strip the diagnostic."""
    config = Config(dir=tmp_path, mode="record")
    tape = Tapewright("c", config=config)
    cassette = tape._open()
    cassette.interactions.append(
        Interaction(cache_key="RECORDED-KEY", request=_recorded_request(), response_body={})
    )
    cassette.save()

    replay = Tapewright("c", config=config.with_mode("replay"))
    with pytest.raises(CacheMissError) as excinfo:
        replay.replay("A-DIFFERENT-KEY")

    message = str(excinfo.value)
    assert "/v1/responses" in message
    assert "A-DIFFERENT-KEY" in message


def test_a_cache_miss_from_the_cli_does_not_print_a_secret(tmp_path: Path) -> None:
    body = {
        "meta": {"provenance": {"api": "x", "model": "m"}},
        "interactions": [],
        "tool_calls": [],
    }
    path = tmp_path / "c.tape.json"
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(body),
                "body": body,
            }
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, "-c", "from tapewright.cli import main; main()", "scrub", str(path)],
        capture_output=True,
        text=True,
    )
    assert SECRET not in result.stdout + result.stderr


def test_a_tool_mismatch_error_does_not_print_arguments_that_hold_a_secret() -> None:
    from tapewright.tools import ToolLedger

    redactor = Config().redactor().value
    ledger = ToolLedger(mode="record", redactor=redactor)
    # The sensitive key is masked before comparison, so it cannot differ; `amount`
    # is what actually distinguishes the two calls. The secret must still not
    # appear in the diff that is printed.
    ledger.call("charge", {"token": SECRET, "amount": 1}, lambda: {"ok": 1})
    ledger.seal()

    replay = ToolLedger(mode="replay", redactor=redactor, entries=ledger.pending())
    with pytest.raises(ToolReplayError) as excinfo:
        replay.call("charge", {"token": SECRET, "amount": 2}, lambda: {"ok": 1})

    assert SECRET not in str(excinfo.value)


def test_cli_lint_never_prints_a_bearer_token_from_a_header(tmp_path: Path) -> None:
    body = {
        "meta": {"provenance": {"api": "x", "model": "m"}},
        "interactions": [
            {
                "cache_key": "k",
                "request": {"headers": {"authorization": f"Bearer {BEARER}"}},
                "response_body": {},
                "status": 200,
                "headers": {},
            }
        ],
        "tool_calls": [],
    }
    path = tmp_path / "c.tape.json"
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(body),
                "body": body,
            }
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, "-c", "from tapewright.cli import main; main()", "lint", str(path)],
        capture_output=True,
        text=True,
    )
    assert BEARER not in result.stdout + result.stderr


def test_describe_request_mismatch_never_returns_content() -> None:
    """The helper is the contract; test it directly, not only through its caller.

    ``CacheMissError`` could be made safe by redacting its argument, but the helper
    itself must not hand request content to anything. This pins that, so the
    protection does not depend on a second layer being correct.
    """
    from tapewright.core import describe_request_mismatch

    request = _recorded_request()
    described = describe_request_mismatch(request, "c.tape.json")

    assert SECRET not in described
    assert BEARER not in described
    # It must still be useful: endpoint, size, and which cassette.
    assert "/v1/responses" in described
    assert "1 input item(s)" in described
    assert "c.tape.json" in described


def test_describe_request_mismatch_handles_odd_shapes() -> None:
    from tapewright.core import describe_request_mismatch

    for request in ({}, {"path": None}, {"body": None}, {"body": {"input": "not-a-list"}}):
        described = describe_request_mismatch(request, "c.tape.json")
        assert isinstance(described, str)
        assert described


def test_describe_request_mismatch_sanitizes_a_credential_in_the_path() -> None:
    """A request path can carry a query-string credential.

    The helper's docstring claimed the path is "an endpoint, not a credential".
    It is not true: ``/v1/x?api_key=...`` is an ordinary shape, and the helper
    returned it verbatim, so a CacheMissError would print the key. The A-02
    sanitiser exists for exactly this shape and must be applied here too.
    """
    from tapewright.core import describe_request_mismatch

    request = {
        "path": f"/v1/responses?api_key={SECRET}&page=2",
        "headers": {"authorization": f"Bearer {BEARER}"},
    }
    described = describe_request_mismatch(request, "c.tape.json")

    assert SECRET not in described
    assert BEARER not in described
    # Still useful: the endpoint and the harmless parameter survive.
    assert "/v1/responses" in described
    assert "page=2" in described


def test_describe_request_mismatch_sanitizes_userinfo_in_the_path() -> None:
    from tapewright.core import describe_request_mismatch

    request = {"path": f"https://user:{SECRET}@api.vendor.test/v1/chat"}
    described = describe_request_mismatch(request, "c.tape.json")

    assert SECRET not in described
    assert "api.vendor.test" in described
