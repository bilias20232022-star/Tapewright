"""Loading a cassette must re-establish the redaction policy.

Regression suite for the 0.2.1 finding: `Cassette.load()` applied no redaction at
all, while `docs/security.md` claimed the rules were "applied twice: at record
time, and again on load".

The important cases are cassettes that were *not* written by this version: an old
file, a hand-edited one, one produced by another tool. Those are exactly the ones
that predate the current rule set, so trusting them is how a secret re-enters the
process. Every cassette here is written to disk directly, never through the
recorder, so nothing has been sanitised on the way in.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import Cassette, Config
from tapewright.core import checksum
from tapewright.redact import Redactor


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


SECRET_KEY = "sk-proj-OLDFILE1234567890abcdefghijkl"
SECRET_EMAIL = "old-victim@example.com"
SECRET_GITHUB = "ghp_" + "B" * 36

#: A replay client adopts the model named in the cassette provenance, so the
#: helper records a concrete one rather than a placeholder.
DEFAULT_MODEL = "grok-4.7"


def write_cassette(
    path: Path,
    *,
    request: dict | None = None,
    response: dict | None = None,
    tool_calls: list[dict] | None = None,
    meta: dict | None = None,
    cache_key: str | None = None,
) -> Path:
    """Write a schema-2 cassette straight to disk, bypassing every recorder path."""
    body: dict = {
        "meta": meta if meta is not None else {"provenance": {"api": "x", "model": DEFAULT_MODEL}},
        "interactions": [
            {
                "cache_key": cache_key or ("k" * 64),
                "request": request or {"path": "/responses", "body": {"input": "hello"}},
                "response": {"status": 200, "body": response or {"output": []}},
            }
        ],
    }
    if tool_calls is not None:
        body["tool_calls"] = tool_calls
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(body),
                "body": body,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def as_text(cassette: Cassette) -> str:
    """Everything a caller could read off the loaded object, serialised."""
    return json.dumps(
        {
            "interactions": [
                {"request": i.request, "response": i.response_body} for i in cassette.interactions
            ],
            "tool_calls": [
                {"arguments": t.arguments, "result": t.result, "error": t.error}
                for t in cassette.tool_calls
            ],
            "meta": cassette.meta,
        }
    )


# ---------------------------------------------------------------------------
# Interactions
# ---------------------------------------------------------------------------


def test_a_secret_in_a_loaded_request_is_redacted(tmp_path):
    path = write_cassette(
        tmp_path / "c.tape.json", request={"path": "/responses", "body": {"api_key": SECRET_KEY}}
    )
    assert SECRET_KEY not in as_text(Cassette.load(path))


def test_a_secret_in_a_loaded_response_is_redacted(tmp_path):
    path = write_cassette(
        tmp_path / "c.tape.json",
        response={"output": [{"content": [{"text": f"contact {SECRET_EMAIL}"}]}]},
    )
    assert SECRET_EMAIL not in as_text(Cassette.load(path))


def test_a_secret_in_a_loaded_url_is_redacted(tmp_path):
    path = write_cassette(
        tmp_path / "c.tape.json",
        request={"path": "/responses", "body": {"input": "postgres://u:hunter2@db/app"}},
    )
    assert "hunter2" not in as_text(Cassette.load(path))


# ---------------------------------------------------------------------------
# Tool calls, including the error field
# ---------------------------------------------------------------------------


def test_a_secret_in_loaded_tool_arguments_is_redacted(tmp_path):
    path = write_cassette(
        tmp_path / "c.tape.json",
        tool_calls=[
            {"name": "charge", "arguments": {"token": SECRET_KEY}, "result": None, "ok": True}
        ],
    )
    assert SECRET_KEY not in as_text(Cassette.load(path))


def test_a_secret_in_a_loaded_tool_result_is_redacted(tmp_path):
    path = write_cassette(
        tmp_path / "c.tape.json",
        tool_calls=[
            {"name": "charge", "arguments": {}, "result": {"receipt": SECRET_GITHUB}, "ok": True}
        ],
    )
    assert SECRET_GITHUB not in as_text(Cassette.load(path))


def test_a_secret_in_a_loaded_tool_error_is_redacted(tmp_path):
    path = write_cassette(
        tmp_path / "c.tape.json",
        tool_calls=[
            {
                "name": "charge",
                "arguments": {},
                "result": None,
                "ok": False,
                "error": f"RuntimeError: 401 for {SECRET_EMAIL}",
                "error_type": "RuntimeError",
            }
        ],
    )
    text = as_text(Cassette.load(path))
    assert SECRET_EMAIL not in text
    assert "401" in text, "the safe part of the diagnostic survives"


def test_a_structural_secret_with_no_recognisable_shape_is_redacted(tmp_path):
    """The value looks like nothing; the key name is what marks it sensitive."""
    path = write_cassette(
        tmp_path / "c.tape.json",
        tool_calls=[
            {
                "name": "x",
                "arguments": {"api_key": "THIS-IS-A-SECRET-WITH-AN-UNCOMMON-FORMAT"},
                "result": None,
                "ok": True,
            }
        ],
    )
    assert "UNCOMMON-FORMAT" not in as_text(Cassette.load(path))


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------


def test_a_secret_in_loaded_metadata_is_redacted(tmp_path):
    path = write_cassette(
        tmp_path / "c.tape.json",
        meta={"provenance": {"api": "x", "model": "m"}, "note": f"run by {SECRET_EMAIL}"},
    )
    assert SECRET_EMAIL not in as_text(Cassette.load(path))


# ---------------------------------------------------------------------------
# Policy is honoured, not hard-coded
# ---------------------------------------------------------------------------


def test_loading_respects_the_pii_opt_out(tmp_path):
    path = write_cassette(tmp_path / "c.tape.json", response={"text": f"mail {SECRET_EMAIL}"})
    relaxed = Cassette.load(path, redactor=Config(redact_pii=False).redactor())
    assert SECRET_EMAIL in as_text(relaxed)


def test_credentials_are_still_masked_when_pii_is_disabled(tmp_path):
    path = write_cassette(tmp_path / "c.tape.json", response={"text": SECRET_KEY})
    relaxed = Cassette.load(path, redactor=Config(redact_pii=False).redactor())
    assert SECRET_KEY not in as_text(relaxed)


def test_an_empty_redactor_reads_verbatim(tmp_path):
    """The escape hatch exists and is explicit, not the default."""
    path = write_cassette(tmp_path / "c.tape.json", response={"text": SECRET_EMAIL})
    assert SECRET_EMAIL in as_text(Cassette.load(path, redactor=Redactor(())))


def test_loading_does_not_rewrite_the_file(tmp_path):
    """Load scrubs in memory; `scrub` is what fixes the file on disk."""
    path = write_cassette(tmp_path / "c.tape.json", response={"text": SECRET_EMAIL})
    Cassette.load(path)
    assert SECRET_EMAIL in path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The recorder path uses the tape's policy, not the ambient environment
# ---------------------------------------------------------------------------


def test_replay_returns_the_scrubbed_text_from_an_unscrubbed_file(tmp_path):
    """A cassette written before the rules existed must not leak on replay."""
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport

    # Ask the client what key it will compute for this prompt, rather than
    # rebuilding the fingerprint by hand — the point of the test is the load path,
    # not the key derivation.
    # Build the client after the file exists: a Tapewright caches the cassette on
    # first open, so opening it before the write would legitimately see nothing.
    probe = GrokClient(
        api_key="",
        config=Config(dir=tmp_path / "probe", mode="replay"),
        transport=FakeTransport({}),
    )
    # ask() builds the body via _build_body; reuse it so the key matches exactly.
    request_body = probe._build_body(
        "who", system=None, temperature=None, max_output_tokens=None, tools=None, tool_choice=None
    )
    # key_for hashes the whole {"path", "body"} envelope, not just the body, and
    # since Phase 4.7 the request identity and the credential headers are part of
    # it too. The probe must therefore ask the client for the SAME three inputs
    # that `ask()` will use, or it records a cassette its own replay cannot find.
    _headers = probe._headers()
    key = probe.tape.key_for(
        {"path": probe._path(), "body": request_body},
        headers=_headers,
        extra=(probe.api_style,),
        identity=probe._identity(probe._path(), request_body, _headers),
    )

    write_cassette(
        tmp_path / "default.tape.json",
        request={"path": "/responses", "body": request_body},
        cache_key=key,
        response={
            "id": "r",
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": f"contact {SECRET_EMAIL}"}],
                }
            ],
        },
    )

    client = GrokClient(
        api_key="", config=Config(dir=tmp_path, mode="replay"), transport=FakeTransport({})
    )
    answer = client.ask("who")
    assert SECRET_EMAIL not in answer
    assert "[REDACTED]" in answer


# ---------------------------------------------------------------------------
# Malformed input is refused, not silently accepted
# ---------------------------------------------------------------------------


def test_a_malformed_cassette_is_refused(tmp_path):
    from tapewright import CassetteError

    path = tmp_path / "bad.tape.json"
    path.write_text(
        '{"format": "tapewright.cassette", "schema_version": 2, "body": []}', encoding="utf-8"
    )
    with pytest.raises(CassetteError):
        Cassette.load(path)


def test_an_unsupported_schema_version_is_refused(tmp_path):
    from tapewright import CassetteError

    path = tmp_path / "future.tape.json"
    path.write_text(
        json.dumps({"format": "tapewright.cassette", "schema_version": 99, "body": {}}),
        encoding="utf-8",
    )
    with pytest.raises(CassetteError, match="schema"):
        Cassette.load(path)


def test_a_checksum_mismatch_is_refused(tmp_path):
    from tapewright import CassetteIntegrityError

    path = write_cassette(tmp_path / "c.tape.json")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["response"]["body"]["injected"] = True
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(CassetteIntegrityError):
        Cassette.load(path)
