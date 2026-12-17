"""`tapewright lint` must see structure, not only text.

Regression suite for the 0.2.1 finding: `_cmd_lint` decided whether a cassette
contained secrets with

    leaked = redactor.text(raw) != raw

which runs the text patterns over the serialised JSON. Two whole classes of
secret were therefore invisible:

* a value under a sensitive *key* whose shape matches no pattern, e.g.
  ``{"api_key": "THIS-IS-A-SECRET-WITH-AN-UNCOMMON-FORMAT"}``;
* anything under ``tool_calls``, which the same expression happened to miss.

The fix walks the parsed document with ``Redactor.findings()``. These tests drive
the CLI and assert the process exit code, because a lint that reports "ok" for a
leaky cassette is worse than no lint at all.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import cli
from tapewright.core import checksum

#: Deliberately unrecognisable: no provider prefix, no entropy, no separators that
#: a text pattern could key on. Only the field name marks it as sensitive.
HIDDEN = "THIS-IS-A-SECRET-WITH-AN-UNCOMMON-FORMAT"
SECRET_EMAIL = "lint-victim@example.com"
SECRET_KEY = "sk-proj-LINT1234567890abcdefghijklmnop"


def cassette(**body_overrides) -> dict:
    body: dict = {
        "meta": {"provenance": {"api": "x", "model": "grok-4.7"}},
        "interactions": [
            {
                "cache_key": "k" * 64,
                "request": {"path": "/responses", "body": {"input": "hello"}},
                "response": {"status": 200, "body": {"output": []}},
            }
        ],
    }
    body.update(body_overrides)
    return {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "checksum": checksum(body),
        "body": body,
    }


def write(tmp_path: Path, document: dict, name: str = "c.tape.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


def lint(path: Path, *extra: str) -> int:
    return cli.main(["lint", "--fail-on", "any", *extra, str(path)])


# ---------------------------------------------------------------------------
# Structural findings that no text pattern can see
# ---------------------------------------------------------------------------


def test_a_structural_secret_under_api_key_fails_lint(tmp_path):
    document = cassette()
    document["body"]["interactions"][0]["request"]["body"]["nested"] = {"api_key": HIDDEN}
    document["checksum"] = checksum(document["body"])
    assert lint(write(tmp_path, document)) != 0


def test_a_structural_secret_nested_in_an_object_fails_lint(tmp_path):
    document = cassette()
    document["body"]["interactions"][0]["request"]["body"]["a"] = {"b": {"c": {"secret": HIDDEN}}}
    document["checksum"] = checksum(document["body"])
    assert lint(write(tmp_path, document)) != 0


def test_a_structural_secret_inside_an_array_fails_lint(tmp_path):
    document = cassette()
    document["body"]["interactions"][0]["request"]["body"]["items"] = [
        {"id": 1},
        {"password": HIDDEN},
    ]
    document["checksum"] = checksum(document["body"])
    assert lint(write(tmp_path, document)) != 0


@pytest.mark.parametrize(
    "key",
    ["api_key", "apikey", "access_token", "refresh_token", "secret", "password", "authorization"],
)
def test_every_documented_sensitive_key_is_detected(tmp_path, key):
    document = cassette()
    document["body"]["interactions"][0]["request"]["body"]["nested"] = {key: HIDDEN}
    document["checksum"] = checksum(document["body"])
    assert lint(write(tmp_path, document)) != 0, f"{key} was not recognised"


# ---------------------------------------------------------------------------
# Tool calls, which the old check missed entirely
# ---------------------------------------------------------------------------


def test_a_secret_in_tool_call_arguments_fails_lint(tmp_path):
    document = cassette(
        tool_calls=[
            {
                "name": "x",
                "arguments": {"api_key": HIDDEN},
                "result": None,
                "ok": True,
                "duration_ms": 1,
            }
        ]
    )
    assert lint(write(tmp_path, document)) != 0


def test_a_secret_in_a_tool_result_fails_lint(tmp_path):
    document = cassette(
        tool_calls=[
            {
                "name": "x",
                "arguments": {},
                "result": {"k": SECRET_KEY},
                "ok": True,
                "duration_ms": 1,
            }
        ]
    )
    assert lint(write(tmp_path, document)) != 0


def test_a_secret_in_a_tool_error_fails_lint(tmp_path):
    document = cassette(
        tool_calls=[
            {
                "name": "x",
                "arguments": {},
                "result": None,
                "ok": False,
                "error": f"failed for {SECRET_EMAIL}",
                "error_type": "RuntimeError",
                "duration_ms": 1,
            }
        ]
    )
    assert lint(write(tmp_path, document)) != 0


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------


def test_a_secret_in_metadata_fails_lint(tmp_path):
    document = cassette(
        meta={"provenance": {"api": "x", "model": "m"}, "note": f"run by {SECRET_EMAIL}"}
    )
    assert lint(write(tmp_path, document)) != 0


# ---------------------------------------------------------------------------
# No false positives
# ---------------------------------------------------------------------------


def test_a_clean_cassette_passes(tmp_path):
    assert lint(write(tmp_path, cassette())) == 0


def test_ordinary_fields_are_not_flagged(tmp_path):
    """A field whose name merely resembles a sensitive one must not trip the check."""
    document = cassette()
    document["body"]["interactions"][0]["request"]["body"] = {
        "model": "grok-4.7",
        "input": "hello",
        "max_output_tokens": 100,
        "temperature": 0.7,
        "note": "the api_key field was absent from this request",
    }
    document["checksum"] = checksum(document["body"])
    assert lint(write(tmp_path, document)) == 0, "prose mentioning a key name is not a finding"


def test_the_integrity_fields_are_not_treated_as_secrets(tmp_path):
    """`checksum` and `mac` are digests; flagging them would make lint useless."""
    document = cassette()
    assert lint(write(tmp_path, document)) == 0


# ---------------------------------------------------------------------------
# Exit codes and reporting
# ---------------------------------------------------------------------------


def test_lint_exit_code_reflects_a_structural_finding(tmp_path, capsys):
    document = cassette()
    document["body"]["interactions"][0]["request"]["body"]["nested"] = {"api_key": HIDDEN}
    document["checksum"] = checksum(document["body"])
    assert lint(write(tmp_path, document)) == 1


def test_lint_says_where_without_printing_the_value(tmp_path, capsys):
    document = cassette()
    document["body"]["interactions"][0]["request"]["body"]["nested"] = {"api_key": HIDDEN}
    document["checksum"] = checksum(document["body"])
    lint(write(tmp_path, document))
    combined = capsys.readouterr()
    output = combined.out + combined.err
    assert "sensitive key" in output
    assert "api_key" in output
    assert HIDDEN not in output, "the report must not republish the secret"


def test_lint_separates_structural_from_pattern_findings(tmp_path, capsys):
    document = cassette()
    body = document["body"]["interactions"][0]["request"]["body"]
    body["nested"] = {"api_key": HIDDEN}
    body["other"] = SECRET_KEY
    document["checksum"] = checksum(document["body"])
    lint(write(tmp_path, document))
    out = capsys.readouterr().out
    assert "structural" in out and "pattern" in out


def test_the_same_file_passes_after_scrubbing(tmp_path):
    """The natural workflow: lint fails, scrub, lint passes.

    The fixture is marked as a *keyed* cassette (``fingerprint_version: 1``) so
    this test measures exactly one thing: that ``scrub`` clears the redaction
    findings. An unkeyed cassette holding a fully-masked credential in its
    request also trips the N6 replay-ambiguity warning under ``--fail-on any``
    -- correctly, because its cache key cannot distinguish that request from
    one carrying a different credential. That case is pinned by the dedicated
    N6 tests in ``test_replay_fingerprints.py`` and the keyed/unkeyed matrix
    tests, not here.
    """
    document = cassette()
    document["fingerprint_version"] = 1
    body = document["body"]["interactions"][0]["request"]["body"]
    body["nested"] = {"api_key": HIDDEN}
    body["other"] = SECRET_KEY
    document["checksum"] = checksum(document["body"])
    path = write(tmp_path, document)

    assert lint(path) != 0
    assert cli.main(["scrub", str(path)]) == 0
    assert lint(path) == 0


def test_a_checksum_mismatch_is_an_error(tmp_path):
    path = write(tmp_path, cassette())
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["response"]["body"]["injected"] = True
    path.write_text(json.dumps(document), encoding="utf-8")
    assert lint(path) != 0


def test_a_truncated_file_is_an_error_not_a_pass(tmp_path):
    path = tmp_path / "broken.tape.json"
    path.write_text('{"format": "tapewright.cassette"', encoding="utf-8")
    assert lint(path) != 0
