"""`tapewright scrub` must sanitise the whole cassette, and say so honestly.

Regression suite for the 0.2.1 finding: `_cmd_scrub` iterated
``cassette.interactions`` and nothing else. A cassette whose secrets were all in
``tool_calls`` was reported as successfully re-scrubbed, and every secret stayed.

The tests drive the real CLI entry point, not the helper it calls, because the
defect was in the command's reporting as much as its coverage — it claimed
success it had not achieved.
"""

from __future__ import annotations

import json
from pathlib import Path

from tapewright import cli
from tapewright.core import checksum

SECRET_KEY = "sk-proj-SCRUB1234567890abcdefghijklmnop"
SECRET_EMAIL = "scrub-victim@example.com"
SECRET_GITHUB = "ghp_" + "C" * 36


def build_document(*, interactions: bool = True, tool_calls: bool = True) -> dict:
    body: dict = {"meta": {"provenance": {"api": "x", "model": "grok-4.7"}}, "interactions": []}
    if interactions:
        body["interactions"] = [
            {
                "cache_key": "k" * 64,
                "request": {"path": "/responses", "body": {"input": f"mail {SECRET_EMAIL}"}},
                "response": {"status": 200, "body": {"text": f"reply to {SECRET_EMAIL}"}},
            }
        ]
    if tool_calls:
        body["tool_calls"] = [
            {
                "name": "charge",
                "arguments": {"token": SECRET_KEY},
                "result": {"receipt": SECRET_KEY},
                "ok": True,
                "duration_ms": 1,
                "signature": "s",
            },
            {
                "name": "boom",
                "arguments": {},
                "result": None,
                "ok": False,
                "error": f"RuntimeError: 401 for {SECRET_EMAIL} using {SECRET_GITHUB}",
                "error_type": "RuntimeError",
                "duration_ms": 1,
                "signature": "t",
            },
        ]
    return {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "checksum": checksum(body),
        "body": body,
    }


def write(tmp_path: Path, document: dict, name: str = "leaky.tape.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Coverage: every section
# ---------------------------------------------------------------------------


def test_scrub_removes_a_secret_from_an_interaction_request(tmp_path, capsys):
    path = write(tmp_path, build_document(tool_calls=False))
    assert cli.main(["scrub", str(path)]) == 0
    assert SECRET_EMAIL not in json.dumps(json.loads(path.read_text())["body"]["interactions"])


def test_scrub_removes_a_secret_from_an_interaction_response(tmp_path):
    path = write(tmp_path, build_document(tool_calls=False))
    cli.main(["scrub", str(path)])
    assert SECRET_EMAIL not in json.dumps(json.loads(path.read_text())["body"]["interactions"])


def test_scrub_removes_a_secret_from_tool_arguments(tmp_path):
    path = write(tmp_path, build_document(interactions=False))
    cli.main(["scrub", str(path)])
    calls = json.loads(path.read_text())["body"]["tool_calls"]
    assert SECRET_KEY not in json.dumps(calls[0]["arguments"])


def test_scrub_removes_a_secret_from_a_tool_result(tmp_path):
    path = write(tmp_path, build_document(interactions=False))
    cli.main(["scrub", str(path)])
    calls = json.loads(path.read_text())["body"]["tool_calls"]
    assert SECRET_KEY not in json.dumps(calls[0]["result"])


def test_scrub_removes_a_secret_from_a_tool_error(tmp_path):
    path = write(tmp_path, build_document(interactions=False))
    cli.main(["scrub", str(path)])
    error = json.loads(path.read_text())["body"]["tool_calls"][1]["error"]
    assert SECRET_EMAIL not in error
    assert SECRET_GITHUB not in error
    assert "401" in error, "the diagnostic survives"


def test_scrub_leaves_no_secret_anywhere_in_the_file(tmp_path):
    """The end-to-end assertion: read the whole file as text."""
    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    text = path.read_text(encoding="utf-8")
    for secret in (SECRET_KEY, SECRET_EMAIL, SECRET_GITHUB):
        assert secret not in text


# ---------------------------------------------------------------------------
# Reporting honesty
# ---------------------------------------------------------------------------


def test_scrub_reports_findings_it_actually_found(tmp_path, capsys):
    """Tool-call findings must appear in the report, not just interaction ones."""
    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    out = capsys.readouterr().out
    assert "finding(s)" in out
    assert "tool" in out.lower() or "arguments" in out.lower()


def test_scrub_counts_tool_calls_in_its_summary(tmp_path, capsys):
    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    out = capsys.readouterr().out
    assert "2 tool call(s)" in out


def test_scrub_exits_zero_when_the_file_is_actually_clean(tmp_path):
    path = write(tmp_path, build_document())
    assert cli.main(["scrub", str(path)]) == 0
    # Re-scan: nothing should remain.
    assert cli.main(["scrub", "--check", str(path)]) == 0


def test_scrub_check_reports_would_sanitise_and_writes_nothing(tmp_path, capsys):
    path = write(tmp_path, build_document())
    before = path.read_text(encoding="utf-8")
    assert cli.main(["scrub", "--check", str(path)]) == 0
    assert "would be sanitised" in capsys.readouterr().out
    assert path.read_text(encoding="utf-8") == before


def test_scrub_on_a_clean_file_says_it_is_clean(tmp_path, capsys):
    document = build_document(interactions=True, tool_calls=False)
    document["body"]["interactions"][0]["request"]["body"]["input"] = "nothing secret here"
    document["body"]["interactions"][0]["response"]["body"]["text"] = "still nothing"
    document["checksum"] = checksum(document["body"])
    path = write(tmp_path, document)
    assert cli.main(["scrub", "--check", str(path)]) == 0
    assert "already clean" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Idempotence and structural integrity
# ---------------------------------------------------------------------------


def test_scrubbing_twice_is_idempotent(tmp_path):
    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    once = path.read_text(encoding="utf-8")
    cli.main(["scrub", str(path)])
    assert path.read_text(encoding="utf-8") == once


def test_scrub_re_seals_the_checksum(tmp_path):
    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["checksum"] == checksum(document["body"])


def test_the_scrubbed_cassette_still_loads(tmp_path):
    from tapewright import Cassette

    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    cassette = Cassette.load(path)  # verifies the checksum on the way in
    assert len(cassette.tool_calls) == 2


def test_scrub_does_not_leave_a_partial_file(tmp_path):
    """The write goes through a temp file and os.replace."""
    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith(".tapewright-")]
    assert not leftovers, f"temporary files left behind: {leftovers}"


# ---------------------------------------------------------------------------
# Bad input
# ---------------------------------------------------------------------------


def test_scrub_refuses_a_file_that_is_not_json(tmp_path, capsys):
    path = tmp_path / "broken.tape.json"
    path.write_text("{not json", encoding="utf-8")
    assert cli.main(["scrub", str(path)]) != 0
    assert "not valid JSON" in capsys.readouterr().err


def test_scrub_refuses_a_non_cassette(tmp_path, capsys):
    path = tmp_path / "other.json"
    path.write_text('{"hello": "world"}', encoding="utf-8")
    assert cli.main(["scrub", str(path)]) != 0
    assert "not a tapewright cassette" in capsys.readouterr().err


def test_scrub_refuses_a_missing_file(tmp_path, capsys):
    assert cli.main(["scrub", str(tmp_path / "nope.tape.json")]) != 0


def test_scrub_does_not_print_secret_values(tmp_path, capsys):
    """The report says *where*, never *what* — a report is often pasted into CI logs."""
    path = write(tmp_path, build_document())
    cli.main(["scrub", str(path)])
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    for secret in (SECRET_KEY, SECRET_EMAIL, SECRET_GITHUB):
        assert secret not in combined


def test_a_signed_cassette_remains_signed_after_scrubbing(tmp_path, monkeypatch):
    from tapewright.integrity import sign_document, verify_document

    monkeypatch.setenv("TAPEWRIGHT_MAC_KEY", "test-key-not-a-real-secret")
    document = build_document()
    sign_document(document, b"test-key-not-a-real-secret")
    path = write(tmp_path, document)

    cli.main(["scrub", str(path)])
    rescanned = json.loads(path.read_text(encoding="utf-8"))
    status = verify_document(rescanned, key=b"test-key-not-a-real-secret")
    assert status.authentic, "scrub must re-sign with the configured key"
