"""A-4.4-04: `lint` must not call a cassette safe that can replay the wrong tenant.

The audited reproduction: a legacy cassette whose URL credential had been masked
printed ``ok`` and exited 0 at the default policy, while replaying a *different*
credential against it served the recorded response. Every case below records the
exact return code, stdout and stderr, because the contract is the CLI's observable
behaviour and not the helper it happens to call.

The four guarantees are deliberately separated here, because conflating them was
part of the original defect:

* **parsed** — the file is a well-formed cassette;
* **linted** — no configured policy violation was detected;
* **verified** — the checksum matches (``tapewright verify``);
* **replay-safe** — no ambiguous interaction can serve the wrong response.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import _FORMAT, Tapewright, checksum, fingerprint

KEY = "lint-policy-test-key-0123456789abcdef"


def run(capsys, *args: str) -> tuple[int, str, str]:
    code = main(list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def legacy(tmp_path: Path, request: dict, *, name: str = "legacy.tape.json") -> Path:
    """A pre-marker cassette, exactly as an older build wrote it."""
    redactor = Config.from_env().redactor()
    stored = redactor.value(request)
    key = fingerprint(stored, [{}])
    body = {
        "meta": {"created_at": "2026-01-01T00:00:00Z", "provenance": {"api": "https://h"}},
        "interactions": [
            {
                "cache_key": key,
                "request": stored,
                "response": {"status": 200, "headers": {}, "body": {"answer": "LEGACY"}},
            }
        ],
    }
    path = tmp_path / name
    path.write_text(
        json.dumps(
            {"format": _FORMAT, "schema_version": 1, "checksum": checksum(body), "body": body}
        ),
        encoding="utf-8",
    )
    return path


@pytest.fixture(autouse=True)
def _unkeyed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)


# ---------------------------------------------------------------------------
# Legacy ambiguous
# ---------------------------------------------------------------------------


def test_default_lint_fails_a_legacy_partially_redacted_cassette(tmp_path, capsys) -> None:
    """The audited defect, at the default policy."""
    path = legacy(tmp_path, {"path": "/x", "u": "https://h/x?api_key=AAA"})
    code, out, err = run(capsys, "lint", str(path))
    assert code == 1
    assert "error" in out
    assert "replay can return the wrong response" in out
    # The report names a location, never a credential.
    assert "AAA" not in out + err
    assert "credential redaction detected at:" in out
    assert "u" in out.split("credential redaction detected at:")[1].splitlines()[0]


def test_fail_on_error_fails_a_legacy_partially_redacted_cassette(tmp_path, capsys) -> None:
    path = legacy(tmp_path, {"path": "/x", "u": "https://h/x?api_key=AAA"})
    code, out, _ = run(capsys, "lint", "--fail-on", "error", str(path))
    assert code == 1
    assert "error" in out


def test_fail_on_any_fails_a_legacy_partially_redacted_cassette(tmp_path, capsys) -> None:
    path = legacy(tmp_path, {"path": "/x", "u": "https://h/x?api_key=AAA"})
    code, out, _ = run(capsys, "lint", "--fail-on", "any", str(path))
    assert code == 1
    assert "error" in out


def test_a_legacy_whole_masked_cassette_is_also_an_error(tmp_path, capsys) -> None:
    path = legacy(tmp_path, {"path": "/x", "api_key": "AAA"})
    code, out, _ = run(capsys, "lint", str(path))
    assert code == 1
    assert "error" in out


# ---------------------------------------------------------------------------
# Legacy ordinary: no new noise
# ---------------------------------------------------------------------------


def test_a_legacy_ordinary_cassette_still_passes_cleanly(tmp_path, capsys) -> None:
    """The whole point of the policy change is to be *precise*, not loud."""
    path = legacy(tmp_path, {"path": "/x", "body": {"model": "m", "input": "hello"}})
    code, out, err = run(capsys, "lint", "--fail-on", "any", str(path))
    assert code == 0, (out, err)
    assert "ok" in out


class _NullTransport:
    def post_json(self, path, body, headers):  # pragma: no cover - never called
        raise AssertionError("no transport call expected")


# ---------------------------------------------------------------------------
# Keyed cassette
# ---------------------------------------------------------------------------


def test_a_keyed_cassette_with_a_credential_lints_clean(tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    tape = Tapewright("k", config=Config(dir=tmp_path, mode="record"))
    tape.provenance = {"api": "https://h", "model": "m"}
    tape.record(request={"path": "/x", "u": "https://h/x?api_key=AAA"}, response_body={"a": 1})
    path = tape.commit()
    assert path is not None
    code, out, err = run(capsys, "lint", "--fail-on", "any", str(path))
    assert code == 0, (out, err)
    assert "ok" in out


# ---------------------------------------------------------------------------
# Malformed input
# ---------------------------------------------------------------------------


def test_a_malformed_cassette_is_an_error_naming_the_problem(tmp_path, capsys) -> None:
    path = tmp_path / "broken.tape.json"
    path.write_text("{not json", encoding="utf-8")
    code, out, err = run(capsys, "lint", str(path))
    assert code == 1
    assert "error" in (out + err)


def test_a_non_cassette_json_document_is_an_error(tmp_path, capsys) -> None:
    path = tmp_path / "other.json"
    path.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    code, out, err = run(capsys, "lint", str(path))
    assert code == 1
    assert "not a tapewright cassette" in (out + err)


def test_a_checksum_mismatch_is_an_error(tmp_path, capsys) -> None:
    path = legacy(tmp_path, {"path": "/x", "body": {"i": 1}})
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["response"]["body"]["answer"] = "tampered"
    path.write_text(json.dumps(document), encoding="utf-8")
    code, out, _ = run(capsys, "lint", str(path))
    assert code == 1
    assert "checksum" in out


def test_verify_and_lint_answer_different_questions(tmp_path, capsys) -> None:
    """Integrity is not replay safety, and the CLI must not conflate them."""
    # A checksum-valid cassette that is NOT replay-safe.
    unsafe = legacy(tmp_path, {"path": "/x", "u": "https://h/x?api_key=AAA"}, name="a.json")
    verify_code, _, _ = run(capsys, "verify", str(unsafe))
    lint_code, _, _ = run(capsys, "lint", str(unsafe))
    assert verify_code == 0, "the file is intact"
    assert lint_code == 1, "…and still unsafe to replay"
