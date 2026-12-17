"""Phase 4.1 N3 and N4: a recovery path that works, and signing that refuses.

**N3** — 0.2.2's documented recovery was impossible. The scrub hint and the docs
both said to delete the checksum and ``mac`` fields and run ``tapewright sign``,
and ``sign`` refused with ``cannot sign a cassette without a checksum``. The only
route left was hand-editing JSON, which is exactly how "the checksum proves the
file is intact" stops being true.

**N4** — ``sign_document`` accepted any document carrying a ``checksum`` string.
Given a *stale* checksum it wrote a fresh MAC over it, exited 0 and printed
"signed"; the next ``verify`` reported CORRUPT. A success line the following
command contradicts is worse than an error.

Test names state the defect each one prevents.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.core import checksum
from tapewright.errors import TapewrightError
from tapewright.integrity import compute_mac, sign_document

KEY = b"n3n4-test-key-0123456789abcdef"
STALE = "0" * 64


def valid_body() -> dict:
    return {"meta": {"note": "keep me"}, "interactions": [], "tool_calls": []}


def document(*, tamper_body: bool = False, mac: str | None = None) -> dict:
    body = valid_body()
    doc = {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "checksum": checksum(body),
        "body": body,
    }
    if mac is not None:
        doc["mac"] = {"algorithm": "hmac-sha256", "value": mac}
    if tamper_body:
        # The body moves and the checksum does not: the corruption N3 exists for.
        doc["body"] = dict(body, tool_calls=[{"name": "added-by-hand"}])
    return doc


def write(path: Path, doc: dict) -> Path:
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def run(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the real CLI in a subprocess.

    In-process ``main()`` would be faster, but the recovery path writes files and
    reads them back, and the point of these tests is what a user actually gets.
    """
    env = dict(os.environ, TAPEWRIGHT_MAC_KEY=KEY.decode())
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from tapewright.cli import main; sys.exit(main(sys.argv[1:]))",
            *args,
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
    )


ACK = "--acknowledge-unauthenticated"


@pytest.fixture(autouse=True)
def _mac_key(monkeypatch):
    """Every test here signs or verifies; the key is the point of both."""
    monkeypatch.setenv("TAPEWRIGHT_MAC_KEY", KEY.decode())
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)


# ---------------------------------------------------------------------------
# N4: sign refuses a document it cannot honestly attest to
# ---------------------------------------------------------------------------


def test_signing_a_stale_checksum_is_refused(tmp_path: Path) -> None:
    """0.2.2 exited 0 here, printing "signed", and verify then said CORRUPT."""
    path = write(tmp_path / "stale.tape.json", document(tamper_body=True))
    assert main(["sign", str(path)]) == 1
    # Nothing was written: the file still has its original (wrong) checksum.
    assert "mac" not in json.loads(path.read_text(encoding="utf-8"))


def test_the_refusal_points_at_the_command_that_works(tmp_path: Path, capsys) -> None:
    path = write(tmp_path / "stale.tape.json", document(tamper_body=True))
    assert main(["sign", str(path)]) == 1
    captured = capsys.readouterr()
    rendered = captured.out + captured.err
    assert "tapewright recover" in rendered, "the hint must name a command that exists"
    assert "cannot sign a cassette without a checksum" not in rendered


def test_signing_a_body_edited_after_signing_names_tampering(tmp_path: Path, capsys) -> None:
    """A valid MAC over a stale checksum means the body moved after signing."""
    doc = document(tamper_body=True)
    # Sign the *pre-tamper* document, then tamper: the MAC is real but stale.
    good = document()
    doc["mac"] = {"algorithm": "hmac-sha256", "value": compute_mac(good["checksum"], KEY)}
    path = write(tmp_path / "tampered.tape.json", doc)
    assert main(["sign", str(path)]) == 1
    rendered = capsys.readouterr()
    assert "modified after" in (rendered.out + rendered.err)


@pytest.mark.parametrize(
    ("label", "doc"),
    [
        ("not a cassette", {"hello": "world"}),
        ("wrong format", {"format": "something.else", "schema_version": 2, "body": {}}),
        (
            "body is not an object",
            {"format": "tapewright.cassette", "schema_version": 2, "body": []},
        ),
        ("no checksum", {"format": "tapewright.cassette", "schema_version": 2, "body": {}}),
        (
            "checksum of the wrong type",
            {"format": "tapewright.cassette", "schema_version": 2, "body": {}, "checksum": 5},
        ),
    ],
)
def test_structural_refusals(label: str, doc: dict) -> None:
    """Each of these used to reach the MAC computation or slip past it."""
    with pytest.raises(TapewrightError):
        sign_document(doc, KEY)
    assert "mac" not in doc, f"{label}: no MAC may be attached"


def test_a_document_that_is_not_a_cassette_is_refused_however_valid_it_looks() -> None:
    """The format gate must stand on its own.

    Every other structural rejection is caught downstream as a side effect -- a
    document with no body or no checksum fails the later checks anyway. This case
    is constructed so *only* the format check can reject it: the body is an
    object and the checksum matches it exactly. Without an explicit format gate
    `sign` would attach a MAC to arbitrary JSON and report success.
    """
    doc = {
        "format": "something.else",
        "schema_version": 2,
        "body": {"looks": "fine"},
        "checksum": checksum({"looks": "fine"}),
    }
    with pytest.raises(TapewrightError):
        sign_document(doc, KEY)
    assert "mac" not in doc


def test_signing_a_consistent_document_still_works(tmp_path: Path) -> None:
    path = write(tmp_path / "good.tape.json", document())
    assert main(["sign", str(path)]) == 0
    assert main(["verify", str(path)]) == 0
    assert "mac" in json.loads(path.read_text(encoding="utf-8"))


def test_the_success_line_is_earned(tmp_path: Path) -> None:
    """Success is printed only after the written file re-verifies from disk."""
    path = write(tmp_path / "good.tape.json", document())
    assert main(["sign", str(path)]) == 0
    assert main(["sign", "--check", str(path)]) == 0


# ---------------------------------------------------------------------------
# N3: the four recovery cases are separated
# ---------------------------------------------------------------------------


def test_case_1_corruption_without_a_mac_is_recoverable(tmp_path: Path) -> None:
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    target = tmp_path / "recovered.json"
    result = run(
        tmp_path,
        "recover",
        str(source),
        "--reason",
        "fixture updated",
        "--output",
        str(target),
        ACK,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert target.exists()
    assert main(["verify", str(target)]) == 0


def test_case_2_a_body_edited_after_signing_is_refused_by_default(tmp_path: Path) -> None:
    """The MAC proves the body moved after signing: that is tampering."""
    doc = document(tamper_body=True)
    doc["mac"] = {"algorithm": "hmac-sha256", "value": compute_mac(document()["checksum"], KEY)}
    source = write(tmp_path / "t.tape.json", doc)
    result = run(
        tmp_path,
        "recover",
        str(source),
        "--reason",
        "x",
        "--output",
        str(tmp_path / "out.json"),
        ACK,
    )
    assert result.returncode == 1
    assert not (tmp_path / "out.json").exists(), "a refusal must write nothing"
    assert "--accept-tampering" in result.stdout + result.stderr


def test_case_2_is_recoverable_with_an_explicit_override(tmp_path: Path) -> None:
    doc = document(tamper_body=True)
    doc["mac"] = {"algorithm": "hmac-sha256", "value": compute_mac(document()["checksum"], KEY)}
    source = write(tmp_path / "t.tape.json", doc)
    result = run(
        tmp_path,
        "recover",
        str(source),
        "--reason",
        "mine",
        "--output",
        str(tmp_path / "out.json"),
        ACK,
        "--accept-tampering",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert main(["verify", str(tmp_path / "out.json")]) == 0


def test_case_3_an_invalid_mac_is_dropped_not_carried_forward(tmp_path: Path) -> None:
    """A MAC that does not verify is evidence of nothing; keeping it lies."""
    source = write(tmp_path / "forged.tape.json", document(tamper_body=True, mac=STALE))
    target = tmp_path / "out.json"
    result = run(tmp_path, "recover", str(source), "--reason", "r", "--output", str(target), ACK)
    assert result.returncode == 0, result.stdout + result.stderr
    recovered = json.loads(target.read_text(encoding="utf-8"))
    assert "mac" not in recovered, "the rejected MAC must not survive"
    assert "NONE" in result.stdout, "the user must be told the result is unauthenticated"


def test_case_4_a_valid_cassette_is_left_alone(tmp_path: Path) -> None:
    source = write(tmp_path / "good.tape.json", document())
    assert main(["sign", str(source)]) == 0
    target = tmp_path / "out.json"
    result = run(tmp_path, "recover", str(source), "--reason", "r", "--output", str(target), ACK)
    assert result.returncode == 0
    assert not target.exists(), "there was nothing to recover, so nothing may be written"


def test_the_acknowledgement_is_mandatory(tmp_path: Path) -> None:
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    result = run(
        tmp_path, "recover", str(source), "--reason", "x", "--output", str(tmp_path / "out.json")
    )
    assert result.returncode != 0
    assert not (tmp_path / "out.json").exists()


def test_the_reason_is_mandatory(tmp_path: Path) -> None:
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    result = run(
        tmp_path,
        "recover",
        str(source),
        "--reason",
        "   ",
        "--output",
        str(tmp_path / "out.json"),
        ACK,
    )
    assert result.returncode != 0


def test_the_output_may_not_be_the_input(tmp_path: Path) -> None:
    """Recovery must never be an in-place rewrite, including via a symlink."""
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    before = source.read_bytes()
    result = run(tmp_path, "recover", str(source), "--reason", "x", "--output", str(source), ACK)
    assert result.returncode != 0
    assert source.read_bytes() == before, "the input must be byte-identical after a refusal"

    link = tmp_path / "link.json"
    link.symlink_to(source)
    result = run(tmp_path, "recover", str(source), "--reason", "x", "--output", str(link), ACK)
    assert result.returncode != 0
    assert source.read_bytes() == before


def test_an_existing_output_needs_force(tmp_path: Path) -> None:
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    target = write(tmp_path / "existing.json", {"untouched": True})
    result = run(tmp_path, "recover", str(source), "--reason", "x", "--output", str(target), ACK)
    assert result.returncode != 0
    assert json.loads(target.read_text(encoding="utf-8")) == {"untouched": True}

    result = run(
        tmp_path, "recover", str(source), "--reason", "x", "--output", str(target), ACK, "--force"
    )
    assert result.returncode == 0


def test_the_output_records_what_happened_and_that_it_is_unauthenticated(tmp_path: Path) -> None:
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    original_checksum = json.loads(source.read_text(encoding="utf-8"))["checksum"]
    target = tmp_path / "out.json"
    assert (
        run(
            tmp_path,
            "recover",
            str(source),
            "--reason",
            "endpoint renamed",
            "--output",
            str(target),
            ACK,
        ).returncode
        == 0
    )

    recovered = json.loads(target.read_text(encoding="utf-8"))
    marker = recovered["body"]["meta"]["recovery"]
    assert marker["reason"] == "endpoint renamed"
    assert marker["source_checksum"] == original_checksum
    assert marker["authenticated_before"] is False
    assert marker["recovered_at"]
    assert "note" in recovered["body"]["meta"], "existing metadata must be preserved"


def test_the_recovered_file_is_schema_and_checksum_valid(tmp_path: Path) -> None:
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    target = tmp_path / "out.json"
    assert (
        run(
            tmp_path, "recover", str(source), "--reason", "x", "--output", str(target), ACK
        ).returncode
        == 0
    )
    recovered = json.loads(target.read_text(encoding="utf-8"))
    assert recovered["format"] == "tapewright.cassette"
    assert recovered["schema_version"] == 2
    assert recovered["checksum"] == checksum(recovered["body"]), "the checksum must describe it"
    assert main(["verify", str(target)]) == 0
    assert main(["lint", str(target)]) == 0


def test_the_input_is_untouched_by_a_successful_recovery(tmp_path: Path) -> None:
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    before = source.read_bytes()
    assert (
        run(
            tmp_path,
            "recover",
            str(source),
            "--reason",
            "x",
            "--output",
            str(tmp_path / "out.json"),
            ACK,
        ).returncode
        == 0
    )
    assert source.read_bytes() == before


def test_recover_is_not_reachable_from_scrub_or_sign(tmp_path: Path) -> None:
    """The protection those commands carry must not acquire a bypass."""
    source = write(tmp_path / "a.tape.json", document(tamper_body=True))
    before = source.read_bytes()

    assert main(["scrub", str(source)]) == 1
    assert main(["sign", str(source)]) == 1
    assert source.read_bytes() == before, "neither command may rewrite the file"

    # And the hint from `scrub` names the command that works.
    result = run(tmp_path, "scrub", str(source))
    assert "tapewright recover" in result.stdout + result.stderr
