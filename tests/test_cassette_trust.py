"""F-03 and F-04: cassette trust must not be forgeable or launderable.

These two findings are about the same failure of imagination: a command that
answers "is this cassette trustworthy?" gave a reassuring answer it had not
earned.

* **F-03** — ``sign --check`` reported ``authenticated (HMAC-SHA256 verified)``
  for a file whose body no longer matched its stored checksum. The HMAC covers
  the checksum *field*, so a stale checksum with an untouched MAC verified
  perfectly while the body was wrong. An HMAC over stale metadata is not
  evidence that the cassette is sound.
* **F-04** — ``scrub`` rewrote a tampered cassette, recomputed the checksum and
  dropped the ``mac``, turning a file that failed ``verify`` into one that
  passed it. That is laundering: it destroys the tamper evidence the signature
  existed to provide.

The tests below fix the *semantics*, not just the exit codes. Both commands must
agree about the same file, and neither may claim more than it established.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import Tapewright, checksum
from tapewright.integrity import (
    IntegrityStatus,
    compute_mac,
    sign_document,
    verify_document,
)
from tests.conftest import message

KEY = "0" * 64
OTHER_KEY = "1" * 64


# --------------------------------------------------------------------------
# fixtures and helpers
# --------------------------------------------------------------------------


def cassette(tmp_path: Path, name: str = "trust") -> Path:
    tape = Tapewright(name, config=Config(dir=tmp_path, mode="record"))
    tape.provenance = {"api": "https://api.x.ai/v1", "model": "grok-4.7", "style": "responses"}
    tape.record(
        request={"path": "/responses", "body": {"model": "grok-4.7", "input": "hi"}},
        response_body=message("hello"),
    )
    path = tape.commit()
    assert path is not None
    return path


def document_of(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def status_of(path: Path, key: bytes | None) -> IntegrityStatus:
    """Verify a file the way the CLI does: checksum evaluated, never assumed."""
    document = document_of(path)
    stored, body = document.get("checksum"), document.get("body")
    ok = isinstance(stored, str) and isinstance(body, dict) and stored == checksum(body)
    return verify_document(document, key=key, checksum_valid=ok)


def write(path: Path, document: dict) -> None:
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")


def tamper_body(document: dict) -> None:
    """Change the body without touching the checksum: a stale-checksum file."""
    interactions = document["body"]["interactions"]
    interactions[0]["response"]["body"]["output"][0]["content"][0]["text"] = "EDITED"


def reseal(document: dict) -> None:
    """Recompute the checksum so the body/checksum pair is consistent again."""
    document["checksum"] = checksum(document["body"])


@pytest.fixture
def signed_key(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("TAPEWRIGHT_MAC_KEY", KEY)
    return KEY


# --------------------------------------------------------------------------
# F-03: sign/verify must not confuse a signature with a sound cassette
# --------------------------------------------------------------------------


def test_correct_checksum_and_correct_mac_is_authenticated(tmp_path: Path, signed_key: str):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    assert main(["verify", str(path)]) == 0
    assert main(["sign", "--check", str(path)]) == 0

    status = status_of(path, signed_key.encode())
    assert status.checksum_valid and status.authentic


def test_stale_checksum_with_valid_mac_is_not_authenticated(tmp_path: Path, signed_key: str):
    """The core of F-03: the MAC still matches, but the cassette is corrupt.

    The MAC is computed over the checksum field, which was never updated, so it
    verifies. Reporting that as 'authenticated' claims the *contents* are sound
    when they are not.
    """
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0

    document = document_of(path)
    stale_mac = document["mac"]["value"]  # unchanged by the edit below
    tamper_body(document)
    write(path, document)

    status = status_of(path, signed_key.encode())
    assert document_of(path)["mac"]["value"] == stale_mac, "MAC field untouched"
    assert status.mac_valid is True, "the MAC does indeed still verify"
    assert status.checksum_valid is False
    assert not status.authentic, "a valid MAC over stale metadata is not authenticity"
    assert not status.satisfied


def test_sign_check_rejects_a_stale_checksum(tmp_path: Path, signed_key: str, capsys):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    document = document_of(path)
    tamper_body(document)
    write(path, document)

    assert main(["sign", "--check", str(path)]) == 1
    out = capsys.readouterr()
    assert "CORRUPT" in out.out
    assert "authenticated" not in out.out.lower()


def test_verify_rejects_a_stale_checksum(tmp_path: Path, signed_key: str):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    document = document_of(path)
    tamper_body(document)
    write(path, document)

    assert main(["verify", str(path)]) == 1


def test_sign_check_and_verify_agree(tmp_path: Path, signed_key: str):
    """Two commands must not disagree about the same file."""
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    document = document_of(path)
    tamper_body(document)
    write(path, document)

    assert main(["sign", "--check", str(path)]) == main(["verify", str(path)]) == 1


def test_modified_body_with_recomputed_checksum_but_old_mac_is_forged(
    tmp_path: Path, signed_key: str
):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    document = document_of(path)
    tamper_body(document)
    reseal(document)  # attacker fixes the checksum but cannot forge the MAC
    write(path, document)

    status = status_of(path, signed_key.encode())
    assert status.checksum_valid is True
    assert status.mac_valid is False
    assert not status.authentic
    assert main(["verify", str(path)]) == 1
    assert main(["sign", "--check", str(path)]) == 1


def test_missing_mac_is_unsigned_not_authenticated(tmp_path: Path, signed_key: str):
    path = cassette(tmp_path)
    document = document_of(path)
    document.pop("mac", None)
    reseal(document)
    write(path, document)

    status = status_of(path, signed_key.encode())
    assert status.mac_present is False
    assert not status.authentic
    assert "unsigned" in status.describe()
    # Unsigned is acceptable in lenient mode, so verify should pass.
    assert main(["verify", str(path)]) == 0


def test_malformed_mac_is_rejected(tmp_path: Path, signed_key: str):
    path = cassette(tmp_path)
    document = document_of(path)
    document["mac"] = {"algorithm": "hmac-sha256", "value": "not-a-hex-digest"}
    reseal(document)
    write(path, document)

    status = status_of(path, signed_key.encode())
    assert status.mac_present is True
    assert status.mac_valid is False
    assert main(["verify", str(path)]) == 1


def test_unknown_mac_algorithm_is_rejected(tmp_path: Path):
    path = cassette(tmp_path)
    document = document_of(path)
    document["mac"] = {"algorithm": "md5-someday", "value": "ab" * 32}
    reseal(document)
    write(path, document)

    status = verify_document(document_of(path), key=b"k")
    assert status.mac_valid is False


def test_wrong_key_is_reported_as_forged(tmp_path: Path, signed_key: str):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0

    status = status_of(path, OTHER_KEY.encode())
    assert status.mac_valid is False
    assert "FORGED" in status.describe()


def test_no_key_does_not_claim_authentication(tmp_path: Path):
    path = cassette(tmp_path)
    sign_document(document_of(path), KEY.encode())
    document = document_of(path)
    document["mac"] = {"algorithm": "hmac-sha256", "value": compute_mac(document["checksum"], b"k")}
    reseal(document)
    write(path, document)

    status = status_of(path, None)
    assert status.mac_present is True
    assert status.mac_valid is None
    assert not status.authentic
    assert "not verified" in status.describe()


def test_compute_mac_binds_the_checksum_to_the_key():
    mac_a = compute_mac("abc", b"key-a")
    mac_b = compute_mac("abc", b"key-b")
    assert mac_a != mac_b
    assert compute_mac("abc", b"key-a") == mac_a


def test_empty_key_is_refused():
    from tapewright.errors import TapewrightError

    with pytest.raises(TapewrightError):
        compute_mac("abc", b"")


def test_integrity_status_truth_table():
    """Pin the four states so a future edit cannot quietly widen 'authentic'."""
    clean = IntegrityStatus(
        checksum_valid=True, mac_present=True, mac_valid=True, mac_required=False
    )
    stale = IntegrityStatus(
        checksum_valid=False, mac_present=True, mac_valid=True, mac_required=False
    )
    forged = IntegrityStatus(
        checksum_valid=True, mac_present=True, mac_valid=False, mac_required=False
    )
    unsigned = IntegrityStatus(
        checksum_valid=True, mac_present=False, mac_valid=None, mac_required=False
    )

    assert clean.authentic and clean.satisfied
    assert not stale.authentic and not stale.satisfied
    assert not forged.authentic and not forged.satisfied
    assert not unsigned.authentic and unsigned.satisfied


# --------------------------------------------------------------------------
# F-04: scrub must never launder tampering or discard a signature
# --------------------------------------------------------------------------


def test_scrub_refuses_a_tampered_unsigned_cassette(tmp_path: Path, capsys):
    path = cassette(tmp_path)
    document = document_of(path)
    tamper_body(document)
    write(path, document)
    original = path.read_bytes()

    assert main(["scrub", str(path)]) == 1
    assert path.read_bytes() == original
    assert "launder" in capsys.readouterr().err


def test_scrub_refuses_a_tampered_signed_cassette(tmp_path: Path, signed_key: str, capsys):
    """The demonstrated exploit: sign, tamper, scrub, then verify passes."""
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    document = document_of(path)
    tamper_body(document)
    write(path, document)
    original = path.read_bytes()

    assert main(["verify", str(path)]) == 1, "the file is detectably tampered"
    assert main(["scrub", str(path)]) == 1, "so scrub must refuse it"
    assert path.read_bytes() == original
    assert "mac" in document_of(path), "the signature must survive a refused scrub"
    assert main(["verify", str(path)]) == 1, "and it must still fail afterwards"
    assert "launder" in capsys.readouterr().err


def test_scrub_refuses_a_signed_cassette_without_the_key(tmp_path: Path, signed_key: str, capsys):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    original = path.read_bytes()

    os.environ.pop("TAPEWRIGHT_MAC_KEY", None)
    assert main(["scrub", str(path)]) == 1
    assert path.read_bytes() == original
    assert "signed" in capsys.readouterr().err


def test_scrub_refuses_a_signed_cassette_with_the_wrong_key(
    tmp_path: Path, signed_key: str, monkeypatch: pytest.MonkeyPatch, capsys
):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    original = path.read_bytes()

    monkeypatch.setenv("TAPEWRIGHT_MAC_KEY", OTHER_KEY)
    assert main(["scrub", str(path)]) == 1
    assert path.read_bytes() == original
    assert "MAC" in capsys.readouterr().err


def test_scrub_accepts_a_valid_signed_cassette(tmp_path: Path, signed_key: str):
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    assert main(["scrub", str(path)]) == 0
    # The rewrite re-signs with the key in force, so it stays authentic.
    document = document_of(path)
    assert "mac" in document
    status = verify_document(document, key=KEY.encode())
    assert status.authentic, "re-signing must produce a genuinely valid signature"


def test_scrub_accepts_a_valid_unsigned_cassette(tmp_path: Path):
    path = cassette(tmp_path)
    assert main(["scrub", str(path)]) == 0
    assert main(["verify", str(path)]) == 0


def test_scrub_drops_a_mac_when_no_key_is_configured_but_re_signs_when_it_is(
    tmp_path: Path, signed_key: str
):
    """A scrub that legitimately rewrites must not leave a stale signature.

    When the key is present the rewrite re-signs; a cassette must never keep a
    MAC computed over content that has since changed.
    """
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    before = document_of(path)["mac"]["value"]
    assert main(["scrub", str(path)]) == 0
    after = document_of(path).get("mac", {}).get("value")
    assert after is not None, "re-signed"
    assert after == before, "content unchanged, so the MAC is legitimately identical"


def test_scrub_with_no_findings_still_produces_a_valid_cassette(tmp_path: Path):
    path = cassette(tmp_path)
    assert main(["scrub", str(path), "--check"]) == 0
    assert main(["scrub", str(path)]) == 0
    assert main(["verify", str(path)]) == 0


def test_scrub_check_does_not_write_and_does_not_launder(tmp_path: Path):
    path = cassette(tmp_path)
    document = document_of(path)
    tamper_body(document)
    write(path, document)
    original = path.read_bytes()

    # --check is a dry run, but it must not report success on a corrupt file
    # either: it is still asking "can this be scrubbed".
    assert main(["scrub", str(path), "--check"]) == 1
    assert path.read_bytes() == original


def test_scrub_still_removes_secrets_from_a_sound_cassette(tmp_path: Path, capsys):
    """The guard must not stop scrub doing its actual job."""
    path = cassette(tmp_path)
    document = document_of(path)
    interaction = document["body"]["interactions"][0]
    interaction["response"]["body"]["output"][0]["content"][0]["text"] = (
        "token sk-abcdefghijklmnopqrstuvwxyz0123"
    )
    reseal(document)
    write(path, document)

    assert main(["scrub", str(path)]) == 0
    text = path.read_text(encoding="utf-8")
    assert "sk-abcdefghijklmnopqrstuvwxyz0123" not in text
    assert main(["verify", str(path)]) == 0
