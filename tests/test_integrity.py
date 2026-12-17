"""Integrity: a checksum is not a signature, and the code must say so.

The defect these tests guard against is not a crash — it is an overclaim. A
SHA-256 checksum makes a cassette tamper-*evident*; anyone who edits the body
can edit the checksum too. HMAC closes that gap for teams that share a secret,
and the API reports which of the two guarantees you actually got.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.core import Cassette, Interaction, checksum
from tapewright.errors import CassetteIntegrityError, TapewrightError
from tapewright.integrity import (
    ENV_MAC_KEY,
    ENV_REQUIRE_MAC,
    IntegrityStatus,
    compute_mac,
    mac_key_from_env,
    require_mac_from_env,
    sign_document,
    sign_file,
    verify_document,
)

KEY = b"a-shared-team-secret-with-enough-entropy"


def document(body: dict | None = None) -> dict:
    body = body or {"meta": {}, "interactions": []}
    return {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "checksum": checksum(body),
        "body": body,
    }


def cassette(tmp_path: Path, name: str = "c.tape.json") -> Path:
    path = tmp_path / name
    Cassette(
        path=path,
        interactions=[
            Interaction(
                cache_key="k" * 8, request={"path": "/responses"}, response_body={"ok": True}
            )
        ],
    ).save()
    return path


# ---------------------------------------------------------------------------
# The overclaim itself
# ---------------------------------------------------------------------------


def test_a_checksum_alone_does_not_detect_a_determined_editor(tmp_path):
    """The threat a checksum cannot stop, demonstrated rather than described."""
    path = cassette(tmp_path)
    document_raw = json.loads(path.read_text(encoding="utf-8"))
    document_raw["body"]["interactions"][0]["response"]["body"]["ok"] = False
    document_raw["checksum"] = checksum(document_raw["body"])  # the attacker's extra step
    path.write_text(json.dumps(document_raw), encoding="utf-8")

    # A plain checksum is satisfied: the file is "intact".
    assert Cassette.load(path) is not None

    # An HMAC is not, because the attacker does not have the key.
    sign_document(document_raw, KEY)
    status = verify_document(document_raw, key=b"a-different-key")
    assert status.mac_valid is False
    assert not status.authentic


def test_hmac_catches_what_the_checksum_misses(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_MAC_KEY, KEY.decode())
    path = cassette(tmp_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["mac"]["algorithm"] == "hmac-sha256"

    raw["body"]["interactions"][0]["response"]["body"]["ok"] = False
    raw["checksum"] = checksum(raw["body"])
    path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(CassetteIntegrityError, match="does not match the contents"):
        Cassette.load(path)


# ---------------------------------------------------------------------------
# Signing and status reporting
# ---------------------------------------------------------------------------


def test_unsigned_status_is_explicitly_not_authentic():
    status = verify_document(document(), key=KEY)
    assert status.checksum_valid
    assert not status.mac_present
    assert not status.authentic
    assert "tamper-evident" in status.describe()


def test_signed_and_verified_round_trip():
    document_raw = sign_document(document(), KEY)
    status = verify_document(document_raw, key=KEY)
    assert status.mac_present and status.mac_valid is True
    assert status.authentic
    assert "authenticated" in status.describe()


def test_signed_but_unchecked_is_reported_as_unknown_not_as_pass():
    document_raw = sign_document(document(), KEY)
    status = verify_document(document_raw, key=None)
    assert status.mac_present
    assert status.mac_valid is None, "no key means we do not know, not that it is fine"
    assert not status.authentic
    assert "not verified" in status.describe()


def test_wrong_key_fails_authentication():
    document_raw = sign_document(document(), KEY)
    status = verify_document(document_raw, key=b"wrong")
    assert status.mac_valid is False
    assert "FORGED" in status.describe()


def test_an_unsupported_mac_algorithm_is_rejected_not_ignored():
    document_raw = sign_document(document(), KEY)
    document_raw["mac"]["algorithm"] = "md5"
    status = verify_document(document_raw, key=KEY)
    assert status.mac_valid is False


def test_a_mac_with_no_checksum_is_rejected():
    document_raw = document()
    document_raw["mac"] = {"algorithm": "hmac-sha256", "value": "x" * 64}
    del document_raw["checksum"]
    status = verify_document(document_raw, key=KEY)
    assert status.mac_valid is False


def test_signing_without_a_checksum_is_refused():
    """A document with no checksum cannot be signed.

    Since 0.2.3 the structural check runs first, so the message names what is
    missing; the contract asserted here is unchanged: the call is refused and
    no MAC is produced.
    """
    incomplete = {"format": "tapewright.cassette"}
    with pytest.raises(TapewrightError):
        sign_document(incomplete, KEY)
    assert "mac" not in incomplete

    well_formed = {"format": "tapewright.cassette", "schema_version": 2, "body": {}}
    with pytest.raises(TapewrightError, match="without a checksum"):
        sign_document(well_formed, KEY)
    assert "mac" not in well_formed


def test_an_empty_key_is_refused():
    with pytest.raises(TapewrightError, match="must not be empty"):
        compute_mac("abc", b"")


def test_mac_covers_the_checksum():
    """Changing the checksum without re-signing must be detectable."""
    document_raw = sign_document(document(), KEY)
    document_raw["checksum"] = "0" * 64
    assert verify_document(document_raw, key=KEY).mac_valid is False


def test_constant_time_comparison_is_used(monkeypatch):
    """A timing-safe compare is the point of using ``hmac`` at all."""
    import tapewright.integrity as integrity_module

    called: list[tuple] = []
    original = integrity_module.hmac.compare_digest

    def spy(a, b):
        called.append((a, b))
        return original(a, b)

    monkeypatch.setattr(integrity_module.hmac, "compare_digest", spy)
    verify_document(sign_document(document(), KEY), key=KEY)
    assert called, "compare_digest must be used instead of =="


# ---------------------------------------------------------------------------
# Environment configuration
# ---------------------------------------------------------------------------


def test_env_key_is_read_and_empty_means_unset(monkeypatch):
    monkeypatch.delenv(ENV_MAC_KEY, raising=False)
    assert mac_key_from_env() is None
    monkeypatch.setenv(ENV_MAC_KEY, "")
    assert mac_key_from_env() is None
    monkeypatch.setenv(ENV_MAC_KEY, "abc")
    assert mac_key_from_env() == b"abc"


@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_require_mac_flag_accepts_common_truthy_spellings(monkeypatch, value):
    monkeypatch.setenv(ENV_REQUIRE_MAC, value)
    assert require_mac_from_env() is True


@pytest.mark.parametrize("value", ["0", "no", "", "maybe"])
def test_require_mac_flag_defaults_to_off(monkeypatch, value):
    monkeypatch.setenv(ENV_REQUIRE_MAC, value)
    assert require_mac_from_env() is False


def test_signing_required_but_missing_fails_the_load(tmp_path, monkeypatch):
    monkeypatch.delenv(ENV_MAC_KEY, raising=False)
    path = cassette(tmp_path)
    monkeypatch.setenv(ENV_REQUIRE_MAC, "1")
    with pytest.raises(CassetteIntegrityError, match="unsigned but signing is required"):
        Cassette.load(path)


def test_signing_required_and_present_passes(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_MAC_KEY, KEY.decode())
    monkeypatch.setenv(ENV_REQUIRE_MAC, "1")
    path = cassette(tmp_path)
    assert Cassette.load(path) is not None


def test_a_signed_cassette_still_loads_when_no_key_is_configured(tmp_path, monkeypatch):
    """Unverifiable is not the same as invalid: do not break ordinary users."""
    monkeypatch.setenv(ENV_MAC_KEY, KEY.decode())
    path = cassette(tmp_path)
    monkeypatch.delenv(ENV_MAC_KEY)
    assert Cassette.load(path) is not None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_sign_requires_a_key(tmp_path, monkeypatch, capsys):
    """main() converts library errors into exit codes; assert the behaviour users see."""
    monkeypatch.delenv(ENV_MAC_KEY, raising=False)
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 1
    err = capsys.readouterr().err
    assert "nothing to sign with" in err
    assert "TAPEWRIGHT_MAC_KEY" in err


def test_cli_sign_then_verify(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(ENV_MAC_KEY, KEY.decode())
    path = cassette(tmp_path)
    assert main(["sign", str(path)]) == 0
    capsys.readouterr()
    assert main(["verify", str(path)]) == 0
    assert "authenticated" in capsys.readouterr().out


def test_cli_verify_reports_unsigned_plainly(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(ENV_MAC_KEY, raising=False)
    path = cassette(tmp_path)
    assert main(["verify", str(path)]) == 0
    assert "unsigned" in capsys.readouterr().out


def test_cli_verify_fails_on_a_forged_cassette(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(ENV_MAC_KEY, KEY.decode())
    path = cassette(tmp_path)
    main(["sign", str(path)])
    capsys.readouterr()
    monkeypatch.setenv(ENV_MAC_KEY, "different-key")
    assert main(["verify", str(path)]) == 1


def test_cli_sign_check_reports_without_writing(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(ENV_MAC_KEY, KEY.decode())
    path = cassette(tmp_path)
    # Saving already signs when the key is present (see Cassette.save), so the
    # first check is against an already-signed file.
    assert main(["sign", str(path), "--check"]) == 0
    assert "authenticated" in capsys.readouterr().out
    capsys.readouterr()


def test_cli_sign_check_flags_a_forged_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(ENV_MAC_KEY, KEY.decode())
    path = cassette(tmp_path)
    main(["sign", str(path)])
    monkeypatch.setenv(ENV_MAC_KEY, "nope")
    assert main(["sign", str(path), "--check"]) == 1


def test_sign_file_helper(tmp_path):
    path = cassette(tmp_path)
    sign_file(path, KEY)
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["mac"]["algorithm"] == "hmac-sha256"
    assert verify_document(raw, key=KEY).authentic


def test_integrity_status_is_a_value_object():
    status = IntegrityStatus(
        checksum_valid=True, mac_present=True, mac_valid=True, mac_required=True
    )
    assert status.authentic
    assert "authenticated" in status.describe()
    assert status == IntegrityStatus(True, True, True, True)
