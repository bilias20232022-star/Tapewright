"""A signed-but-unverified cassette is not an authenticated one.

Regression suite for the 0.2.1 finding: with ``TAPEWRIGHT_REQUIRE_MAC=1`` and no
``TAPEWRIGHT_MAC_KEY``, ``tapewright verify`` printed
"signed, not verified (set TAPEWRIGHT_MAC_KEY to check)" and exited **0**, and
``Cassette.load`` accepted the file. Strict mode checked that a MAC was
*present*, not that it was *verified* — so an attacker who forged a cassette
could not be caught in any environment that lacked the key.

The distinction the tests enforce:

    unsigned                      no MAC at all
    signed, unverified            a MAC exists; no key to check it        <- was passing
    authenticated                 a MAC exists and matches
    forged                        a MAC exists and does not match
    unsupported                   a MAC with an algorithm we do not implement
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import Cassette, CassetteIntegrityError, cli
from tapewright.core import checksum
from tapewright.integrity import sign_document, verify_document

KEY = b"test-key-not-a-real-secret"
WRONG_KEY = b"a-different-test-key"
ENV_KEY = "TAPEWRIGHT_MAC_KEY"
ENV_REQUIRE = "TAPEWRIGHT_REQUIRE_MAC"


def make_document(*, sign: bool = False, key: bytes = KEY) -> dict:
    body = {
        "meta": {"provenance": {"api": "x", "model": "grok-4.7"}},
        "interactions": [],
        "tool_calls": [],
    }
    document = {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "checksum": checksum(body),
        "body": body,
    }
    if sign:
        sign_document(document, key)
    return document


def write(tmp_path: Path, document: dict, name: str = "c.tape.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv(ENV_KEY, raising=False)
    monkeypatch.delenv(ENV_REQUIRE, raising=False)


# ---------------------------------------------------------------------------
# The status model
# ---------------------------------------------------------------------------


def test_an_unsigned_document_is_unsigned():
    status = verify_document(make_document())
    assert status.mac_present is False
    assert status.satisfied, "unsigned is acceptable when strict mode is off"


def test_a_correctly_signed_document_is_authentic():
    status = verify_document(make_document(sign=True), key=KEY)
    assert status.authentic
    assert status.satisfied


def test_a_signed_document_with_the_wrong_key_is_forged():
    status = verify_document(make_document(sign=True), key=WRONG_KEY)
    assert status.mac_valid is False
    assert not status.satisfied


def test_a_signed_document_with_no_key_is_unverified():
    status = verify_document(make_document(sign=True), key=None)
    assert status.mac_valid is None
    assert status.unverified is True
    assert not status.authentic


def test_unverified_is_acceptable_when_strict_mode_is_off():
    status = verify_document(make_document(sign=True), key=None)
    assert status.satisfied, "lenient mode tolerates an uncheckable MAC"


def test_unverified_is_not_acceptable_when_strict_mode_is_on():
    """The regression. This returned satisfied=True before 0.2.1."""
    status = verify_document(make_document(sign=True), key=None, required=True)
    assert not status.satisfied
    assert "could not be verified" in (status.failure() or "")


def test_an_unsupported_algorithm_is_a_failure():
    document = make_document(sign=True)
    document["mac"]["algorithm"] = "md5-invented"
    status = verify_document(document, key=KEY)
    assert status.mac_valid is False
    assert not status.satisfied


def test_a_checksum_failure_makes_the_status_unsatisfied():
    status = verify_document(make_document(), checksum_valid=False)
    assert not status.satisfied


# ---------------------------------------------------------------------------
# The CLI must exit non-zero for every unacceptable state
# ---------------------------------------------------------------------------


def test_verify_exits_zero_for_a_valid_signature(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_KEY, KEY.decode())
    path = write(tmp_path, make_document(sign=True))
    assert cli.main(["verify", str(path)]) == 0


def test_verify_exits_non_zero_for_a_forged_signature(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_KEY, WRONG_KEY.decode())
    path = write(tmp_path, make_document(sign=True))
    assert cli.main(["verify", str(path)]) != 0


def test_verify_exits_non_zero_when_content_was_modified(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_KEY, KEY.decode())
    document = make_document(sign=True)
    document["body"]["interactions"].append({"cache_key": "x", "request": {}, "response": {}})
    path = write(tmp_path, document)
    # The checksum no longer matches, which verify catches before the MAC.
    assert cli.main(["verify", str(path)]) != 0


def test_verify_exits_non_zero_for_an_unsigned_cassette_under_strict_mode(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_REQUIRE, "1")
    path = write(tmp_path, make_document(sign=False))
    assert cli.main(["verify", str(path)]) != 0


def test_verify_exits_non_zero_for_a_signed_but_unverifiable_cassette_in_strict_mode(
    tmp_path, monkeypatch
):
    """The reported regression, at the CLI."""
    monkeypatch.setenv(ENV_REQUIRE, "1")
    monkeypatch.delenv(ENV_KEY, raising=False)
    path = write(tmp_path, make_document(sign=True))
    assert cli.main(["verify", str(path)]) != 0


def test_verify_exits_zero_for_a_signed_but_unverifiable_cassette_when_lenient(
    tmp_path, monkeypatch
):
    """Lenient mode must keep working: this is a legitimate setup."""
    path = write(tmp_path, make_document(sign=True))
    assert cli.main(["verify", str(path)]) == 0


def test_verify_exits_non_zero_for_an_unsupported_mac_algorithm(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_KEY, KEY.decode())
    document = make_document(sign=True)
    document["mac"]["algorithm"] = "sha999"
    path = write(tmp_path, document)
    assert cli.main(["verify", str(path)]) != 0


# ---------------------------------------------------------------------------
# Loading must enforce the same rule
# ---------------------------------------------------------------------------


def test_load_accepts_a_validly_signed_cassette(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_KEY, KEY.decode())
    monkeypatch.setenv(ENV_REQUIRE, "1")
    path = write(tmp_path, make_document(sign=True))
    Cassette.load(path)


def test_load_refuses_a_forged_cassette(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_KEY, WRONG_KEY.decode())
    path = write(tmp_path, make_document(sign=True))
    with pytest.raises(CassetteIntegrityError, match="failed authentication"):
        Cassette.load(path)


def test_load_refuses_a_signed_but_unverifiable_cassette_in_strict_mode(tmp_path, monkeypatch):
    """The regression, at the load path."""
    monkeypatch.setenv(ENV_REQUIRE, "1")
    path = write(tmp_path, make_document(sign=True))
    with pytest.raises(CassetteIntegrityError, match="cannot be verified"):
        Cassette.load(path)


def test_load_accepts_a_signed_but_unverifiable_cassette_when_lenient(tmp_path):
    path = write(tmp_path, make_document(sign=True))
    Cassette.load(path)


def test_load_refuses_an_unsigned_cassette_in_strict_mode(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_REQUIRE, "1")
    path = write(tmp_path, make_document(sign=False))
    with pytest.raises(CassetteIntegrityError, match="unsigned"):
        Cassette.load(path)


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


def test_signing_then_verifying_round_trips(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_KEY, KEY.decode())
    path = write(tmp_path, make_document())
    assert cli.main(["sign", str(path)]) == 0
    assert cli.main(["verify", str(path)]) == 0


def test_sign_refuses_without_a_key(tmp_path, capsys):
    """`sign` reports the configuration problem and fails; it must not write."""
    path = write(tmp_path, make_document())
    before = path.read_text(encoding="utf-8")
    assert cli.main(["sign", str(path)]) != 0
    assert "TAPEWRIGHT_MAC_KEY" in capsys.readouterr().err
    assert path.read_text(encoding="utf-8") == before, "nothing should be signed"


def test_the_describe_string_never_claims_authentication_without_proof():
    status = verify_document(make_document(sign=True), key=None, required=True)
    description = status.describe()
    assert "authenticated" not in description.lower()
    assert "UNVERIFIED" in description or "not verified" in description
