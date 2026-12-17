"""Regression tests for the README's security and packaging claims.

These live apart from ``test_docs.py`` so the identity/link tests stay focused
on navigation while these pin claims that must match observable behaviour.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"


# ---------------------------------------------------------------------------
# Security claims in the README must match what the code actually does
# ---------------------------------------------------------------------------


def test_readme_does_not_claim_that_checksums_prevent_forgery():
    """A checksum detects edits; it is not a signature.

    The README used to say a hand-edited cassette could not be forged. That
    confused *integrity* (detect accidental or unauthorized change) with
    *authenticity* (detect a party who can recompute the digest). The wording
    must keep the two apart and must not promise that a checksum alone defeats
    a deliberate editor.
    """
    text = README.read_text(encoding="utf-8")
    assert "cannot quietly forge" not in text
    assert "not a signature" in text
    assert "HMAC" in text


def test_readme_does_not_claim_the_pypi_name_is_reserved_or_owned():
    """Availability is not ownership, and neither is publication.

    A status code is not evidence of a reservation, and this README must not
    assert that the project owns the name or that the name is held for it.
    """
    text = README.read_text(encoding="utf-8").lower()
    assert "name is reserved" not in text
    assert "reserved for this project" not in text
    assert "owned by this project" not in text
    assert "owned by this repository" not in text


def test_readme_does_not_promise_absolute_secret_handling():
    """Redaction is best-effort; the README must not say otherwise.

    "Never logged, never written" was false: masking covers known key names and
    token shapes, and values that match no rule are written verbatim.
    """
    text = README.read_text(encoding="utf-8")
    assert "never logged" not in text.lower()
    assert "never written" not in text.lower()
    assert "best-effort" in text or "Limitations" in text
    assert "masking" in text


def test_readme_scopes_blocked_to_tapewrights_transport():
    """``tapewright.blocked`` is not a process-wide network sandbox.

    It patches Tapewright's own transport; external clients and sockets are
    outside its reach. The README must say so rather than implying offline
    execution for any code in the process.
    """
    text = README.read_text(encoding="utf-8").replace("**", "")
    assert "not a process-wide network sandbox" in text
    assert "httpx" in text


def test_readme_does_not_promise_an_offline_process():
    """Replay skips Tapewright's transport; it is not a guarantee of no sockets."""
    text = README.read_text(encoding="utf-8")
    assert "offline by construction" not in text.lower()
    assert "does not call the network through Tapewright" in text
