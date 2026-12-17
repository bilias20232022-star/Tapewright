"""Cassette integrity: what a hash proves, and what it does not.

The honest statement, first, because the previous documentation implied
otherwise:

    A bare SHA-256 checksum detects *accidental corruption*. It does not stop
    anyone who can edit the file from editing the checksum too. It is not a
    signature, and it is not proof that a cassette is authentic.

What each mechanism actually gives you
--------------------------------------
================  ==========================================  ================
mechanism         protects against                            requires
================  ==========================================  ================
content hash      bit rot, truncation, merge damage, a         nothing
                  human editing the body and forgetting the
                  checksum
HMAC-SHA256       the same, plus replacement by anyone who     a shared
                  does *not* hold the key                     secret
Ed25519           the same, plus replacement/forgery by       a keypair;
                  parties who cannot sign                     public key
                                                                distributed out
                                                                of band
================  ==========================================  ================

Tapewright implements the first two and documents the third as out of scope
rather than shipping half of it. HMAC is the right default for the actual
threat in this project's context — a teammate or a coding agent modifying a
committed cassette so a failing test goes green — because a shared repository
secret is something a team can distribute with no key management ceremony.

Design constraints
------------------
* **No new dependencies.** ``hmac`` and ``hashlib`` are stdlib. A signing
  library would be a runtime dependency for a feature most users do not need.
* **Constant-time comparison.** ``hmac.compare_digest``, never ``==``.
* **Keys are never written into the cassette.** The MAC is stored; the key comes
  from the environment. A cassette that carries its own key proves nothing.
* **The MAC covers the checksum**, so an attacker cannot downgrade verification
  by editing the body and leaving a stale MAC that "looks like" an old format.
* **Absence of a MAC on a cassette is not an error by default.** Most cassettes
  are not protected, and failing every one of them would make the tool
  unusable. Teams that want enforcement set ``TAPEWRIGHT_REQUIRE_MAC=1``.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import TapewrightError

#: Environment variable holding the shared secret. Any byte string works; the
#: docs recommend 32+ random bytes, e.g. ``python -c "import secrets;
#: print(secrets.token_hex(32))"``.
ENV_MAC_KEY = "TAPEWRIGHT_MAC_KEY"

#: Set to 1 to make a missing MAC a verification failure.
ENV_REQUIRE_MAC = "TAPEWRIGHT_REQUIRE_MAC"

_MAC_ALGORITHM = "hmac-sha256"


def mac_key_from_env() -> bytes | None:
    """Return the configured shared secret, or ``None`` when unset or empty."""
    raw = os.environ.get(ENV_MAC_KEY, "")
    if not raw:
        return None
    return raw.encode("utf-8")


def require_mac_from_env() -> bool:
    return os.environ.get(ENV_REQUIRE_MAC, "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True, frozen=True)
class IntegrityStatus:
    """What verification actually established. Reported by ``tapewright verify``."""

    checksum_valid: bool
    mac_present: bool
    mac_valid: bool | None  # None when no key was available to check it
    mac_required: bool

    @property
    def authentic(self) -> bool:
        """True only when the body is intact *and* a MAC was present and matched.

        A valid checksum never makes this true, and a valid MAC never rescues a
        body that no longer matches its stored checksum. The two failures mean
        different things -- corruption versus forgery -- so both are required.
        """
        return self.checksum_valid and self.mac_present and self.mac_valid is True

    @property
    def unverified(self) -> bool:
        """A MAC is present but no key was available to check it.

        This is the dangerous state: the file *looks* signed, and treating
        "we could not check it" as "it checked out" is exactly how a forged
        cassette passes. Under strict mode it is a failure.
        """
        return self.mac_present and self.mac_valid is None

    @property
    def satisfied(self) -> bool:
        """Whether this status is acceptable *under the mode in force*.

        Strict mode demands cryptographic proof: an unverifiable MAC is not
        enough. Lenient mode accepts an unsigned or unverifiable cassette, but
        still refuses one whose MAC is definitively wrong.
        """
        if not self.checksum_valid:
            return False
        if self.mac_valid is False:
            return False
        if self.mac_required:
            return self.authentic
        return True

    def failure(self) -> str | None:
        """Why this status is not acceptable, or ``None`` when it is."""
        if not self.checksum_valid:
            if self.mac_present and self.mac_valid is True:
                return (
                    "the body does not match its stored checksum (the file was "
                    "modified after signing, so the signature is stale)"
                )
            return "checksum does not match the body"
        if self.mac_present and self.mac_valid is False:
            return "MAC does not match the contents (forged, or wrong key)"
        if self.mac_required and self.unverified:
            return (
                "a MAC is present but could not be verified because no key is "
                f"available; strict mode ({ENV_REQUIRE_MAC}) requires proof"
            )
        if self.mac_required and not self.mac_present:
            return f"cassette is unsigned and strict mode ({ENV_REQUIRE_MAC}) is set"
        return None

    def describe(self) -> str:
        if not self.checksum_valid:
            # Even a matching HMAC lands here: it would attest to the checksum
            # *field*, not to the body, so calling this authenticated would be a
            # false claim about cassette contents.
            if self.mac_present and self.mac_valid is True:
                return (
                    "CORRUPT (checksum mismatch; the signature covers the stored "
                    "checksum, not the current body)"
                )
            return "CORRUPT (checksum mismatch)"
        if not self.mac_present:
            return "unsigned (checksum ok; tamper-evident, not tamper-proof)"
        if self.mac_valid is None:
            if self.mac_required:
                return (
                    "UNVERIFIED (signed, but no key available; strict mode requires "
                    "a verified signature)"
                )
            return "signed, not verified (set TAPEWRIGHT_MAC_KEY to check)"
        if self.mac_valid:
            return "authenticated (HMAC-SHA256 verified)"
        return "FORGED (MAC mismatch)"


def compute_mac(checksum: str, key: bytes) -> str:
    """HMAC over the stored checksum.

    Covering the checksum rather than the body keeps verification cheap and
    binds the two together: altering the body without changing the checksum
    fails the checksum, and changing both fails the MAC.
    """
    if not key:
        raise TapewrightError("a MAC key must not be empty")
    return hmac.new(key, checksum.encode("utf-8"), hashlib.sha256).hexdigest()


#: Document keys every cassette must carry before it can be signed. Signing
#: something that is not a cassette produces a well-formed MAC over a document
#: no reader will accept, which is a false success.
_REQUIRED_DOCUMENT_KEYS = ("format", "schema_version", "body")

RECOVERY_HINT = (
    "`tapewright sign` never recomputes a checksum: that would turn a detected "
    "edit into an apparently sound cassette. If the change was deliberate, run "
    '`tapewright recover <cassette> --reason "..." --output <new-path> '
    "--acknowledge-unauthenticated` and sign the result; otherwise restore the "
    "file from a trusted copy or re-record it."
)


def sign_document(document: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Attach ``mac`` fields to a cassette *document* (the top-level dict).

    Structural and freshness checks run before the MAC is computed. A MAC is an
    attestation that *this body* was signed by the holder of the key, so signing
    a body that no longer matches its own stored checksum attests to nothing —
    it just moves the failure one command later. Before 0.2.3 this function
    accepted any document carrying a ``checksum`` string: given a stale
    checksum it wrote a fresh MAC over it and exited 0, printing "signed", while
    every subsequent ``verify`` reported CORRUPT.

    Raises ``TapewrightError`` rather than repairing anything. Recovering a
    cassette is a deliberate, acknowledged operation (`tapewright recover`), not
    a side effect of signing one.
    """
    missing = [name for name in _REQUIRED_DOCUMENT_KEYS if name not in document]
    if missing:
        raise TapewrightError(
            f"cannot sign: not a cassette document (missing {', '.join(missing)})",
            hint="Point `tapewright sign` at a .tape.json file written by tapewright.",
        )
    if document.get("format") != "tapewright.cassette":
        raise TapewrightError(
            f"cannot sign: 'format' is {document.get('format')!r}, expected 'tapewright.cassette'"
        )
    body = document.get("body")
    if not isinstance(body, dict):
        raise TapewrightError("cannot sign: 'body' is not an object")
    checksum = document.get("checksum")
    if not isinstance(checksum, str):
        raise TapewrightError(
            "cannot sign a cassette without a checksum",
            hint=RECOVERY_HINT,
        )

    # The stored checksum must describe the body being signed. Comparing it here
    # is what makes the MAC mean "these contents", rather than "this string".
    from .core import checksum as _body_checksum

    try:
        actual = _body_checksum(body)
    except Exception as exc:  # a body that cannot be canonicalised cannot be signed
        raise TapewrightError(
            f"cannot sign: the body cannot be checksummed ({exc})",
            hint=RECOVERY_HINT,
        ) from exc
    if actual != checksum:
        stale = document.get("mac")
        signed_before = isinstance(stale, dict) and stale.get("value") is not None
        if signed_before:
            raise TapewrightError(
                "cannot sign: the body was modified after the cassette was signed "
                "(its signature is stale)",
                hint=(
                    "The MAC on this file attests to contents the body no longer has, "
                    "which means it was edited after signing. " + RECOVERY_HINT
                ),
            )
        raise TapewrightError(
            "cannot sign: the stored checksum does not match the body (stale or corrupt cassette)",
            hint=(
                "The file changed after it was written, or its checksum was edited. "
                + RECOVERY_HINT
            ),
        )

    document["mac"] = {"algorithm": _MAC_ALGORITHM, "value": compute_mac(checksum, key)}
    return document


def verify_document(
    document: dict[str, Any],
    *,
    key: bytes | None = None,
    checksum_valid: bool = True,
    required: bool | None = None,
) -> IntegrityStatus:
    """Evaluate the integrity of a parsed cassette document."""
    mac = document.get("mac")
    required_now = require_mac_from_env() if required is None else required

    if not isinstance(mac, dict) or not isinstance(mac.get("value"), str):
        return IntegrityStatus(
            checksum_valid=checksum_valid,
            mac_present=False,
            mac_valid=None if not required_now else False,
            mac_required=required_now,
        )

    if mac.get("algorithm") != _MAC_ALGORITHM:
        return IntegrityStatus(
            checksum_valid=checksum_valid,
            mac_present=True,
            mac_valid=False,
            mac_required=required_now,
        )

    if key is None:
        # Present but uncheckable: say so rather than claiming success.
        return IntegrityStatus(
            checksum_valid=checksum_valid,
            mac_present=True,
            mac_valid=None,
            mac_required=required_now,
        )

    checksum = document.get("checksum")
    if not isinstance(checksum, str):
        return IntegrityStatus(
            checksum_valid=checksum_valid,
            mac_present=True,
            mac_valid=False,
            mac_required=required_now,
        )
    expected = compute_mac(checksum, key)
    valid = hmac.compare_digest(expected, mac["value"])
    return IntegrityStatus(
        checksum_valid=checksum_valid, mac_present=True, mac_valid=valid, mac_required=required_now
    )


def sign_file(path: Path, key: bytes) -> None:
    """Sign a cassette file in place, preserving formatting discipline."""
    import json
    import os
    import tempfile

    from .core import _atomic_replace, _reject_unsafe_write_path

    path = Path(path)
    _reject_unsafe_write_path(path)
    document = json.loads(path.read_text(encoding="utf-8"))
    sign_document(document, key)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tapewright-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
        _atomic_replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


__all__ = [
    "ENV_MAC_KEY",
    "ENV_REQUIRE_MAC",
    "IntegrityStatus",
    "compute_mac",
    "mac_key_from_env",
    "require_mac_from_env",
    "sign_document",
    "sign_file",
    "verify_document",
]
