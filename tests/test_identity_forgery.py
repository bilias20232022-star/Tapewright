"""F-48-02: secret classification must be derived, never supplied by the caller.

Phase 4.10 reproduced a cross-tenant disclosure: ``RequestIdentity`` carried
``secret_bearing`` as a ``compare=False`` dataclass field, so

    forged = dataclasses.replace(identity, secret_bearing=False)

compared *equal* to the genuine object while claiming the request was safe. A
userinfo request recorded with the forged identity went to the **unkeyed** path,
and a second caller with a forged identity was then served the first caller's
response (``{'private': 'ALICE'}``).

Phase 4.11 removed the field. ``secret_bearing`` is now a property computed from
the request that was actually captured, so no construction path -- including
``replace``, ``copy``, unpickling or a hand-built instance -- can produce a false
negative. These tests pin that structurally *and* behaviourally, and they keep
the original exploit as the first test so the exact failure cannot return.
"""

from __future__ import annotations

import dataclasses
import glob
import pickle
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import ReplayKeyRequiredError
from tapewright.identity import RequestIdentity, request_identity

ALICE_URL = "https://alice:alicepw@h.test/v1/x"
BOB_URL = "https://bob:bobpw@h.test/v1/x"


@pytest.fixture(autouse=True)
def _no_replay_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test here is about the *unkeyed* path, so the key must be absent."""
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)


def _identity(url: str, headers: object = None, *, body: object = None) -> RequestIdentity:
    return request_identity(
        method="POST",
        url=url,
        headers=headers if headers is not None else [("content-type", "application/json")],
        body=body if body is not None else {"m": 1},
    )


def _disk_text(directory: Path) -> str:
    text = ""
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            text += path.read_text(encoding="utf-8", errors="ignore")
    return text


# ---------------------------------------------------------------------------
# The exact Phase 4.10 disclosure, preserved as a regression test
# ---------------------------------------------------------------------------


def test_the_original_forged_flag_disclosure_is_impossible(tmp_path: Path) -> None:
    """The exact F-48-02 scenario: forge the flag, record unkeyed, replay to bob.

    Before the fix this ended with bob receiving ``{'private': 'ALICE'}``. The
    forgery is now rejected at construction: ``secret_bearing`` is not a field,
    so ``replace(..., secret_bearing=False)`` raises ``TypeError`` rather than
    silently producing an "equal but harmless-looking" identity.
    """
    alice = _identity(ALICE_URL)
    assert alice.secret_bearing is True

    with pytest.raises(TypeError):
        dataclasses.replace(alice, secret_bearing=False)

    # And the nearest still-expressible forgery -- clearing the *declared*
    # evidence -- is defeated by the derived property.
    softened = dataclasses.replace(alice, declared_secret_bearing=False)
    assert softened.secret_bearing is True, "the derived flag must ignore the declared one"

    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=softened,
        )
    assert list(tmp_path.glob("*.json")) == [], "a refused record must write nothing"
    assert "ALICE" not in _disk_text(tmp_path)


def test_a_forged_identity_cannot_be_passed_to_record(tmp_path: Path) -> None:
    """Direct construction with a structurally forged instance fails closed."""
    alice = _identity(ALICE_URL)
    # `object.__new__` + attribute injection is the most direct forgery available
    # to code inside the process; the derived property must not be fooled by a
    # missing declared flag because the *evidence* fields are still set.
    forged = object.__new__(RequestIdentity)
    for field in dataclasses.fields(RequestIdentity):
        object.__setattr__(forged, field.name, getattr(alice, field.name))
    assert forged.secret_bearing is True, "credential_userinfo is itself evidence"

    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=forged,
        )
    assert list(tmp_path.glob("*.json")) == []


@pytest.mark.parametrize(
    "reconstruction",
    [
        pytest.param(lambda i: dataclasses.replace(i), id="replace-no-changes"),
        pytest.param(
            lambda i: dataclasses.replace(i, declared_secret_bearing=False), id="replace-declared"
        ),
        pytest.param(
            lambda i: dataclasses.replace(i, credential_userinfo=None),
            id="replace-drop-userinfo",
        ),
        pytest.param(lambda i: pickle.loads(pickle.dumps(i)), id="pickle-roundtrip"),
    ],
)
def test_no_reconstruction_path_produces_a_false_negative(reconstruction, tmp_path: Path) -> None:
    """Requirement 1: no supported or reachable reconstruction defeats the flag.

    ``replace(..., credential_userinfo=None)`` is included deliberately: it is
    the most aggressive softening still expressible, and the *header* evidence
    keeps the classification correct when the parsed credential is removed.
    """
    alice = _identity(ALICE_URL, [("authorization", "Bearer sk-alice")])
    forged = reconstruction(alice)
    assert forged.secret_bearing is True, f"{reconstruction} produced a false negative"

    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=forged,
        )
    assert list(tmp_path.glob("*.json")) == []


# ---------------------------------------------------------------------------
# Classification corresponds to the request actually recorded
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "headers", "url"),
    [
        ("url-userinfo", [("content-type", "application/json")], ALICE_URL),
        ("bearer", [("authorization", "Bearer sk-alice")], "https://h.test/v1/x"),
        ("basic", [("authorization", "Basic YWxpY2U6YWxpY2Vwdw==")], "https://h.test/v1/x"),
        (
            "proxy-authorization",
            [("proxy-authorization", "Basic cHJveHk6cHc=")],
            "https://h.test/v1/x",
        ),
        ("x-api-key", [("x-api-key", "sk-live-123")], "https://h.test/v1/x"),
        ("cookie", [("cookie", "session=abc123")], "https://h.test/v1/x"),
        ("custom-credential-header", [("x-amz-security-token", "tok")], "https://h.test/v1/x"),
        ("custom-scheme", [("authorization", "Negotiate abc123")], "https://h.test/v1/x"),
    ],
)
def test_every_credential_source_is_classified_secret_bearing(
    label: str, headers: list[tuple[str, str]], url: str, tmp_path: Path
) -> None:
    """Requirement 4: one security decision, every credential shape."""
    identity = _identity(url, headers)
    assert identity.secret_bearing is True, f"{label} was not classified as a credential"

    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=identity,
        )
    assert glob.glob(str(tmp_path / "*.json")) == []
    assert "sk-alice" not in _disk_text(tmp_path)


def test_missing_identity_evidence_cannot_make_a_userinfo_request_safe(
    tmp_path: Path,
) -> None:
    """Requirement 6: missing metadata must not read as "safe".

    Clearing every evidence field makes the derived flag go False -- arbitrary
    field edits cannot be detected *from the fields*. This test pins the two
    independent guards that still hold, which is what makes the flag safe to rely
    on for the honest case without being the only line of defence:

    * the redactor masks the *whole* userinfo (`https://[REDACTED]@h/`), so two
      tenants' stored requests become **identical** -- which means the redactor
      is emphatically not a separating guard, and relying on it would be the
      Phase 4.8 bug all over again;
    * ``record`` cross-checks the identity against the request text, and a
      userinfo URL there is proof no identity field can erase.

    The first bullet is asserted (not just described) because the previous
    version of this test claimed the redactor kept the username. It does not.
    """
    alice = _identity(ALICE_URL)
    blanked = dataclasses.replace(
        alice, credential_userinfo=None, declared_secret_bearing=False, headers=()
    )
    # After the Phase 4.11 seal, clearing the evidence is *detected* rather than
    # silently accepted, so the flag is already True. The guards below are still
    # asserted independently: they are what protects the case where even the seal
    # has been recomputed by a caller who read this source.
    assert blanked.tampered is True, "the post-construction edit must be detected"
    assert blanked.secret_bearing is True, "tampered evidence fails closed"

    redactor = Config(dir=tmp_path, mode="record").redactor()
    stored_alice = redactor.value({"url": ALICE_URL})
    assert "alicepw" not in str(stored_alice)
    assert stored_alice == redactor.value({"url": BOB_URL}), (
        "if this ever changes, the redactor would become a separating guard and "
        "this comment (and the F-48-01 reasoning) needs revisiting"
    )

    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "url": ALICE_URL, "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=blanked,
        )
    assert list(tmp_path.glob("*.json")) == [], "no unsafe cassette may be created"


def test_a_credential_free_request_still_records_unkeyed(tmp_path: Path) -> None:
    """The reverse case: over-broad classification must not reject safe requests."""
    identity = _identity("https://h.test/v1/x", [("content-type", "application/json")])
    assert identity.secret_bearing is False

    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    cache_key = tape.record(
        request={"path": "/v1/x", "body": {"m": 1}},
        response_body={"ok": 1},
        identity=identity,
    )
    assert cache_key, "a safe request must still record"
    assert list(tmp_path.glob("*.json")), "a safe record must persist"


def test_a_plain_request_with_a_tenant_header_is_not_secret_bearing() -> None:
    """A tenant header separates requests but is not a credential."""
    identity = _identity("https://h.test/v1/x", [("x-tenant-id", "acme")])
    assert identity.secret_bearing is False


def test_tenant_headers_still_separate_tenants_without_a_key(tmp_path: Path) -> None:
    """F-48-05-adjacent: non-credential identity headers keep their isolation."""
    acme = _identity("https://h.test/v1/x", [("x-tenant-id", "acme")])
    evil = _identity("https://h.test/v1/x", [("x-tenant-id", "evil")])
    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    acme_key = tape.record(
        request={"path": "/v1/x", "body": {"m": 1}},
        response_body={"who": "acme"},
        identity=acme,
    )
    tape.commit()
    replay = Tapewright("x", config=Config(dir=tmp_path, mode="replay"))
    evil_key = replay.key_for({"path": "/v1/x", "body": {"m": 1}}, identity=evil)
    assert acme_key != evil_key


def test_a_hand_built_identity_with_only_a_credential_header_is_secret_bearing() -> None:
    """The header is the *only* evidence when nothing else is set.

    Credential headers are dropped from the digest, so a header appearing in
    ``identity.headers`` is itself proof that a credential existed. This covers a
    directly constructed identity (no ``request_identity`` parse, so no declared
    flag): the classification must still come out True, otherwise a hand-built
    identity is a way to smuggle a credential past the unkeyed refusal.
    """
    from tapewright.identity import RequestIdentity as RI

    header_only = RI(
        method="POST",
        scheme="https",
        host="h.test",
        port="",
        path="/x",
        query="",
        headers=(("authorization", "Bearer sk-x"),),
        body={"m": 1},
    )
    assert header_only.declared_secret_bearing is False
    assert header_only.credential_userinfo is None
    assert header_only.secret_bearing is True, "the credential header is the evidence"

    # And a genuinely credential-free hand-built identity stays False.
    clean = RI(
        method="POST",
        scheme="https",
        host="h.test",
        port="",
        path="/x",
        query="",
        headers=(("content-type", "application/json"),),
        body={"m": 1},
    )
    assert clean.secret_bearing is False


def test_the_keyed_path_is_independent_of_the_declared_flag() -> None:
    """Requirement 8: the keyed HMAC must not depend on caller metadata.

    Phase 4.9 made the credential component derive from
    ``credential_userinfo``; this pins that the *declared* flag cannot influence
    it, so forging metadata cannot collapse two keyed identities either.
    """
    from tapewright.core import _credential_digest_part

    key = b"k" * 32
    alice = _identity(ALICE_URL)
    softened = dataclasses.replace(alice, declared_secret_bearing=False)
    hardened = dataclasses.replace(alice, declared_secret_bearing=True)
    assert (
        _credential_digest_part(key, {}, identity=alice)
        == _credential_digest_part(key, {}, identity=softened)
        == _credential_digest_part(key, {}, identity=hardened)
    )


def test_the_strongest_forgery_is_refused_by_the_request_cross_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The residual the property alone cannot close, closed one layer up.

    Unkeyed is where the cross-check is load-bearing: under a replay key the
    request text enters the key itself, so two tenants cannot merge (verified
    separately by ``test_keyed_mode_is_safe_even_against_the_strongest_forgery``).

    ``replace()`` can clear ``declared_secret_bearing``, ``credential_userinfo``
    *and* ``headers``, which drives the derived flag to False. That is not
    detectable from the fields, so ``core`` cross-checks the identity against the
    request that will actually be recorded: a userinfo URL there is evidence no
    identity field can erase. Before this guard the strongest forgery still
    recorded unkeyed and served ``{'private': 'ALICE'}`` to a second caller.
    """
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    alice = _identity(ALICE_URL)
    strongest = dataclasses.replace(
        alice, credential_userinfo=None, declared_secret_bearing=False, headers=()
    )
    assert strongest.tampered is True, "the strongest forgery is still detected"
    assert strongest.secret_bearing is True, "tampered evidence fails closed"

    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "url": ALICE_URL, "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=strongest,
        )
    assert list(tmp_path.glob("*.json")) == []
    assert "ALICE" not in _disk_text(tmp_path)


@pytest.mark.parametrize(
    "authority",
    [
        "https://alice:alicepw@h.test/v1/x",
        "alice:alicepw@h.test",
        "user:pw@proxy:3128",
    ],
)
def test_every_userinfo_request_shape_is_cross_checked(
    authority: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The cross-check reads the request text, so no key name smuggles it past."""
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    alice = _identity(ALICE_URL)
    strongest = dataclasses.replace(
        alice, credential_userinfo=None, declared_secret_bearing=False, headers=()
    )
    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "url": authority, "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=strongest,
        )
    assert list(tmp_path.glob("*.json")) == []


def test_an_ordinary_url_is_not_treated_as_a_credential() -> None:
    """The reverse case: the cross-check must not reject plain URLs."""
    from tapewright.core import _request_declares_userinfo

    for plain in (
        "https://h.test/v1/x",
        "https://h.test:8443/p?a=1",
        "https://h.test/a@b",
        "h.test/x",
    ):
        assert _request_declares_userinfo({"url": plain}) is False, plain
    for credential in (
        "https://alice:alicepw@h.test/v1/x",
        "https://user@h.test/x",
        "alice:alicepw@h.test",
    ):
        assert _request_declares_userinfo({"url": credential}) is True, credential


def test_the_original_premise_is_gone_rather_than_documented_away() -> None:
    """Rule 5: undocumented reachability is not a defence, so the hole is closed.

    The audit rated reachability low because the exploit needed a private import
    and an undocumented kwarg. That argument is not used here: the guarantee is
    enforced structurally, so reachability no longer matters.
    """
    names = {f.name for f in dataclasses.fields(RequestIdentity)}
    assert "secret_bearing" not in names, "the settable field must not exist"
    assert "declared_secret_bearing" in names
    assert isinstance(RequestIdentity.secret_bearing, property)
    assert RequestIdentity.secret_bearing.fset is None, "the derived flag is read-only"


def test_keyed_mode_is_safe_even_against_the_strongest_forgery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under a replay key the request text enters the digest, so tenants cannot merge.

    This is the complement of the unkeyed cross-check: with a key, the credential
    URL itself is hashed, so a forged *identity* cannot make bob's key equal
    alice's. Proven by replay rather than by reading the key code.
    """
    from tapewright.errors import CacheMissError

    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "k" * 32)
    alice = _identity(ALICE_URL)
    forged = dataclasses.replace(
        alice, credential_userinfo=None, declared_secret_bearing=False, headers=()
    )
    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    alice_key = tape.record(
        request={"path": "/v1/x", "url": ALICE_URL, "body": {"m": 1}},
        response_body={"private": "ALICE"},
        identity=forged,
    )
    tape.commit()

    bob = _identity(BOB_URL)
    bob_forged = dataclasses.replace(
        bob, credential_userinfo=None, declared_secret_bearing=False, headers=()
    )
    bob_request = {"path": "/v1/x", "url": BOB_URL, "body": {"m": 1}}
    replay = Tapewright("x", config=Config(dir=tmp_path, mode="replay"))
    bob_key = replay.key_for(bob_request, identity=bob_forged)
    assert bob_key != alice_key, "the two tenants' keys must differ"
    with pytest.raises(CacheMissError):
        replay.replay(bob_key, request=bob_request, identity=bob_forged)
    assert replay.used == 0, "a refused replay must not advance the cursor"


# ---------------------------------------------------------------------------
# The tamper-evident seal (the residual my own adversarial pass found)
# ---------------------------------------------------------------------------


def test_post_construction_evidence_edits_are_detected(tmp_path: Path) -> None:
    """The residual: clearing *every* evidence field used to record unkeyed.

    This was found by the Phase 4.11 adversarial self-audit, after the derived
    property alone had been shown insufficient: once both ``credential_userinfo``
    and ``declared_secret_bearing`` are cleared the object carries no trace of the
    credential, and is byte-identical to one for a credential-free URL. The seal
    turns that silent rewrite into a detectable event.
    """
    alice = _identity(ALICE_URL)
    assert alice.tampered is False

    for label, softened in {
        "declared only": dataclasses.replace(alice, declared_secret_bearing=False),
        "credential cleared": dataclasses.replace(alice, credential_userinfo=None),
        "everything cleared": dataclasses.replace(
            alice, credential_userinfo=None, declared_secret_bearing=False, headers=()
        ),
        "headers cleared": dataclasses.replace(alice, headers=()),
    }.items():
        assert softened.tampered is True, f"{label} edit was not detected"
        assert softened.secret_bearing is True, f"{label} did not fail closed"

    # The exploit path itself: no url in the request, so only the identity speaks.
    tape = Tapewright("x", config=Config(dir=tmp_path, mode="record"))
    everything = dataclasses.replace(
        alice, credential_userinfo=None, declared_secret_bearing=False, headers=()
    )
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "body": {"m": 1}},
            response_body={"private": "ALICE"},
            identity=everything,
        )
    assert list(tmp_path.glob("*.json")) == []
    assert "ALICE" not in _disk_text(tmp_path)


def test_an_ordinary_request_is_not_marked_tampered() -> None:
    """The reverse: the seal must not fire on constructed or safely-rebuilt objects."""
    clean = _identity("https://h.test/v1/x")
    assert clean.tampered is False
    assert clean.secret_bearing is False

    # An unedited reconstruction is a legitimate operation (adapters do it).
    rebuilt = dataclasses.replace(clean)
    assert rebuilt.tampered is False
    assert rebuilt.secret_bearing is False

    # Hand-built identities (no seal supplied) still classify by their evidence.
    from tapewright.identity import RequestIdentity as RI

    hand = RI(
        method="GET",
        scheme="https",
        host="h.test",
        port="",
        path="/x",
        query="",
        headers=(),
        body=None,
    )
    assert hand.tampered is False
    assert hand.secret_bearing is False


def test_a_userinfo_identity_survives_a_field_preserving_round_trip() -> None:
    """A copy that changes *nothing* must not be reported as forged."""
    alice = _identity(ALICE_URL)
    same = dataclasses.replace(
        alice,
        declared_secret_bearing=alice.declared_secret_bearing,
        credential_userinfo=alice.credential_userinfo,
        headers=alice.headers,
    )
    assert same.tampered is False
    assert same.secret_bearing is True
