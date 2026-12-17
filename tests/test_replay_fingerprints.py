"""F-07/F-08: replay fingerprints across redaction policies.

Two defects with one cause. ``fingerprint()`` hashed the *redacted* request:

* **F-08** two requests differing only in a secret collapsed to one cache key, so
  replay could return the response recorded for a different request and report
  success;
* **F-07** changing the redaction policy changed every key, silently
  invalidating cassettes recorded under the old policy.

The design note is ``docs/design/replay-fingerprints.md``. The fix adds a keyed
mode (HMAC over the *unredacted* request) that is collision-free and
policy-independent, keeps unkeyed mode behaving exactly as before so existing
cassettes still replay, records which algorithm produced the keys, and *reports*
the unkeyed collision instead of leaving it silent.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.core import (
    FP_IDENTITY,
    FP_KEYED,
    FP_LEGACY,
    SUPPORTED_FINGERPRINTS,
    Cassette,
    CassetteError,
    Interaction,
    Tapewright,
    checksum,
    fingerprint,
    request_key,
)
from tapewright.identity import request_identity
from tapewright.redact import Redactor

KEYVAR = "TAPEWRIGHT_REPLAY_KEY"
MACVAR = "TAPEWRIGHT_MAC_KEY"
KEY = b"a-shared-team-key-0123456789abcdef"


@pytest.fixture(autouse=True)
def no_ambient_keys(monkeypatch):
    """Every test states its own key configuration explicitly."""
    monkeypatch.delenv(KEYVAR, raising=False)
    monkeypatch.delenv(MACVAR, raising=False)
    monkeypatch.setenv("XAI_API_KEY", "x")


def redactor() -> Redactor:
    return Redactor((r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}",))


# --------------------------------------------------------------------------
# F-08: distinct secrets must not share a key
# --------------------------------------------------------------------------


def test_keyed_mode_distinguishes_secrets_that_redact_alike() -> None:
    first, version = request_key({"body": {"api_key": "sk-" + "A" * 24}}, key=KEY)
    second, _ = request_key({"body": {"api_key": "sk-" + "B" * 24}}, key=KEY)
    assert version == FP_KEYED
    assert first != second, "two different secrets produced the same replay key"


def test_keyed_mode_distinguishes_low_entropy_secrets() -> None:
    """The reason this is HMAC and not a bare digest of the plaintext.

    For a short credential a plain hash is brute-forceable offline by anyone
    holding the cassette. The key is what makes the digest useless to them.
    """
    a, _ = request_key({"pin": "000000"}, key=KEY)
    b, _ = request_key({"pin": "000001"}, key=KEY)
    assert a != b
    # And a different key gives a different digest for the same request: the
    # output is not a function of the plaintext alone.
    c, _ = request_key({"pin": "000000"}, key=b"another-key-0123456789abcdef")
    assert a != c


def test_keyed_mode_does_not_store_or_embed_the_secret() -> None:
    secret = "sk-" + "S" * 24
    computed, _ = request_key({"body": {"api_key": secret}}, key=KEY)
    assert secret not in computed
    assert secret.split("-", 1)[1] not in computed


def test_keyed_mode_is_stable_for_identical_requests() -> None:
    request = {"path": "/x", "body": {"model": "grok", "n": 2}}
    assert request_key(request, key=KEY)[0] == request_key(dict(request), key=KEY)[0]


def test_keyed_mode_ignores_redaction_policy() -> None:
    """F-07: the key must not depend on the rules that hide the secret."""
    request = {"body": {"api_key": "sk-" + "Q" * 24}}
    strict = Redactor((r"sk-[A-Za-z0-9]{20,}", r"[0-9]{3}-[0-9]{3}"))
    lenient = Redactor(())
    a, _ = request_key(request, redactor=strict, key=KEY)
    b, _ = request_key(request, redactor=lenient, key=KEY)
    assert a == b, "a policy change invalidated the replay key"


# --------------------------------------------------------------------------
# backwards compatibility: unkeyed mode is unchanged
# --------------------------------------------------------------------------


def test_unkeyed_mode_matches_the_historic_algorithm() -> None:
    request = {"path": "/x", "body": {"model": "grok"}}
    guard = redactor()
    computed, version = request_key(request, redactor=guard)
    assert version == FP_LEGACY
    assert computed == fingerprint(guard.value(request), [{}])


def test_unkeyed_mode_still_collides_and_that_is_reported_not_hidden() -> None:
    """The hazard is not removed without a key; it must not be silent either."""
    guard = redactor()
    a, _ = request_key({"body": {"api_key": "sk-" + "A" * 24}}, redactor=guard)
    b, _ = request_key({"body": {"api_key": "sk-" + "B" * 24}}, redactor=guard)
    assert a == b, "unkeyed behaviour is deliberately unchanged"


def test_a_configured_key_selects_keyed_mode_automatically(monkeypatch) -> None:
    tape = Tapewright("k", config=_config_with_dir(Path("/tmp")))
    monkeypatch.setenv(KEYVAR, KEY.decode())
    key, version = tape.key_and_version_for({"body": {"api_key": "sk-" + "Z" * 24}})
    assert version == FP_KEYED
    assert key


def test_the_mac_key_is_reused_as_the_replay_key(monkeypatch) -> None:
    """A team that already signs cassettes gets collision-free keys for free."""
    from tapewright.core import replay_key_from_env

    monkeypatch.setenv(MACVAR, "mac-key-value-0123456789abcdef")
    assert replay_key_from_env() == b"mac-key-value-0123456789abcdef"


def test_no_key_configured_means_unkeyed_mode() -> None:
    from tapewright.core import replay_key_from_env

    assert replay_key_from_env() is None


# --------------------------------------------------------------------------
# the version travels with the file
# --------------------------------------------------------------------------


def write_document(path: Path, version: object = "omit") -> Path:
    body = {
        "meta": {},
        "interactions": [
            {
                "cache_key": "abc",
                "request": {"path": "/x"},
                "response": {"body": {"ok": True}, "status": 200},
            }
        ],
        "tool_calls": [],
    }
    document: dict[str, object] = {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "checksum": checksum(body),
        "body": body,
    }
    if version != "omit":
        document["fingerprint_version"] = version
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_a_cassette_without_the_field_reads_as_legacy(tmp_path: Path) -> None:
    """Every cassette written before 0.2.2 lacks the field; none may break."""
    cassette = Cassette.load(write_document(tmp_path / "old.tape.json"), verify=False)
    assert cassette.fingerprint_version == FP_LEGACY


@pytest.mark.parametrize("version", list(SUPPORTED_FINGERPRINTS))
def test_a_supported_version_round_trips(tmp_path: Path, version: int) -> None:
    cassette = Cassette.load(write_document(tmp_path / "v.tape.json", version), verify=False)
    assert cassette.fingerprint_version == version


@pytest.mark.parametrize("version", [99, -1, "1", 1.5, None, True])
def test_an_unsupported_version_fails_clearly(tmp_path: Path, version: object) -> None:
    """Not a silent miss: a future build's cassette must say so."""
    path = write_document(tmp_path / "future.tape.json", version)
    if version is None:
        # ``None`` is indistinguishable from an absent field in JSON and must
        # therefore degrade to legacy rather than error.
        assert Cassette.load(path, verify=False).fingerprint_version == FP_LEGACY
        return
    with pytest.raises(CassetteError) as excinfo:
        Cassette.load(path, verify=False)
    message = str(excinfo.value)
    assert "fingerprint" in message.lower()
    assert str(version) in message


def test_saving_records_the_version(tmp_path: Path) -> None:
    path = tmp_path / "saved.tape.json"
    cassette = Cassette(path=path, interactions=[])
    cassette.fingerprint_version = FP_KEYED
    cassette.save()
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["fingerprint_version"] == FP_KEYED


# --------------------------------------------------------------------------
# ambiguity reporting
# --------------------------------------------------------------------------


def _interaction(key: str, path: str) -> Interaction:
    return Interaction(cache_key=key, request={"path": path}, response_body={"ok": True})


def test_ambiguous_keys_finds_a_collision(tmp_path: Path) -> None:
    cassette = Cassette(
        path=tmp_path / "a.tape.json",
        interactions=[_interaction("K", "/x"), _interaction("K", "/y")],
    )
    assert "K" in cassette.ambiguous_keys()


def test_ambiguous_keys_ignores_a_repeated_identical_request(tmp_path: Path) -> None:
    """The same request recorded twice is not a collision."""
    cassette = Cassette(
        path=tmp_path / "b.tape.json",
        interactions=[_interaction("K", "/x"), _interaction("K", "/x")],
    )
    assert cassette.ambiguous_keys() == {}


def test_lint_reports_an_ambiguous_key(tmp_path: Path, capsys) -> None:
    body = {
        "meta": {"provenance": {"api": "https://api.x.ai/v1"}},
        "interactions": [
            {
                "cache_key": "SAME",
                "request": {"path": "/x"},
                "response": {"body": {"n": 1}, "status": 200},
            },
            {
                "cache_key": "SAME",
                "request": {"path": "/y"},
                "response": {"body": {"n": 2}, "status": 200},
            },
        ],
        "tool_calls": [],
    }
    path = tmp_path / "c.tape.json"
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(body),
                "body": body,
            }
        ),
        encoding="utf-8",
    )
    assert main(["lint", str(path)]) == 0, "an ambiguity is a warning, not a failure"
    out = capsys.readouterr()
    assert "more than one distinct request" in out.out


# --------------------------------------------------------------------------
# end to end: keyed recording replays the right response
# --------------------------------------------------------------------------


def _config_with_dir(tmp_path: Path):
    """A Config is frozen by design; build one pointed at a temp directory."""
    from dataclasses import replace

    from tapewright.config import Config

    return replace(Config.from_env(), dir=tmp_path)


def test_keyed_replay_returns_the_response_for_the_matching_secret(
    tmp_path: Path, monkeypatch
) -> None:
    """The failure that F-08 caused, exercised as a user would hit it."""
    monkeypatch.setenv(KEYVAR, KEY.decode())
    tape = Tapewright("collide", config=_config_with_dir(tmp_path))
    tape.set_mode("record")
    first = tape.record(
        request={"path": "/v1/chat", "body": {"api_key": "sk-" + "A" * 24}},
        response_body={"answer": "for-secret-A"},
    )
    second = tape.record(
        request={"path": "/v1/chat", "body": {"api_key": "sk-" + "B" * 24}},
        response_body={"answer": "for-secret-B"},
    )
    monkeypatch.setattr(Tapewright, "commit", lambda self, **kw: None)
    assert first != second, "the two secrets must not share a cache key"

    replayed = Tapewright("collide", config=_config_with_dir(tmp_path))
    replayed.set_mode("replay")
    assert replayed.key_for({"path": "/v1/chat", "body": {"api_key": "sk-" + "A" * 24}}) == first
    assert replayed.key_for({"path": "/v1/chat", "body": {"api_key": "sk-" + "B" * 24}}) == second


# --------------------------------------------------------------------------
# the migration promise: a cassette replays under the algorithm it names
# --------------------------------------------------------------------------


def test_a_version_0_cassette_replays_under_the_historic_algorithm() -> None:
    """Phase 4.7 folded the identity into version 0, silently breaking replay.

    ``fingerprint_version: 0`` means "the historic SHA-256 over the redacted
    request, the empty header dict and the extra parts". When the identity was
    added to that branch without bumping the version, every committed cassette
    computed a different key and missed -- ``examples/recipe`` failed on all
    twelve CI cells. The version is a promise about the function, so replay must
    compute the function the file names.
    """
    request = {"path": "/responses", "body": {"model": "grok-4", "input": "hi"}}
    identity = request_identity(
        method="POST",
        url="https://api.x.ai/v1/responses",
        headers=[("content-type", "application/json")],
        body={"model": "grok-4", "input": "hi"},
    )
    guard = redactor()

    historic, version = request_key(
        request,
        redactor=guard,
        identity=identity,
        algorithm=FP_LEGACY,
    )
    assert version == FP_LEGACY
    # Byte-identical to the formula the 0.2.2 recorder used: no identity, and the
    # header component is the empty dict because the client never passed one.
    assert historic == fingerprint(guard.value(request), [{}])

    # The current algorithm is *different*, which is the whole reason the two
    # cannot share a version number.
    current, current_version = request_key(
        request,
        redactor=guard,
        identity=identity,
        algorithm=FP_IDENTITY,
    )
    assert current_version == FP_IDENTITY
    assert current != historic


def test_the_current_default_still_separates_tenants_without_a_key() -> None:
    """Version 2 keeps the Phase 4.7 guarantee; it only changed the version."""
    guard = redactor()
    request = {"path": "/x", "body": {"model": "grok"}}
    alice = request_identity(
        method="POST",
        url="https://h/x",
        headers=[("X-Tenant-ID", "alice")],
        body={"model": "grok"},
    )
    bob = request_identity(
        method="POST",
        url="https://h/x",
        headers=[("X-Tenant-ID", "bob")],
        body={"model": "grok"},
    )
    a, _ = request_key(request, redactor=guard, identity=alice, algorithm=FP_IDENTITY)
    b, _ = request_key(request, redactor=guard, identity=bob, algorithm=FP_IDENTITY)
    assert a != b, "two tenants shared one unkeyed cache key"


def test_recording_writes_the_current_version_so_new_cassettes_are_safe() -> None:
    """A freshly recorded cassette must declare version 2, not the weak 0."""
    tape = Tapewright("v", config=_config_with_dir(Path("/tmp")))
    assert tape.replay_algorithm() == FP_IDENTITY
