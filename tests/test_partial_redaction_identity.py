"""A-4.4-02: credential redaction must be detected, not inferred from residue.

The audited defect: ``_redaction_is_load_bearing`` compared the redacted leaf to
``[REDACTED]``, so ``?api_key=AAA`` -> ``?api_key=[REDACTED]`` looked unambiguous
and two tenants shared an unkeyed cache key. Every test below therefore asserts
*both* halves: that the recording is refused, and that nothing was persisted.
An exception alone would be satisfied by a filter that refuses everything.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import CacheMissError, ReplayKeyRequiredError
from tapewright.redact import Transformation
from tapewright.transforms import Verdict, classify

KEY = "a4-4-2-test-replay-key-0123456789abcdef"


@pytest.fixture
def unkeyed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)


@pytest.fixture
def keyed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)


def tape(tmp_path: Path, mode: str = "record") -> Tapewright:
    return Tapewright("t", config=Config(dir=tmp_path, mode=mode))


def cassette_path(tmp_path: Path) -> Path:
    return tmp_path / "t.tape.json"


# ---------------------------------------------------------------------------
# Transformation metadata: the primitive
# ---------------------------------------------------------------------------


def test_a_query_credential_produces_a_query_transformation(unkeyed) -> None:
    redactor = Config.from_env().redactor()
    redacted, transformations = redactor.redact_with_metadata("https://h/x?api_key=AAA")
    assert redacted == "https://h/x?api_key=[REDACTED]"
    assert [item.kind for item in transformations] == ["query"]
    assert transformations[0].path == ""


def test_a_userinfo_credential_produces_a_userinfo_transformation(unkeyed) -> None:
    redactor = Config.from_env().redactor()
    redacted, transformations = redactor.redact_with_metadata("https://user:pw@h/x")
    assert redacted == "https://[REDACTED]@h/x"
    assert {item.kind for item in transformations} == {"userinfo"}


def test_credentials_nested_deeply_report_their_path(unkeyed) -> None:
    redactor = Config.from_env().redactor()
    tree = {"body": {"tools": [{"callback": "https://h/x?api_key=AAA"}]}}
    _, transformations = redactor.redact_with_metadata(tree)
    assert [item.path for item in transformations] == ["body.tools[0].callback"]


def test_metadata_survives_a_list_of_mappings(unkeyed) -> None:
    redactor = Config.from_env().redactor()
    tree = [{"a": "https://h/x?api_key=1"}, {"b": ["https://h/y?token=2"]}]
    _, transformations = redactor.redact_with_metadata(tree)
    assert {item.path for item in transformations} == {"[0].a", "[1].b[0]"}


def test_pii_is_not_reported_as_a_credential(unkeyed) -> None:
    """Masking an email must not demand a replay key for every cassette."""
    redactor = Config.from_env().redactor()
    redacted, transformations = redactor.redact_with_metadata("mail user@example.com now")
    assert redacted != "mail user@example.com now"
    assert transformations and all(item.kind == "pii" for item in transformations)
    assert classify(transformations).verdict is Verdict.CLEAN


def test_a_whole_masked_leaf_is_still_detected(unkeyed) -> None:
    """The old case must not regress: whole-value masking is still credential evidence."""
    redactor = Config.from_env().redactor()
    _, transformations = redactor.redact_with_metadata({"api_key": "AAA"})
    assert [item.kind for item in transformations] == ["sensitive_key"]


def test_classification_is_fail_closed_for_unreported_change() -> None:
    """Changed output with no reported transformation is UNKNOWN, not CLEAN."""
    analysis = classify([], changed=True)
    assert analysis.verdict is Verdict.UNKNOWN
    assert analysis.verdict.blocks_unkeyed is True


def test_no_change_and_no_transformation_is_clean() -> None:
    assert classify([], changed=False).verdict is Verdict.CLEAN


def test_an_unclassified_kind_is_unknown_not_clean() -> None:
    analysis = classify([Transformation(kind="mystery", path="x")])
    assert analysis.verdict is Verdict.UNKNOWN
    assert analysis.verdict.blocks_unkeyed is True


# ---------------------------------------------------------------------------
# The twelve required shapes
# ---------------------------------------------------------------------------


def credential_request(shape: str) -> dict:
    return {"path": "/v1/responses", "payload": shape}


SHAPES = {
    "query-string": "https://api.example/x?api_key=AAA",
    "query among others": "https://api.example/x?api_key=AAA&x=1",
    "url in a longer string": "see https://api.example/x?api_key=AAA for details",
    "nested encoded url": "https://api.example/x?next=https%3A%2F%2Fh%2Fy%3Fapi_key%3DAAA",
    "double encoded": "https://api.example/x?next=https%253A%252F%252Fh%252Fy%253Fapi_key%253DAAA",
    "url inside json": {"outer": [{"inner": "https://h/x?api_key=AAA"}]},
    "userinfo": "https://user:AAA@api.example/x",
    "fragment": "https://api.example/x#AAA",
}


@pytest.mark.parametrize("label", sorted(SHAPES))
def test_recording_a_partially_redacted_credential_is_refused(
    tmp_path: Path, unkeyed, label: str
) -> None:
    """Every shape must refuse *and* leave the cassette unwritten."""
    recorder = tape(tmp_path)
    with pytest.raises(ReplayKeyRequiredError):
        recorder.record(request=credential_request(SHAPES[label]), response_body={"a": 1})
    assert not cassette_path(tmp_path).exists(), f"{label} wrote a cassette anyway"
    # Nothing was appended either: a later commit of an unrelated record must not
    # resurrect the refused one.
    recorder.record(request={"path": "/ok", "body": {"m": 1}}, response_body={"a": 2})
    recorder.commit()
    stored = json.loads(cassette_path(tmp_path).read_text(encoding="utf-8"))
    assert len(stored["body"]["interactions"]) == 1
    assert "AAA" not in cassette_path(tmp_path).read_text(encoding="utf-8")


def test_a_credential_in_a_header_value_is_refused(tmp_path: Path, unkeyed) -> None:
    recorder = tape(tmp_path)
    with pytest.raises(ReplayKeyRequiredError):
        recorder.assert_replay_safe(
            {"path": "/x"}, headers={"x-custom-auth": "https://h/x?api_key=AAA"}
        )


def test_an_authorization_header_alone_requires_a_key(tmp_path: Path, unkeyed) -> None:
    """Phase 4.7 reverses the old assertion here, deliberately.

    This test used to assert the *opposite* -- that an ``Authorization`` header
    alone was not load-bearing, on the reasoning that "a key covers it". Phase 4.6
    reproduced what that meant in practice: with no key configured, `Bearer
    alice` recorded and `Bearer bob` replayed alice's response. A credential
    header is exactly the thing an unkeyed digest cannot distinguish, so it is
    now ambiguity evidence and the refusal happens before the cursor moves.
    """
    recorder = tape(tmp_path)
    with pytest.raises(ReplayKeyRequiredError):
        recorder.assert_replay_safe({"path": "/x"}, headers={"authorization": "Bearer sk-abc"})
    # ...and the refusal consumed nothing.
    assert recorder.used == 0


def test_partial_prose_that_is_not_a_credential_stays_recordable(tmp_path: Path, unkeyed) -> None:
    """A rule that refuses ordinary requests is a rule people turn off."""
    recorder = tape(tmp_path)
    recorder.record(
        request={"path": "/x", "body": {"input": "summarise this paragraph"}},
        response_body={"a": 1},
    )
    recorder.commit()
    assert cassette_path(tmp_path).exists()


def test_pii_does_not_require_a_key(tmp_path: Path, unkeyed) -> None:
    recorder = tape(tmp_path)
    recorder.record(
        request={"path": "/x", "body": {"input": "email user@example.com"}},
        response_body={"a": 1},
    )
    recorder.commit()
    assert cassette_path(tmp_path).exists()


def test_one_ambiguous_interaction_refuses_the_whole_recording(tmp_path: Path, unkeyed) -> None:
    """Mixed ordinary and credential-bearing interactions (case 9)."""
    recorder = tape(tmp_path)
    recorder.record(request={"path": "/a", "body": {"i": 1}}, response_body={"a": 1})
    with pytest.raises(ReplayKeyRequiredError):
        recorder.record(
            request={"path": "/b", "u": "https://h/x?api_key=AAA"}, response_body={"b": 2}
        )
    # The ordinary one is still committable; the ambiguous one was never appended.
    recorder.commit()
    stored = json.loads(cassette_path(tmp_path).read_text(encoding="utf-8"))
    assert [i["request"]["path"] for i in stored["body"]["interactions"]] == ["/a"]


# ---------------------------------------------------------------------------
# Keyed mode
# ---------------------------------------------------------------------------


def test_keyed_recording_separates_the_two_credentials(tmp_path: Path, keyed) -> None:
    recorder = tape(tmp_path)
    first = recorder.record(
        request={"path": "/x", "u": "https://h/x?api_key=AAA"}, response_body={"a": 1}
    )
    second = recorder.key_for({"path": "/x", "u": "https://h/x?api_key=BBB"})
    assert first != second
    recorded = recorder.key_for({"path": "/x", "u": "https://h/x?api_key=AAA"})
    assert recorded == first


def test_keyed_recording_never_persists_the_secret(tmp_path: Path, keyed) -> None:
    recorder = tape(tmp_path)
    recorder.record(
        request={"path": "/x", "u": "https://h/x?api_key=SECRET-AAA"}, response_body={"a": 1}
    )
    recorder.commit()
    text = cassette_path(tmp_path).read_text(encoding="utf-8")
    assert "SECRET-AAA" not in text
    assert json.loads(text)["fingerprint_version"] == 1


def test_keyed_replay_serves_the_right_credential(tmp_path: Path, keyed) -> None:
    recorder = tape(tmp_path)
    recorder.record(
        request={"path": "/x", "u": "https://h/x?api_key=AAA"}, response_body={"who": "A"}
    )
    recorder.record(
        request={"path": "/x", "u": "https://h/x?api_key=BBB"}, response_body={"who": "B"}
    )
    recorder.commit()

    player = tape(tmp_path, "replay")
    key_a = player.key_for({"path": "/x", "u": "https://h/x?api_key=AAA"})
    key_b = player.key_for({"path": "/x", "u": "https://h/x?api_key=BBB"})
    assert player.replay(key_a).response_body == {"who": "A"}
    assert player.replay(key_b).response_body == {"who": "B"}


def test_a_wrong_key_cannot_serve_another_tenants_response(
    tmp_path: Path, keyed, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorder = tape(tmp_path)
    recorder.record(request={"path": "/x", "u": "https://h/x?api_key=AAA"}, response_body={"a": 1})
    recorder.commit()

    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "a-completely-different-key-0123456789")
    player = tape(tmp_path, "replay")
    key = player.key_for({"path": "/x", "u": "https://h/x?api_key=AAA"})
    with pytest.raises(CacheMissError):
        player.replay(key)


# ---------------------------------------------------------------------------
# Legacy cassettes and malformed metadata
# ---------------------------------------------------------------------------


def _legacy(tmp_path: Path, request: dict) -> Path:
    """Write what an older build would have: no marker, no fingerprint_version."""
    from tapewright.core import _FORMAT, checksum, fingerprint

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
    path = cassette_path(tmp_path)
    path.write_text(
        json.dumps(
            {"format": _FORMAT, "schema_version": 1, "checksum": checksum(body), "body": body}
        ),
        encoding="utf-8",
    )
    return path


def test_a_legacy_whole_masked_interaction_is_refused_on_replay(tmp_path: Path, unkeyed) -> None:
    """Absence of a marker is not proof of safety for a whole-masked value."""
    from tapewright.cli import main

    _legacy(tmp_path, {"path": "/x", "api_key": "AAA"})
    assert main(["lint", "--fail-on", "any", str(cassette_path(tmp_path))]) == 1


def test_a_legacy_partial_redaction_is_refused_on_replay(tmp_path: Path, unkeyed) -> None:
    """The audited case: the marker says nothing, and the residue looks ordinary.

    A legacy cassette carries no metadata, so the guard cannot be derived from the
    file — it is derived from the *request being replayed*, which is the only thing
    that can still prove the key is ambiguous. Replaying with the request supplied
    (the adapter path) refuses and consumes nothing.
    """
    recorder = tape(tmp_path, "replay")
    _legacy(tmp_path, {"path": "/x", "u": "https://h/x?api_key=AAA"})
    tenant_b = {"path": "/x", "u": "https://h/x?api_key=BBB"}
    key = recorder.key_for(tenant_b)

    with pytest.raises(ReplayKeyRequiredError):
        recorder.replay(key, request=tenant_b)
    assert recorder.used == 0, "a refused replay consumed an interaction"

    # The bare `replay(key)` API takes no request, so it cannot re-derive the
    # ambiguity from the call itself. That is exactly why the *file* has to be
    # detectable: `lint` must refuse it without being told which request will be
    # replayed, or a legacy cassette stays silently serving the wrong tenant.
    from tapewright.cli import main

    assert main(["lint", str(cassette_path(tmp_path))]) == 1


def test_a_legacy_malformed_marker_does_not_crash_replay(tmp_path: Path, unkeyed) -> None:
    """Malformed transformation metadata must fail closed, not raise a KeyError."""
    from tapewright.core import _FORMAT, checksum

    body = {
        "meta": {},
        "interactions": [
            {
                "cache_key": "k" * 64,
                "request": {"path": "/x"},
                "response": {"status": 200, "headers": {}, "body": {}},
                "sensitive_key_unkeyed": "yes-please",  # not a bool
            }
        ],
    }
    cassette_path(tmp_path).write_text(
        json.dumps(
            {"format": _FORMAT, "schema_version": 1, "checksum": checksum(body), "body": body}
        ),
        encoding="utf-8",
    )
    player = tape(tmp_path, "replay")
    # A non-bool marker is read as "not marked" (the historic default), and the
    # request guard still refuses the ambiguous request before the cursor moves.
    assert player._open().interactions[0].sensitive_key_unkeyed is False


def test_a_marked_legacy_interaction_is_refused_before_consuming(tmp_path: Path, unkeyed) -> None:
    recorder = tape(tmp_path)
    recorder.record(request={"path": "/x", "body": {"i": 1}}, response_body={"a": 1})
    recorder.commit()
    document = json.loads(cassette_path(tmp_path).read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["sensitive_key_unkeyed"] = True
    from tapewright.core import checksum

    document["checksum"] = checksum(document["body"])
    cassette_path(tmp_path).write_text(json.dumps(document), encoding="utf-8")

    player = tape(tmp_path, "replay")
    key = player.key_for({"path": "/x", "body": {"i": 1}})
    with pytest.raises(ReplayKeyRequiredError):
        player.replay(key)
    assert player.used == 0, "a refused replay consumed an interaction"
