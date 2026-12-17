"""Phase 4.1 N6: replay must never answer a request it cannot identify.

The defect, reproduced end to end before the fix: a cassette recorded with
``api_key=AAA`` and no replay key produced cache key
``f8b57c75c96c9ac4...``. Replaying ``api_key=BBB`` produced the *same* key,
matched that interaction, returned AAA's answer and reported success — and
``tapewright lint`` called the cassette clean. Nothing in the output said a
question had been answered with somebody else's answer.

Warning-only output cannot fix this: the wrong value has already been delivered.
Every test here therefore asserts on *refusal*, or on the specific right answer,
never on a warning being printed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import Tapewright, checksum
from tapewright.errors import CacheMissError, ReplayKeyRequiredError

REPLAY_KEY = "n6-team-key-0123456789abcdef"


@pytest.fixture
def unkeyed(monkeypatch):
    """No replay key and no MAC key: the configuration the defect needs."""
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)


@pytest.fixture
def keyed(monkeypatch):
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", REPLAY_KEY)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)


def legacy_cassette(
    tmp_path: Path, *, answer: str = "AAA-answer", secret: str = "AAA", marker: bool = False
) -> Path:
    """A cassette in the shape 0.2.2 wrote: unkeyed, redacted, version 0."""
    redactor = Config.from_env().redactor()
    request = redactor.value({"path": "/responses", "body": {"api_key": secret}})
    interaction: dict = {
        "cache_key": "k" * 64,
        "request": request,
        "response": {"status": 200, "headers": {}, "body": {"answer": answer}},
    }
    if marker:
        interaction["sensitive_key_unkeyed"] = True
    body = {"meta": {}, "interactions": [interaction], "tool_calls": []}
    path = tmp_path / "legacy.tape.json"
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "fingerprint_version": 0,
                "checksum": checksum(body),
                "body": body,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# Recording is the first line of defence: the ambiguous record is never written
# ---------------------------------------------------------------------------


def test_recording_a_load_bearing_secret_without_a_key_is_refused(tmp_path: Path, unkeyed) -> None:
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/responses", "body": {"api_key": "AAA"}},
            response_body={"answer": "AAA-answer"},
        )
    assert not (tmp_path / "default.tape.json").exists(), "nothing may be written"


def test_the_refusal_is_actionable_and_hides_the_secret(tmp_path: Path, unkeyed) -> None:
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError) as caught:
        tape.record(
            request={"path": "/responses", "body": {"api_key": "N6-SECRET-MARKER"}},
            response_body={"answer": "x"},
        )
    rendered = str(caught.value) + str(caught.value.hint or "")
    assert "N6-SECRET-MARKER" not in rendered, "the error must not disclose the secret"
    assert "TAPEWRIGHT_REPLAY_KEY" in rendered, "the error must name the fix"
    assert "re-record" in rendered


def test_recording_the_same_request_with_a_key_succeeds(tmp_path: Path, keyed) -> None:
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"api_key": "AAA"}},
        response_body={"answer": "AAA-answer"},
    )
    assert (tmp_path / "default.tape.json").exists()


def test_an_ordinary_request_needs_no_key(tmp_path: Path, unkeyed) -> None:
    """The default stays usable; only load-bearing credentials require a key."""
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"model": "grok-4.7", "input": "hello"}},
        response_body={"answer": "fine"},
    )
    assert (tmp_path / "default.tape.json").exists()


def test_an_authentication_header_alone_needs_a_key(tmp_path: Path, unkeyed) -> None:
    """Phase 4.7: a credential header IS load-bearing for an unkeyed digest.

    The previous version of this test asserted ``is False``. That encoded the
    defect Phase 4.6 reproduced -- an unkeyed cassette recorded for one bearer
    token replayed for another. Under a replay key the header is covered by an
    HMAC'd credential component, so it is no longer load-bearing *there*; the
    distinguishing factor is the key, not the header's irrelevance.
    """
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"model": "grok-4.7", "input": "hi"}},
        response_body={"answer": "fine"},
    )
    assert (
        tape._load_bearing_unkeyed(
            {"path": "/responses", "body": {"model": "m"}}, {"authorization": "Bearer sk-x"}
        )
        is True
    )
    # An ordinary request is still key-free.
    assert (
        tape._load_bearing_unkeyed(
            {"path": "/responses", "body": {"model": "m"}}, {"accept": "application/json"}
        )
        is False
    )


def test_a_secret_inside_prose_is_not_load_bearing(tmp_path: Path, unkeyed) -> None:
    """The surrounding text still distinguishes the request."""
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    assert (
        tape._load_bearing_unkeyed(
            {"path": "/responses", "body": {"input": "my-api-secret is mentioned here"}}, None
        )
        is False
    )


# ---------------------------------------------------------------------------
# Replay of a cassette that predates the check
# ---------------------------------------------------------------------------


def test_a_marked_interaction_is_refused_without_a_key(tmp_path: Path, unkeyed) -> None:
    legacy_cassette(tmp_path, marker=True)
    tape = Tapewright("legacy", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.replay("k" * 64)


def test_a_refusal_consumes_no_interaction(tmp_path: Path, monkeypatch) -> None:
    """So a refusal leaves the cassette exactly as it was found.

    Phase 4.9 (F-48-03): the second half of this test used to assert that
    configuring a key made the marked interaction replay. That was the defect —
    a key supplied today cannot retroactively authenticate an unkeyed legacy
    fingerprint — so the assertion is now that the refusal survives the key and
    the cursor stays put. Migration by re-recording is the only correct path.
    """
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)
    legacy_cassette(tmp_path, marker=True)
    tape = Tapewright("legacy", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.replay("k" * 64)
    assert tape.used == 0, "the cursor must not advance on a refusal"

    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", REPLAY_KEY)
    fresh = Tapewright("legacy", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(ReplayKeyRequiredError):
        fresh.replay("k" * 64)
    assert fresh.used == 0, "a key must not make an ambiguous legacy key servable"


def test_the_api_path_is_guarded_even_without_the_marker(tmp_path: Path, unkeyed) -> None:
    """Cassettes written before the marker existed still hit the guard."""
    legacy_cassette(tmp_path)
    tape = Tapewright("legacy", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.assert_replay_safe(
            {"path": "/responses", "body": {"api_key": "BBB"}}, cache_key="k" * 64
        )


def test_a_clean_legacy_request_is_still_replayable(tmp_path: Path, unkeyed) -> None:
    """The guard must not break a cassette that was always correct."""
    tape = Tapewright("default", config=Config(dir=tmp_path / "t", mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"model": "grok-4.7", "input": "hi"}},
        response_body={"answer": "fine"},
    )
    tape.commit()
    replay = Tapewright("default", config=Config(dir=tmp_path / "t", mode="replay"))
    assert replay.replay(
        replay.key_for({"path": "/responses", "body": {"model": "grok-4.7", "input": "hi"}})
    )


# ---------------------------------------------------------------------------
# The full keyed/unkeyed matrix — the AAA/BBB question, both directions
# ---------------------------------------------------------------------------


def test_keyed_recording_separates_two_credentials(tmp_path: Path, keyed) -> None:
    """AAA and BBB get different keys, so BBB cannot be served AAA's answer."""
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    key_a = tape.key_for({"path": "/responses", "body": {"api_key": "AAA"}})
    key_b = tape.key_for({"path": "/responses", "body": {"api_key": "BBB"}})
    assert key_a != key_b, "distinct credentials must produce distinct keys"

    tape.record(
        request={"path": "/responses", "body": {"api_key": "AAA"}},
        response_body={"answer": "AAA-answer"},
    )
    tape.commit()

    replay = Tapewright("default", config=Config(dir=tmp_path, mode="replay"))
    assert replay.replay(key_a).response_body == {"answer": "AAA-answer"}
    # The same key means the same request. A different credential is a miss, and
    # a miss is an error rather than somebody else's answer.
    with pytest.raises(CacheMissError):
        Tapewright("default", config=Config(dir=tmp_path, mode="replay")).replay(key_b)


def test_a_wrong_key_is_a_miss_not_a_wrong_answer(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", REPLAY_KEY)
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"api_key": "AAA"}},
        response_body={"answer": "AAA-answer"},
    )
    tape.commit()

    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "a-completely-different-team-key")
    other = Tapewright("default", config=Config(dir=tmp_path, mode="replay"))
    wrong_key = other.key_for({"path": "/responses", "body": {"api_key": "AAA"}})
    with pytest.raises(CacheMissError):
        other.replay(wrong_key)


def test_a_missing_key_on_a_keyed_cassette_is_a_miss(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", REPLAY_KEY)
    tape = Tapewright("default", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"api_key": "AAA"}},
        response_body={"answer": "AAA-answer"},
    )
    tape.commit()

    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)
    no_key = Tapewright("default", config=Config(dir=tmp_path, mode="replay"))
    computed = no_key.key_for({"path": "/responses", "body": {"api_key": "AAA"}})
    with pytest.raises(CacheMissError):
        no_key.replay(computed)


# ---------------------------------------------------------------------------
# lint: an unkeyed sensitive cassette is actionable and never offers the secret
# ---------------------------------------------------------------------------


def test_lint_fails_a_marked_unkeyed_cassette(tmp_path: Path, unkeyed, capsys) -> None:
    path = legacy_cassette(tmp_path, marker=True)
    assert main(["lint", str(path)]) == 1
    out = capsys.readouterr()
    rendered = out.out + out.err
    assert "AAA" not in rendered, "lint must not disclose the credential"
    assert "TAPEWRIGHT_REPLAY_KEY" in rendered, "lint must name the fix"


def test_lint_errors_on_a_legacy_cassette_whose_request_was_partly_redacted(
    tmp_path: Path, unkeyed, capsys
) -> None:
    """A4.4-04 raised this from warning to error, and the audit is why.

    The failure mode is a *wrong answer reported as success*: a legacy cassette
    whose URL credential was masked replays tenant A's response to tenant B's
    credential. A warning let that through the default policy, so the default now
    fails. `--fail-on any` is unchanged; the default simply stops under-reporting.
    """
    path = legacy_cassette(tmp_path)
    assert main(["lint", str(path)]) == 1, "an ambiguity that can serve the wrong tenant must fail"
    assert main(["lint", "--fail-on", "any", str(path)]) == 1
    rendered = (capsys.readouterr().out + capsys.readouterr().err).lower()
    assert "replay" in rendered
    assert "--fail-on" in rendered or "re-record" in rendered, "the message must name the fix"


def test_lint_stays_quiet_for_an_ordinary_unkeyed_cassette(tmp_path: Path, unkeyed, capsys) -> None:
    """No new noise: a clean unkeyed recording is still `ok`.

    Provenance is seeded so the only thing lint can react to is the N6 marker
    this test is about; the missing-provenance warning is separate behaviour.
    """
    tape = Tapewright("default", config=Config(dir=tmp_path / "t", mode="record"))
    tape.provenance = {"api": "https://api.x.ai/v1", "model": "grok-4.7"}
    tape.record(
        request={"path": "/responses", "body": {"model": "grok-4.7", "input": "hi"}},
        response_body={"answer": "fine"},
    )
    path = tape.commit()
    assert path is not None
    assert main(["lint", "--fail-on", "any", str(path)]) == 0
    assert "ok" in capsys.readouterr().out
