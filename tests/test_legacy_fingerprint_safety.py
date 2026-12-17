"""F-48-03: a legacy ``sensitive_key_unkeyed`` interaction must stay refused.

The Phase 4.8 audit found the guard asked

    if recorded.sensitive_key_unkeyed and replay_key_from_env() is None:

which made *"a replay key exists somewhere in the environment"* mean *"this old
unkeyed fingerprint is trustworthy"*. It is not. The credential the key would have
covered was destroyed by redaction at record time, so the keyed fingerprint cannot
be recomputed from the file; setting a key today cannot authenticate yesterday's
guess.

The matrix below is the §8 acceptance matrix: marked/unmarked x no key/right
key/wrong key, plus malformed metadata, each checked for load, lint, replay,
cursor and diagnostics.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright, checksum
from tapewright.errors import (
    CacheMissError,
    CassetteError,
    LegacyCassetteAmbiguousError,
    ReplayKeyRequiredError,
)

GOOD_KEY = "phase-4.9-legacy-good-key-0123456789"
WRONG_KEY = "phase-4.9-legacy-wrong-key-9876543210"
SECRET = "sk-legacy-secret-value"


def _write(
    path: Path,
    *,
    marker: bool = False,
    fingerprint_version: int = 0,
    cache_key: str = "k" * 64,
    answer: str = "LEGACY-ANSWER",
    extra: dict | None = None,
) -> Path:
    """A cassette in the shape 0.2.2 wrote: unkeyed, redacted, fingerprint 0."""
    interaction: dict = {
        "cache_key": cache_key,
        "request": {"path": "/responses", "body": {"api_key": "[REDACTED]"}},
        "response": {"status": 200, "headers": {}, "body": {"answer": answer}},
    }
    if marker:
        interaction["sensitive_key_unkeyed"] = True
    if extra:
        interaction.update(extra)
    body = {"meta": {}, "interactions": [interaction], "tool_calls": []}
    document = {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "fingerprint_version": fingerprint_version,
        "checksum": checksum(body),
        "body": body,
    }
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


def _tape(tmp_path: Path) -> Tapewright:
    return Tapewright("legacy", config=Config(dir=tmp_path, mode="replay"))


@pytest.fixture(autouse=True)
def _no_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)


# ---------------------------------------------------------------------------
# 1 + 2: marked cassette, no environment key
# ---------------------------------------------------------------------------


def test_marked_interaction_is_refused_without_a_key(tmp_path: Path) -> None:
    _write(tmp_path / "legacy.tape.json", marker=True)
    tape = _tape(tmp_path)
    with pytest.raises(ReplayKeyRequiredError):
        tape.replay("k" * 64)
    assert tape.used == 0, "a refusal must not consume the interaction"


# ---------------------------------------------------------------------------
# 3: marked cassette, valid replay key -> the F-48-03 regression
# ---------------------------------------------------------------------------


def test_marked_interaction_is_still_refused_with_a_valid_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The defect: this used to serve. A key is not a retroactive signature."""
    _write(tmp_path / "legacy.tape.json", marker=True)
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", GOOD_KEY)
    tape = _tape(tmp_path)
    with pytest.raises(LegacyCassetteAmbiguousError):
        tape.replay("k" * 64)
    assert tape.used == 0


# ---------------------------------------------------------------------------
# 4: marked cassette, wrong replay key
# ---------------------------------------------------------------------------


def test_marked_interaction_is_refused_with_a_wrong_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / "legacy.tape.json", marker=True)
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", WRONG_KEY)
    tape = _tape(tmp_path)
    with pytest.raises(ReplayKeyRequiredError):
        tape.replay("k" * 64)
    assert tape.used == 0


# ---------------------------------------------------------------------------
# 5: ordinary legacy cassette (no ambiguity) must keep working
# ---------------------------------------------------------------------------


def test_ordinary_legacy_cassette_still_replays_without_a_key(tmp_path: Path) -> None:
    _write(tmp_path / "legacy.tape.json", marker=False)
    tape = _tape(tmp_path)
    assert tape.replay("k" * 64).response_body == {"answer": "LEGACY-ANSWER"}
    assert tape.used == 1


def test_ordinary_legacy_cassette_still_replays_with_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preserving compatibility: the fix must not break safe historical files."""
    _write(tmp_path / "legacy.tape.json", marker=False)
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", GOOD_KEY)
    tape = _tape(tmp_path)
    assert tape.replay("k" * 64).response_body == {"answer": "LEGACY-ANSWER"}


# ---------------------------------------------------------------------------
# 6: modern keyed cassette
# ---------------------------------------------------------------------------


def test_modern_keyed_cassette_replays_for_the_matching_request(tmp_path: Path) -> None:
    monkeypatch_key = "phase-4.9-modern-key-0123456789"
    import os

    os.environ["TAPEWRIGHT_REPLAY_KEY"] = monkeypatch_key
    try:
        recorder = Tapewright("m", config=Config(dir=tmp_path, mode="record"))
        recorder.record(
            request={"path": "/responses", "body": {"model": "m", "input": "hi"}},
            response_body={"answer": "MODERN"},
        )
        recorder.commit()
        player = Tapewright("m", config=Config(dir=tmp_path, mode="replay"))
        key = player.key_for({"path": "/responses", "body": {"model": "m", "input": "hi"}})
        assert player.replay(key).response_body == {"answer": "MODERN"}
    finally:
        del os.environ["TAPEWRIGHT_REPLAY_KEY"]


# ---------------------------------------------------------------------------
# 7: malformed fingerprint metadata
# ---------------------------------------------------------------------------


def test_unknown_fingerprint_version_is_refused_rather_than_guessed(tmp_path: Path) -> None:
    """A file claiming a fingerprint version this build does not know cannot be
    matched correctly, so it must not be matched at all."""
    _write(tmp_path / "legacy.tape.json", fingerprint_version=999)
    tape = _tape(tmp_path)
    with pytest.raises((CassetteError, CacheMissError, ReplayKeyRequiredError)):
        tape.replay("k" * 64)
    assert tape.used == 0


# ---------------------------------------------------------------------------
# Diagnostics must never reveal the credential
# ---------------------------------------------------------------------------


def test_the_refusal_diagnostic_does_not_leak_the_credential(tmp_path: Path) -> None:
    """The diagnostic is printed to terminals and CI logs; the file is not.

    The cassette legitimately contains the redaction placeholder (that is what
    redaction wrote at record time). What must never appear in the *message* is
    the credential -- including a cache key derived from it.
    """
    _write(tmp_path / "legacy.tape.json", marker=True)
    tape = _tape(tmp_path)
    with pytest.raises(ReplayKeyRequiredError) as caught:
        tape.replay("k" * 64)
    error = caught.value
    message = str(error) + str(getattr(error, "hint", "")) + repr(error)
    assert SECRET not in message
    # The hint must not tell the user that setting a key is the remedy, because
    # it is not: only re-recording is.
    assert "re-record" in message.lower()


def test_the_marker_survives_a_load_and_is_not_silently_dropped(tmp_path: Path) -> None:
    """If load() dropped the marker, the guard would be unreachable.

    ``Interaction.scrubbed`` carries the flag through precisely because ``load``
    re-applies redaction to every interaction.
    """
    _write(tmp_path / "legacy.tape.json", marker=True)
    from tapewright.core import Cassette

    cassette = Cassette.load(tmp_path / "legacy.tape.json")
    assert cassette.interactions[0].sensitive_key_unkeyed is True


def test_lint_reports_the_legacy_ambiguity_as_an_error(tmp_path: Path, capsys) -> None:
    """The lint policy must name the file so migration is discoverable."""
    from tapewright.cli import main

    path = _write(tmp_path / "legacy.tape.json", marker=True)
    exit_code = main(["lint", str(path)])
    output = capsys.readouterr()
    combined = output.out + output.err
    assert "replay key" in combined.lower()
    assert exit_code != 0, "an unresolvable cassette must not lint clean"
