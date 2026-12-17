"""Cassette integrity, ordering, and fingerprint behaviour."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import (
    CacheMissError,
    Cassette,
    CassetteError,
    CassetteIntegrityError,
    Config,
    Interaction,
    Tapewright,
    TapewrightError,
)
from tapewright.core import checksum, fingerprint, stable_json


def test_stable_json_is_order_independent():
    assert stable_json({"b": 1, "a": [2, {"d": 4, "c": 3}]}) == stable_json(
        {"a": [2, {"c": 3, "d": 4}], "b": 1}
    )


def test_fingerprint_is_separator_safe():
    # Without a separator, ("ab", "c") and ("a", "bc") would collide.
    assert fingerprint("ab", "c") != fingerprint("a", "bc")


def test_record_persist_and_replay(tmp_path: Path):
    config = Config(dir=tmp_path, mode="record")
    tape = Tapewright("smoke", config=config)
    request = {"path": "/responses", "body": {"model": "grok-4.7", "input": "hi"}}
    tape.record(request=request, response_body={"output": []})
    path = tape.commit()
    assert path is not None and path.exists()

    replay = Tapewright("smoke", config=Config(dir=tmp_path, mode="replay"))
    key = replay.key_for(request)
    assert replay.replay(key).response_body == {"output": []}


def test_commit_once_does_not_overwrite_an_existing_cassette(tmp_path: Path):
    """``commit(mode="once")`` writes only when the file is absent.

    Mapping ``once`` straight to ``record`` silently replaced an existing
    recording with a longer one, contradicting the documented contract and
    discarding the earlier steps from the file.
    """
    config = Config(dir=tmp_path, mode="record")
    first = Tapewright("once", config=config)
    first.record(
        request={"path": "/responses", "body": {"model": "m", "input": "one"}},
        response_body={"output": []},
    )
    path = first.commit()
    assert path is not None and path.exists()
    original_key = Cassette.load(path).interactions[0].cache_key

    second = Tapewright("once", config=config)
    # Inject the pending interaction directly: ``record()`` auto-saves in record
    # mode, which would rewrite the file before ``commit`` is reached and hide
    # the behaviour under test.
    second._pending.append(
        Interaction(
            cache_key="pending-key", request={"path": "/responses"}, response_body={"output": []}
        )
    )
    assert second.commit(mode="once") is None
    reloaded = Cassette.load(path)
    assert len(reloaded.interactions) == 1
    assert reloaded.interactions[0].cache_key == original_key


def test_replay_of_modified_request_is_a_clear_miss(tmp_path: Path):
    config = Config(dir=tmp_path, mode="record")
    tape = Tapewright("drift", config=config)
    tape.record(request={"prompt": "a"}, response_body={"ok": 1})
    tape.commit()

    replay = Tapewright("drift", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(CacheMissError) as excinfo:
        replay.replay(replay.key_for({"prompt": "b"}))
    assert "never recorded" in excinfo.value.hint or "hint" in str(excinfo.value)


def test_replay_preserves_duplicate_calls(tmp_path: Path):
    """Two identical requests are two steps, not one shared step."""
    tape = Tapewright("dup", config=Config(dir=tmp_path, mode="record"))
    for value in (1, 2):
        tape.record(request={"p": "same"}, response_body={"n": value})
    tape.commit()

    replay = Tapewright("dup", config=Config(dir=tmp_path, mode="replay"))
    key = replay.key_for({"p": "same"})
    assert replay.replay(key).response_body == {"n": 1}
    assert replay.replay(key).response_body == {"n": 2}


def test_exhausted_cassette_reports_position(tmp_path: Path):
    tape = Tapewright("short", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"p": 1}, response_body={})
    tape.commit()
    replay = Tapewright("short", config=Config(dir=tmp_path, mode="replay"))
    key = replay.key_for({"p": 1})
    replay.replay(key)
    with pytest.raises(CacheMissError, match="recorded interaction"):
        replay.replay(key)


def test_checksum_detects_hand_edits(tmp_path: Path):
    tape = Tapewright("tamper", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"p": 1}, response_body={"answer": "yes"})
    path = tape.commit()
    assert path is not None

    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["response"]["body"]["answer"] = "no"
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(CassetteIntegrityError):
        Cassette.load(path)
    # Opting out is possible but explicit.
    assert Cassette.load(path, verify=False).interactions[0].response_body == {"answer": "no"}


def test_checksum_survives_rewrite(tmp_path: Path):
    tape = Tapewright("rewrite", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"p": 1}, response_body={"a": 1})
    path = tape.commit()
    assert path is not None
    body = json.loads(path.read_text(encoding="utf-8"))["body"]
    assert checksum(body) == json.loads(path.read_text(encoding="utf-8"))["checksum"]


def test_different_answers_for_the_same_request_replay_in_order(tmp_path: Path):
    """LLM sampling is not reproducible; positional replay makes it so.

    Recording ``{"p": 1}`` twice with different answers is the normal case (two
    separate samples). Replay returns them in the recorded order, so the test is
    deterministic without pretending the model is.
    """
    tape = Tapewright("sampled", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"p": 1}, response_body={"a": 1})
    tape.record(request={"p": 1}, response_body={"a": 2})
    assert tape.commit() is not None

    replay = Tapewright("sampled", config=Config(dir=tmp_path, mode="replay"))
    key = replay.key_for({"p": 1})
    assert replay.replay(key).response_body == {"a": 1}
    assert replay.replay(key).response_body == {"a": 2}


def test_repeat_identical_interactions_are_allowed(tmp_path: Path):
    tape = Tapewright("stable", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"p": 1}, response_body={"a": 1})
    tape.record(request={"p": 1}, response_body={"a": 1})
    assert tape.commit() is not None


def test_secrets_are_scrubbed_before_write(tmp_path: Path, monkeypatch):
    # A request whose credential is load-bearing for its identity needs a replay
    # key before it can be recorded (N6). This test is about redaction, so the
    # key is supplied exactly as a real team would supply it.
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "test-replay-key-0123456789abcdef")
    tape = Tapewright("secrets", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={
            "headers": {"authorization": "Bearer abcdefghijklmnop"},
            "api_key": "xai-abcdefghijklmnopqrstuvwxyz0123",
        },
        response_body={"echo": "token sk-abcdefghijklmnopqrstuvwxyz0123"},
    )
    path = tape.commit()
    assert path is not None
    text = path.read_text(encoding="utf-8")
    assert "abcdefghijklmnop" not in text
    assert "[REDACTED]" in text


def test_redacted_request_keeps_a_stable_key(tmp_path: Path):
    tape = Tapewright("keys", config=Config(dir=tmp_path, mode="record"))
    key_a = tape.key_for({"authorization": "Bearer zzzzzzzzzzzzzzzz"})
    key_b = tape.key_for({"authorization": "Bearer yyyyyyyyyyyyyyyy"})
    assert key_a == key_b


def test_corrupt_cassette_fails_loudly(tmp_path: Path):
    path = tmp_path / "bad.tape.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(CassetteError, match="not valid JSON"):
        Cassette.load(path)


def test_foreign_json_is_rejected(tmp_path: Path):
    path = tmp_path / "foreign.tape.json"
    path.write_text('{"hello": "world"}', encoding="utf-8")
    with pytest.raises(CassetteError, match="not a tapewright cassette"):
        Cassette.load(path)


def test_unknown_schema_version_is_rejected(tmp_path: Path):
    path = tmp_path / "future.tape.json"
    path.write_text(
        json.dumps(
            {"format": "tapewright.cassette", "schema_version": 99, "checksum": "x", "body": {}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(CassetteError, match="schema"):
        Cassette.load(path)


def test_unsafe_cassette_names_are_sanitised(tmp_path: Path):
    tape = Tapewright("../../etc/passwd", config=Config(dir=tmp_path, mode="replay"))
    assert tape.path.parent == tmp_path
    assert ".." not in tape.path.name


def test_invalid_config_is_rejected():
    with pytest.raises(Exception):
        Config(mode="sideways")
    with pytest.raises(Exception):
        Config(timeout=0)


# ---------------------------------------------------------------------------
# Hostile input
# ---------------------------------------------------------------------------


def test_an_oversized_cassette_is_refused_before_parsing(tmp_path):
    """json.loads would allocate whatever the file contains, so bound it."""
    from tapewright.core import Cassette

    path = tmp_path / "huge.tape.json"
    path.write_bytes(b"{" + b" " * (2 * 1024 * 1024) + b"}")
    with pytest.raises(CassetteError, match="over the .* MB limit"):
        Cassette.load(path, max_bytes=1024 * 1024)


def test_a_real_cassette_is_well_under_the_default_limit():
    """The default must not reject legitimate recordings."""
    from pathlib import Path as P

    root = P(__file__).resolve().parents[1]
    cassettes = list(root.rglob("*.tape.json"))
    if not cassettes:
        # A source distribution need not ship sample cassettes. ``max()`` on an
        # empty sequence raised ValueError here, which reads as a test failure
        # rather than "there is nothing to measure in this tree".
        import pytest

        pytest.skip("no sample cassettes in this tree")
    biggest = max(p.stat().st_size for p in cassettes)
    assert biggest < 1024 * 1024, f"largest committed cassette is {biggest} bytes"


def test_the_size_limit_can_be_disabled(tmp_path):
    from tapewright.core import Cassette

    path = tmp_path / "big.tape.json"
    path.write_text(
        json.dumps(
            {"format": "tapewright.cassette", "schema_version": 2, "checksum": "x", "body": {}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(CassetteError, match="checksum"):
        Cassette.load(path, max_bytes=0)  # parsed, then fails on the bogus checksum


def test_a_missing_file_is_an_empty_cassette_even_with_a_size_limit(tmp_path):
    from tapewright.core import Cassette

    cassette = Cassette.load(tmp_path / "absent.tape.json", max_bytes=10)
    assert cassette.interactions == []


def test_an_interaction_with_a_non_dict_request_is_rejected(tmp_path):
    """A well-checksummed but structurally wrong cassette must not load."""
    from tapewright.core import Cassette, checksum

    body = {
        "meta": {},
        "interactions": [
            {"cache_key": "k", "request": "not a dict", "response": {"status": 200, "body": {}}}
        ],
    }
    path = tmp_path / "wrong.tape.json"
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
    with pytest.raises(CassetteError):
        Cassette.load(path)


def test_a_truncated_cassette_fails_cleanly(tmp_path):
    from tapewright.core import Cassette

    path = tmp_path / "short.tape.json"
    path.write_text('{"format": "tapewright.cassette", "schema_version": 2, "b', encoding="utf-8")
    with pytest.raises(CassetteError, match="not valid JSON"):
        Cassette.load(path)


def test_a_cassette_name_cannot_escape_the_directory(tmp_path):
    from tapewright.core import _safe_name

    assert "/" not in _safe_name("../../etc/passwd")
    assert ".." not in _safe_name("../../etc/passwd").strip(".")
    with pytest.raises(TapewrightError):
        _safe_name("///")
