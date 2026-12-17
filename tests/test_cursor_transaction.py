"""A-4.4-03: replay consumption is transactional.

The audited defect was two lines in the wrong order: ``next_interaction`` advanced
``_cursor`` and *then* compared keys, so a cache miss silently consumed a
recording and every later replay of the correct request failed. The failure is
insidious because it presents as cassette corruption rather than as a bug.

Every test here asserts the cassette's *state* after a refusal, not merely that an
exception was raised: a refusal that has already mutated the file or moved the
cursor is not a refusal.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import _FORMAT, Tapewright, checksum
from tapewright.errors import CacheMissError, ReplayKeyRequiredError

KEY = "cursor-transaction-test-0123456789abcdef"


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)


def recorded(tmp_path: Path) -> Tapewright:
    tape = Tapewright("t", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"path": "/r", "body": {"q": "first"}}, response_body={"a": "FIRST"})
    tape.record(request={"path": "/r", "body": {"q": "second"}}, response_body={"a": "SECOND"})
    tape.commit()
    return tape


def replayer(tmp_path: Path) -> Tapewright:
    return Tapewright("t", config=Config(dir=tmp_path, mode="replay"))


# ---------------------------------------------------------------------------
# The mandatory regression scenario
# ---------------------------------------------------------------------------


def test_a_miss_leaves_the_cursor_and_the_interaction_untouched(tmp_path: Path) -> None:
    recorded(tmp_path)
    player = replayer(tmp_path)
    correct = player.key_for({"path": "/r", "body": {"q": "first"}})
    wrong = player.key_for({"path": "/r", "body": {"q": "nope"}})

    # Touch the cassette first: `total` is lazily loaded, so capturing it before
    # the first access would compare against 0 rather than the real size.
    before_total = player.total
    assert before_total == 2
    with pytest.raises(CacheMissError):
        player.replay(wrong)
    assert player.used == 0, "a cache miss consumed an interaction"
    assert player.total == before_total

    # Both interactions are still unmatched and still available.
    assert len(player.unmatched()) == 2
    # Replay is positional: the cursor is still at 0, so the *first* recording is
    # what a correct replay for it must serve.
    served = player.replay(correct)
    assert served.response_body == {"a": "FIRST"}
    assert player.used == 1, "the cursor must advance exactly once"
    # And the second interaction is still there for its own turn.
    second = player.key_for({"path": "/r", "body": {"q": "second"}})
    assert player.replay(second).response_body == {"a": "SECOND"}
    assert player.used == 2


def test_replaying_the_second_interaction_after_a_miss_still_works(tmp_path: Path) -> None:
    recorded(tmp_path)
    player = replayer(tmp_path)
    wrong = player.key_for({"path": "/r", "body": {"q": "nope"}})
    with pytest.raises(CacheMissError):
        player.replay(wrong)

    first = player.key_for({"path": "/r", "body": {"q": "first"}})
    second = player.key_for({"path": "/r", "body": {"q": "second"}})
    assert player.replay(first).response_body == {"a": "FIRST"}
    assert player.replay(second).response_body == {"a": "SECOND"}
    assert player.used == 2


def test_a_run_of_misses_does_not_erode_the_cassette(tmp_path: Path) -> None:
    recorded(tmp_path)
    player = replayer(tmp_path)
    for _ in range(5):
        with pytest.raises(CacheMissError):
            player.replay(player.key_for({"path": "/r", "body": {"q": "nope"}}))
    assert player.used == 0
    assert len(player.unmatched()) == 2


def test_exhaustion_is_reported_without_consuming_anything(tmp_path: Path) -> None:
    recorded(tmp_path)
    player = replayer(tmp_path)
    for body in ({"q": "first"}, {"q": "second"}):
        player.replay(player.key_for({"path": "/r", "body": body}))
    with pytest.raises(CacheMissError):
        player.replay(player.key_for({"path": "/r", "body": {"q": "third"}}))
    assert player.used == 2, "an exhaustion error must not move the cursor"


# ---------------------------------------------------------------------------
# Sensitive and malformed metadata
# ---------------------------------------------------------------------------


def test_a_refused_sensitive_interaction_does_not_advance_the_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded(tmp_path)
    path = tmp_path / "t.tape.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["sensitive_key_unkeyed"] = True
    document["checksum"] = checksum(document["body"])
    path.write_text(json.dumps(document), encoding="utf-8")

    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY")
    player = replayer(tmp_path)
    key = player.key_for({"path": "/r", "body": {"q": "first"}})
    with pytest.raises(ReplayKeyRequiredError):
        player.replay(key)
    assert player.used == 0

    # Phase 4.9 (F-48-03). With a key configured the interaction is STILL
    # refused, and the cursor still does not move. The key cannot retroactively
    # authenticate a fingerprint that was computed without one: the credential it
    # would have covered was destroyed by redaction at record time. This
    # assertion used to read `assert other.replay(keyed)... == {"a": "FIRST"}`
    # with the comment "the key is present, so it serves" -- which was the defect,
    # encoded as an expectation.
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    other = replayer(tmp_path)
    keyed = other.key_for({"path": "/r", "body": {"q": "first"}})
    with pytest.raises(ReplayKeyRequiredError):
        other.replay(keyed)
    assert other.used == 0


def test_malformed_interaction_metadata_cannot_move_the_cursor(tmp_path: Path) -> None:
    path = tmp_path / "t.tape.json"
    body = {
        "meta": {},
        "interactions": [
            {"cache_key": "k" * 64, "request": {"q": 1}, "response": {"body": {}}},
        ],
    }
    path.write_text(
        json.dumps(
            {"format": _FORMAT, "schema_version": 1, "checksum": checksum(body), "body": body}
        ),
        encoding="utf-8",
    )
    player = replayer(tmp_path)
    with pytest.raises(CacheMissError):
        player.replay("not-the-key")
    assert player.used == 0


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------


def test_concurrent_replay_never_serves_one_interaction_twice(tmp_path: Path) -> None:
    """The lock makes read-validate-consume atomic.

    Replay is positional — the n-th call must match the n-th recording — so the
    realistic race is several threads issuing the *same next* request at once:
    one must win and the others must miss. Without the lock two threads read the
    same index, both validate against it, and both are served, so an interaction
    is delivered twice and the following one is skipped.
    """
    tape = Tapewright("t", config=Config(dir=tmp_path, mode="record"))
    for index in range(12):
        tape.record(request={"path": "/r", "body": {"q": index}}, response_body={"a": index})
    tape.commit()

    player = replayer(tmp_path)
    served: list[int] = []
    misses = 0
    guard = threading.Lock()

    # Threads are created once and re-synchronised per position with a Barrier.
    # Starting fresh threads per position staggers them enough that the GIL hands
    # the whole read-validate-consume to one thread and the race never happens;
    # a long-lived pool plus a barrier lands all four on the same instruction.
    for position in range(12):
        key = player.key_for({"path": "/r", "body": {"q": position}})
        start = threading.Barrier(4)

        def attempt(key: str = key, start: threading.Barrier = start) -> None:
            nonlocal misses
            start.wait(timeout=10)
            try:
                interaction = player.replay(key)
            except CacheMissError:
                with guard:
                    misses += 1
                return
            with guard:
                served.append(interaction.response_body["a"])

        threads = [threading.Thread(target=attempt) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        assert not any(t.is_alive() for t in threads), "a replay deadlocked"

    assert sorted(served) == list(range(12)), (
        "an interaction was served twice or skipped under concurrent replay"
    )
    assert misses == 36, f"expected 3 losers per position, saw {misses}"
    assert player.used == 12


class _ProbeInteractions(list):
    """A list that reports how many threads are inside the read at once.

    The claim step is a handful of bytecodes, so no amount of ``Barrier`` tuning
    makes two threads reliably interleave inside it -- the GIL hands one thread the
    whole sequence. This probe makes the window observable instead of hoping for
    it: the call that reads index 0 parks until the test releases it, so any second
    thread that *can* reach the read is recorded as a concurrent entrant.
    """

    def __init__(self, items: list) -> None:
        super().__init__(items)
        self.entered = 0
        self.release = threading.Event()
        self.first_read = threading.Event()
        self.guard = threading.Lock()

    def __getitem__(self, index):  # type: ignore[override]
        if index == 0:
            with self.guard:
                self.entered += 1
                count = self.entered
            self.first_read.set()
            if not self.release.wait(timeout=10):
                raise AssertionError("test probe was never released")
            with self.guard:
                self.concurrency = max(getattr(self, "concurrency", 0), self.entered)
            assert count >= 1
        return super().__getitem__(index)


def test_only_one_thread_can_be_inside_the_claim_at_a_time(tmp_path: Path) -> None:
    """A-4.4-03: read-validate-consume is one critical section.

    This is the assertion the black-box race test could not make. The mutation that
    deletes ``with self._lock:`` must fail here, or the lock is untested.
    """
    tape = Tapewright("t", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"path": "/r", "body": {"q": 0}}, response_body={"a": 0})
    tape.commit()

    player = replayer(tmp_path)
    cassette = player._open()
    probe = _ProbeInteractions(cassette.interactions)
    cassette.interactions = probe
    key = player.key_for({"path": "/r", "body": {"q": 0}})

    outcomes: list[str] = []
    guard = threading.Lock()

    def attempt() -> None:
        try:
            interaction = player.replay(key)
            result = f"served-{interaction.response_body['a']}"
        except CacheMissError:
            result = "missed"
        with guard:
            outcomes.append(result)

    first = threading.Thread(target=attempt)
    second = threading.Thread(target=attempt)
    first.start()
    assert probe.first_read.wait(timeout=10), "the first reader never reached the claim"

    second.start()
    # Give the second thread every chance to enter the section. If the lock is
    # doing its job it is parked outside it and `entered` stays at 1.
    time.sleep(0.25)
    assert probe.entered == 1, (
        "two threads were inside read-validate-consume at once: "
        f"{probe.entered} entrants, so the interaction can be served twice"
    )

    probe.release.set()
    first.join(timeout=10)
    second.join(timeout=10)
    assert not first.is_alive() and not second.is_alive()

    assert sorted(outcomes) == ["missed", "served-0"], outcomes
    assert player.used == 1


def test_a_concurrent_miss_does_not_steal_an_interaction(tmp_path: Path) -> None:
    recorded(tmp_path)
    player = replayer(tmp_path)
    wrong = player.key_for({"path": "/r", "body": {"q": "nope"}})
    correct = player.key_for({"path": "/r", "body": {"q": "first"}})
    results: list[str] = []
    guard = threading.Lock()

    def miss() -> None:
        try:
            player.replay(wrong)
            outcome = "served"
        except CacheMissError:
            outcome = "missed"
        with guard:
            results.append(outcome)

    def hit() -> None:
        try:
            player.replay(correct)
            outcome = "served"
        except CacheMissError:
            outcome = "missed"
        with guard:
            results.append(outcome)

    threads = [threading.Thread(target=miss) for _ in range(3)]
    threads.append(threading.Thread(target=hit))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert results.count("missed") == 3
    assert results.count("served") == 1
    assert player.used == 1
