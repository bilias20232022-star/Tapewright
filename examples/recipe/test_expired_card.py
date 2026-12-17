"""The recipe: a committed, deterministic test for an agent run.

Runs the two-stage Grok repair agent against the fixture repo and asserts the
*contract* of the run:

* exactly two model calls were made (one plan, one patch),
* the returned diff touches the HTTP error boundary and nothing else,
* the diff applies cleanly to the pristine fixture,
* running twice produces byte-identical results,
* asking a different question fails loudly instead of inventing an answer.

The first run records a cassette (needs ``XAI_API_KEY``); every later run
replays it offline and for free::

    python examples/recipe/record.py                           # once, with a key
    pytest examples/recipe -q                                  # forever, offline

Nothing here asserts on model prose, so a wording change in a future model does
not break the build — a behaviour change does.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

import tapewright  # noqa: E402
from tapewright import Flag  # noqa: E402

FIXTURE = ROOT / "examples" / "fixture-repo"
TAPES = Path(__file__).resolve().parent / ".tapewright"
CASSETTE = "expired-card"
RECORDED = (TAPES / f"{CASSETTE}.tape.json").exists()

needs_cassette = pytest.mark.skipif(
    not RECORDED,
    reason=(
        "no cassette yet: run `python examples/recipe/record.py` once with XAI_API_KEY=... "
        "to record it (see examples/README.md)"
    ),
)

PROBLEM = (
    "GET /charge with an expired card returns HTTP 500 (an unhandled ExpiredCard "
    "exception). It should return HTTP 402 with a JSON body whose `error` field "
    "mentions that the card is expired. tests/test_checkout.py::"
    "test_expired_card_is_a_client_error_not_a_crash captures the expectation."
)

FILES = ["app/api.py", "app/payments.py", "app/models.py", "tests/test_checkout.py"]


def context() -> dict[str, str]:
    """Frozen repo context: identical when recording and when replaying."""
    return {name: (FIXTURE / name).read_text(encoding="utf-8") for name in FILES}


@needs_cassette
def test_agent_repairs_at_the_error_boundary():
    """End-to-end: run the agent, then assert on the recorded call graph."""
    client = tapewright.grok.wrap(CASSETTE, dir=TAPES, cwd=FIXTURE)
    result = client.fix(PROBLEM, context=context(), apply=False)

    # In replay mode the patch is not applied (the tree is not the tree that was
    # recorded), so validate it against the pristine fixture instead.
    if result.patch:
        from tapewright.unidiff import apply_patch

        changed = apply_patch(FIXTURE, result.patch, dry_run=True)
        assert changed == ["app/api.py"], f"agent touched unexpected files: {changed}"

    snapshots = client.tape.snapshots(scope="all")
    checks = [
        Flag("two model calls (plan + patch)", lambda t: t.count == 2),
        Flag("a plan call was made", lambda t: t.has_path("output[0].content[0].text")),
    ]
    failures = [
        detail or flag.description
        for flag in checks
        if not (ok := flag.evaluate(snapshots))[0]
        for detail in [ok[1]]
    ]
    assert not failures, failures


@needs_cassette
def test_two_identical_runs_produce_identical_results():
    """Determinism: the same input replays to the same output, byte for byte."""
    first = tapewright.grok.wrap(CASSETTE, dir=TAPES, cwd=FIXTURE).fix(
        PROBLEM, context=context(), apply=False
    )
    second = tapewright.grok.wrap(CASSETTE, dir=TAPES, cwd=FIXTURE).fix(
        PROBLEM, context=context(), apply=False
    )
    assert first.patch == second.patch
    assert first.plan.to_dict() == second.plan.to_dict()


@needs_cassette
def test_changed_prompt_is_a_cache_miss():
    """Drift is loud: ask a different question and replay refuses to invent an answer."""
    client = tapewright.grok.wrap(CASSETTE, dir=TAPES, cwd=FIXTURE)
    with pytest.raises(tapewright.CacheMissError):
        client.fix(PROBLEM + " Also rename the endpoint to /v2/charge.", context=context())
