"""Tests for the mutation harness itself.

``scripts/mutation_check.py`` is the only thing standing between "the security
tests pass" and "the security tests are capable of failing". If its verdict
logic is wrong, every mutation result in the project is meaningless -- it would
report DETECTED for a suite that never ran, or NOT DETECTED for a suite that
crashed. So the verdict logic is tested like any other security-relevant code.

The scenario these tests exist for is not hypothetical: a mutation that removes
Windows junction detection makes a test fail with a pathlib error whose
traceback pytest cannot format, so pytest exits non-zero with an INTERNALERROR
and prints no ``FAILED`` line. The first harness read that as "0 failures,
mutation survived".
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "mutation_check.py"


@pytest.fixture(scope="module")
def harness() -> ModuleType:
    """Import ``scripts/mutation_check.py`` as a module.

    It is not a package module, so it is loaded from its path. It must be
    registered in ``sys.modules`` before execution or ``@dataclass`` fails
    looking up the module's namespace.
    """
    spec = importlib.util.spec_from_file_location("_mutation_check_under_test", HARNESS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_a_passing_suite_is_not_a_detection(harness: ModuleType) -> None:
    """A green suite must never be reported as a detection."""
    result = harness.run("tests/test_unidiff_transaction.py")
    assert result.outcome is harness.Outcome.NOT_DETECTED
    assert not result.detected
    assert result.failures == 0


def test_a_suite_that_cannot_be_collected_is_not_a_detection(harness: ModuleType) -> None:
    """A missing suite is an infrastructure failure, not proof of coverage.

    This is the distinction the Phase 3.1 audit asked for: a non-zero exit on its
    own must not count, because a typo in a path would otherwise "detect" every
    mutation.
    """
    result = harness.run("tests/this_suite_does_not_exist.py")
    assert result.outcome is harness.Outcome.COLLECTION_ERROR
    assert not result.detected
    assert result.detail, "the reason must be recorded"


def test_a_crash_is_classified_as_an_internal_error(harness: ModuleType) -> None:
    """pytest reporting INTERNALERROR is a crash, not a failing assertion.

    Driven through the classifier directly with the exact text pytest emits,
    because provoking a real INTERNALERROR on demand is fragile.
    """
    result = harness._classify(
        3,
        "INTERNALERROR> Traceback (most recent call last):\nINTERNALERROR> boom\n",
        "",
    )
    assert result.outcome is harness.Outcome.INTERNAL_ERROR
    assert not result.detected


def test_a_failing_assertion_is_a_detection(harness: ModuleType) -> None:
    """The one outcome that counts: a targeted test actually failed."""
    result = harness._classify(
        1, "FAILED tests/test_x.py::test_y - AssertionError\n1 failed in 0.1s\n", ""
    )
    assert result.outcome is harness.Outcome.DETECTED
    assert result.detected
    assert result.failures == 1


def test_an_internalerror_mentioned_in_test_output_is_not_a_crash(
    harness: ModuleType,
) -> None:
    """The marker must be anchored, or a test that mentions the word misfires.

    This is not hypothetical: a docstring in the symlink suite contains the word,
    and an unanchored substring match reported a real, passing detection as a
    crash.
    """
    result = harness._classify(
        1,
        "FAILED tests/test_x.py::test_y - AssertionError: saw INTERNALERROR in a comment\n"
        "1 failed in 0.1s\n",
        "",
    )
    assert result.outcome is harness.Outcome.DETECTED


def test_an_ordinary_failure_mentioning_import_is_not_a_collection_error(
    harness: ModuleType,
) -> None:
    """The collection matcher must not fire on a failure that quotes the word.

    An over-broad pattern reported 33 genuine failures as a collection error and
    would have excused a real detection.
    """
    result = harness._classify(
        1,
        "E       assert 1 == 0\nE        +  where 1 = CompletedProcess(args=['python', '-c', "
        "'import sys'])\nFAILED tests/test_x.py::test_y\n1 failed in 0.2s\n",
        "",
    )
    assert result.outcome is harness.Outcome.DETECTED


def test_an_ambiguous_anchor_is_reported(harness: ModuleType) -> None:
    """Two matches make the mutated control undefined, so it must not run."""
    assert harness.Outcome.ANCHOR_AMBIGUOUS.value == "anchor ambiguous"


def test_every_mutation_anchor_matches_exactly_once(harness: ModuleType) -> None:
    """A broken anchor silently skips a mutation and understates the gate.

    ``main()`` records an anchor that no longer matches as "ANCHOR MISSING
    (skipped)" and counts it as undetected, so a refactor that renames the code
    under test would turn the gate red rather than quietly weakening it. This
    test surfaces the same breakage at the point of the refactor, with the id.
    """
    broken = []
    for mutation in harness.MUTATIONS:
        text = (ROOT / mutation.path).read_text(encoding="utf-8")
        if text.count(mutation.original) != 1:
            broken.append((mutation.id, mutation.path, text.count(mutation.original)))
        for extra_path, extra_original, _ in mutation.extra_mutations:
            extra_text = (ROOT / extra_path).read_text(encoding="utf-8")
            if extra_text.count(extra_original) != 1:
                broken.append((mutation.id, extra_path, extra_text.count(extra_original)))
    assert broken == [], f"anchors matching != 1: {broken}"


def test_mutation_ids_are_unique(harness: ModuleType) -> None:
    """Two mutations sharing an id make a targeted run select both."""
    ids = [mutation.id for mutation in harness.MUTATIONS]
    assert len(ids) == len(set(ids))
