"""Phase 4.1 N5: the openai constraint states exactly which releases fail.

0.2.2 excluded ``1.99.*`` after finding that 1.99.0 cannot be imported:

    ImportError: cannot import name 'ResponseReasoningSummaryDoneEvent'
    from 'openai.types.responses'

The finding was right; the response was too broad. 1.99.1, 1.99.2, 1.99.3,
1.99.5, 1.99.7 and 1.99.9 all work, and excluding them refused good upgrades to
dodge one bad release. The boundary is now ``!=1.99.0``.

These tests pin the *declaration*. The actual measurement of each version lives
in the CI ``dependency-floor`` matrix, because a unit test cannot install eight
SDK releases; the matrix and this test together cover both halves of the claim.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # 3.10: the project declares support, so the suite must run there
    import tomli as tomllib  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ci.yml"

#: A built sdist does not ship ``.github/``. These two tests read the workflow to
#: prove the matrix measures what the pin claims, which is a property of the
#: repository rather than of the package -- so they are skipped, not failed, when
#: the suite runs from an unpacked sdist.
needs_workflow = pytest.mark.skipif(
    not WORKFLOW.exists(), reason="the sdist does not ship .github/workflows"
)


def dev_constraint(prefix: str) -> str:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)
    return next(
        item
        for item in project["project"]["optional-dependencies"]["dev"]
        if item.startswith(prefix)
    )


def test_the_excluded_version_is_named_precisely() -> None:
    """A glob here silently drops six working releases."""
    constraint = dev_constraint("openai>=")
    assert constraint == "openai>=1.66,!=1.99.0", constraint


def test_the_floor_is_the_first_release_with_the_responses_api() -> None:
    """1.65 constructs but exposes no `.responses`; 1.66 is the true floor."""
    assert dev_constraint("openai>=").startswith("openai>=1.66")


def test_the_breakage_is_documented_where_the_pin_is() -> None:
    """The exclusion must carry its reason, not just its value."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "ResponseReasoningSummaryDoneEvent" in text
    assert "1.99.0" in text


def matrix_versions(workflow: str) -> list[str]:
    """The ``openai:`` matrix entries from the dependency-floor job."""
    job = workflow.split("dependency-floor:", 1)[1]
    block = job.split("openai:", 1)[1].split("steps:", 1)[0]
    return re.findall(r'-\s*"([^"]+)"', block)


@needs_workflow
def test_ci_measures_every_version_the_constraint_names() -> None:
    """The pin is a promise; the matrix is what tests it."""
    # Read without PyYAML: it is not a test dependency, and CI installs only
    # `.[dev]`. The matrix is a plain block list under a known key, so extracting
    # the quoted entries from that block is enough to assert on and keeps this a
    # *configuration* test rather than a test of a parser.
    matrix = matrix_versions(WORKFLOW.read_text(encoding="utf-8"))

    for required in ("1.66.0", "1.98.0", "1.99.0", "1.99.1", "1.99.9", "2.0.0", "latest"):
        assert required in matrix, f"{required} must be measured in CI"
    # Below the floor: not installed by CI, because it cannot work. Its absence
    # is the point of having a floor, and it is checked by hand during review.
    assert "1.65.5" not in matrix


@needs_workflow
def test_the_excluded_version_gets_an_inverse_assertion() -> None:
    """If upstream ever fixes 1.99.0, CI must tell us to drop the exclusion."""
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "openai==1.99.0 now exposes the Responses API" in workflow
    assert "matrix.openai == '1.99.0'" in workflow
