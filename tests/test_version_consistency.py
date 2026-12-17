"""Version references must agree across the repository.

Two version strings drift: the package metadata and the importable
``__version__`` are the source of truth, and every other place that names the
*current* version must match them. Historical mentions of older versions
(changelogs, audit records, behaviour notes) are not checked here on purpose.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import tapewright

ROOT = Path(__file__).resolve().parents[1]

#: ``.github/`` is not part of the source distribution (see MANIFEST.in and
#: tests/test_docs.py), so the sdist's own test run cannot see workflow files.
#: The assertions below hold in every repository checkout and in CI; a bare
#: sdist tree skips them for the same reason test_docs.py ignores absent
#: files there — absence, not a weaker rule.
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"


def test_ci_version_assertion_matches_the_package() -> None:
    """The CI install check asserts a concrete version string.

    A bump that updates the package but not this assertion turns every CI job
    red for the wrong reason; the reverse hides a wrong build.
    """
    if not CI_YML.exists():  # pragma: no cover - sdist-only context
        pytest.skip("no .github/workflows in a source distribution")
    text = CI_YML.read_text(encoding="utf-8")
    found = re.search(r"tapewright\.__version__ == '([^']+)'", text)
    assert found is not None, "ci.yml no longer asserts tapewright.__version__"
    assert found.group(1) == tapewright.__version__


def test_readme_identifies_the_current_version() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"`{tapewright.__version__}` is the version this repository documents and tests" in text


def test_security_policy_names_the_current_version() -> None:
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert f"({tapewright.__version__} is the current release)" in text


def test_changelog_has_a_section_for_the_current_version() -> None:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert re.search(rf"^## \[{re.escape(tapewright.__version__)}\]", text, re.M)


def test_release_notes_exist_for_the_current_version() -> None:
    path = ROOT / "docs" / f"release-notes-{tapewright.__version__}.md"
    assert path.is_file(), f"missing {path.name}"


def test_release_workflow_tag_example_matches_the_current_version() -> None:
    """The maintainer-facing tag example names the version being prepared."""
    if not RELEASE_YML.exists():  # pragma: no cover - sdist-only context
        pytest.skip("no .github/workflows in a source distribution")
    text = RELEASE_YML.read_text(encoding="utf-8")
    expected = f'git tag -a v{tapewright.__version__} -m "tapewright {tapewright.__version__}"'
    assert expected in text
