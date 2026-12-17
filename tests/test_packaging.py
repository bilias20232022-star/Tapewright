"""F-20/F-21: the published artifacts must be usable and honest about their floor.

**F-20** — the sdist shipped ``tests/test_*.py`` (setuptools' default patterns)
but not ``tests/__init__.py`` or ``tests/conftest.py``. Unpacked in a clean
directory, the suite failed at collection with "attempted relative import with no
known parent package", so the published source distribution could not run its own
tests. Two further tests read files that only exist in a checkout.

**F-21** — the declared floor was ``openai>=1.40``. That release cannot even
construct a client against a current ``httpx`` ("unexpected keyword argument
'proxies'"), and ``.responses`` — the API the integration test drives — first
appears in 1.66. The floor was aspirational, and nothing verified it.

These tests are deliberately cheap: they check the *declared* contract and the
helpers that guarantee it, not a full build (CI runs the real build separately).
"""

from __future__ import annotations

import re
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"


# --------------------------------------------------------------------------
# MANIFEST.in: the file that makes the sdist testable
# --------------------------------------------------------------------------


def test_a_manifest_exists() -> None:
    """Without it, the default patterns drop the test package's own plumbing."""
    assert (ROOT / "MANIFEST.in").exists()


def test_the_manifest_includes_the_test_package_plumbing() -> None:
    text = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "recursive-include tests" in text
    # The two files setuptools' defaults missed. ``recursive-include tests *.py``
    # covers both; this asserts the intent is written down, not just implied.
    assert "*.py" in text


def test_the_manifest_excludes_caches() -> None:
    text = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "__pycache__" in text
    assert "*.py[cod]" in text


# --------------------------------------------------------------------------
# the wheel must not ship the test suite
# --------------------------------------------------------------------------


def test_the_package_finder_is_scoped_to_src() -> None:
    """A wheel that ships ``tests/`` is a packaging bug users cannot uninstall."""
    text = PYPROJECT.read_text(encoding="utf-8")
    assert 'where = ["src"]' in text


def test_no_top_level_tests_package_is_declared() -> None:
    text = PYPROJECT.read_text(encoding="utf-8")
    assert 'packages = ["tests"' not in text
    assert '"tests*"' not in text


def is_test_file(name: str) -> bool:
    """True for the test *suite*, not for the public ``tapewright.test`` module."""
    parts = name.split("/")
    return "tests" in parts or name.endswith("/conftest.py")


def test_a_built_wheel_would_not_contain_the_suite(tmp_path: Path) -> None:
    """Guard the *intent* even when no wheel has been built yet."""
    whl = next(iter(sorted((ROOT / "dist").glob("*.whl"))), None)
    if whl is None or not zipfile.is_zipfile(whl):
        pytest.skip("no built wheel in ./dist (CI builds one separately)")
    names = zipfile.ZipFile(whl).namelist()
    offenders = [n for n in names if is_test_file(n)]
    assert not offenders, f"the wheel ships tests: {offenders}"
    # ``tapewright/test.py`` is the public fixture API and must be present.
    assert any(n.endswith("tapewright/test.py") for n in names)


def test_an_sdist_would_contain_the_plumbing(tmp_path: Path) -> None:
    sdist = next(iter(sorted((ROOT / "dist").glob("*.tar.gz"))), None)
    if sdist is None:
        pytest.skip("no built sdist in ./dist (CI builds one separately)")
    with tarfile.open(sdist) as archive:
        joined = "\n".join(archive.getnames())
    assert "tests/__init__.py" in joined
    assert "tests/conftest.py" in joined


# --------------------------------------------------------------------------
# F-21: the openai floor matches the API actually used
# --------------------------------------------------------------------------


def declared_openai_spec() -> str:
    text = PYPROJECT.read_text(encoding="utf-8")
    match = re.search(r'"(openai[^"]*)"', text)
    assert match, "no openai requirement in pyproject.toml"
    return match.group(1)


def test_the_floor_is_1_66_or_higher() -> None:
    """``.responses`` first appears in 1.66; 1.40-1.50 cannot even build a client."""
    spec = declared_openai_spec()
    match = re.search(r">=\s*(\d+)\.(\d+)", spec)
    assert match, f"the openai floor is not a lower bound: {spec}"
    major, minor = int(match.group(1)), int(match.group(2))
    assert (major, minor) >= (1, 66), f"the openai floor is too low: {spec}"


def test_the_broken_1_99_series_is_excluded() -> None:
    """1.99.0 ships an internal import error (ResponseReasoningSummaryDoneEvent)."""
    assert "!=1.99" in declared_openai_spec()


def test_the_sdk_test_is_not_silently_skippable() -> None:
    """It used ``importorskip``, so a missing SDK looked like a passing suite."""
    text = (ROOT / "tests" / "test_httpx_adapter.py").read_text(encoding="utf-8")
    assert "TAPEWRIGHT_REQUIRE_SDK" in text
    assert "pytest.fail(" in text


def test_the_sdk_integration_test_exists_and_drives_the_responses_api() -> None:
    """A floor is only meaningful if something exercises the API behind it."""
    text = (ROOT / "tests" / "test_httpx_adapter.py").read_text(encoding="utf-8")
    assert "responses.create(" in text
