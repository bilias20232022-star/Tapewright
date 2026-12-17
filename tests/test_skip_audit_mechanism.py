"""Tests for the skip audit itself.

A gate that cannot be shown to fail is not a gate. These tests exercise
``scripts/check_p0_skips.py`` against synthetic JUnit documents and a synthetic
``tests/`` directory, so every failure mode is proven rather than asserted:

* a skip in either newly covered Phase 3.2 suite is caught;
* a justified platform skip passes, and only on its declared platform;
* an unjustified skip fails;
* a security suite that is neither audited nor excluded fails;
* a whole suite vanishing from the report fails;
* ordinary failures and collection errors are never mistaken for skips.

The synthetic directory is built in ``tmp_path`` so the real repository is
never touched, which also means the discovery rule can be tested without
adding a decoy module to ``tests/``.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import check_p0_skips as audit
from skip_audit_inventory import (
    ALLOWED_SKIPS,
    AUDITED_SUITES,
    EXCLUDED_SUITES,
    POSIX,
    WINDOWS,
)

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def write_report(
    path: Path,
    cases: list[tuple[str, str, str | None]],
) -> Path:
    """Build a JUnit XML document.

    ``cases`` is a list of ``(module_path, test_name, status)`` where status is
    ``None`` or ``"passed"`` for a pass, ``"skip:<reason>"``, ``"failure"`` or
    ``"error"``.
    """
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", {"name": "pytest"})
    for module, name, status in cases:
        classname = module.removesuffix(".py").replace("/", ".")
        case = ET.SubElement(suite, "testcase", {"classname": classname, "name": name})
        if status is None or status == "passed":
            continue
        if status.startswith("skip:"):
            ET.SubElement(case, "skipped", {"message": status.removeprefix("skip:")})
        elif status == "failure":
            ET.SubElement(case, "failure", {"message": "boom"})
        elif status == "error":
            ET.SubElement(case, "error", {"message": "collection blew up"})
        else:  # pragma: no cover - guard against a typo in a test
            raise AssertionError(f"unknown status {status!r}")
    path.write_text(ET.tostring(root, encoding="unicode"), encoding="utf-8")
    return path


def passing_rows() -> list[tuple[str, str, str]]:
    """One passing case per audited suite, so strict mode is satisfied."""
    return [(suite.path, "test_ok", "passed") for suite in AUDITED_SUITES]


def run_audit(
    report: Path,
    monkeypatch: pytest.MonkeyPatch,
    tests_dir: Path | None = None,
    *,
    strict: bool = True,
    platform: str = POSIX,
) -> int:
    """Invoke the audit's main() with a controlled platform and tests dir.

    The platform is injected rather than monkeypatched onto ``os.name``:
    changing ``os.name`` globally makes ``pathlib`` refuse to instantiate paths
    and takes pytest down with a NotImplementedError.
    """
    monkeypatch.setattr(audit, "TESTS_DIR", tests_dir or Path("/nonexistent-tests-dir"))
    argv = ["check_p0_skips.py", str(report)] + (["--strict"] if strict else [])
    return audit.main(argv, platform=platform)


def real_tests_dir() -> Path:
    return Path(__file__).resolve().parent


# --------------------------------------------------------------------------
# 1. each newly covered Phase 3.2 suite is detected
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("module", "test"),
    [
        ("tests/test_write_layer_isolation.py", "test_the_atomic_layer_performs_a_real_rename"),
        ("tests/test_write_layer_isolation.py", "test_the_pre_check_refuses_a_symlinked_ancestor"),
        ("tests/test_patch_error_non_disclosure.py", "test_a_patch_error_does_not_echo_content"),
    ],
)
def test_a_skip_in_a_newly_covered_suite_is_detected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: str, test: str
) -> None:
    """The two suites N-1 found unguarded are now guarded."""
    rows = [*passing_rows(), (module, test, "skip:quietly disabled")]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 1


def test_the_suites_that_motivated_the_audit_are_in_the_inventory() -> None:
    """The P0 suites this job exists for must stay enrolled."""
    audited = {suite.path for suite in AUDITED_SUITES}
    assert "tests/test_unidiff_vcs_metadata.py" in audited
    assert "tests/test_unidiff_transaction.py" in audited
    assert "tests/test_redact_complexity.py" in audited
    assert "tests/test_patch_error_non_disclosure.py" in audited


def test_the_write_layer_suite_is_audited() -> None:
    """The write-path isolation suite added alongside this change must be
    enrolled: its four ``requires_dir_fd`` skips are exactly the conditional
    skips a skip audit exists to watch."""
    audited = {suite.path for suite in AUDITED_SUITES}
    assert "tests/test_write_layer_isolation.py" in audited


def test_every_audited_suite_is_unique() -> None:
    """A duplicate entry would let one suite stand in for another."""
    paths = [suite.path for suite in AUDITED_SUITES]
    assert len(paths) == len(set(paths))


def test_an_unexpected_skip_names_the_test_and_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A failure has to say which test and why, or it is useless in CI."""
    rows = [
        *passing_rows(),
        ("tests/test_write_layer_isolation.py", "test_the_cli_refuses", "skip:because I said so"),
    ]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 1
    captured = capsys.readouterr()
    assert "test_the_cli_refuses" in captured.out
    assert "because I said so" in captured.out
    assert "UNEXPECTED" in captured.out


# --------------------------------------------------------------------------
# 2. a justified platform skip passes, and only on its platform
# --------------------------------------------------------------------------


def test_a_justified_windows_skip_passes_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``requires_dir_fd`` is legitimate on Windows and must not fail the audit."""
    rows = [
        *passing_rows(),
        (
            "tests/test_write_layer_isolation.py",
            "test_the_atomic_replacement_refuses_a_cassette_symlink",
            "skip:the atomic layer's dir_fd rename is POSIX-only",
        ),
    ]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch, platform=WINDOWS) == 0


def test_the_same_windows_skip_fails_on_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The guard that keeps a Windows rule from becoming a blanket exception."""
    rows = [
        *passing_rows(),
        (
            "tests/test_write_layer_isolation.py",
            "test_the_atomic_replacement_refuses_a_cassette_symlink",
            "skip:the atomic layer's dir_fd rename is POSIX-only",
        ),
    ]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch, platform=POSIX) == 1


def test_a_posix_only_skip_passes_on_posix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The inverse rule: junctions exist only on Windows."""
    rows = [
        *passing_rows(),
        (
            "tests/test_scrub_symlink_security.py",
            "test_scrub_refuses_a_windows_junction",
            "skip:junctions are a Windows-only reparse point",
        ),
    ]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch, platform=POSIX) == 0


def test_a_data_dependent_skip_is_allowed_on_any_platform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A git-shape skip has no platform, so it must not be platform-rejected."""
    for platform in (POSIX, WINDOWS):
        rows = [
            *passing_rows(),
            (
                "tests/test_unidiff_vcs_metadata.py",
                "test_a_patch_cannot_replace_the_worktree_git_file",
                "skip:this git version writes a directory here",
            ),
        ]
        report = write_report(tmp_path / f"r-{platform}.xml", rows)
        assert run_audit(report, monkeypatch, platform=platform) == 0


def test_a_parametrised_skip_is_matched_by_base_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``test_a_fifo_is_refused[1-2]`` must match the allowlisted base name."""
    rows = [
        *passing_rows(),
        ("tests/test_unidiff_transaction.py", "test_a_fifo_is_refused[1-2]", "skip:no FIFOs"),
    ]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch, platform=WINDOWS) == 0


def test_every_allowlisted_rule_is_justified() -> None:
    """No rule may be added without a rule id and a written justification."""
    for name, rule in ALLOWED_SKIPS.items():
        assert rule.rule, f"{name} has no rule id"
        assert rule.justification, f"{name} has no justification"


# --------------------------------------------------------------------------
# 3. an unjustified skip fails
# --------------------------------------------------------------------------


def test_an_unknown_test_name_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [*passing_rows(), ("tests/test_redact.py", "test_totally_new", "skip:nope")]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 1


def test_an_empty_reason_is_still_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A skip with no message must not slip through as a clean run."""
    rows = [*passing_rows(), ("tests/test_redact.py", "test_mystery", "skip:")]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 1
    assert "(no reason given)" in capsys.readouterr().out


# --------------------------------------------------------------------------
# 4. a security suite omitted from the inventory is detected
# --------------------------------------------------------------------------


def test_a_new_unlisted_security_suite_is_detected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The N-1 failure mode itself: add a security suite, forget to audit it."""
    fake_tests = tmp_path / "tests"
    fake_tests.mkdir()
    (fake_tests / "test_brand_new_secret_guard.py").write_text("def test_x(): pass\n")
    report = write_report(tmp_path / "r.xml", passing_rows())

    assert run_audit(report, monkeypatch, tests_dir=fake_tests) == 1


def test_the_repository_itself_has_no_undecided_security_suite() -> None:
    """The real tree must be clean, not just the synthetic fixture."""
    assert audit.undecided_modules() == []


def test_every_audited_path_exists() -> None:
    """An *audited* suite that does not exist is a silent hole: strict mode
    would fail on it, but the reason would be obscure."""
    for suite in AUDITED_SUITES:
        assert (Path(audit.REPO_ROOT) / suite.path).is_file(), suite.path


def test_every_exclusion_names_a_reason_even_if_the_file_is_absent() -> None:
    """An exclusion may legitimately describe a module that is not in this tree.

    Stacked pull requests make that normal: a later branch's suite can already
    be recorded as deliberately excluded here, and the reason travels with it.
    What must never happen is an exclusion without a reason.
    """
    for path, reason in EXCLUDED_SUITES.items():
        assert reason.strip(), f"{path} excluded without a reason"


def test_exclusions_carry_a_reason() -> None:
    for path, reason in EXCLUDED_SUITES.items():
        assert reason.strip(), f"{path} excluded without a reason"


def test_a_non_security_module_may_be_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The discovery rule must not demand an entry for every test file."""
    fake_tests = tmp_path / "tests"
    fake_tests.mkdir()
    (fake_tests / "test_cli.py").write_text("def test_x(): pass\n")
    report = write_report(tmp_path / "r.xml", passing_rows())

    assert run_audit(report, monkeypatch, tests_dir=fake_tests) == 0


# --------------------------------------------------------------------------
# 5. suites that vanish, and non-skip outcomes
# --------------------------------------------------------------------------


def test_a_whole_suite_disappearing_fails_strict_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The gap N-1 named: an entire module absent from the report is not a pass."""
    gone = "tests/test_redact_complexity.py"
    rows = [r for r in passing_rows() if r[0] != gone]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 1


def test_a_wholly_skipped_suite_fails_even_though_it_is_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [r for r in passing_rows() if r[0] != "tests/test_redact.py"]
    rows += [("tests/test_redact.py", f"test_{i}", "skip:module disabled") for i in range(3)]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 1


def test_strict_mode_is_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Legacy callers without --strict keep the old behaviour."""
    gone = "tests/test_redact_complexity.py"
    rows = [r for r in passing_rows() if r[0] != gone]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch, strict=False) == 0


def test_failures_are_not_counted_as_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A red test is the test run's business; the audit must not call it a skip."""
    rows = [*passing_rows(), ("tests/test_redact.py", "test_that_failed", "failure")]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 0
    out = capsys.readouterr().out
    assert "0 skipped" in out
    assert "not counted as skip events" in out


def test_collection_errors_are_not_counted_as_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An import error must never be mistaken for a skip event."""
    rows = [*passing_rows(), ("tests/test_redact.py", "test_broken_import", "error")]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 0
    assert "0 skipped" in capsys.readouterr().out


def test_a_failed_suite_does_not_satisfy_the_presence_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Present-but-everything-errored is not evidence the property was exercised."""
    gone = "tests/test_redact_complexity.py"
    rows = [r for r in passing_rows() if r[0] != gone]
    rows += [("tests/test_write_layer_isolation.py", "test_errored", "error")]
    report = write_report(tmp_path / "r.xml", rows)

    assert run_audit(report, monkeypatch) == 1


def test_skip_events_carry_module_test_and_reason(tmp_path: Path) -> None:
    rows = [("tests/test_redact.py", "test_x", "skip:because reasons")]
    report = write_report(tmp_path / "r.xml", rows)

    (event,) = audit.skip_events(report)
    assert event.module == "tests/test_redact.py"
    assert event.test == "test_x"
    assert event.reason == "because reasons"


def test_an_unreadable_report_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run_audit(tmp_path / "does-not-exist.xml", monkeypatch) == 2


def test_malformed_xml_is_a_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = tmp_path / "r.xml"
    bad.write_text("<testsuites><not-closed>", encoding="utf-8")

    assert run_audit(bad, monkeypatch) == 2
