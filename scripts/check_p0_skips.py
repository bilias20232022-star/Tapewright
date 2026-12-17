#!/usr/bin/env python3
"""Fail when a security-critical test was skipped, or silently vanished.

A skipped security test is a false green: the suite reports success while the
property it exists to protect was never exercised. This audit closes that hole
in three ways, each of which has caught a real class of mistake:

1. **A skip must be justified.** A ``<skipped>`` element whose test name is not
   in :data:`skip_audit_inventory.ALLOWED_SKIPS` is an error, and so is an
   allowlisted skip occurring on a platform where its rule does not apply.

2. **A suite must actually run.** Passing ``--strict`` requires every audited
   suite to appear in the JUnit document with at least one test case, so an
   entire module cannot disappear from the command line unnoticed. Without this
   the audit happily reported "0 skipped, 0 unexpected" for a run that executed
   three suites instead of four.

3. **A new suite cannot slip in.** Every ``tests/test_*.py`` on disk is
   discovered; a module that looks security-related must appear in either
   ``AUDITED_SUITES`` or ``EXCLUDED_SUITES``. Adding a security suite without
   auditing it therefore fails rather than being quietly ignored.

Failures are errors, not skips: a test that errors, fails or never runs is
reported as such and never counted as a skip event.

Usage:
    python scripts/check_p0_skips.py report.xml [--strict]

Exit codes:
    0  every skip was justified and every audited suite ran
    1  an unexpected skip, a missing suite, or an undecided security module
    2  usage error, or the report could not be read
"""

from __future__ import annotations

import os
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from skip_audit_inventory import (
    ALLOWED_SKIPS,
    AUDITED_SUITES,
    EXCLUDED_SUITES,
    SkipRule,
)

#: A discovered module matching this pattern is treated as security-related and
#: must be decided explicitly. Erring towards inclusion is deliberate: an extra
#: line in EXCLUDED_SUITES costs a reviewer five seconds, a silently unaudited
#: suite costs a false green in a security claim.
SECURITY_HINTS: tuple[str, ...] = (
    "secret",
    "redact",
    "scrub",
    "patch",
    "unidiff",
    "symlink",
    "write_layer",
    "hmac",
    "integrity",
    "security",
    "privacy",
)

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"


@dataclass(frozen=True)
class SkipEvent:
    """One ``<skipped>`` element, with the module it came from."""

    module: str
    test: str
    reason: str


def _module_of(classname: str) -> str:
    """``tests.test_x`` -> ``tests/test_x.py``; tolerates other roots."""
    parts = classname.split(".")
    return f"{parts[0]}/{parts[-1]}.py" if len(parts) > 1 else classname


def _cases(document: Path) -> list[tuple[str, str, str]]:
    """Every test case as (module_path, test_name, outcome)."""
    root = ET.parse(document).getroot()
    rows: list[tuple[str, str, str]] = []
    for case in root.iter("testcase"):
        module = _module_of(case.get("classname", ""))
        name = case.get("name", "")
        if case.find("skipped") is not None:
            outcome = "skipped"
        elif case.find("error") is not None:
            outcome = "error"
        elif case.find("failure") is not None:
            outcome = "failed"
        else:
            outcome = "passed"
        rows.append((module, name, outcome))
    return rows


def skip_events(document: Path) -> list[SkipEvent]:
    """Only real skip events, reported with the reason the runner gave."""
    root = ET.parse(document).getroot()
    events: list[SkipEvent] = []
    for case in root.iter("testcase"):
        skipped = case.find("skipped")
        if skipped is None:
            continue
        events.append(
            SkipEvent(
                module=_module_of(case.get("classname", "")),
                test=case.get("name", ""),
                reason=(skipped.get("message") or skipped.text or "").strip(),
            )
        )
    return events


def _base_name(test: str) -> str:
    """Strip a parametrisation suffix: ``test_x[a-1]`` -> ``test_x``."""
    return test.split("[")[0]


def unexpected_skips(events: list[SkipEvent], platform: str) -> list[tuple[SkipEvent, str]]:
    """Skips that are not allowlisted, or that occur off their declared platform."""
    problems: list[tuple[SkipEvent, str]] = []
    for event in events:
        rule: SkipRule | None = ALLOWED_SKIPS.get(_base_name(event.test))
        if rule is None:
            problems.append((event, "not in the allowlist"))
        elif not rule.expected_on(platform):
            problems.append(
                (
                    event,
                    f"rule {rule.rule!r} does not apply on {platform} ({sorted(rule.platforms)})",
                )
            )
    return problems


def missing_suites(rows: list[tuple[str, str, str]]) -> list[str]:
    """Audited suites with no test case in the report at all."""
    seen = {module for module, _, _ in rows}
    return [suite.path for suite in AUDITED_SUITES if suite.path not in seen]


def unevidenced_suites(rows: list[tuple[str, str, str]]) -> list[str]:
    """Audited suites that produced no passing test (everything skipped/errored)."""
    passed = {module for module, _, outcome in rows if outcome == "passed"}
    return [suite.path for suite in AUDITED_SUITES if suite.path not in passed]


def discovered_modules(tests_dir: Path | None = None) -> list[str]:
    """Every test module on disk, as repo-relative POSIX paths.

    A directory outside the repository is named by its own path, which keeps the
    function usable from tests that build a synthetic ``tests/`` tree.
    """
    tests_dir = tests_dir or TESTS_DIR
    if not tests_dir.is_dir():
        return []
    names: list[str] = []
    for path in tests_dir.glob("test_*.py"):
        if not path.is_file():
            continue
        try:
            names.append(path.relative_to(REPO_ROOT).as_posix())
        except ValueError:
            names.append(path.as_posix())
    return sorted(names)


def undecided_modules(tests_dir: Path | None = None) -> list[str]:
    """Security-looking modules that are neither audited nor deliberately excluded."""
    audited = {suite.path for suite in AUDITED_SUITES}
    undecided: list[str] = []
    for module in discovered_modules(tests_dir):
        if module in audited or module in EXCLUDED_SUITES:
            continue
        if any(hint in Path(module).stem for hint in SECURITY_HINTS):
            undecided.append(module)
    return undecided


def _report(title: str, message: str) -> None:
    """A GitHub annotation when running in Actions, plain stderr otherwise."""
    print(f"::error title={title}::{message}", file=sys.stderr)


def main(argv: list[str], *, platform: str | None = None) -> int:
    """Run the audit.

    ``platform`` defaults to ``os.name`` and exists so the platform rules can be
    tested on one machine without patching ``os`` globally -- mutating
    ``os.name`` breaks ``pathlib`` and therefore pytest itself.
    """
    args = [a for a in argv[1:] if not a.startswith("-")]
    strict = "--strict" in argv[1:]
    if not args:
        print(__doc__, file=sys.stderr)
        return 2

    document = Path(args[0])
    try:
        rows = _cases(document)
        events = skip_events(document)
    except (OSError, ET.ParseError) as exc:
        print(f"cannot read {document}: {exc}", file=sys.stderr)
        return 2

    platform = platform or os.name
    print(f"platform: {platform}")
    print(f"audited suites: {len(AUDITED_SUITES)}")

    problems = unexpected_skips(events, platform)
    print(f"{len(events)} skipped, {len(problems)} unexpected")
    for event in events:
        rule = ALLOWED_SKIPS.get(_base_name(event.test))
        rejected = any(e is event for e, _ in problems)
        verdict = f"ok:{rule.rule}" if rule is not None and not rejected else "UNEXPECTED"
        print(
            f"  [{verdict}] {event.module}::{event.test} -- {event.reason or '(no reason given)'}"
        )
    for event, why in problems:
        _report("Unexpected skip", f"{event.module}::{event.test}: {why} -- {event.reason}")

    failed = [r for r in rows if r[2] in {"failed", "error"}]
    if failed:
        # Not a skip event: report it and stay out of the way. The test run that
        # produced this report already failed on its own exit status.
        print(f"note: {len(failed)} test(s) failed or errored; not counted as skip events")

    absent = missing_suites(rows)
    hollow = unevidenced_suites(rows)
    if strict:
        for module in absent:
            _report("Audited suite did not run", f"{module} has no test cases in {document.name}")
        for module in hollow:
            _report("Audited suite asserted nothing", f"{module} produced no passing test")
        print(f"strict: {len(absent)} suite(s) missing, {len(hollow)} with no passing test")
    else:
        print("strict: off (suite presence not enforced)")

    undecided = undecided_modules(TESTS_DIR)
    for module in undecided:
        _report(
            "Unaudited security suite",
            f"{module} looks security-related but is in neither AUDITED_SUITES nor EXCLUDED_SUITES",
        )

    if problems or undecided or (strict and (absent or hollow)):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
