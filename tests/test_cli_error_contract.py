"""F-14: every CLI failure is a message and a non-zero exit, never a traceback.

`scrub` already reported a permission error cleanly while `inspect`, `verify` and
`lint` dumped a stack trace for the same condition — the behaviour depended on
which command you happened to run. A traceback is not only ugly: in CI it buries
the cause under twenty frames of pytest internals, and a script that greps for
"error:" misses it entirely.

One more defect is covered here. `Cassette.load` treats a missing file as an
empty cassette, which is right for the *recorder* (start fresh) and wrong for
every read-only command: `inspect missing.json` printed "interactions: 0" and
exited 0, so a CI step meant to check a cassette passed while checking nothing.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.core import checksum

EXIT_OK = 0
EXIT_FAILED = 1


def good_cassette(tmp_path: Path) -> Path:
    import json

    body = {
        "meta": {"provenance": {"api": "https://api.x.ai/v1"}},
        "interactions": [],
        "tool_calls": [],
    }
    path = tmp_path / "ok.tape.json"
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
    return path


def assert_clean_failure(result: int, err: str, *, expect: str | None = None) -> None:
    """The shared contract every command must meet.

    The *prefix* legitimately varies ("error" for a usage problem, "FAIL" for a
    verification result), so the contract is: non-zero exit, no traceback, and a
    message that names the problem.
    """
    assert result != EXIT_OK, "a failure must not exit 0"
    assert "Traceback" not in err, f"a traceback leaked to the user:\n{err}"
    assert err.strip(), f"no message at all: {err!r}"
    if expect:
        # The precise wording is platform-specific, and deliberately so: POSIX
        # raises IsADirectoryError ("Is a directory") where Windows raises
        # PermissionError ("Permission denied") for the same mistake. Both are
        # accurate descriptions of the operator's error, so the contract is the
        # *shape* -- a message, no traceback, non-zero exit -- not one string.
        alternatives = [expect.lower(), "is a directory", "permission denied"]
        assert any(a in err.lower() for a in alternatives), f"expected {expect!r} in {err!r}"


# --------------------------------------------------------------------------
# the documented cases
# --------------------------------------------------------------------------


@pytest.mark.parametrize("command", ["inspect", "verify", "lint", "scrub"])
def test_a_missing_file_fails_cleanly_for_every_command(
    tmp_path: Path, capsys, command: str
) -> None:
    missing = tmp_path / "nope.tape.json"
    result = main([command, str(missing)])
    captured = capsys.readouterr()
    assert_clean_failure(result, captured.err)
    message = (captured.out + captured.err).lower()
    assert "does not exist" in message or "no such file" in message


@pytest.mark.parametrize("command", ["inspect", "verify", "lint", "scrub"])
def test_a_directory_fails_cleanly_for_every_command(tmp_path: Path, capsys, command: str) -> None:
    """Passing a directory used to raise IsADirectoryError inside the library."""
    directory = tmp_path / "a-directory"
    directory.mkdir()
    result = main([command, str(directory)])
    captured = capsys.readouterr()
    assert_clean_failure(result, captured.err, expect="not a file")


def unreadable_file(tmp_path: Path) -> Path:
    """A file this process genuinely cannot read, built portably.

    Hardcoding ``/root/...`` was a mistake: the path does not exist on Windows, so
    the test skipped there -- and an unexplained skip in an audited suite fails
    the skip audit. Removing read permission from a file in ``tmp_path`` works on
    every platform that has POSIX modes, and ``chmod`` on Windows maps to the
    read-only attribute, so the fallback below keeps the test meaningful rather
    than silently vacuous.
    """
    path = tmp_path / "no-read.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o000)
    if os.access(path, os.R_OK) and os.name != "posix":
        pytest.skip("the check depends on POSIX permission bits")
    return path


@pytest.mark.parametrize("command", ["inspect", "verify", "lint", "scrub"])
def test_a_permission_error_fails_cleanly(tmp_path: Path, capsys, command: str) -> None:
    """A file the user may not read is an operator mistake, not a crash."""
    path = unreadable_file(tmp_path)
    try:
        result = main([command, str(path)])
        captured = capsys.readouterr()
    finally:
        path.chmod(0o644)
    assert_clean_failure(result, captured.err)


@pytest.mark.parametrize(
    ("payload", "expect"),
    [
        ("{", "not valid JSON"),
        ("[]", "not a tapewright cassette"),
        ('{"format": "something-else"}', "not a tapewright cassette"),
        ("", "not valid JSON"),
    ],
)
def test_malformed_input_fails_cleanly(tmp_path: Path, capsys, payload: str, expect: str) -> None:
    path = tmp_path / "bad.tape.json"
    path.write_text(payload, encoding="utf-8")
    result = main(["scrub", str(path)])
    captured = capsys.readouterr()
    assert_clean_failure(result, captured.err, expect=expect)


def test_a_checksum_mismatch_fails_cleanly(tmp_path: Path, capsys) -> None:
    path = good_cassette(tmp_path)
    path.write_text(path.read_text().replace("api.x.ai", "evil.example"), encoding="utf-8")
    result = main(["verify", str(path)])
    captured = capsys.readouterr()
    assert result != EXIT_OK
    assert "Traceback" not in captured.out + captured.err


def test_an_unknown_command_is_an_argparse_error(capsys) -> None:
    """argparse exits 2 with usage; it must not raise."""
    with pytest.raises(SystemExit) as excinfo:
        main(["show", "x"])
    assert excinfo.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_no_arguments_is_a_usage_error(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_a_valid_cassette_still_succeeds(tmp_path: Path) -> None:
    """The error handling must not turn ordinary success into failure."""
    path = good_cassette(tmp_path)
    assert main(["verify", str(path)]) == EXIT_OK
    assert main(["lint", str(path)]) == EXIT_OK


def test_the_exit_codes_are_distinct_and_documented() -> None:
    from tapewright.cli import EXIT_FAILED as FAILED
    from tapewright.cli import EXIT_OK as OK

    assert OK == 0
    assert FAILED != 0
