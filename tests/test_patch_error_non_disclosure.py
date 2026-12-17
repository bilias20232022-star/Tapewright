"""A refused patch must not report the file content it failed to match.

``grok.fix()`` feeds a **model-authored** diff to
:func:`tapewright.unidiff.apply_patch`. Before this suite, a hunk mismatch
reported both lines::

    cannot remove line 2 of c.txt: expected 'WRONG_GUESS', found 'DB_PASSWORD=...'

That turned every refused patch into a file-content oracle. The model writes a
patch with a deliberately wrong hunk for the line it wants to read, the patch is
refused, and the *error message* hands back the real line. It never has to be
shown the file, and it can walk a file one line per attempt. No filesystem
protection helps here: the disclosure happens in the diagnostic path, after every
safety check has correctly refused the write.

These tests attack that path directly. They use a unique secret marker, drive the
**real** ``apply_patch`` flow against real files, and then search every surface a
caller can observe: ``str()``, ``repr()``, ``args``, the full ``__cause__`` /
``__context__`` chain, formatted tracebacks, CLI stderr, and Grok's propagated
error. A regression that reintroduced the content in any one of them would be
caught, because the marker appears nowhere in the source tree.
"""

from __future__ import annotations

import json
import traceback
from pathlib import Path
from unittest import mock

import pytest

from tapewright import cli, unidiff
from tapewright.unidiff import PatchError, apply_patch


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


#: Deliberately unique so a hit cannot be a coincidence. It is not a real
#: credential format, so no redaction rule has an excuse to mask it.
SECRET = "MARKER7f3a9c1e5b2d4a86SUPERSECRET"

#: The file the patch is aimed at. Line 2 is the secret; line 4 is a canary for
#: "does the message leak a line I did not target".
FILE_BODY = f"KEEP_TOP\nDB_PASSWORD={SECRET}\nKEEP_MIDDLE\nAPI_TOKEN=second_canary_value\n"


def _every_observable_text(exc: BaseException) -> str:
    """Everything about *exc* a caller can turn into text, in one blob.

    ``str()`` and ``repr()`` are the obvious ones. ``args`` matters because
    ``repr`` of a tuple of strings is what a bare ``traceback.print_exc()``
    prints. The ``__cause__`` / ``__context__`` chain matters because exception
    chaining silently re-exposes the original message on its own line.
    ``traceback.format_exception`` is the strongest single check: it renders
    exactly what an uncaught traceback would show a user or a log file.
    """
    parts: list[str] = [str(exc), repr(exc), repr(exc.args)]
    parts.extend(traceback.format_exception(type(exc), exc, exc.__traceback__))
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        parts.append(f"{type(current).__name__}: {current}")
        parts.append(repr(current.args))
        current = current.__cause__ or current.__context__
    return "\n".join(parts)


def _assert_no_content_leak(exc: BaseException, *forbidden: str) -> None:
    blob = _every_observable_text(exc)
    for needle in forbidden:
        assert needle not in blob, f"exception text leaked file content {needle!r}:\n{blob}"


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    (tmp_path / "c.txt").write_text(FILE_BODY, encoding="utf-8")
    return tmp_path


# ---------------------------------------------------------------------------
# The exact attack from the audit: a wrong "-" line aimed at the secret
# ---------------------------------------------------------------------------


def test_a_wrong_removed_line_does_not_reveal_the_real_line(workspace: Path) -> None:
    """The original reproducer, verbatim in shape."""
    patch = "--- a/c.txt\n+++ b/c.txt\n@@ -2 +2 @@\n-WRONG_GUESS\n+replacement\n"
    with pytest.raises(PatchError) as caught:
        apply_patch(workspace, patch)
    _assert_no_content_leak(caught.value, SECRET, "second_canary_value", "KEEP_TOP")
    assert (workspace / "c.txt").read_text(encoding="utf-8") == FILE_BODY


def test_a_wrong_context_line_does_not_reveal_the_real_line(workspace: Path) -> None:
    """A ' ' (context) mismatch is the other half of the same code path."""
    patch = "--- a/c.txt\n+++ b/c.txt\n@@ -1,2 +1,2 @@\n KEEP_TOP\n NOT_THE_SECRET_LINE\n+x\n"
    with pytest.raises(PatchError) as caught:
        apply_patch(workspace, patch)
    _assert_no_content_leak(caught.value, SECRET, "second_canary_value")


def test_the_error_still_says_which_line_and_file(workspace: Path) -> None:
    """Removing the content must not remove the diagnostic value.

    A message that says only "patch failed" would trade a security bug for a
    support burden. File, line number and the *kind* of mismatch all survive.
    """
    patch = "--- a/c.txt\n+++ b/c.txt\n@@ -2 +2 @@\n-WRONG_GUESS\n+x\n"
    with pytest.raises(PatchError) as caught:
        apply_patch(workspace, patch)
    message = str(caught.value)
    assert "c.txt" in message
    assert "line 2" in message
    assert "differs" in message


def test_a_mismatch_past_the_end_of_the_file_says_so(workspace: Path) -> None:
    """The EOF branch has no line to quote; it must still describe itself."""
    patch = "--- a/c.txt\n+++ b/c.txt\n@@ -40 +40 @@\n-nothing here\n+x\n"
    with pytest.raises(PatchError) as caught:
        apply_patch(workspace, patch)
    message = str(caught.value)
    _assert_no_content_leak(caught.value, SECRET)
    assert "c.txt" in message


def test_whitespace_only_mismatches_are_named_not_quoted(tmp_path: Path) -> None:
    """The one case where shape *is* the diagnosis, and no content is needed."""
    (tmp_path / "c.txt").write_text(f"VALUE={SECRET}   \n", encoding="utf-8")
    patch = "--- a/c.txt\n+++ b/c.txt\n@@ -1 +1 @@\n-VALUE=nope\n+x\n"
    with pytest.raises(PatchError) as caught:
        apply_patch(tmp_path, patch)
    message = str(caught.value)
    _assert_no_content_leak(caught.value, SECRET)
    assert "whitespace" in message, message


# ---------------------------------------------------------------------------
# The oracle is only worth attacking if it works repeatedly; walk a file
# ---------------------------------------------------------------------------


def test_walking_a_file_line_by_line_reveals_nothing(workspace: Path) -> None:
    """The attacker's actual strategy: one patch per line, for every line.

    This is the test that would have caught the original bug in a way the single
    reproducer might not, because it fails loudly on *any* line that comes back.
    """
    lines = FILE_BODY.splitlines()
    leaked: list[str] = []
    for number in range(1, len(lines) + 2):
        patch = f"--- a/c.txt\n+++ b/c.txt\n@@ -{number} +{number} @@\n-GUESS_{number}\n+x\n"
        with pytest.raises(PatchError) as caught:
            apply_patch(workspace, patch)
        blob = _every_observable_text(caught.value)
        leaked.extend(line for line in lines if line and line in blob)
    assert leaked == [], f"error messages disclosed these file lines: {leaked}"


def test_many_incorrect_patches_against_a_secret_file_reveal_nothing(
    workspace: Path,
) -> None:
    """Several different deliberately-wrong patches, all refused, none leaking."""
    patches = [
        "--- a/c.txt\n+++ b/c.txt\n@@ -2 +2 @@\n-expected\n+x\n",
        "--- a/c.txt\n+++ b/c.txt\n@@ -2,1 +2,1 @@\n-nope\n+x\n",
        "--- a/c.txt\n+++ b/c.txt\n@@ -2 +2 @@\n DB_PASSWORD\n+x\n",
        "--- a/c.txt\n+++ b/c.txt\n@@ -1,4 +1,4 @@\n KEEP_TOP\n-a\n+b\n",
    ]
    for patch in patches:
        with pytest.raises(PatchError) as caught:
            apply_patch(workspace, patch)
        _assert_no_content_leak(caught.value, SECRET, "second_canary_value")
    assert (workspace / "c.txt").read_text(encoding="utf-8") == FILE_BODY


# ---------------------------------------------------------------------------
# Malformed patches are attacker-controlled too
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "patch",
    [
        f"--- a/c.txt\n+++ b/c.txt\n@@ -1 +1 @@\n!{SECRET}\n",
        f"--- a/c.txt\n+++ b/c.txt\n@@ garbage {SECRET} @@\n-a\n+b\n",
        f"--- a/c.txt\n+++ b/c.txt\n@@ -1 +1 @@\n-a\n+{SECRET}\n",
    ],
    ids=["unexpected-line", "malformed-hunk-header", "echoed-added-line"],
)
def test_malformed_patch_errors_do_not_echo_the_patch(workspace: Path, patch: str) -> None:
    """Parse errors used to ``repr()`` the offending patch line.

    A model can put whatever it likes on that line, including content it is
    probing for, and it comes straight back. These paths do not read the file at
    all, but echoing patch input is the same oracle in a different direction.
    """
    with pytest.raises(PatchError) as caught:
        apply_patch(workspace, patch)
    _assert_no_content_leak(caught.value, SECRET)


# ---------------------------------------------------------------------------
# A non-UTF-8 file: the exception object itself carries the bytes
# ---------------------------------------------------------------------------


def test_a_non_utf8_file_does_not_leak_bytes_through_the_exception(
    tmp_path: Path,
) -> None:
    """``UnicodeDecodeError.object`` is the entire file buffer.

    Even with a clean message, a caller that logs ``repr(exc)`` or walks
    ``__cause__`` could reach the bytes. The applier converts the decode failure
    into a PatchError naming only the file.
    """
    (tmp_path / "bin.txt").write_bytes(b"HEADER\n\xff\xfe" + SECRET.encode() + b"\n")
    patch = "--- a/bin.txt\n+++ b/bin.txt\n@@ -1 +1 @@\n-HEADER\n+header\n"
    with pytest.raises(PatchError) as caught:
        apply_patch(tmp_path, patch)
    _assert_no_content_leak(caught.value, SECRET)
    assert caught.value.__cause__ is None
    # ``from None`` alone is not enough: it hides the cause from the printed
    # traceback but leaves it reachable as ``__context__``, and that object
    # holds the whole file buffer. The read is therefore kept out of the
    # ``except`` block entirely, so there is no context to reach.
    assert caught.value.__context__ is None, (
        "the decode error (and the file bytes) is still attached"
    )


# ---------------------------------------------------------------------------
# The same guarantee through the CLI and through Grok
# ---------------------------------------------------------------------------


def test_cli_stderr_does_not_print_the_file_line(
    workspace: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI catches ``TapewrightError`` and prints it verbatim.

    That makes stderr the surface a user (and a model reading tool output) sees,
    so it is asserted explicitly rather than assumed to follow from ``str()``.
    ``cli.main`` is driven for real with a handler that raises the same error, so
    the formatting code under test is the shipped one, not a copy.
    """
    from tapewright.cli import EXIT_FAILED, main

    patch = "--- a/c.txt\n+++ b/c.txt\n@@ -2 +2 @@\n-WRONG_GUESS\n+x\n"
    with pytest.raises(PatchError) as caught:
        apply_patch(workspace, patch)
    error = caught.value

    def handler(_: object) -> int:
        raise error

    parser = mock.Mock()
    parser.parse_args.return_value = mock.Mock(handler=handler)
    with mock.patch.object(cli, "_build_parser", return_value=parser):
        assert main([]) == EXIT_FAILED
    stderr = capsys.readouterr().err
    assert SECRET not in stderr
    assert "c.txt" in stderr  # still a usable diagnostic
    _assert_no_content_leak(error, SECRET)


def test_grok_fix_propagates_an_error_without_the_file_line(tmp_path: Path) -> None:
    """``grok.fix()`` calls ``apply_patch`` unguarded; the refusal is the same
    object, so a content-bearing message would reach the model's own tool loop.

    Driven through the real ``GrokClient`` and a real transport, so the prompt,
    plan and fixer code paths between the model output and the applier all run.
    """
    from tapewright.config import Config
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport, Response

    from .conftest import PLAN, message

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "c.txt").write_text(FILE_BODY, encoding="utf-8")

    wrong_patch = "--- a/c.txt\n+++ b/c.txt\n@@ -2 +2 @@\n-WRONG_GUESS\n+replacement\n"
    transport = FakeTransport(
        {
            "/responses": [
                Response(200, message(json.dumps(PLAN)), {}),
                Response(200, message(wrong_patch), {}),
            ]
        }
    )
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=transport,
        cwd=repo,
    )
    with pytest.raises(PatchError) as caught:
        client.fix("read the password file")
    # Two calls: the plan, then the fixer. Anything less and the refusal never
    # reached the applier, so the assertion below would prove nothing.
    assert len(transport.requests) == 2, [r[0] for r in transport.requests]
    _assert_no_content_leak(caught.value, SECRET)
    assert (repo / "c.txt").read_text(encoding="utf-8") == FILE_BODY


def test_the_marker_is_not_present_anywhere_in_the_source_tree() -> None:
    """Guard the guard: if the marker appeared in a fixture the tests would be
    asserting against a string that the implementation could legitimately emit."""
    root = Path(__file__).resolve().parent.parent / "src"
    for path in root.rglob("*.py"):
        assert SECRET not in path.read_text(encoding="utf-8", errors="ignore"), path


# ---------------------------------------------------------------------------
# Parsing is still correct: the fix must not have turned the matcher permissive
# ---------------------------------------------------------------------------


def test_a_correct_patch_still_applies_and_returns_its_paths(workspace: Path) -> None:
    """The obvious non-regression: the happy path is untouched."""
    patch = (
        "--- a/c.txt\n+++ b/c.txt\n@@ -1,4 +1,4 @@\n"
        " KEEP_TOP\n-DB_PASSWORD=old\n+DB_PASSWORD=new\n"
        " KEEP_MIDDLE\n API_TOKEN=second_canary_value\n"
    )
    # The removal line must match the file exactly; only the *replacement* is
    # content the file has never held. Build the patch from the real body so the
    # test exercises a genuine match rather than a lucky one.
    real = (workspace / "c.txt").read_text(encoding="utf-8").splitlines()
    patch = (
        "--- a/c.txt\n+++ b/c.txt\n@@ -1,4 +1,4 @@\n"
        f" {real[0]}\n-{real[1]}\n+DB_PASSWORD=new\n"
        f" {real[2]}\n {real[3]}\n"
    )
    changed = apply_patch(workspace, patch)
    assert changed == ["c.txt"]
    assert "DB_PASSWORD=new" in (workspace / "c.txt").read_text(encoding="utf-8")


def test_the_hunk_matcher_still_rejects_a_real_mismatch(workspace: Path) -> None:
    """Stripping the message must not have weakened the comparison itself."""
    before = (workspace / "c.txt").read_text(encoding="utf-8")
    patch = "--- a/c.txt\n+++ b/c.txt\n@@ -2 +2 @@\n-WRONG\n+x\n"
    with pytest.raises(PatchError):
        apply_patch(workspace, patch)
    assert (workspace / "c.txt").read_text(encoding="utf-8") == before


def test_diffstat_never_reads_the_tree(tmp_path: Path) -> None:
    """``diffstat`` counts the patch only; a caller must not be able to use it to
    learn file sizes or content."""
    assert not list(tmp_path.iterdir())
    assert unidiff.diffstat(f"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-{SECRET}\n+y\n") == (1, 1)


def test_walking_a_file_whose_lines_end_in_whitespace_reveals_nothing(
    tmp_path: Path,
) -> None:
    """The whitespace branch has its own message format, so it needs its own walk.

    The general walk above uses a file without trailing whitespace, which routes
    every mismatch to the plain "the file line differs" wording. A row of values
    ending in a space or a tab instead takes the *shape* branch, and a regression
    that put the content into that branch's message would slip past the other
    tests. Walking the file covers every line rather than one hand-picked one.
    """
    lines = [f"TOKEN_{i}={SECRET}{i}   " for i in range(6)]
    (tmp_path / "c.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    for number in range(1, len(lines) + 1):
        patch = f"--- a/c.txt\n+++ b/c.txt\n@@ -{number} +{number} @@\n-GUESS\n+x\n"
        with pytest.raises(PatchError) as caught:
            apply_patch(tmp_path, patch)
        message = str(caught.value)
        assert "whitespace" in message, message
        _assert_no_content_leak(caught.value, SECRET)
