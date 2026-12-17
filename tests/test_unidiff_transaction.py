"""F-09: multi-file patch application is a transaction, or it says so.

The defect this suite pins down was reproduced by the independent audit: with
``one.txt`` written and the write of ``two.txt`` failing (read-only directory,
full disk), the old applier left ``one.txt`` already rewritten. A model-generated
patch that half-applies corrupts a working tree while the caller is told the
patch failed -- the worst of both outcomes, and a direct contradiction of the
all-or-nothing claim in ``docs/security.md``.

The guarantees are now explicit, and each has a test here:

* **parse-time** -- every hunk, path and non-hunk failure happens before any
  write (``test_a_later_hunk_failure_writes_nothing``);
* **staging** -- every output is written to a temp file before the first target
  is replaced, so a staging failure changes no target
  (``test_a_staging_failure_changes_no_target``);
* **rollback** -- a failure during the replacement loop restores earlier
  targets byte-for-byte and with their original permissions
  (``test_a_failure_on_the_second_replacement_rolls_the_first_back``);
* **new files** -- a file created by an earlier step is removed again when a
  later step fails (``test_a_created_file_is_removed_when_a_later_replace_fails``);
* **permissions** -- an existing file keeps its mode; ``0600`` temp files never
  leak into the tree (``test_existing_permissions_are_preserved``);
* **non-regular targets** -- symlinks, directories, FIFOs and ``/dev/null`` are
  refused (the last as a patch sentinel, never a destination);
* **cleanup** -- no ``.tapewright-*.tmp`` file is left behind on any path.

Fault injection patches ``os.replace``/``os.fdopen`` with a wrapper that raises
once and then delegates, so the *real* staging, replacement and rollback code
runs; only the single I/O call under test misbehaves. That is deliberately
different from mocking the applier itself, which would prove nothing about it.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

import tapewright.unidiff as unidiff
from tapewright.unidiff import PatchError, apply_patch

#: os.replace as it was before any test mocks it. Captured at import time so a
#: wrapper never delegates to itself.
REAL_REPLACE = os.replace
REAL_FDOPEN = os.fdopen

TWO_FILES = (
    "--- a/one.txt\n"
    "+++ b/one.txt\n"
    "@@ -1 +1 @@\n"
    "-ONE\n"
    "+one\n"
    "--- a/two.txt\n"
    "+++ b/two.txt\n"
    "@@ -1 +1 @@\n"
    "-TWO\n"
    "+two\n"
)


def state(root: Path) -> dict[str, tuple[bytes, int]]:
    """Bytes and permission bits of every regular file under *root*."""
    return {
        path.name: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        for path in sorted(root.iterdir())
        if path.is_file() and not path.is_symlink()
    }


def names(root: Path) -> list[str]:
    return sorted(path.name for path in root.iterdir())


def two_files(root: Path) -> None:
    (root / "one.txt").write_text("ONE\n", encoding="utf-8")
    (root / "two.txt").write_text("TWO\n", encoding="utf-8")
    (root / "one.txt").chmod(0o640)
    (root / "two.txt").chmod(0o604)


def leftover_temps(root: Path) -> list[str]:
    return [name for name in names(root) if name.startswith(".tapewright-")]


def tree(root: Path) -> dict[str, tuple[object, ...]]:
    """Every entry under *root*, **directories included**.

    ``state``/``names`` look only at files, so a failure that left empty
    directories behind compared equal. The docs promise a staging failure leaves
    the tree untouched, and an empty directory is part of the tree.
    """
    entries: dict[str, tuple[object, ...]] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            entries[relative] = ("<symlink>",)
        elif path.is_dir():
            entries[relative] = ("<directory>",)
        else:
            entries[relative] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
    return entries


def failing_on_call(call: int) -> object:
    """An ``os.fdopen`` that dies on the *call*-th staging write."""

    def fail(fd: int, *args: object, **kwargs: object) -> object:
        fail.count += 1  # type: ignore[attr-defined]
        if fail.count == call:  # type: ignore[attr-defined]
            os.close(fd)
            raise OSError(28, "No space left on device")
        return REAL_FDOPEN(fd, *args, **kwargs)  # type: ignore[arg-type]

    fail.count = 0  # type: ignore[attr-defined]
    return fail


def replace_failing_on(suffix: str) -> object:
    """os.replace wrapper that fails only when the destination ends with *suffix*."""

    def wrapper(src: object, dst: object, *args: object, **kwargs: object) -> None:
        if str(dst).endswith(suffix):
            raise OSError(5, "Input/output error")
        REAL_REPLACE(src, dst, *args, **kwargs)  # type: ignore[arg-type]

    return wrapper


# ---------------------------------------------------------------------------
# Parse-time atomicity: nothing is written, not even a temp file
# ---------------------------------------------------------------------------


def test_a_later_hunk_failure_writes_nothing(tmp_path: Path) -> None:
    two_files(tmp_path)
    before = state(tmp_path)
    patch = (
        "--- a/one.txt\n+++ b/one.txt\n@@ -1 +1 @@\n-ONE\n+one\n"
        "--- a/two.txt\n+++ b/two.txt\n@@ -1 +1 @@\n-NOT THERE\n+two\n"
    )
    with pytest.raises(PatchError):
        apply_patch(tmp_path, patch)
    assert state(tmp_path) == before
    assert leftover_temps(tmp_path) == []


def test_a_refused_target_writes_nothing_even_when_it_is_last(tmp_path: Path) -> None:
    """The second target is a directory: the first must not have been written."""
    two_files(tmp_path)
    (tmp_path / "dir").mkdir()
    before = state(tmp_path)
    patch = (
        "--- a/one.txt\n+++ b/one.txt\n@@ -1 +1 @@\n-ONE\n+one\n"
        "--- a/dir\n+++ b/dir\n@@ -1 +1 @@\n-a\n+b\n"
    )
    with pytest.raises(PatchError, match="directory"):
        apply_patch(tmp_path, patch)
    assert state(tmp_path) == before
    assert leftover_temps(tmp_path) == []


# ---------------------------------------------------------------------------
# Staging: a failure before the first replacement changes no target
# ---------------------------------------------------------------------------


def test_a_staging_failure_changes_no_target(tmp_path: Path) -> None:
    two_files(tmp_path)
    before = state(tmp_path)
    calls = {"n": 0}

    def fdopen_failing_second(fd: int, *args: object, **kwargs: object) -> object:
        calls["n"] += 1
        if calls["n"] == 2:
            os.close(fd)
            raise OSError(28, "No space left on device")
        return REAL_FDOPEN(fd, *args, **kwargs)  # type: ignore[arg-type]

    with mock.patch.object(unidiff.os, "fdopen", fdopen_failing_second), pytest.raises(OSError):
        apply_patch(tmp_path, TWO_FILES)
    assert state(tmp_path) == before, "no target may be replaced when staging fails"
    assert leftover_temps(tmp_path) == []


def test_a_staging_failure_does_not_create_the_target_directory(tmp_path: Path) -> None:
    """A new file in a new directory leaves no directory behind either.

    This used to assert only the weaker property ("if the directory exists, it is
    empty") because removal was considered too risky: a rollback must never
    delete a directory another process has just populated. The transaction now
    records exactly the directories *it* created and removes those, newest first,
    only while they are empty, so the stronger property holds and is asserted
    here. ``test_cleanup_keeps_a_created_directory_another_process_filled`` pins
    the case the old comment was worried about.
    """
    (tmp_path / "one.txt").write_text("ONE\n", encoding="utf-8")
    before = tree(tmp_path)
    patch = (
        "--- a/one.txt\n+++ b/one.txt\n@@ -1 +1 @@\n-ONE\n+one\n"
        "--- /dev/null\n+++ b/brand/new.txt\n@@ -0,0 +1 @@\n+NEW\n"
    )

    def failing(fd: int, *args: object, **kwargs: object) -> object:
        os.close(fd)
        raise OSError(28, "No space left on device")

    with mock.patch.object(unidiff.os, "fdopen", failing), pytest.raises(OSError):
        apply_patch(tmp_path, patch)
    assert (tmp_path / "one.txt").read_text(encoding="utf-8") == "ONE\n"
    assert tree(tmp_path) == before, "the created directory was not cleaned up"


# ---------------------------------------------------------------------------
# Rollback: a failure during the replacement loop restores everything
# ---------------------------------------------------------------------------


def test_a_failure_on_the_second_replacement_rolls_the_first_back(tmp_path: Path) -> None:
    two_files(tmp_path)
    before = state(tmp_path)

    with (
        mock.patch.object(unidiff.os, "replace", replace_failing_on("two.txt")),
        pytest.raises(OSError),
    ):
        apply_patch(tmp_path, TWO_FILES)

    after = state(tmp_path)
    assert after == before, "the first replacement must be rolled back byte-for-byte"
    assert leftover_temps(tmp_path) == []


def test_a_failure_on_the_first_replacement_rolls_nothing_and_cleans_up(tmp_path: Path) -> None:
    two_files(tmp_path)
    before = state(tmp_path)

    with (
        mock.patch.object(unidiff.os, "replace", replace_failing_on("one.txt")),
        pytest.raises(OSError),
    ):
        apply_patch(tmp_path, TWO_FILES)

    assert state(tmp_path) == before
    assert leftover_temps(tmp_path) == []


def test_a_created_file_is_removed_when_a_later_replace_fails(tmp_path: Path) -> None:
    (tmp_path / "two.txt").write_text("TWO\n", encoding="utf-8")
    before = state(tmp_path)
    patch = (
        "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+NEW\n"
        "--- a/two.txt\n+++ b/two.txt\n@@ -1 +1 @@\n-TWO\n+two\n"
    )
    with (
        mock.patch.object(unidiff.os, "replace", replace_failing_on("two.txt")),
        pytest.raises(OSError),
    ):
        apply_patch(tmp_path, patch)
    assert not (tmp_path / "new.txt").exists(), "a rolled-back creation must not survive"
    assert state(tmp_path) == before
    assert leftover_temps(tmp_path) == []


def test_a_failed_deletion_is_rolled_back(tmp_path: Path) -> None:
    """Deletion is part of the transaction too."""
    (tmp_path / "one.txt").write_text("ONE\n", encoding="utf-8")
    (tmp_path / "gone.txt").write_text("bye\n", encoding="utf-8")
    before = state(tmp_path)
    patch = (
        "--- a/one.txt\n+++ b/one.txt\n@@ -1 +1 @@\n-ONE\n+one\n"
        "--- a/gone.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n"
    )
    calls = {"n": 0}
    real_unlink = Path.unlink

    def unlink_failing(path: Path, *args: object, **kwargs: object) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(5, "Input/output error")
        real_unlink(path, *args, **kwargs)  # type: ignore[arg-type]

    with mock.patch.object(Path, "unlink", unlink_failing), pytest.raises(OSError):
        apply_patch(tmp_path, patch)

    assert state(tmp_path) == before, "one.txt must be restored when the deletion fails"
    assert leftover_temps(tmp_path) == []


def test_rollback_failure_is_reported_rather_than_swallowed(tmp_path: Path) -> None:
    """When restoration itself fails, the error names the file left changed.

    Silently reporting the original I/O error would leave a caller believing the
    tree is unchanged. This is the ``pragma: no cover`` double-fault branch, and
    a test is the only honest way to claim it exists.
    """
    two_files(tmp_path)
    patch = (
        "--- a/one.txt\n+++ b/one.txt\n@@ -1 +1 @@\n-ONE\n+one\n"
        "--- a/two.txt\n+++ b/two.txt\n@@ -1 +1 @@\n-TWO\n+two\n"
    )
    real_write_bytes = Path.write_bytes

    def write_bytes_failing_for_restore(path: Path, data: bytes) -> int:
        # Compare the text, not the bytes: the fixture writes through
        # ``write_text``, whose newline translation turns "ONE\n" into
        # b"ONE\r\n" on Windows. Matching b"ONE\n" exactly passed on POSIX and
        # silently stopped injecting the fault on nt, which turned the test into
        # a tautology there instead of a failure.
        if path.name == "one.txt" and data.replace(b"\r\n", b"\n") == b"ONE\n":
            raise OSError(30, "Read-only file system")
        return real_write_bytes(path, data)

    with (
        mock.patch.object(unidiff.os, "replace", replace_failing_on("two.txt")),
        mock.patch.object(Path, "write_bytes", write_bytes_failing_for_restore),
        pytest.raises(PatchError, match="could not be fully restored") as excinfo,
    ):
        apply_patch(tmp_path, patch)
    assert "one.txt" in str(excinfo.value)


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------


def test_existing_permissions_are_preserved(tmp_path: Path) -> None:
    """Replacement must not silently ``chmod 0600`` a tracked file.

    ``mkstemp`` creates ``0600``; before this fix that mode was renamed over the
    original, so a 0644 script became unreadable to its own test runner.
    """
    two_files(tmp_path)
    apply_patch(tmp_path, TWO_FILES)
    # Windows maps chmod onto the read-only attribute alone: 0640 and 0604 are
    # both stored as "writable", so the exact bits only mean something on POSIX.
    # What *does* have to hold everywhere is that the writable/read-only
    # distinction survived, and that the bytes are right -- so the attribute is
    # asserted on both platforms and the bits only where they exist.
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "one.txt").stat().st_mode) == 0o640
        assert stat.S_IMODE((tmp_path / "two.txt").stat().st_mode) == 0o604
    assert os.access(tmp_path / "one.txt", os.W_OK)
    assert os.access(tmp_path / "two.txt", os.W_OK)
    assert (tmp_path / "one.txt").read_text(encoding="utf-8") == "one\n"
    assert (tmp_path / "two.txt").read_text(encoding="utf-8") == "two\n"


def test_a_read_only_file_is_replaced_and_keeps_its_mode(tmp_path: Path) -> None:
    """A 0444 tracked file is a normal patch target: the directory decides.

    On Windows this is the regression that made the first Windows matrix run
    red. There a read-only *destination* cannot be replaced at all (WinError 5)
    and a read-only *temp* cannot be unlinked, so the implementation now defers
    the attribute until after the rename instead of putting it on the staged
    file. The patch must therefore succeed and the file must come back
    read-only, on every platform.
    """
    (tmp_path / "ro.txt").write_text("OLD\n", encoding="utf-8")
    (tmp_path / "ro.txt").chmod(0o444)
    try:
        apply_patch(
            tmp_path,
            "--- a/ro.txt\n+++ b/ro.txt\n@@ -1 +1 @@\n-OLD\n+NEW\n",
        )
        assert (tmp_path / "ro.txt").read_text(encoding="utf-8") == "NEW\n"
        if os.name != "nt":  # Windows stores only the read-only attribute
            assert stat.S_IMODE((tmp_path / "ro.txt").stat().st_mode) == 0o444
        assert not os.access(tmp_path / "ro.txt", os.W_OK)
    finally:
        (tmp_path / "ro.txt").chmod(0o600)


def test_an_executable_file_keeps_its_execute_bit(tmp_path: Path) -> None:
    if os.name == "nt":  # pragma: no cover - Windows has no POSIX execute bit
        pytest.skip("Windows maps chmod onto the read-only attribute only")
    target = tmp_path / "run.sh"
    target.write_text("echo hi\n", encoding="utf-8")
    target.chmod(0o755)
    apply_patch(tmp_path, "--- a/run.sh\n+++ b/run.sh\n@@ -1 +1 @@\n-echo hi\n+echo bye\n")
    assert stat.S_IMODE(target.stat().st_mode) == 0o755


def test_a_read_only_file_stays_read_only_on_every_platform(tmp_path: Path) -> None:
    """Windows can represent only the read-only flag; it must survive a patch.

    The POSIX assertions are made only where they mean something, but the
    *attribute* assertion -- "the file the user had marked read-only is still
    read-only" -- holds on both, and a mode-blind implementation fails it
    everywhere.
    """
    target = tmp_path / "locked.txt"
    target.write_text("OLD\n", encoding="utf-8")
    target.chmod(0o444)
    try:
        apply_patch(tmp_path, "--- a/locked.txt\n+++ b/locked.txt\n@@ -1 +1 @@\n-OLD\n+NEW\n")
        assert target.read_text(encoding="utf-8") == "NEW\n"
        if os.name != "nt":
            assert stat.S_IMODE(target.stat().st_mode) == 0o444
        else:  # pragma: no cover - Windows only
            assert not os.access(target, os.W_OK)
    finally:
        target.chmod(0o600)


# ---------------------------------------------------------------------------
# Non-regular targets: refused, before anything is written
# ---------------------------------------------------------------------------


def test_a_fifo_is_refused(tmp_path: Path) -> None:
    """A FIFO must be refused *before* it is read.

    ``Path.read_text`` on a FIFO blocks until a writer appears, so an applier
    that validated too late would hang forever rather than fail -- a denial of
    service reachable from a generated patch. The work therefore runs in a child
    process with a timeout: a hang is reported as the failure it is instead of
    wedging this suite, and the test still fails on the mutant that removes the
    guard.
    """
    if not hasattr(os, "mkfifo"):  # pragma: no cover - Windows
        pytest.skip("FIFOs do not exist on this platform")
    os.mkfifo(tmp_path / "pipe.txt")
    before = state(tmp_path)
    patch = "--- a/pipe.txt\n+++ b/pipe.txt\n@@ -1 +1 @@\n-a\n+b\n"
    program = (
        "import sys\n"
        "from pathlib import Path\n"
        "from tapewright.unidiff import PatchError, apply_patch\n"
        "try:\n"
        "    apply_patch(Path(sys.argv[1]), sys.argv[2])\n"
        "except PatchError as exc:\n"
        "    print('REFUSED', exc)\n"
        "else:\n"
        "    print('APPLIED')\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", program, str(tmp_path), patch],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, f"the applier hung or crashed: {completed.stderr[-400:]}"
    assert completed.stdout.startswith("REFUSED"), completed.stdout
    assert "non-regular" in completed.stdout or "FIFO" in completed.stdout, completed.stdout
    assert state(tmp_path) == before
    assert leftover_temps(tmp_path) == []


def test_a_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    with pytest.raises(PatchError, match="directory"):
        apply_patch(tmp_path, "--- a/dir\n+++ b/dir\n@@ -1 +1 @@\n-a\n+b\n")


def test_a_symlink_is_refused(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-f09.txt"
    outside.write_text("secret\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):  # pragma: no cover - unprivileged Windows
        pytest.skip("cannot create symlinks on this platform")
    with pytest.raises(PatchError, match="symlink"):
        apply_patch(tmp_path, "--- a/link.txt\n+++ b/link.txt\n@@ -1 +1 @@\n-secret\n+pwned\n")
    assert outside.read_text(encoding="utf-8") == "secret\n"


def test_dev_null_is_a_sentinel_never_a_destination(tmp_path: Path) -> None:
    """``/dev/null`` names "no file here"; a patch must not resolve it to a path."""
    (tmp_path / "keep.txt").write_text("K\n", encoding="utf-8")
    with pytest.raises(PatchError):
        apply_patch(tmp_path, "--- /dev/null\n+++ b/dev/null\n@@ -0,0 +1 @@\n+overwrite\n")
    with pytest.raises(PatchError):
        apply_patch(tmp_path, "--- a/dev/null\n+++ b/dev/null\n@@ -1 +1 @@\n-a\n+b\n")
    assert (tmp_path / "keep.txt").read_text(encoding="utf-8") == "K\n"


def test_creating_a_file_that_already_exists_is_refused(tmp_path: Path) -> None:
    """A ``/dev/null`` source means create; if the path exists, the patch is wrong.

    The old applier silently overwrote the existing file ("create" behaved like
    "replace"), which is how a ``/dev/null``-headed hunk could reset a file whose
    content the model never saw.
    """
    (tmp_path / "keep.txt").write_text("K\n", encoding="utf-8")
    with pytest.raises(PatchError, match="already exists"):
        apply_patch(tmp_path, "--- /dev/null\n+++ b/keep.txt\n@@ -0,0 +1 @@\n+overwrite\n")
    assert (tmp_path / "keep.txt").read_text(encoding="utf-8") == "K\n"


def test_the_same_file_twice_in_one_patch_is_refused(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("one\n", encoding="utf-8")
    patch = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-one\n+ONE\n" * 2
    with pytest.raises(PatchError, match="more than once"):
        apply_patch(tmp_path, patch)
    assert (tmp_path / "a.py").read_text(encoding="utf-8") == "one\n"


# ---------------------------------------------------------------------------
# Dry run, success, and cleanup
# ---------------------------------------------------------------------------


def test_dry_run_reports_every_target_and_writes_nothing(tmp_path: Path) -> None:
    two_files(tmp_path)
    before = state(tmp_path)
    assert apply_patch(tmp_path, TWO_FILES, dry_run=True) == ["one.txt", "two.txt"]
    assert state(tmp_path) == before
    assert leftover_temps(tmp_path) == []


def test_dry_run_reports_the_real_paths_of_a_create_and_a_delete(tmp_path: Path) -> None:
    """Paths come from the patch, not from a target that does not exist yet."""
    (tmp_path / "gone.txt").write_text("bye\n", encoding="utf-8")
    patch = (
        "--- /dev/null\n+++ b/docs/new.md\n@@ -0,0 +1 @@\n+# Title\n"
        "--- a/gone.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n"
    )
    assert apply_patch(tmp_path, patch, dry_run=True) == ["docs/new.md", "gone.txt"]
    assert not (tmp_path / "docs").exists()
    assert (tmp_path / "gone.txt").exists()


def test_a_successful_multi_file_patch_leaves_no_temps_and_right_content(tmp_path: Path) -> None:
    two_files(tmp_path)
    assert apply_patch(tmp_path, TWO_FILES) == ["one.txt", "two.txt"]
    assert (tmp_path / "one.txt").read_text(encoding="utf-8") == "one\n"
    assert (tmp_path / "two.txt").read_text(encoding="utf-8") == "two\n"
    assert leftover_temps(tmp_path) == []


def test_mixed_creates_updates_and_deletes_commit_together(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("one\n", encoding="utf-8")
    (tmp_path / "gone.py").write_text("bye\n", encoding="utf-8")
    patch = (
        "--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n"
        "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+hi\n"
        "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-one\n+ONE\n"
    )
    assert apply_patch(tmp_path, patch) == ["gone.py", "new.py", "a.py"]
    assert names(tmp_path) == ["a.py", "new.py"]
    assert (tmp_path / "a.py").read_text(encoding="utf-8") == "ONE\n"
    assert leftover_temps(tmp_path) == []


def test_nothing_outside_the_workspace_is_touched(tmp_path: Path) -> None:
    """The transaction must not write next to a target that lives outside."""
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    before = outside.read_bytes()
    with pytest.raises(PatchError, match="escapes the workspace"):
        apply_patch(root, "--- a/../outside.txt\n+++ b/../outside.txt\n@@ -1 +1 @@\n-x\n+y\n")
    assert outside.read_bytes() == before
    assert names(tmp_path) == ["outside.txt", "root"]


# ---------------------------------------------------------------------------
# Branches that only a deliberately malformed patch reaches
# ---------------------------------------------------------------------------


def test_missing_target_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PatchError, match="does not exist"):
        apply_patch(tmp_path, "--- a/nope.txt\n+++ b/nope.txt\n@@ -1 +1 @@\n-a\n+b\n")


def test_a_hunk_starting_past_the_end_is_refused(tmp_path: Path) -> None:
    (tmp_path / "x.txt").write_text("a\n", encoding="utf-8")
    before = state(tmp_path)
    with pytest.raises(PatchError, match="past end"):
        apply_patch(tmp_path, "--- a/x.txt\n+++ b/x.txt\n@@ -99 +99 @@\n a\n")
    assert state(tmp_path) == before


def test_a_symlinked_target_is_refused_before_any_write(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("K\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):  # pragma: no cover - unprivileged Windows
        pytest.skip("cannot create symlinks on this platform")
    before = state(tmp_path)
    with pytest.raises(PatchError, match="symlink"):
        apply_patch(tmp_path, "--- a/link.txt\n+++ b/link.txt\n@@ -1 +1 @@\n-K\n+pwned\n")
    assert target.read_text(encoding="utf-8") == "K\n"
    assert state(tmp_path) == before


def test_a_delete_of_a_missing_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PatchError, match="does not exist"):
        apply_patch(tmp_path, "--- a/gone.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n")


def test_a_second_patch_target_created_after_validation_still_rolls_back(
    tmp_path: Path,
) -> None:
    """The tree can change between ``_prepare`` and the rename.

    This is the reason the targets are revalidated immediately before the
    replacement loop, and the reason the loop is rollback-guarded: whatever a
    concurrent process does, the caller must not be told "applied" for a tree
    that was not written.
    """
    two_files(tmp_path)
    patch = (
        "--- a/one.txt\n+++ b/one.txt\n@@ -1 +1 @@\n-ONE\n+one\n"
        "--- a/two.txt\n+++ b/two.txt\n@@ -1 +1 @@\n-TWO\n+two\n"
    )
    real_replace = REAL_REPLACE
    seen = {"n": 0}

    def replace_and_swap(a: object, b: object, *args: object, **kwargs: object) -> None:
        seen["n"] += 1
        if seen["n"] == 2:
            raise OSError(13, "Permission denied")
        real_replace(a, b, *args, **kwargs)  # type: ignore[arg-type]

    with (
        mock.patch.object(unidiff.os, "replace", replace_and_swap),
        pytest.raises(OSError),
    ):
        apply_patch(tmp_path, patch)
    assert (tmp_path / "one.txt").read_text(encoding="utf-8") == "ONE\n"
    if os.name != "nt":  # Windows keeps only the read-only attribute, not 0640
        assert (tmp_path / "one.txt").stat().st_mode & 0o777 == 0o640
    assert os.access(tmp_path / "one.txt", os.W_OK)


def test_a_directory_swapped_out_mid_write_is_reported_not_crashed(tmp_path: Path) -> None:
    """The tree can change between validation and the rename.

    ``os.replace`` then fails with ``FileNotFoundError`` because the staged temp
    file's directory is no longer where it was. That must surface as the module's
    own refusal -- "the directory changed after it was validated" -- with the tree
    untouched and no temp files left, not as a bare errno that reads like a bug.
    """
    two_files(tmp_path)
    before = state(tmp_path)
    real_replace = REAL_REPLACE
    moved: list[Path] = []

    def replace_after_moving_the_tree(
        src: object, dst: object, *args: object, **kwargs: object
    ) -> None:
        if not moved:
            destination = Path(str(dst)).parent
            aside = destination.parent / "workspace-aside"
            destination.rename(aside)
            moved.append(aside)
        real_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]

    with (
        mock.patch.object(unidiff.os, "replace", replace_after_moving_the_tree),
        # The module's own refusal, not a bare FileNotFoundError: accepting the
        # errno here would pass even if _replace_checked stopped translating it.
        pytest.raises(PatchError, match="the directory changed"),
    ):
        apply_patch(tmp_path, TWO_FILES)

    assert moved, "the test must actually have moved the directory"
    aside = moved[0]
    assert {k: v for k, v in state(aside).items() if not k.startswith(".tapewright-")} == before, (
        "the moved tree's targets must be byte-identical"
    )
    # The staged temp files moved with the directory and cannot be unlinked by
    # path from here; the module documents that residue rather than pretending
    # otherwise. What matters is that no *target* was modified.
    for name in leftover_temps(aside):
        assert name.startswith(".tapewright-") and name.endswith(".tmp")


def test_a_backup_read_failure_leaves_every_target_untouched(tmp_path: Path) -> None:
    """No target is replaced until every original has been backed up.

    Otherwise a file that becomes unreadable between validation and commit would
    be replaced with no way to restore it, while an earlier file had already
    changed.
    """
    two_files(tmp_path)
    before = state(tmp_path)
    real_read = Path.read_bytes

    def read_failing_for_second(path: Path) -> bytes:
        if path.name == "two.txt":
            raise OSError(5, "Input/output error")
        return real_read(path)

    with (
        mock.patch.object(Path, "read_bytes", read_failing_for_second),
        pytest.raises(OSError),
    ):
        apply_patch(tmp_path, TWO_FILES)

    assert state(tmp_path) == before
    assert leftover_temps(tmp_path) == []


# ---------------------------------------------------------------------------
# Windows attribute deferral
#
# nt cannot represent a POSIX mode: chmod only toggles the read-only attribute,
# a read-only destination cannot be replaced (WinError 5), and a read-only temp
# cannot be unlinked. The first Windows matrix run went red on exactly that, so
# the attribute is deferred until after the rename. These tests pin the
# deferral without needing a Windows runner: the module's os reference is
# swapped for a stand-in whose .name is "nt", which leaves pathlib on
# PosixPath -- patching os.name globally instead makes pathlib try to build a
# WindowsPath and fail on any POSIX host.
# ---------------------------------------------------------------------------


def _nt_standin(**overrides: object) -> object:
    """A stand-in for the module's ``os`` whose ``name`` is ``nt``."""
    fake = types.SimpleNamespace(**{k: getattr(os, k) for k in dir(os) if not k.startswith("__")})
    fake.name = "nt"
    for key, value in overrides.items():
        setattr(fake, key, value)
    return fake


def test_on_nt_the_staged_temp_is_never_made_read_only(tmp_path: Path) -> None:
    """The attribute must be deferred, not applied to the staged file.

    Applying 0444 to the temp is what failed on Windows: the rename then cannot
    replace the read-only destination, and an aborted patch cannot unlink its
    own temp. Nothing named .tapewright- may be chmod'd at all.
    """
    target = tmp_path / "ro.txt"
    target.write_text("OLD\n", encoding="utf-8")
    target.chmod(0o444)

    chmods: list[str] = []
    real_chmod = os.chmod

    def recording_chmod(path: object, mode: int) -> None:
        chmods.append(Path(path).name)
        real_chmod(path, mode)

    fake = _nt_standin(chmod=recording_chmod)
    try:
        with mock.patch.object(unidiff, "os", fake):
            apply_patch(tmp_path, "--- a/ro.txt\n+++ b/ro.txt\n@@ -1 +1 @@\n-OLD\n+NEW\n")
        assert target.read_text(encoding="utf-8") == "NEW\n"
        assert [n for n in chmods if n.startswith(".tapewright-")] == []
        assert not os.access(target, os.W_OK), "the read-only attribute must survive the patch"
    finally:
        target.chmod(0o600)


def test_a_rolled_back_deletion_restores_the_mode_not_just_the_bytes(tmp_path: Path) -> None:
    """Recreating a deleted file must not hand it the process default mode.

    This is the one rollback branch where the mode is genuinely lost: a replaced
    file keeps the mode its staged temp was given, but a *deleted* file is
    recreated by ``write_bytes``, which uses 0666 & ~umask. Without the captured
    mode a rolled-back 0600 file comes back group-readable -- a silent permission
    widening that no byte comparison would catch.
    """
    first = tmp_path / "gone-a.txt"
    second = tmp_path / "gone-b.txt"
    for path in (first, second):
        path.write_text("bye\n", encoding="utf-8")
        path.chmod(0o600)

    patch = (
        "--- a/gone-a.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n"
        "--- a/gone-b.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n"
    )
    real_unlink = Path.unlink
    seen = {"n": 0}

    def unlink_failing_on_second(path: Path, *args: object, **kwargs: object) -> None:
        seen["n"] += 1
        if seen["n"] == 2:
            raise OSError(5, "Input/output error")
        real_unlink(path, *args, **kwargs)  # type: ignore[arg-type]

    with mock.patch.object(Path, "unlink", unlink_failing_on_second), pytest.raises(OSError):
        apply_patch(tmp_path, patch)

    assert first.read_text(encoding="utf-8") == "bye\n", "the first deletion must be undone"
    assert second.read_text(encoding="utf-8") == "bye\n"
    if os.name != "nt":  # Windows stores only the read-only attribute
        assert stat.S_IMODE(first.stat().st_mode) == 0o600, "mode must be restored, not widened"
        assert stat.S_IMODE(second.stat().st_mode) == 0o600
    assert leftover_temps(tmp_path) == []


def test_a_directory_moved_after_one_replace_reports_the_file_it_could_not_restore(
    tmp_path: Path,
) -> None:
    """The one rollback case that genuinely cannot restore a modified target.

    Moving the tree *before* the first rename leaves every target byte-identical
    (the test above). Moving it *after* one rename has already committed is
    different: that target is now inside a directory the process can no longer
    name, so the backup cannot be written back by path. This test exists to stop
    the module claiming "no target was modified" in a case where one was.

    What is still guaranteed: the failure is reported, it names the file, and the
    residual is a *modified target* rather than a half-written one -- the rename
    had already completed atomically.
    """
    work = tmp_path / "parent"
    root = work / "ws"
    root.mkdir(parents=True)
    (root / "one.txt").write_text("ONE\n", encoding="utf-8")
    (root / "two.txt").write_text("TWO\n", encoding="utf-8")
    aside = work / "moved-aside"
    real_replace = REAL_REPLACE
    moved: list[Path] = []

    def replace_then_move(src: object, dst: object, *args: object, **kwargs: object) -> None:
        real_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]
        if not moved:
            # After the *first* rename has landed, take the directory away.
            root.rename(aside)
            moved.append(aside)

    with (
        mock.patch.object(unidiff.os, "replace", replace_then_move),
        pytest.raises(PatchError, match="could not be fully restored"),
    ):
        apply_patch(root, TWO_FILES)

    assert moved, "the test must actually have moved the directory"
    # one.txt was replaced before the move and cannot be restored by path; the
    # error above is what tells the caller. two.txt was never touched.
    assert (aside / "one.txt").read_text(encoding="utf-8") == "one\n"
    assert (aside / "two.txt").read_text(encoding="utf-8") == "TWO\n", (
        "unreached target is untouched"
    )
    # Nothing was created at the abandoned path.
    assert not root.exists()


# ---------------------------------------------------------------------------
# Directory residue: a failed transaction removes the directories it created
# ---------------------------------------------------------------------------


def new_tree_patch() -> str:
    """Two new files in two new trees, so a failure has directories to undo."""
    return (
        "--- /dev/null\n+++ b/pkgA/sub/f1.txt\n@@ -0,0 +1 @@\n+a\n"
        "--- /dev/null\n+++ b/pkgB/sub/f2.txt\n@@ -0,0 +1 @@\n+b\n"
    )


def test_a_staging_failure_removes_the_directories_it_created(tmp_path: Path) -> None:
    """The docs say "leaves the tree untouched"; that now includes directories."""
    before = tree(tmp_path)
    with (
        mock.patch.object(unidiff.os, "fdopen", failing_on_call(2)),
        pytest.raises(OSError),
    ):
        apply_patch(tmp_path, new_tree_patch())
    assert tree(tmp_path) == before
    assert not (tmp_path / "pkgA").exists()
    assert not (tmp_path / "pkgB").exists()


def test_a_replacement_failure_removes_the_directories_it_created(tmp_path: Path) -> None:
    """A failure after staging began is the same promise, later in the protocol."""
    (tmp_path / "e.txt").write_text("E\n", encoding="utf-8")
    before = tree(tmp_path)
    patch = (
        "--- /dev/null\n+++ b/newpkg/f.txt\n@@ -0,0 +1 @@\n+a\n"
        "--- a/e.txt\n+++ b/e.txt\n@@ -1 +1 @@\n-E\n+e\n"
    )

    def explode(src: str, dst: object, *args: object, **kwargs: object) -> None:
        raise OSError(5, "Input/output error")

    with mock.patch.object(unidiff.os, "replace", explode), pytest.raises(OSError):
        apply_patch(tmp_path, patch)
    assert tree(tmp_path) == before
    assert (tmp_path / "e.txt").read_text(encoding="utf-8") == "E\n"


def test_a_backup_read_failure_removes_the_directories_it_created(tmp_path: Path) -> None:
    """The read-backup phase can fail too; nothing there creates a file, so the
    only residue possible is a directory."""
    (tmp_path / "gone.txt").write_text("G\n", encoding="utf-8")
    before = tree(tmp_path)
    patch = (
        "--- /dev/null\n+++ b/fresh/deep/f.txt\n@@ -0,0 +1 @@\n+a\n"
        "--- a/gone.txt\n+++ b/gone.txt\n@@ -1 +1 @@\n-G\n+g\n"
    )
    with (
        mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "Permission denied")),
        pytest.raises(PermissionError),
    ):
        apply_patch(tmp_path, patch)
    assert tree(tmp_path) == before


def test_cleanup_never_removes_a_pre_existing_directory(tmp_path: Path) -> None:
    """Only directories this transaction created may be removed."""
    (tmp_path / "keep").mkdir()
    (tmp_path / "keep" / "marker.txt").write_text("M\n", encoding="utf-8")
    patch = (
        "--- /dev/null\n+++ b/keep/new/f.txt\n@@ -0,0 +1 @@\n+a\n"
        "--- /dev/null\n+++ b/brand/g.txt\n@@ -0,0 +1 @@\n+b\n"
    )
    with (
        mock.patch.object(unidiff.os, "fdopen", failing_on_call(2)),
        pytest.raises(OSError),
    ):
        apply_patch(tmp_path, patch)
    assert (tmp_path / "keep" / "marker.txt").is_file(), "a pre-existing directory was removed"
    assert not (tmp_path / "keep" / "new").exists(), "the directory created inside it was kept"
    assert not (tmp_path / "brand").exists()


def test_cleanup_keeps_a_created_directory_another_process_filled(tmp_path: Path) -> None:
    """``rmdir`` refuses a non-empty directory, and that refusal is the point:
    content written by someone else must not be deleted to tidy up."""
    patch = (
        "--- /dev/null\n+++ b/newdir/f.txt\n@@ -0,0 +1 @@\n+a\n"
        "--- /dev/null\n+++ b/other/g.txt\n@@ -0,0 +1 @@\n+b\n"
    )

    def stage_then_race(fd: int, *args: object, **kwargs: object) -> object:
        stage_then_race.count += 1  # type: ignore[attr-defined]
        if stage_then_race.count == 2:  # type: ignore[attr-defined]
            (tmp_path / "newdir" / "theirs.txt").write_text("theirs\n", encoding="utf-8")
            os.close(fd)
            raise OSError(28, "No space left on device")
        return REAL_FDOPEN(fd, *args, **kwargs)  # type: ignore[arg-type]

    stage_then_race.count = 0  # type: ignore[attr-defined]
    with mock.patch.object(unidiff.os, "fdopen", stage_then_race), pytest.raises(OSError):
        apply_patch(tmp_path, patch)
    assert (tmp_path / "newdir" / "theirs.txt").read_text(encoding="utf-8") == "theirs\n"
    assert not (tmp_path / "other").exists()


def test_a_successful_patch_keeps_its_directories(tmp_path: Path) -> None:
    """The obvious non-regression: cleanup must not fire on success."""
    changed = apply_patch(tmp_path, new_tree_patch())
    assert changed == ["pkgA/sub/f1.txt", "pkgB/sub/f2.txt"]
    assert (tmp_path / "pkgA" / "sub" / "f1.txt").read_text(encoding="utf-8") == "a\n"


def test_cleanup_does_not_follow_a_symlink(tmp_path: Path) -> None:
    """``rmdir`` on a symlink removes the link, never the target directory."""
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "keep.txt").write_text("K\n", encoding="utf-8")
    (tmp_path / "link").symlink_to("real", target_is_directory=True)
    created = [tmp_path / "link"]
    removed = unidiff._remove_created_dirs(created)
    assert removed == [], "a symlink must be skipped, not removed"
    assert (tmp_path / "real" / "keep.txt").is_file()
    assert (tmp_path / "link").is_symlink()
