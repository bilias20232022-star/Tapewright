"""The unified-diff engine is the most security-sensitive module: prove it.

Model output is untrusted. These tests are the adversarial suite: path escapes,
symlinks, mode changes, binary patches, lying hunk headers, and context drift.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tapewright.unidiff import PatchError, apply_patch, diffstat, parse_patch, strip_fences


def write(root: Path, name: str, content: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


SIMPLE = """--- a/greet.py
+++ b/greet.py
@@ -1,2 +1,3 @@
 def greet(name):
-    return "hi"
+    return f"hi {name}"
+
"""


def test_apply_simple_patch(tmp_path: Path):
    write(tmp_path, "greet.py", 'def greet(name):\n    return "hi"\n')
    assert apply_patch(tmp_path, SIMPLE) == ["greet.py"]
    assert (tmp_path / "greet.py").read_text(encoding="utf-8") == (
        'def greet(name):\n    return f"hi {name}"\n\n'
    )


def test_markdown_fences_and_prose_are_tolerated(tmp_path: Path):
    write(tmp_path, "greet.py", 'def greet(name):\n    return "hi"\n')
    wrapped = f"Sure! Here is the patch:\n\n```diff\n{SIMPLE}```\n\nIt changes one line.\n"
    assert apply_patch(tmp_path, wrapped) == ["greet.py"]


def test_strip_fences_handles_no_fence(tmp_path: Path):
    assert strip_fences(SIMPLE).startswith("--- a/greet.py")


def test_diffstat_counts(tmp_path: Path):
    assert diffstat(SIMPLE) == (2, 1)


def test_multiple_files_and_hunks(tmp_path: Path):
    write(tmp_path, "a.py", "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\n")
    write(tmp_path, "b.py", "x = 1\n")
    patch = """--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-one
+ONE
 two
@@ -7,2 +7,3 @@
 seven
 eight
+nine
--- a/b.py
+++ b/b.py
@@ -1 +1 @@
-x = 1
+x = 2
"""
    changed = apply_patch(tmp_path, patch)
    assert changed == ["a.py", "b.py"]
    assert (tmp_path / "a.py").read_text(encoding="utf-8").splitlines() == [
        "ONE",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
    ]
    assert (tmp_path / "b.py").read_text(encoding="utf-8") == "x = 2\n"


def test_context_mismatch_is_refused(tmp_path: Path):
    write(tmp_path, "greet.py", 'def greet(name):\n    return "HELLO"\n')
    with pytest.raises(PatchError, match="cannot remove line"):
        apply_patch(tmp_path, SIMPLE)


def test_nothing_is_written_when_a_later_hunk_fails(tmp_path: Path):
    write(tmp_path, "a.py", "one\n")
    write(tmp_path, "b.py", "different\n")
    patch = """--- a/a.py
+++ b/a.py
@@ -1 +1 @@
-one
+ONE
--- b/b.py
+++ b/b.py
@@ -1 +1 @@
-x = 1
+x = 2
"""
    with pytest.raises(PatchError):
        apply_patch(tmp_path, patch)
    assert (tmp_path / "a.py").read_text(encoding="utf-8") == "one\n"


def test_path_traversal_is_refused(tmp_path: Path):
    patch = """--- a/../escape.py
+++ b/../escape.py
@@ -1 +1 @@
-a
+b
"""
    with pytest.raises(PatchError, match="escapes the workspace"):
        apply_patch(tmp_path, patch)


def test_absolute_path_is_refused(tmp_path: Path):
    patch = f"""--- {tmp_path}/abs.py
+++ {tmp_path}/abs.py
@@ -1 +1 @@
-a
+b
"""
    with pytest.raises(PatchError, match="absolute paths"):
        apply_patch(tmp_path, patch)


def test_symlinked_file_is_refused(tmp_path: Path):
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    try:
        (tmp_path / "link.py").symlink_to(outside)
    except OSError as exc:  # pragma: no cover - platform dependent
        # Creating a symlink needs Developer Mode or admin rights on Windows.
        # Skipping is honest: on such a runner the symlink case cannot exist,
        # and a hard failure here would report an untestable guard as broken.
        pytest.skip(f"cannot create symlinks on this platform: {exc}")
    patch = """--- a/link.py
+++ b/link.py
@@ -1 +1 @@
-secret
+pwned
"""
    with pytest.raises(PatchError, match="symlink"):
        apply_patch(tmp_path, patch)
    assert outside.read_text(encoding="utf-8") == "secret\n"


@pytest.mark.parametrize(
    "line",
    [
        "old mode 100644",
        "new mode 100755",
        "rename from a.py",
        "rename to b.py",
        "Binary files a/x.png and b/x.png differ",
    ],
)
def test_metadata_changes_are_refused(tmp_path: Path, line: str):
    write(tmp_path, "a.py", "one\n")
    patch = f"{line}\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-one\n+ONE\n"
    with pytest.raises(PatchError, match="only plain text edits"):
        apply_patch(tmp_path, patch)


def test_new_file_is_created(tmp_path: Path):
    patch = """--- /dev/null
+++ b/docs/new.md
@@ -0,0 +1,2 @@
+# Title
+
"""
    assert apply_patch(tmp_path, patch) == ["docs/new.md"]
    assert (tmp_path / "docs" / "new.md").read_text(encoding="utf-8") == "# Title\n\n"


def test_file_deletion(tmp_path: Path):
    write(tmp_path, "gone.py", "bye\n")
    patch = """--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-bye
"""
    assert apply_patch(tmp_path, patch) == ["gone.py"]
    assert not (tmp_path / "gone.py").exists()


def test_overlapping_hunks_are_refused(tmp_path: Path):
    write(tmp_path, "a.py", "1\n2\n3\n4\n")
    patch = """--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
 1
-2
+X
@@ -2,2 +2,2 @@
 2
-3
+Y
"""
    with pytest.raises(PatchError, match="(overlapping|cannot remove)"):
        apply_patch(tmp_path, patch)


def test_lying_hunk_header_is_refused(tmp_path: Path):
    write(tmp_path, "a.py", "1\n")
    patch = "--- a/a.py\n+++ b/a.py\n@@ -1,9 +1,9 @@\n-1\n+one\n"
    with pytest.raises(PatchError, match="declares"):
        apply_patch(tmp_path, patch)


def test_empty_patch_is_refused(tmp_path: Path):
    with pytest.raises(PatchError, match="empty"):
        apply_patch(tmp_path, "   \n")


def test_dry_run_does_not_write(tmp_path: Path):
    write(tmp_path, "greet.py", 'def greet(name):\n    return "hi"\n')
    assert apply_patch(tmp_path, SIMPLE, dry_run=True) == ["greet.py"]
    assert (tmp_path / "greet.py").read_text(
        encoding="utf-8"
    ) == 'def greet(name):\n    return "hi"\n'


def test_no_newline_marker_is_ignored(tmp_path: Path):
    write(tmp_path, "a.py", "one\ntwo\n")
    patch = """--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
 one
-two
\\ No newline at end of file
+three
"""
    assert apply_patch(tmp_path, patch) == ["a.py"]
    assert (tmp_path / "a.py").read_text(encoding="utf-8") == "one\nthree\n"


def test_parse_reports_files(tmp_path: Path):
    parsed = parse_patch(SIMPLE)
    assert [p.path for p in parsed] == ["greet.py"]
    assert parsed[0].hunks[0].old_len == 2


def test_workspace_must_exist(tmp_path: Path):
    with pytest.raises(PatchError, match="not a directory"):
        apply_patch(tmp_path / "nope", SIMPLE)


def test_unicode_content_roundtrip(tmp_path: Path):
    write(tmp_path, "u.py", "s = 'héllo'\n")
    patch = "--- a/u.py\n+++ b/u.py\n@@ -1 +1 @@\n-s = 'héllo'\n+s = 'salut'\n"
    apply_patch(tmp_path, patch)
    assert (tmp_path / "u.py").read_text(encoding="utf-8") == "s = 'salut'\n"
    assert os.access(tmp_path / "u.py", os.R_OK)


def test_changed_paths_are_reported_posix_style(tmp_path: Path):
    """Reported paths must match the patch's own notation on every platform.

    ``apply_patch`` returns the paths it changed, and callers compare those
    against the ``+++ b/...`` headers. Those headers are always POSIX, so on
    Windows a raw ``str(Path)`` would come back as ``app\\payments.py`` and
    never compare equal. ``as_posix()`` makes the contract platform-neutral.
    """
    write(tmp_path, "app/payments.py", "a\nb\n")
    patch = "--- a/app/payments.py\n+++ b/app/payments.py\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n"
    assert apply_patch(tmp_path, patch, dry_run=True) == ["app/payments.py"]
    assert apply_patch(tmp_path, patch) == ["app/payments.py"]
    assert (tmp_path / "app" / "payments.py").read_text(encoding="utf-8") == "a\nc\n"


def test_dry_run_reports_posix_paths_too(tmp_path: Path):
    patch = "--- /dev/null\n+++ b/deep/dir/new.md\n@@ -0,0 +1 @@\n+# Title\n"
    assert apply_patch(tmp_path, patch, dry_run=True) == ["deep/dir/new.md"]
    assert not (tmp_path / "deep").exists()
