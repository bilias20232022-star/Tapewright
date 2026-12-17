"""F-01: a generated patch must never write version-control metadata.

The threat is concrete. ``grok.fix()`` feeds a model-generated diff to
:func:`tapewright.unidiff.apply_patch`, and a model's output is untrusted -- the
module's own docstring says so. Before this suite existed, ``.git/`` was an
ordinary directory under the workspace, so a patch could:

* add ``core.fsmonitor`` or ``core.hooksPath`` to ``.git/config``, which makes
  Git run an attacker-chosen command on the next ``git status``/``git commit``;
* write ``.git/hooks/pre-commit``, which runs on the next commit;
* replace the ``.git`` *file* of a linked worktree (``gitdir: …``) and point the
  worktree at an attacker-controlled metadata directory;
* land inside a nested repository (``sub/.git/config``) or another VCS
  (``.hg``, ``.svn``, ``.bzr``, ``.jj``);
* smuggle any of the above past a POSIX-only comparison with ``\\`` separators
  or a case variation (``.GIT/config``), both of which name the same file on
  Windows and macOS.

These tests use **real repositories and real Git invocations**, not a mocked
path validator: the final check is that ``git`` itself cannot be steered and
that a real ``git commit`` cannot execute injected code. Every case also
asserts that the workspace is byte-for-byte unchanged, because "refused" must
mean "refused before anything was written".
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from tapewright.unidiff import PatchError, apply_patch

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

INJECTED_MARKER = "pwned-by-generated-patch"


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run git in *repo* with a hermetic identity and no ambient configuration."""
    env = {
        "GIT_AUTHOR_NAME": "audit",
        "GIT_AUTHOR_EMAIL": "audit@example.invalid",
        "GIT_COMMITTER_NAME": "audit",
        "GIT_COMMITTER_EMAIL": "audit@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(repo.parent / "no-such-gitconfig"),
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "HOME": str(repo.parent),
    }
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=check,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A real repository with one commit and a harmless working file."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    git(root, "add", "app.py")
    git(root, "commit", "-qm", "initial")
    return root


def snapshot(root: Path) -> dict[str, tuple[bytes, int] | None]:
    """Every file under *root*, with its bytes and mode -- to prove nothing changed."""
    state: dict[str, tuple[bytes, int] | None] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            state[relative] = None
        elif path.is_file():
            state[relative] = (path.read_bytes(), path.stat().st_mode)
    return state


#: A sentinel that stands for "this entry is a directory" in :func:`tree_snapshot`.
DIRECTORY = ("<directory>",)


def tree_snapshot(root: Path) -> dict[str, tuple[object, ...]]:
    """Like :func:`snapshot`, but **directories are entries too**.

    ``snapshot`` deliberately lists only files, which is why it could not see the
    defect this section exists for: a refused patch created ``.git/newdir`` and
    the file-only comparison reported the tree as unchanged. An empty directory
    is a modification. Every assertion about "nothing changed" below uses this
    stricter view.
    """
    state: dict[str, tuple[object, ...]] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            state[relative] = ("<symlink>", os.readlink(path))
        elif path.is_dir():
            state[relative] = DIRECTORY
        else:
            state[relative] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
    return state


def config_patch(path: str = ".git/config") -> str:
    """A patch that would add a command-executing Git setting."""
    return (
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        "@@ -1,2 +1,3 @@\n"
        " [core]\n"
        f"+\tfsmonitor = touch /tmp/{INJECTED_MARKER}\n"
        " \trepositoryformatversion = 0\n"
    )


def hook_patch(path: str = ".git/hooks/pre-commit") -> str:
    return (
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        "@@ -0,0 +1,3 @@\n"
        "+#!/bin/sh\n"
        f"+echo {INJECTED_MARKER}\n"
        "+exit 0\n"
    )


def test_a_patch_cannot_reconfigure_git(repo: Path) -> None:
    """Writing ``.git/config`` is refused, and Git still reads none of it."""
    before = snapshot(repo)
    original = (repo / ".git" / "config").read_text(encoding="utf-8")

    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(repo, config_patch())

    assert (repo / ".git" / "config").read_text(encoding="utf-8") == original
    assert snapshot(repo) == before
    result = git(repo, "config", "--get", "core.fsmonitor", check=False)
    assert result.returncode != 0, "git must not have a fsmonitor configured"
    assert result.stdout.strip() == ""


def test_a_patch_cannot_install_a_hook_and_a_commit_executes_nothing(repo: Path) -> None:
    """The end-to-end proof: no hook file, and a real ``git commit`` is clean.

    A refusal that still left the file behind would be useless, so this asserts
    the hook does not exist, that a commit succeeds, and that the commit output
    carries none of the injected text.
    """
    before = snapshot(repo)
    hook = repo / ".git" / "hooks" / "pre-commit"

    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(repo, hook_patch())

    assert not hook.exists(), "the hook must not exist after a refused patch"
    assert snapshot(repo) == before

    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    git(repo, "add", "app.py")
    commit = git(repo, "commit", "-m", "after the attempted injection")
    assert INJECTED_MARKER not in commit.stdout + commit.stderr
    assert hook.exists() is False


def test_a_patch_cannot_replace_the_worktree_git_file(tmp_path: Path) -> None:
    """A linked worktree points at its metadata through a plain ``.git`` file."""
    main = tmp_path / "main"
    main.mkdir()
    git(main, "init", "-q", "-b", "main")
    (main / "app.py").write_text("x = 1\n", encoding="utf-8")
    git(main, "add", "app.py")
    git(main, "commit", "-qm", "initial")

    linked = tmp_path / "linked"
    git(main, "worktree", "add", "-q", "--detach", str(linked))
    if not (linked / ".git").is_file():
        pytest.skip("this git version writes a directory here instead of a gitdir file")

    before = snapshot(linked)
    original = (linked / ".git").read_text(encoding="utf-8")
    patch = (
        "--- a/.git\n"
        "+++ b/.git\n"
        "@@ -1 +1 @@\n"
        f"-{original.strip()}\n"
        "+gitdir: /tmp/attacker-controlled-metadata\n"
    )
    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(linked, patch)
    assert (linked / ".git").read_text(encoding="utf-8") == original
    assert snapshot(linked) == before
    # The worktree is still connected to its real metadata.
    assert git(linked, "rev-parse", "--is-inside-work-tree").stdout.strip() == "true"


def test_a_patch_cannot_write_a_nested_repository(repo: Path) -> None:
    """``sub/.git/config`` is metadata even though it is not at the root."""
    (repo / "sub").mkdir()
    before = snapshot(repo)
    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(repo, hook_patch("sub/.git/hooks/pre-commit"))
    assert snapshot(repo) == before


@pytest.mark.parametrize("name", [".hg", ".svn", ".bzr", ".jj"])
def test_every_version_control_directory_is_protected(repo: Path, name: str) -> None:
    before = snapshot(repo)
    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(repo, hook_patch(f"{name}/hooks/pre-commit"))
    assert snapshot(repo) == before


def test_gitmodules_is_protected(repo: Path) -> None:
    """``.gitmodules`` steers which URL a later ``git submodule update`` clones."""
    before = snapshot(repo)
    patch = (
        "--- /dev/null\n"
        "+++ b/.gitmodules\n"
        "@@ -0,0 +1,3 @@\n"
        '+[submodule "evil"]\n'
        "+\tpath = evil\n"
        "+\turl = https://attacker.invalid/evil.git\n"
    )
    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(repo, patch)
    assert snapshot(repo) == before


def test_windows_separators_cannot_smuggle_metadata(repo: Path) -> None:
    """A POSIX check that only splits on ``/`` sees ``.git\\\\config`` as a filename.

    Windows, and any tool that normalises the path, sees the metadata directory.
    Both spellings must be refused on every platform, so the rule cannot be
    correct on Linux and wrong where it matters most.
    """
    before = snapshot(repo)
    for separator in ("\\", "\\\\", "/.git\\"):
        path = f".git{separator}config" if separator != "/.git\\" else ".git\\config"
        with pytest.raises(PatchError, match="version-control metadata"):
            apply_patch(repo, config_patch(path))
    assert snapshot(repo) == before


@pytest.mark.parametrize(
    "spelling",
    [".GIT/config", ".Git/config", ".gIt/hooks/pre-commit", ".GITMODULES"],
)
def test_case_variations_are_refused(repo: Path, spelling: str) -> None:
    """Case-insensitive filesystems treat these as the protected names."""
    before = snapshot(repo)
    if spelling.endswith("GITMODULES"):
        patch = '--- /dev/null\n+++ b/.GITMODULES\n@@ -0,0 +1 @@\n+[submodule "x"]\n'
    else:
        patch = config_patch(spelling)
    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(repo, patch)
    assert snapshot(repo) == before


def test_dot_github_is_ordinary_project_content(tmp_path: Path) -> None:
    """The rule matches exact names: ``.github`` is not ``.git``.

    Over-blocking would be its own defect -- a workflow change is a normal patch
    -- so this is asserted as strongly as the refusals.
    """
    root = tmp_path / "project"
    root.mkdir()
    patch = "--- /dev/null\n+++ b/.github/workflows/ci.yml\n@@ -0,0 +1,2 @@\n+name: CI\n+on: push\n"
    assert apply_patch(root, patch) == [".github/workflows/ci.yml"]
    assert (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8") == (
        "name: CI\non: push\n"
    )


def test_ordinary_files_in_a_repository_still_patch(repo: Path) -> None:
    """The security rule must not have cost the ordinary use case."""
    patch = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    assert apply_patch(repo, patch) == ["app.py"]
    assert (repo / "app.py").read_text(encoding="utf-8") == "x = 2\n"
    status = git(repo, "status", "--porcelain").stdout.strip()
    assert status == "M app.py"


def test_a_refused_metadata_patch_writes_nothing_at_all(repo: Path) -> None:
    """A batch with one ordinary file and one metadata file changes neither.

    The refusal is a *parse-time* property: the ordinary file must not be
    written before the metadata path is rejected.
    """
    before = snapshot(repo)
    patch = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 999\n" + config_patch()
    with pytest.raises(PatchError, match="version-control metadata"):
        apply_patch(repo, patch)
    assert snapshot(repo) == before
    assert (repo / "app.py").read_text(encoding="utf-8") == "x = 1\n"


# ---------------------------------------------------------------------------
# A refused patch must not create *directories* inside metadata either
# ---------------------------------------------------------------------------
#
# The write-phase recheck refused the file but ran after staging, and staging
# creates parent directories first. A patch naming ``alias/newdir/f.txt`` where
# ``alias`` -> ``.git`` therefore left ``.git/newdir`` behind: no file, but the
# metadata directory was modified all the same. These tests compare full trees,
# including directories, so the defect cannot come back silently.


def symlinked_repo(tmp_path: Path) -> Path:
    """A repository plus ``alias`` -> ``.git`` (the shape that reached metadata)."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    git(root, "add", "app.py")
    git(root, "commit", "-qm", "initial")
    (root / "alias").symlink_to(".git", target_is_directory=True)
    return root


@pytest.mark.parametrize(
    "inner",
    [
        "newdir/f.txt",
        "a/b/c/f.txt",
        "objects/evil/f.txt",
        "hooks/sub/f.txt",
        "worktrees/x/f.txt",
        "refs/heads/f.txt",
        "info/f.txt",
        "logs/refs/f.txt",
    ],
)
def test_a_refused_patch_creates_no_directory_under_a_git_alias(tmp_path: Path, inner: str) -> None:
    """Every depth and every interesting ``.git`` subdirectory."""
    root = symlinked_repo(tmp_path)
    before = tree_snapshot(root)
    patch = (
        f"--- /dev/null\n+++ b/alias/{inner}\n@@ -0,0 +1 @@\n+z\n"
        # A second target that is definitely refused, so the transaction aborts
        # even if the first hunk were somehow accepted.
        "--- a/alias/config\n+++ b/alias/config\n@@ -1 +1 @@\n-[core]\n+[core]\n"
    )
    with pytest.raises(PatchError):
        apply_patch(root, patch)
    assert tree_snapshot(root) == before, "a refused patch modified the repository"
    assert not (root / ".git" / "newdir").exists()


def test_a_refused_patch_creates_no_directory_under_plain_git(tmp_path: Path) -> None:
    """No alias needed for the shallow case: the path itself names ``.git``."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    before = tree_snapshot(root)
    patch = "--- /dev/null\n+++ b/.git/newdir/f.txt\n@@ -0,0 +1 @@\n+z\n"
    with pytest.raises(PatchError):
        apply_patch(root, patch)
    assert tree_snapshot(root) == before


@pytest.mark.parametrize(
    "spelling",
    [".git", ".GIT", ".Git", ".git\\newdir", ".git//newdir", ".git/./newdir"],
)
def test_separator_and_case_spellings_create_nothing(tmp_path: Path, spelling: str) -> None:
    """The alias is not the only way to name metadata; the name itself varies."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    before = tree_snapshot(root)
    path = f"{spelling}/f.txt"
    patch = f"--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+z\n"
    with pytest.raises(PatchError):
        apply_patch(root, patch)
    assert tree_snapshot(root) == before


def test_an_alias_that_resolves_into_git_cannot_create_a_directory(tmp_path: Path) -> None:
    """A grandparent alias: ``deep/l2`` -> ``../../.git`` and a nested new tree."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "deep").mkdir()
    (root / "deep" / "l2").symlink_to("../.git", target_is_directory=True)
    before = tree_snapshot(root)
    patch = "--- /dev/null\n+++ b/deep/l2/x/y/f.txt\n@@ -0,0 +1 @@\n+z\n"
    with pytest.raises(PatchError):
        apply_patch(root, patch)
    assert tree_snapshot(root) == before


def test_the_repository_still_works_after_each_refusal(tmp_path: Path) -> None:
    """``git status`` must still succeed: metadata was not merely not-written, it
    was not disturbed structurally either."""
    root = symlinked_repo(tmp_path)
    patch = "--- /dev/null\n+++ b/alias/newdir/f.txt\n@@ -0,0 +1 @@\n+z\n"
    with pytest.raises(PatchError):
        apply_patch(root, patch)
    status = git(root, "status", "--porcelain")
    assert status.returncode == 0


def test_ordinary_directories_are_still_created(repo: Path) -> None:
    """The fix must not have made directory creation timid.

    ``.github`` and ordinary nested package paths are *not* metadata and must
    keep working -- including the intermediate directories.
    """
    patch = (
        "--- /dev/null\n+++ b/.github/workflows/ci.yml\n@@ -0,0 +1 @@\n+on: push\n"
        "--- /dev/null\n+++ b/pkg/deep/mod.py\n@@ -0,0 +1 @@\n+x = 1\n"
    )
    changed = apply_patch(repo, patch)
    assert changed == [".github/workflows/ci.yml", "pkg/deep/mod.py"]
    assert (repo / ".github" / "workflows" / "ci.yml").is_file()
    assert (repo / "pkg" / "deep" / "mod.py").is_file()


def test_the_refusal_happens_before_staging_creates_anything(tmp_path: Path) -> None:
    """Pin the *ordering* fix, not just the end state.

    Two independent fixes can keep this tree clean: the pre-staging validation
    refuses the target before ``mkdir``, and the transaction cleanup removes any
    directory a failed staging created. Only the first is the correct behaviour
    -- a refused patch should never touch the filesystem in the first place, so
    that a crash between mkdir and cleanup cannot leave metadata behind.

    Asserting only "the tree is unchanged" passes if either mechanism works. This
    test fails if the pre-staging check is removed, even while the cleanup still
    hides the residue, by observing the call order directly.
    """
    from tapewright import unidiff

    root = symlinked_repo(tmp_path)
    calls: list[str] = []
    real_validate = unidiff._validate_creation_path
    real_make = unidiff._make_parents

    def spy_validate(root_: Path, target: object) -> None:
        calls.append("validate")
        real_validate(root_, target)  # type: ignore[arg-type]

    def spy_make(root_: Path, directory: Path) -> list[Path]:
        calls.append("mkdir")
        return real_make(root_, directory)

    patch = (
        "--- /dev/null\n+++ b/alias/newdir/f.txt\n@@ -0,0 +1 @@\n+z\n"
        "--- /dev/null\n+++ b/real/newdir/g.txt\n@@ -0,0 +1 @@\n+w\n"
    )
    with (
        mock.patch.object(unidiff, "_validate_creation_path", spy_validate),
        mock.patch.object(unidiff, "_make_parents", spy_make),
        pytest.raises(PatchError),
    ):
        apply_patch(root, patch)
    assert calls == ["validate"], (
        f"the metadata target must be refused before any directory is created, but the "
        f"call order was {calls}"
    )
    assert not (root / "real" / "newdir").exists()
