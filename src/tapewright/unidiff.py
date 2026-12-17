"""A small, strict unified-diff parser and applier.

Model output is untrusted input. Rather than piping generated text into
``git apply`` (which can be steered with paths, modes and symlinks), we parse
the diff ourselves, refuse anything that is not a plain text edit, verify every
context line, and write atomically. ``git apply --check`` is used as an
*additional* check when the target is a git work tree, never as the only one.

Supported: added/removed/context lines, multiple hunks, multiple files,
``\\ No newline at end of file``. Refused: file modes, renames, binary patches,
paths escaping the workspace (``..``, absolute paths, symlinked files),
version-control metadata (``.git`` and friends), and non-regular targets.

``apply_patch`` is transactional to the limit the filesystem allows: every
output is parsed, validated and staged as a temp file in its target directory
before a single target is touched, and if a replacement still fails the earlier
ones are rolled back from backups. That is *staging + rollback*, not atomicity
across files -- see :func:`apply_patch` for precisely what each guarantee means.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .errors import TapewrightError

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
FILE_RE = re.compile(r"^(?:---|\+\+\+) (.+?)(?:\t.*)?$")


class PatchError(TapewrightError):
    """A unified diff could not be parsed or applied."""

    code = "patch_error"


@dataclass(slots=True)
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    lines: list[tuple[str, str]] = field(default_factory=list)  # (op, text), op in " -+"


@dataclass(slots=True)
class FilePatch:
    path: str
    hunks: list[Hunk] = field(default_factory=list)
    is_new: bool = False
    is_delete: bool = False


def strip_fences(text: str) -> str:
    """Remove markdown code fences and trailing prose around a diff."""
    text = text.strip()
    fence = re.search(r"```(?:diff|patch)?\s*\n(.*?)```", text, re.S)
    if fence:
        text = fence.group(1)
    start = text.find("--- ")
    if start == -1:
        start = text.find("diff --git")
    if start > 0:
        text = text[start:]
    return text.strip("\n") + "\n"


def parse_patch(text: str) -> list[FilePatch]:
    """Parse unified diff text into per-file patches."""
    raw = text.strip()
    if not raw:
        raise PatchError("patch is empty")
    # Check for dangerous metadata before trimming leading prose: these lines
    # appear *above* the ---/+++ header and would otherwise be discarded.
    if re.search(
        r"(?m)^\s*(old mode|new mode|rename from|rename to|similarity index|"
        r"Binary files?|GIT binary patch|deleted file mode|new file mode)",
        raw,
    ):
        raise PatchError("only plain text edits are accepted (no mode, rename, or binary changes)")
    body = strip_fences(raw)
    if not body.strip():
        raise PatchError("patch is empty")

    lines = body.splitlines()
    patches: list[FilePatch] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("diff --git"):
            index += 1
            continue
        if (
            line.startswith("--- ")
            and index + 1 < len(lines)
            and lines[index + 1].startswith("+++ ")
        ):
            old = FILE_RE.match(line)
            new = FILE_RE.match(lines[index + 1])
            if not old or not new:
                raise PatchError("malformed file header: the ---/+++ pair is not a path line")
            old_path = _clean_path(old.group(1))
            new_path = _clean_path(new.group(1))
            if old_path is None and new_path is None:
                raise PatchError("file header does not name a target file")
            path = new_path or old_path
            assert path is not None
            patch = FilePatch(path=path, is_new=old_path is None, is_delete=new_path is None)
            index += 2
            while index < len(lines) and not lines[index].startswith("--- "):
                if lines[index].startswith("@@"):
                    hunk, index = _parse_hunk(lines, index)
                    patch.hunks.append(hunk)
                    continue
                if lines[index].startswith("diff --git"):
                    break
                index += 1
            if not patch.hunks and not (patch.is_new or patch.is_delete):
                raise PatchError(f"no hunks for {path}")
            patches.append(patch)
            continue
        index += 1
    if not patches:
        raise PatchError("no file changes found in patch")
    return patches


#: The patch-format sentinel for "no file on this side". ``dev/null`` is
#: included as well: after the ``a/``/``b/`` prefix is stripped, a header such as
#: ``+++ b/dev/null`` would otherwise name a real *relative* path and let a patch
#: create ``dev/null`` inside the workspace. No diff tool writes that header for
#: an ordinary file, and treating it as a destination is never what the caller
#: meant.
_SENTINELS = frozenset({"/dev/null", "dev/null", "a/dev/null", "b/dev/null"})


def _clean_path(raw: str) -> str | None:
    raw = raw.strip()
    if raw in _SENTINELS:
        return None
    if raw.startswith(("a/", "b/")):
        raw = raw[2:]
    raw = raw.split("\t")[0]
    return raw.strip() or None


def _parse_hunk(lines: list[str], index: int) -> tuple[Hunk, int]:
    match = HUNK_RE.match(lines[index])
    if not match:
        raise PatchError(
            'malformed hunk header: expected "@@ -start,count +start,count @@" '
            f"at line {index + 1} of the patch"
        )
    old_start, old_len, new_start, new_len = (
        int(match.group(1)),
        int(match.group(2) or 1),
        int(match.group(3)),
        int(match.group(4) or 1),
    )
    hunk = Hunk(old_start, old_len, new_start, new_len)
    index += 1
    old_seen = new_seen = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith(("@@", "--- ", "diff --git")):
            break
        if line.startswith("\\"):
            index += 1
            continue
        if line == "":
            hunk.lines.append((" ", ""))
            old_seen += 1
            new_seen += 1
            index += 1
            continue
        op, text = line[0], line[1:]
        if op == " ":
            old_seen += 1
            new_seen += 1
        elif op == "-":
            old_seen += 1
        elif op == "+":
            new_seen += 1
        else:
            raise PatchError(
                "unexpected patch line: every line inside a hunk must start with "
                f'a space, "+" or "-" (offending line is {index + 1} of the patch)'
            )
        hunk.lines.append((op, text))
        index += 1
    if old_seen != hunk.old_len or new_seen != hunk.new_len:
        raise PatchError(
            f"hunk @-{hunk.old_start},{hunk.old_len} declares "
            f"{hunk.old_len}/{hunk.new_len} lines but carries {old_seen}/{new_seen}"
        )
    return hunk, index


# ---------------------------------------------------------------------------


class _Target:
    """One validated, fully computed file change."""

    __slots__ = ("content", "exists", "is_delete", "mode", "path", "rel")

    def __init__(
        self,
        *,
        path: Path,
        rel: str,
        content: list[str] | None,
        mode: int | None,
        exists: bool,
        is_delete: bool,
    ) -> None:
        self.path = path
        self.rel = rel
        self.content = content
        self.mode = mode
        self.exists = exists
        self.is_delete = is_delete

    def text(self) -> str:
        if not self.content:
            return ""
        return "\n".join(self.content) + "\n"


def _posix(target: Path, root: Path) -> str:
    """Report a changed path the way the patch wrote it: with ``/`` separators."""
    return target.relative_to(root).as_posix()


#: Names that belong to version-control systems and must never be written by a
#: model-generated patch. ``.git`` is a *directory* in a normal clone and a plain
#: *file* (``gitdir: …``) in a linked worktree or submodule; writing either one
#: reconfigures Git or installs a hook, which is code execution on the next
#: commit. The others are the same hazard for their tools.
_VCS_NAMES = frozenset({".git", ".hg", ".svn", ".bzr", ".jj"})

#: Files whose content configures version-control behaviour.
_VCS_FILES = frozenset(
    {
        ".gitmodules",
        ".gitattributes",
        ".mailmap",
        ".hgrc",
        ".hgignore",
        ".svnignore",
    }
)

#: Windows-style separators, mapped to ``/`` before path validation. Git diffs
#: are always POSIX, so backslashes can only be an attempt to look like a
#: separator to a POSIX check and like one to Windows.
_SEPARATORS_RE = re.compile(r"[\\/]+")


def _normalise_components(rel: str) -> list[str]:
    """Split a patch path into components after normalising separators."""
    return [part for part in _SEPARATORS_RE.split(rel) if part not in {"", "."}]


def _reject_version_control(rel: str) -> None:
    """Refuse any path inside version-control metadata.

    The comparison is case-insensitive on *every* platform. On Windows and macOS
    ``.GIT`` and ``.git`` are the same directory, so a check that only matched
    the lowercase spelling would be bypassed there -- and a patch accepted on
    Linux would be rejected on a case-insensitive checkout, which is exactly the
    kind of platform-dependent security rule that hides bugs.

    ``.github`` (and any other dot-directory that merely starts with the same
    letters) is ordinary project content and stays patchable; only exact names
    are refused.
    """
    for part in _normalise_components(rel):
        lowered = part.casefold()
        if lowered in _VCS_NAMES:
            raise PatchError(
                f"refusing to patch version-control metadata: {rel} "
                f"(component {part!r} is not writable by a generated patch)"
            )
        if lowered in _VCS_FILES:
            raise PatchError(f"refusing to patch version-control metadata: {rel}")


def _reject_non_regular(target: Path, rel: str) -> None:
    """Refuse any existing target that is not a plain file.

    ``Path.is_file()`` follows links and is true for ``/dev/null``, a FIFO, a
    device node and (on Windows) a junction. A patch must only ever rewrite an
    ordinary file: writing a device node can lose data or block forever, and
    writing through a link changes a file outside the approved target.
    """
    if target.is_symlink():
        raise PatchError(f"refusing to edit a symlink: {rel}")
    try:
        info = target.lstat()
    except OSError as exc:
        raise PatchError(f"cannot inspect {rel}: {exc.strerror}") from exc
    if stat.S_ISREG(info.st_mode):
        return
    if stat.S_ISDIR(info.st_mode):
        raise PatchError(f"target is a directory, not a file: {rel}")
    raise PatchError(
        f"refusing to patch a non-regular file: {rel} "
        "(device node, FIFO, socket or other special file)"
    )


def _resolve(root: Path, rel: str) -> Path:
    """Validate ``rel`` and return the absolute target path.

    Every check here runs *before* anything is written, and the caller runs it
    again immediately before replacing, because the tree can change in between.
    """
    if os.path.isabs(rel) or rel.startswith(("/", "\\")):
        raise PatchError(f"absolute paths are not allowed: {rel}")
    if _normalise_components(rel) == ["dev", "null"]:
        raise PatchError(f"refusing to write the patch sentinel /dev/null: {rel}")
    _reject_version_control(rel)
    if (root / rel).is_symlink():
        raise PatchError(f"refusing to edit a symlink: {rel}")
    target = (root / rel).resolve()
    root_resolved = root.resolve()
    if root_resolved != target and root_resolved not in target.parents:
        raise PatchError(f"path escapes the workspace: {rel}")
    return target


def _prepare(root: Path, patches: list[FilePatch]) -> list[_Target]:
    """Parse, validate and compute every change without touching the tree."""
    targets: list[_Target] = []
    seen: set[Path] = set()
    for patch in patches:
        target = _resolve(root, patch.path)
        if target in seen:
            raise PatchError(f"the patch changes {patch.path} more than once")
        seen.add(target)
        exists = target.exists() or target.is_symlink()
        if patch.is_new:
            if exists:
                raise PatchError(f"refusing to create {patch.path}: it already exists")
            original: list[str] = []
            mode: int | None = None
        else:
            if not exists:
                raise PatchError(f"file does not exist: {patch.path}")
            _reject_non_regular(target, patch.path)
            original, decode_failed = _read_lines(target, patch.path)
            if decode_failed:
                raise PatchError(f"file is not valid UTF-8 and cannot be patched: {patch.path}")
            mode = stat.S_IMODE(target.stat().st_mode)
        if patch.is_delete and patch.is_new:
            raise PatchError(f"the patch both creates and deletes {patch.path}")
        # A deletion still carries hunks (context and removal lines); running
        # them proves the file is the one the patch was written against, and the
        # output is discarded because the file goes away.
        content = _apply_hunks(original, patch.hunks, name=patch.path)
        targets.append(
            _Target(
                path=target,
                rel=_posix(target, root),
                content=content,
                mode=mode,
                exists=bool(exists),
                is_delete=patch.is_delete,
            )
        )
    return targets


def _apply_mode(path: str, mode: int) -> None:
    """Give a staged temp file the mode the real file must end up with.

    POSIX applies the full mode to the staged file, so the rename publishes the
    final permissions atomically and no moment exists where a ``0640`` file is
    briefly ``0600``.

    Windows is deliberately different. ``chmod`` there only toggles the
    read-only attribute, and a read-only *staged* file can be neither renamed
    over a read-only target (``WinError 5``) nor unlinked if the patch aborts --
    the attribute this function is trying to preserve would become the reason
    the patch fails. The attribute is therefore deferred to :func:`_mark_readonly`
    after a successful rename, and to the rollback path after a failed one.
    """
    if os.name == "nt":  # pragma: no cover - Windows only
        return
    os.chmod(path, mode)


def _make_writable(path: Path) -> None:
    """Clear the read-only attribute so *path* can be replaced or deleted.

    Windows refuses to replace or delete a read-only file; POSIX lets the
    containing *directory* decide, so this is a no-op there. Failures are
    swallowed on purpose: the caller's next operation is what reports the real
    problem (a vanished file, a locked file), and it reports it accurately.
    """
    if os.name != "nt":  # pragma: no cover - platform-specific
        return
    try:  # pragma: no cover - Windows only
        current = stat.S_IMODE(path.stat().st_mode)
        if not current & stat.S_IWRITE:
            os.chmod(path, current | stat.S_IWRITE)
    except OSError:  # pragma: no cover - raced deletion or exotic ACLs
        return


def _restore_mode(path: Path, mode: int | None) -> None:
    """Put a captured mode back on a file the rollback just rewrote.

    Best effort and Windows-aware for the same reason as :func:`_mark_readonly`:
    the bytes are the part that matters, and an attribute that cannot be re-set
    must not turn a successful restore into a reported double fault.
    """
    if mode is None:  # pragma: no cover - a file the patch created
        return
    try:
        os.chmod(path, mode)
    except (OSError, NotImplementedError):  # pragma: no cover - platform-specific
        return


def _mark_readonly(path: Path) -> None:
    """Re-apply the read-only attribute after a rename or a rollback.

    Windows only. Best effort by design: the file's *content* is already correct
    at every call site, so failing the whole patch because an attribute could not
    be re-set would report a successful write as a failure. The POSIX path never
    defers the mode, so it never needs this.
    """
    if os.name != "nt":  # pragma: no cover - platform-specific
        return
    try:  # pragma: no cover - Windows only
        os.chmod(path, stat.S_IREAD)
    except OSError:  # pragma: no cover - Windows only
        return


def apply_patch(root: Path, patch_text: str, *, dry_run: bool = False) -> list[str]:
    """Apply ``patch_text`` under ``root`` as a transaction.

    Returns the changed paths as POSIX-style strings (``app/payments.py``) on
    every platform, so callers can compare them against the paths written in
    the patch itself — which are always POSIX — without translating separators.

    Raises :class:`PatchError` if a hunk does not match exactly, if any target is
    unsafe, or if the write fails.

    Guarantees, stated precisely:

    * **Parse-time.** Nothing is written until every file in the patch has been
      parsed, validated and applied in memory. A bad hunk, a traversal path, a
      VCS metadata path, a symlink, a directory or a special file therefore
      changes nothing at all -- not even a temp file.
    * **Staging.** Every new content is written to a temp file in its target's
      directory *before* the first target is replaced. If staging any output
      fails (no space, read-only directory), no target was touched and the
      directories this call created are removed again -- but only those, and only
      if they are still empty. A directory that already existed, or that another
      process has since written into, is left alone.
    * **Rollback.** If replacing a later target fails after earlier ones
      succeeded, the earlier targets are restored from byte-exact backups and
      the new files are removed. If a rollback step itself fails, the error
      raised names every path left in its changed state; the applier never
      reports success in that case.
    * **Not claimed: crash atomicity.** ``os.replace`` is atomic per file, but
      there is no journal and no fsync barrier, so a power loss or a killed
      process in the middle of the replacement loop can leave some files
      replaced and others not. Closing that window needs a write-ahead journal
      and platform-specific durability primitives; this module deliberately does
      not pretend to provide it.

    Existing file permissions are preserved: each replaced file keeps the mode
    it had (temp files are created 0600, then ``chmod``-ed to the original mode
    before the rename), and a newly created file gets the process default.
    """
    root = Path(root)
    if not root.is_dir():
        raise PatchError(f"workspace is not a directory: {root}")
    targets = _prepare(root, parse_patch(patch_text))
    if dry_run:
        return [target.rel for target in targets]

    staged: list[tuple[_Target, str]] = []
    created_dirs: list[Path] = []
    try:
        for target in targets:
            if target.is_delete:
                continue
            # Before creating anything: rule out version-control metadata for
            # the target *and* for every directory about to be created. This is
            # earlier than the write-phase recheck on purpose -- that one runs
            # after staging, which is after mkdir, which is what leaked
            # ``.git/newdir`` for a patch that was refused.
            _validate_creation_path(root, target)
            created_dirs.extend(_make_parents(root, target.path.parent))
            fd, tmp = tempfile.mkstemp(dir=target.path.parent, prefix=".tapewright-", suffix=".tmp")
            staged.append((target, tmp))
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(target.text())
            if target.mode is not None:
                _apply_mode(tmp, target.mode)
    except BaseException:
        for _, tmp in staged:
            Path(tmp).unlink(missing_ok=True)
        _remove_created_dirs(created_dirs)
        raise

    backups: dict[Path, bytes] = {}
    modes: dict[Path, int] = {}
    replaced: list[Path] = []
    removed: list[Path] = []
    try:
        # Defence in depth: revalidate each target immediately before the
        # rename, because the tree is untrusted and may have changed while the
        # outputs were being staged.
        for target in targets:
            _reject_version_control(target.rel)
            if target.exists and not target.is_delete:
                _reject_non_regular(target.path, target.rel)
        # The write phase is re-entrant-safe: nothing is replaced until every
        # original has been read into the backup map. A read that fails (a file
        # locked or removed between validation and here) therefore aborts with
        # the tree untouched, rather than committing earlier targets and then
        # discovering a later one cannot be restored.
        for target in targets:
            if target.exists and target.path.exists():
                backups[target.path] = target.path.read_bytes()
                # Capture the mode here, in the same pass, for the same reason
                # the bytes are captured here: a mode read later could describe
                # a file a concurrent writer already replaced.
                modes[target.path] = stat.S_IMODE(target.path.stat().st_mode)
        for target, tmp in staged:
            # Windows only: a read-only destination cannot be replaced. The
            # attribute is restored right after the rename (and by the rollback
            # path if anything later fails), so it is dropped only for the
            # duration of the write.
            _make_writable(target.path)
            _replace_checked(tmp, target.path)
            replaced.append(target.path)
            if target.mode is not None and not target.mode & stat.S_IWRITE:
                _mark_readonly(target.path)
        for target in targets:
            if not target.is_delete:
                continue
            if target.path.exists():
                _make_writable(target.path)
                target.path.unlink()
                removed.append(target.path)
    except BaseException:
        # Roll back first: it restores the files, and only then is it safe to
        # remove the now-empty directories the transaction created. Doing this in
        # the other order would try to rmdir a directory that still holds a file
        # awaiting restoration.
        try:
            _rollback(backups, replaced, removed, staged, modes)
        except BaseException:
            # ``_rollback`` reports the files it could not restore by raising.
            # The directories they live in must stay, or the report would name
            # paths that no longer exist.
            raise
        _remove_created_dirs(created_dirs)
        raise
    for _, tmp in staged:
        Path(tmp).unlink(missing_ok=True)
    return [target.rel for target in targets]


def _replace_checked(tmp: str, destination: Path) -> None:
    """``os.replace`` with a clean error when the destination moved under us.

    The target path was validated a moment ago; between that check and this call
    an attacker can still replace an ancestor directory, and ``os.replace`` then
    fails with ``FileNotFoundError`` because the *staged temp file* is no longer
    reachable at the path it was written to. Reporting that as a bare errno would
    look like a bug in the applier, so it is turned into the same "the tree
    changed while it was being written" refusal the rest of the module uses.

    Two residues are unavoidable, and both are stated rather than papered over:

    * The staged temp files move *with* the directory and cannot be unlinked from
      here. They are inert ``.tapewright-*.tmp`` files inside the moved
      directory, not a modification of any target.
    * If an **earlier** target in the same patch had already been renamed before
      the move, that file is now inside a directory this process can no longer
      name, so the rollback cannot write its backup back by path. The error names
      the file it could not restore instead of claiming nothing changed. The
      rename itself had completed, so the file holds the patch's content rather
      than a partial write.

    Closing either fully needs directory file descriptors threaded through
    staging, which is the POSIX-only mechanism this module already declines to
    rely on for patch writes.
    """
    try:
        os.replace(tmp, destination)
    except FileNotFoundError as exc:
        Path(tmp).unlink(missing_ok=True)
        raise PatchError(
            f"refusing to write {destination.name}: the directory changed after it "
            "was validated, so the staged file is no longer reachable. This target was "
            "not modified; any earlier file the patch already replaced may be "
            "unrecoverable if it moved with the directory, and the rollback reports it "
            "when so. Stray .tapewright-*.tmp files may remain in the moved directory."
        ) from exc


def _rollback(
    backups: dict[Path, bytes],
    replaced: list[Path],
    removed: list[Path],
    staged: list[tuple[_Target, str]],
    modes: dict[Path, int],
) -> None:
    """Restore the tree after a failed write, or name what could not be restored.

    Restoration has to reproduce the *permissions* too, not just the bytes. A
    file recreated by ``write_bytes`` comes back with the process default mode
    (``0666 & ~umask``), so a deleted ``0600`` file would silently become
    group-readable; :func:`_restore_mode` puts the captured mode back. On Windows
    the read-only attribute also has to be cleared before a path can be
    overwritten, and re-applied afterwards.
    """
    failures: list[str] = []
    for path in removed:
        try:
            # The path is gone, so there is no attribute to clear; the file is
            # recreated and then given the mode the original had.
            path.write_bytes(backups[path])
            _restore_mode(path, modes.get(path))
        except OSError as exc:  # pragma: no cover - double fault
            failures.append(f"{path} (deleted, restore failed: {exc})")
    for path in replaced:
        original = backups.get(path)
        try:
            _make_writable(path)
            if original is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(original)
                _restore_mode(path, modes.get(path))
        except OSError as exc:  # pragma: no cover - double fault
            failures.append(f"{path} (modified, restore failed: {exc})")
    for _, tmp in staged:
        try:
            _make_writable(Path(tmp))
            Path(tmp).unlink(missing_ok=True)
        except OSError:  # pragma: no cover - temp already moved with its directory
            continue
    if failures:  # pragma: no cover - double fault
        raise PatchError(
            "the patch failed and the tree could not be fully restored: " + "; ".join(failures)
        )


def _validate_creation_path(root: Path, target: _Target) -> None:
    """Re-validate a target and every directory the write would create.

    This has to run *before* ``mkdir``, not only before the rename. The staging
    loop creates parent directories, so a patch naming ``alias/newdir/f.txt``
    where ``alias`` is a symlink to ``.git`` used to create ``.git/newdir``
    before the write-phase check refused the file itself. No file ever landed in
    the metadata directory, but the directory appeared, which is a modification
    of ``.git`` all the same -- and creating directories is enough to disturb
    tooling that scans ``.git/objects`` or ``.git/worktrees``.

    ``_Target.rel`` is the *resolved* path relative to the root, so checking it
    covers an alias that resolves into protected metadata. A check on the
    literal string the patch wrote would not: that string says ``alias``.
    """
    _reject_version_control(target.rel)
    root_resolved = root.resolve()
    parent = target.path.parent
    while True:
        if parent == root_resolved:
            return
        if root_resolved not in parent.parents:
            raise PatchError(f"path escapes the workspace: {target.rel}")
        _reject_version_control(_posix(parent, root_resolved))
        if parent.exists():
            return
        parent = parent.parent


def _make_parents(root: Path, directory: Path) -> list[Path]:
    """Create *directory* and any missing parents, returning what was created.

    The returned list is what makes the "staging failure leaves the tree
    untouched" claim true. ``mkdir(parents=True)`` reports nothing about the
    intermediate directories it made, so a failure later in the transaction left
    an empty tree of new directories behind -- and the docs said the tree was
    untouched. Tracking the created directories lets the cleanup remove exactly
    those, in reverse order, and only while they are empty.

    Only paths strictly below ``root`` are recorded, so a caller's own temporary
    parent is never a removal candidate.
    """
    missing: list[Path] = []
    probe = directory
    root_resolved = root.resolve()
    while not probe.exists():
        if root_resolved not in probe.parents and probe != root_resolved:
            break
        missing.append(probe)
        if probe == root_resolved:
            break
        probe = probe.parent
    created: list[Path] = []
    for path in reversed(missing):
        try:
            path.mkdir()
        except FileExistsError:  # pragma: no cover - another process won the race
            continue
        except OSError:
            # Creating the directory is the caller's error to report against the
            # file that needed it; hand back what already exists so the cleanup
            # can still remove it.
            if path.exists():
                created.append(path)
            raise
        created.append(path)
    return created


def _remove_created_dirs(directories: list[Path], *, follow: bool = False) -> list[Path]:
    """Remove transaction-created directories, newest first, while empty.

    Three rules, each of which stops this from being a worse problem than the
    residue it cleans up:

    * **Empty only.** ``rmdir`` refuses a non-empty directory, so content another
      process created in the meantime survives untouched. That refusal is the
      intended behaviour, not a failure to retry.
    * **Never follow a symlink.** ``rmdir`` on a symlink removes the link, never
      the target, and a directory that has *become* a symlink since it was
      created could not have been created by ``mkdir`` in the first place. Both
      facts are re-checked here rather than assumed.
    * **Newest first.** A parent cannot be removed before its children.

    Returns the directories that could not be removed, so a caller can report the
    residue honestly instead of claiming a clean tree.
    """
    leftover: list[Path] = []
    for path in reversed(directories):
        try:
            if path.is_symlink() or not path.is_dir():
                continue
            if any(path.iterdir()):
                leftover.append(path)
                continue
            path.rmdir()
        except OSError:
            if path.exists():
                leftover.append(path)
    return leftover


def _read_lines(target: Path, name: str) -> tuple[list[str], bool]:
    """Read *target* as UTF-8 lines, reporting a decode failure as a boolean.

    The boolean matters more than it looks. ``UnicodeDecodeError`` carries the
    **entire file buffer** in its ``object`` attribute and quotes bytes around
    the failure in its message, so it must never escape -- and it must never be
    reachable as an ``__context__`` either. ``raise ... from None`` hides it from
    the printed traceback but leaves it attached as ``__context__``, where
    ``repr(exc.__context__)`` still hands a caller the file's bytes.

    So the read is wrapped in a function of its own, the error is reduced to a
    bool *inside* the ``except``, and the ``PatchError`` is raised by the caller
    once the ``except`` block has been left behind. At that point there is no
    live exception to attach, and the leak path is gone rather than hidden.
    """
    try:
        return target.read_text(encoding="utf-8", errors="strict").splitlines(), False
    except UnicodeDecodeError:
        return [], True


def _mismatch_detail(original: list[str], cursor: int, expected: str) -> str:
    """Say *why* a hunk line did not match, **without quoting the file line**.

    ``apply_patch`` consumes model-authored patches. Quoting the line that was
    actually found turned every refused patch into a file-content oracle: a patch
    carrying a deliberately wrong hunk reported
    ``expected 'WRONG_GUESS', found 'DB_PASSWORD=...'``, so a model that can
    write a patch could read any line of any file the patch names, one attempt at
    a time, without ever being shown that file.

    The diagnostic keeps everything that is safe to say -- the line number,
    whether the line exists at all, and how the mismatch differs in shape -- and
    drops the file content. Line numbers are not secret: the patch itself chose
    them. The *expected* text is not secret either, because the patch supplied
    it, but it is still not echoed: repeating it back would let a caller confirm
    which of several candidate patches matched.
    """
    if cursor >= len(original):
        return "the file ends before this line"
    found = original[cursor]
    # Report only *shape* differences. Edge whitespace is a common and fully
    # diagnosable cause of a mismatch, and naming it reveals no content.
    #
    # There is deliberately no "only trailing whitespace differs" branch: the
    # caller compares with ``rstrip()`` applied to both sides, so two lines that
    # differ only in trailing whitespace are *equal* and never reach this
    # function. A branch for that case would be unreachable, and an unreachable
    # diagnostic branch is worse than none -- it looks covered while proving
    # nothing.
    if found.strip() == expected.strip():
        return "only leading or trailing whitespace differs"
    if found.rstrip() != found:
        return "the file line differs and carries trailing whitespace"
    return "the file line differs"


def _apply_hunks(original: list[str], hunks: list[Hunk], *, name: str) -> list[str]:
    result: list[str] = []
    cursor = 0
    # ``new_start`` is parsed and kept, but placement always follows the old
    # side: the context lines themselves decide where a hunk lands. A header
    # that lies about its new-side position is therefore not harmless metadata
    # -- it is how a patch that claims to touch line 99 silently lands at line 1.
    # Reject it against git's numbering: ``new_start`` advances by the running
    # line-count delta, a pure insertion names the line it follows, and a
    # deletion names the line after the removed block.
    shift = 0
    for hunk in hunks:
        if hunk.new_len == 0 and hunk.old_len == 0:
            # ``@@ -n,0 +0,0 @@`` carries no lines at all; git never writes
            # one, and 0 is the only position consistent with an empty side.
            expected_new_start = 0
        elif hunk.new_len == 0:
            # A deletion names the line *after* the removed block on the new
            # side: deleting the last line of a file is ``+0,0``, deleting
            # lines 8-10 of a ten-line file is ``+7,0``.
            expected_new_start = hunk.old_start + shift - 1
        elif hunk.old_len == 0:
            # A pure insertion names the line it follows, one past old_start.
            expected_new_start = hunk.old_start + 1 + shift
        else:
            expected_new_start = hunk.old_start + shift
        if hunk.new_start != expected_new_start:
            raise PatchError(
                f"hunk header for {name} declares new_start={hunk.new_start}, "
                f"but its position and the preceding hunks make it {expected_new_start}"
            )
        shift += hunk.new_len - hunk.old_len
        start = hunk.old_start - 1 if hunk.old_len else hunk.old_start
        if start < cursor:
            raise PatchError(f"overlapping hunks in {name}")
        if start > len(original):
            raise PatchError(f"hunk starts past end of file in {name}")
        result.extend(original[cursor:start])
        cursor = start
        for op, text in hunk.lines:
            if op == " ":
                if cursor >= len(original) or original[cursor].rstrip() != text.rstrip():
                    raise PatchError(
                        f"context mismatch in {name} at line {cursor + 1}: "
                        f"{_mismatch_detail(original, cursor, text)}"
                    )
                result.append(original[cursor])
                cursor += 1
            elif op == "-":
                if cursor >= len(original) or original[cursor].rstrip() != text.rstrip():
                    raise PatchError(
                        f"cannot remove line {cursor + 1} of {name}: "
                        f"{_mismatch_detail(original, cursor, text)}"
                    )
                cursor += 1
            else:
                result.append(text)
    result.extend(original[cursor:])
    return result


def diffstat(patch_text: str) -> tuple[int, int]:
    """(added, removed) line counts for display."""
    added = removed = 0
    for raw in strip_fences(patch_text).splitlines():
        if raw.startswith("+++") or raw.startswith("---"):
            continue
        if raw.startswith("+"):
            added += 1
        elif raw.startswith("-"):
            removed += 1
    return added, removed
