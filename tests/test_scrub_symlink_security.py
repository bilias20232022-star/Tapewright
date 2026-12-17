"""A-04: scrubbing a symlinked cassette must not report success while the real
file keeps its secrets.

In 0.2.1 ``Cassette.save`` used ``os.replace(tmp, path)``, which replaces the
*symlink* and leaves its target untouched. ``tapewright scrub link.tape.json``
printed "scrubbed ... 1 tool call(s)" and exited 0, the link became a regular
file, and the secret was still on disk at the original path.

The policy is **reject, do not follow**:

* ``scrub`` refuses a symlink with exit code 1 and a message naming the target.
* The link is not modified. The target is not modified. Neither is deleted.
* Nothing sensitive is printed.
* Regular files behave exactly as before.

Rejecting rather than resolving is the conservative choice: follow-the-link has a
TOCTOU window between the resolve and the replace that cannot be closed portably,
and an attacker who controls the link controls the target.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from tapewright.cli import _reject_symlinked_target
from tapewright.core import checksum

SECRET = "sk-proj-" + "A" * 40


pytestmark = pytest.mark.skipif(not hasattr(os, "symlink"), reason="platform has no os.symlink")


def _cassette(path: Path, arguments: dict[str, object] | None = None) -> Path:
    body = {
        "meta": {"provenance": {"api": "x", "model": "m"}},
        "interactions": [],
        "tool_calls": [
            {"name": "t", "arguments": arguments or {"api_key": SECRET}, "result": None, "ok": True}
        ],
    }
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


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from tapewright.cli import main; sys.exit(main())",
            *args,
        ],
        capture_output=True,
        text=True,
    )


def _make_link(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - windows w/o privilege
        pytest.skip(f"cannot create a symlink here: {exc}")


# ---------------------------------------------------------------------------
# The core case
# ---------------------------------------------------------------------------


def test_scrub_refuses_a_symlinked_cassette(tmp_path: Path) -> None:
    target = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    result = _cli("scrub", str(link))

    assert result.returncode != 0, "a refused scrub must fail"
    output = result.stdout + result.stderr
    assert "symbolic link" in output.lower() or "symlink" in output.lower()
    assert SECRET not in output


def test_refusing_does_not_touch_the_link(tmp_path: Path) -> None:
    target = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    _cli("scrub", str(link))

    assert link.is_symlink(), "the link must survive"
    assert link.resolve() == target.resolve()


def test_refusing_does_not_touch_the_target(tmp_path: Path) -> None:
    target = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, target)
    before = target.read_bytes()

    _cli("scrub", str(link))

    assert target.exists()
    assert target.read_bytes() == before, "the target must not be rewritten"
    assert SECRET in target.read_text()


def test_the_error_names_the_target_without_the_secret(tmp_path: Path) -> None:
    target = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    result = _cli("scrub", str(link))
    output = result.stdout + result.stderr
    assert "real.tape.json" in output, "the operator needs to know the real path"
    assert SECRET not in output


def test_no_temporary_file_is_left_behind(tmp_path: Path) -> None:
    target = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    _cli("scrub", str(link))

    leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith(".tapewright-")]
    assert leftovers == []


# ---------------------------------------------------------------------------
# The matrix from the brief
# ---------------------------------------------------------------------------


def test_a_relative_symlink_is_refused(tmp_path: Path) -> None:
    _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, Path("real.tape.json"))

    assert _cli("scrub", str(link)).returncode != 0
    assert link.is_symlink()


def test_a_symlink_pointing_outside_the_cwd_is_refused(tmp_path: Path, monkeypatch) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    target = _cassette(elsewhere / "real.tape.json")
    workdir = tmp_path / "cwd"
    workdir.mkdir()
    link = workdir / "link.tape.json"
    _make_link(link, target)

    assert _cli("scrub", str(link)).returncode != 0
    assert SECRET in target.read_text()


def test_a_symlink_to_an_already_sanitized_file_is_still_refused(tmp_path: Path) -> None:
    """Refusal is about the input shape, not about whether there is work to do."""
    target = _cassette(tmp_path / "real.tape.json", {"api_key": "[REDACTED]"})
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    assert _cli("scrub", str(link)).returncode != 0
    assert link.is_symlink()


def test_a_broken_symlink_is_refused_clearly(tmp_path: Path) -> None:
    link = tmp_path / "broken.tape.json"
    _make_link(link, tmp_path / "missing.tape.json")

    result = _cli("scrub", str(link))
    assert result.returncode != 0
    assert SECRET not in result.stdout + result.stderr
    assert link.is_symlink(), "a broken link must not be deleted"


def test_a_symlink_to_a_directory_is_refused(tmp_path: Path) -> None:
    directory = tmp_path / "adir"
    directory.mkdir()
    link = tmp_path / "dirlink.tape.json"
    _make_link(link, directory)

    assert _cli("scrub", str(link)).returncode != 0
    assert link.is_symlink()
    assert directory.is_dir()


def test_a_read_only_target_is_refused(tmp_path: Path) -> None:
    """Reaching the target at all is what we are preventing; read-only is moot."""
    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX permission bits")
    target = _cassette(tmp_path / "real.tape.json")
    target.chmod(0o444)
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    try:
        result = _cli("scrub", str(link))
        assert result.returncode != 0
        assert link.is_symlink()
        assert SECRET in target.read_text()
    finally:
        target.chmod(0o644)


def test_a_symlinked_directory_component_is_refused(tmp_path: Path) -> None:
    """A link anywhere in the path is an attacker-controlled replacement point."""
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    _cassette(real_dir / "c.tape.json")
    linked_dir = tmp_path / "linked"
    _make_link(linked_dir, real_dir)

    result = _cli("scrub", str(linked_dir / "c.tape.json"))
    assert result.returncode != 0
    assert SECRET in (real_dir / "c.tape.json").read_text()


# ---------------------------------------------------------------------------
# Unchanged behaviour for ordinary files
# ---------------------------------------------------------------------------


def test_a_regular_file_is_still_scrubbed(tmp_path: Path) -> None:
    target = _cassette(tmp_path / "real.tape.json")

    result = _cli("scrub", str(target))

    assert result.returncode == 0, result.stderr
    assert SECRET not in target.read_text()
    assert not target.is_symlink()


def test_a_regular_file_keeps_its_permissions(tmp_path: Path) -> None:
    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX permission bits")
    target = _cassette(tmp_path / "real.tape.json")
    target.chmod(0o600)

    _cli("scrub", str(target))

    assert oct(target.stat().st_mode)[-3:] == "600"


def test_lint_still_accepts_a_symlinked_cassette(tmp_path: Path) -> None:
    """Reading through a link is safe; only the write is refused."""
    target = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    result = _cli("lint", str(link), "--fail-on", "any")

    assert result.returncode == 1, "it should still find the secret"
    assert SECRET not in result.stdout + result.stderr


def test_verify_accepts_a_symlinked_cassette(tmp_path: Path) -> None:
    target = _cassette(tmp_path / "real.tape.json")
    link = tmp_path / "link.tape.json"
    _make_link(link, target)

    assert _cli("verify", str(link)).returncode == 0


def test_a_normal_file_in_a_normally_resolving_directory_is_scrubbed(tmp_path: Path) -> None:
    """Guard against over-refusal.

    The check must not reject an ordinary path merely because a *system* prefix is
    a symlink -- on macOS ``/tmp`` resolves through ``/private/tmp``, and refusing
    every cassette under ``/tmp`` would break the common case. Only a link in the
    last directory component is an attacker-controlled replacement point.
    """
    directory = tmp_path / "plain"
    directory.mkdir()
    target = _cassette(directory / "c.tape.json")

    result = _cli("scrub", str(target))

    assert result.returncode == 0, result.stderr
    assert SECRET not in target.read_text()


def test_a_symlinked_parent_directory_is_refused(tmp_path: Path) -> None:
    """A replaced directory component redirects the atomic write."""
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    _cassette(real_dir / "c.tape.json")
    linked = tmp_path / "linked"
    _make_link(linked, real_dir)

    result = _cli("scrub", str(linked / "c.tape.json"))

    assert result.returncode != 0
    output = result.stdout + result.stderr
    assert "symbolic link" in output.lower()
    assert SECRET not in output
    assert SECRET in (real_dir / "c.tape.json").read_text()


def test_the_platform_temp_directory_is_not_treated_as_an_attacker_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """macOS resolves the temp directory through /private, so /tmp is a link.

    The parent check must not refuse an ordinary cassette just because the platform
    spells its temp root as a symlink; that is not a link an attacker can repoint.
    A link *below* the temp root is still refused (covered above).
    """
    from tapewright.cli import _is_platform_temp_dir

    assert _is_platform_temp_dir(Path(tempfile.gettempdir())) is True

    linked = tmp_path / "system-shaped-link"
    linked.symlink_to(tmp_path)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(linked))
    assert _is_platform_temp_dir(linked) is True

    ordinary = tmp_path / "somewhere-else"
    ordinary.mkdir()
    assert _is_platform_temp_dir(ordinary) is False


def test_a_symlink_that_points_at_the_temp_dir_is_not_exempted(tmp_path: Path) -> None:
    """The temp-directory exemption must key on the canonical name, not the target.

    0.2.2 originally compared ``path.resolve()`` to the resolved temp directory, so
    *any* symlink anywhere that happened to point at the temp directory inherited
    the exemption. The exemption exists for the operating system's own spelling of
    the temp root (macOS ``/tmp`` -> ``/private/tmp``), which nobody can repoint; it
    must not be available to a link an attacker created.
    """
    from tapewright.cli import _is_platform_temp_dir

    impersonator = tmp_path / "pretending-to-be-tmp"
    impersonator.symlink_to(Path(tempfile.gettempdir()))
    assert _is_platform_temp_dir(impersonator) is False


def test_an_ordinary_directory_named_like_the_temp_dir_is_not_exempted(
    tmp_path: Path,
) -> None:
    from tapewright.cli import _is_platform_temp_dir

    lookalike = tmp_path / "tmp"
    lookalike.mkdir()
    assert _is_platform_temp_dir(lookalike) is False
    assert _is_platform_temp_dir(Path(tempfile.gettempdir())) is True


def test_junction_style_reparse_points_are_treated_as_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows junctions are reparse points that ``is_symlink()`` reports as False.

    Since Python 3.8 ``os.path.islink`` deliberately returns False for junctions,
    yet a junction redirects a directory exactly like a symlink. A check built only
    on ``is_symlink()`` would therefore leave A-04 open on Windows while passing on
    Linux. This drives the detection logic directly so the behaviour is pinned on
    every platform rather than only observed on a Windows runner.
    """
    from tapewright.cli import _is_link_like

    plain = tmp_path / "plain.json"
    plain.write_text("{}")
    assert _is_link_like(plain) is False

    link = tmp_path / "link.json"
    link.symlink_to(plain)
    assert _is_link_like(link) is True

    # Simulate Windows: no S_IFLNK, but the reparse-point attribute set.
    #
    # ``os.name`` is not patched. Doing so makes ``pathlib`` construct a
    # ``WindowsPath`` for every new ``Path``, which raises NotImplementedError on
    # POSIX -- before this branch is reached, and inside pytest's own failure
    # rendering, so a genuine assertion failure surfaced as INTERNALERROR. The
    # module's platform seam is patched instead.
    from tapewright import core

    # The seam must default to the real platform: a constant "posix" would make
    # every Windows runner skip the junction branch while the POSIX tests stay
    # green, and would disable a Windows protection on the platform that needs it.
    assert os.name == core._PLATFORM_NAME, (
        f"the link check must follow the real platform, not a constant "
        f"({core._PLATFORM_NAME!r} != {os.name!r})"
    )
    monkeypatch.setattr(core, "_PLATFORM_NAME", "nt")
    monkeypatch.setattr(Path, "is_symlink", lambda self: False)

    fake_stat = type("S", (), {"st_file_attributes": 0x400})
    monkeypatch.setattr(Path, "lstat", lambda self: fake_stat())
    assert _is_link_like(plain) is True, "reparse point must be refused on Windows"

    # A normal file on Windows has no reparse attribute and must still pass.
    monkeypatch.setattr(Path, "lstat", lambda self: type("S", (), {"st_file_attributes": 0})())
    assert _is_link_like(plain) is False


def test_scrub_itself_refuses_a_reparse_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check must be wired into scrub, not merely available as a helper.

    A test of ``_is_link_like`` in isolation passes even if ``_cmd_scrub`` still
    calls ``is_symlink()`` directly -- which is precisely the Windows junction gap.
    This drives the whole command with a path that is a link-like indirection while
    ``is_symlink()`` says False, and requires refusal.
    """
    from tapewright import cli

    target = tmp_path / "cassette.json"
    _cassette(target)

    monkeypatch.setattr(Path, "is_symlink", lambda self: False)
    # Only the cassette itself is link-like; its directory is ordinary. Returning
    # True for every path would trip the parent check instead and mask whether the
    # final-component check is wired up at all.
    from tapewright import core

    monkeypatch.setattr(core, "_is_link_like", lambda path: Path(path) == target)

    # In-process: a subprocess would not see the monkeypatch, and testing an
    # unreachable code path proves nothing.
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        exit_code = cli.main(["scrub", str(target)])

    assert exit_code != 0
    assert "symbolic link" in stderr.getvalue().lower()
    assert SECRET in target.read_text(), "a refused scrub must not touch the file"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_an_unwritable_directory_reports_an_error_not_a_traceback(tmp_path: Path) -> None:
    """A failed write must say so, cleanly.

    The scratch file is created next to the cassette. When that directory is not
    writable the save raises OSError, and 0.2.2 let it escape as a traceback: the
    command exited 1, but a maintainer reading the log learned nothing actionable
    and a traceback in a security tool reads as a crash rather than a refusal.
    """
    directory = tmp_path / "readonly"
    directory.mkdir()
    target = _cassette(directory / "c.tape.json")
    os.chmod(directory, 0o555)
    try:
        result = _cli("scrub", str(target))
    finally:
        os.chmod(directory, 0o755)

    assert result.returncode != 0
    assert "Traceback" not in result.stderr
    assert "could not write" in result.stderr
    assert SECRET in target.read_text(), "a failed scrub must not have written anything"


def _make_junction(link: Path, target: Path) -> None:
    """Create a Windows junction, or skip where that is not possible.

    A junction is not a symlink: it needs no SeCreateSymbolicLinkPrivilege, and
    ``Path.is_symlink()`` reports False for it. It is therefore the indirection most
    likely to be available to an unprivileged attacker on Windows, and it gets its
    own test rather than being folded in with symlinks.
    """
    if os.name != "nt":
        pytest.skip("junctions are a Windows-only reparse point")
    created = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True
    )
    if created.returncode != 0:
        pytest.skip(f"cannot create a junction here: {created.stdout or created.stderr}")


def test_scrub_refuses_a_windows_junction(tmp_path: Path) -> None:
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    target = _cassette(real_dir / "c.tape.json")
    junction = tmp_path / "junction"
    _make_junction(junction, real_dir)

    # The junction must be recognised even though is_symlink() says otherwise.
    assert junction.is_symlink() is False

    result = _cli("scrub", str(junction / "c.tape.json"))

    assert result.returncode != 0
    assert "symbolic link" in (result.stdout + result.stderr).lower()
    assert SECRET in target.read_text(), "a refused scrub must not touch the real file"


def test_a_parent_swapped_after_the_check_cannot_redirect_the_write(tmp_path: Path) -> None:
    """The check and the write must agree about *which directory* they act on.

    Rejecting a symlinked path is not enough on its own: the path is resolved
    again by ``os.replace`` at the moment of the rename, so a directory swapped for
    a symlink between the check and the write sends the write to the attacker's
    directory. This is a real time-of-check/time-of-use gap, demonstrated here
    deterministically rather than by racing.

    The save path now refuses a symlinked ancestor in the pre-check (all
    platforms) and, on POSIX, also renames relative to an open directory handle
    with O_NOFOLLOW so a swap after the pre-check is refused at rename time. A
    true post-precheck swap race remains theoretically possible on Windows, where
    the final rename cannot be bound to a directory handle; that residual is
    documented, not claimed closed.
    """
    from tapewright.core import Cassette, CassetteError

    attacker = tmp_path / "attacker"
    attacker.mkdir()
    bait = attacker / "c.tape.json"
    bait.write_text("ATTACKER TARGET - MUST NOT BE OVERWRITTEN")

    parent = tmp_path / "parent"
    parent.mkdir()

    cassette = Cassette.__new__(Cassette)
    cassette.path = parent / "c.tape.json"
    cassette.meta = {"provenance": {"api": "x", "model": "m"}}
    cassette.interactions = []
    cassette.tool_calls = []
    cassette.save()

    # The check passes while the parent is a real directory...
    _reject_symlinked_target(parent / "c.tape.json")

    # ...then the directory is swapped for a symlink before the write.
    (parent / "c.tape.json").unlink()
    parent.rmdir()
    parent.symlink_to(attacker)

    with pytest.raises(CassetteError):
        cassette.save()

    assert bait.read_text() == "ATTACKER TARGET - MUST NOT BE OVERWRITTEN"
    assert parent.is_symlink(), "the attacker's link must not be silently replaced"
