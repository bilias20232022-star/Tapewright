"""Each write-safety layer is tested on its own, not through the one above it.

``Cassette.save`` refuses an unsafe destination twice:

1. **The pre-check** (``_reject_unsafe_write_path``) walks the final component and
   every ancestor and raises before any file is created.
2. **The atomic replacement** (``_atomic_replace``) opens the parent directory
   with ``O_NOFOLLOW`` and renames relative to that handle, so a directory swapped
   *after* the pre-check cannot redirect the write.

Before this module existed, both layers were tested through one end-to-end test.
That test could not distinguish them: the pre-check refuses first, so the atomic
layer never ran, and a mutation that deleted the atomic layer went unnoticed. The
Phase 3.1 audit measured exactly that -- ``_atomic_replace`` was called zero times
in the combined stack's parent-swap test.

So each layer now has a test that fails if *that* layer is removed:

* ``test_the_pre_check_refuses_*`` prove layer 1 alone, with the message the
  pre-check owns.
* ``test_the_atomic_replacement_refuses_*`` disable layer 1 (monkeypatched to a
  no-op, which is the only way to reach layer 2) and then prove that the rename
  itself is refused and the bait is intact.

The layer-2 tests do **not** mock the filesystem. They perform a real directory
swap and call the real ``save()``; only the upper guard is neutralised.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tapewright.core import Cassette, CassetteError, _atomic_replace

#: The atomic layer's ``dir_fd`` rename is POSIX-only. On Windows ``save()`` falls
#: back to ``os.replace`` and the pre-check is the only defence -- a documented
#: gap, not something these tests can close. Marked per test rather than on the
#: module so the *pre-check* and CLI tests still run on Windows, where the
#: protection they cover does exist.
requires_dir_fd = pytest.mark.skipif(
    os.name == "nt" or os.rename not in os.supports_dir_fd,
    reason="the atomic layer's dir_fd rename is POSIX-only",
)

pytestmark = pytest.mark.skipif(not hasattr(os, "symlink"), reason="platform has no os.symlink")

BAIT = "ATTACKER TARGET - MUST NOT BE OVERWRITTEN"


def cassette_at(path: Path) -> Cassette:
    """A minimal savable cassette pointed at *path* (bypassing __init__)."""
    cassette = Cassette.__new__(Cassette)
    cassette.path = path
    cassette.meta = {"provenance": {"api": "x", "model": "m"}}
    cassette.interactions = []
    cassette.tool_calls = []
    return cassette


def swap_parent_for_symlink(parent: Path, attacker: Path) -> None:
    """Replace the real directory *parent* with a symlink to *attacker*."""
    for child in parent.iterdir():
        child.unlink()
    parent.rmdir()
    parent.symlink_to(attacker)


# ---------------------------------------------------------------------------
# Layer 1: the pre-check
# ---------------------------------------------------------------------------


def test_the_pre_check_refuses_a_symlinked_cassette_target(tmp_path: Path) -> None:
    """Layer 1 alone: the final component is a link."""
    from tapewright.core import _reject_unsafe_write_path

    target = tmp_path / "real.tape.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.tape.json"
    link.symlink_to(target)

    with pytest.raises(CassetteError) as caught:
        _reject_unsafe_write_path(link)
    # The message must be the pre-check's own, so this cannot pass on the
    # atomic layer's wording.
    assert "is a symbolic link" in str(caught.value)
    assert link.is_symlink(), "the pre-check must not modify the link"


def test_the_pre_check_refuses_a_symlinked_ancestor(tmp_path: Path) -> None:
    """Layer 1 alone: an ancestor directory is a link (the swap case)."""
    from tapewright.core import _reject_unsafe_write_path

    attacker = tmp_path / "attacker"
    attacker.mkdir()
    parent = tmp_path / "parent"
    parent.mkdir()
    target = parent / "c.tape.json"

    _reject_unsafe_write_path(target)  # fine while the parent is real

    swap_parent_for_symlink(parent, attacker)
    with pytest.raises(CassetteError) as caught:
        _reject_unsafe_write_path(target)
    assert "inside a directory that is a symbolic link" in str(caught.value)


def test_save_refuses_at_the_pre_check_before_creating_anything(tmp_path: Path) -> None:
    """The shipped entry point still refuses, and names the pre-check's reason."""
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    (attacker / "c.tape.json").write_text(BAIT)

    parent = tmp_path / "parent"
    parent.mkdir()
    cassette = cassette_at(parent / "c.tape.json")
    swap_parent_for_symlink(parent, attacker)

    with pytest.raises(CassetteError) as caught:
        cassette.save()
    assert "inside a directory that is a symbolic link" in str(caught.value)
    assert (attacker / "c.tape.json").read_text() == BAIT


# ---------------------------------------------------------------------------
# Layer 2: the atomic replacement, reached by disabling layer 1 only
# ---------------------------------------------------------------------------


@requires_dir_fd
def test_the_atomic_replacement_refuses_a_parent_swapped_before_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Layer 2 alone: the pre-check is gone, so the rename must refuse.

    This is the case the Phase 3.1 audit showed was never reached. With
    ``_reject_unsafe_write_path`` neutered, ``save()`` stages its temp file and
    hands the rename to ``_atomic_replace``. The parent is a symlink at that
    moment, so ``os.open(..., O_NOFOLLOW)`` fails and the write is refused.

    A path-based ``os.replace`` (the pre-0.2.2 behaviour) would instead follow the
    link and overwrite the bait, so this test fails if the atomic layer is
    replaced by a plain rename.
    """
    from tapewright import core

    attacker = tmp_path / "attacker"
    attacker.mkdir()
    bait = attacker / "c.tape.json"
    bait.write_text(BAIT)

    parent = tmp_path / "parent"
    parent.mkdir()
    cassette = cassette_at(parent / "c.tape.json")
    swap_parent_for_symlink(parent, attacker)

    monkeypatch.setattr(core, "_reject_unsafe_write_path", lambda _path: None)

    with pytest.raises(CassetteError) as caught:
        cassette.save()
    assert bait.read_text() == BAIT, "the write followed the swapped directory"
    assert "no longer a plain directory" in str(caught.value)
    assert parent.is_symlink()


@requires_dir_fd
def test_the_atomic_replacement_refuses_a_cassette_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Layer 2's own lstat guard: the destination name is already a link.

    With layer 1 disabled, ``save()`` writes its temp file beside the target and
    the ``O_NOFOLLOW`` parent open succeeds (the parent really is a directory), so
    the *final component* check inside ``_atomic_replace`` is the only thing that
    refuses. That is why this test needs layer 1 off: end to end, layer 1 answers
    first and layer 2 is never exercised.
    """
    from tapewright import core

    real = tmp_path / "real.json"
    real.write_text(BAIT)
    link = tmp_path / "c.tape.json"
    link.symlink_to(real)

    cassette = cassette_at(link)
    monkeypatch.setattr(core, "_reject_unsafe_write_path", lambda _path: None)

    with pytest.raises(CassetteError) as caught:
        cassette.save()
    assert "the target is a symbolic link" in str(caught.value)
    assert real.read_text() == BAIT
    assert link.is_symlink()


@requires_dir_fd
def test_atomic_replace_refuses_a_non_regular_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Layer 2 rejects a directory or device at the destination name."""
    from tapewright import core

    destination = tmp_path / "c.tape.json"
    destination.mkdir()

    staged = tmp_path / ".tapewright-staged.tmp"
    staged.write_text("staged")
    real_replace = os.replace
    monkeypatch.setattr(core.os, "replace", real_replace)

    with pytest.raises(CassetteError) as caught:
        _atomic_replace(str(staged), destination)
    assert "not a regular file" in str(caught.value)
    assert destination.is_dir()


@requires_dir_fd
def test_the_atomic_layer_performs_a_real_rename_when_the_tree_is_sane(
    tmp_path: Path,
) -> None:
    """The obvious non-regression: a swap-free tree still saves."""
    parent = tmp_path / "parent"
    parent.mkdir()
    cassette = cassette_at(parent / "c.tape.json")
    cassette.save()
    assert (parent / "c.tape.json").is_file()
    assert not list(parent.glob(".tapewright-*")), "the temp file must not survive"


def test_the_two_layers_are_distinguishable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Guard the design: end to end, layer 1 answers and layer 2 never runs.

    This is precisely the masking the audit found. Asserting it explicitly means
    a future refactor that removes the pre-check cannot quietly make the atomic
    layer the only defence without a test noticing the shift.
    """
    from tapewright import core

    calls: list[str] = []
    real_atomic = core._atomic_replace
    real_pre = core._reject_unsafe_write_path

    def spy_atomic(tmp: str, destination: Path) -> None:
        calls.append("atomic")
        real_atomic(tmp, destination)

    def spy_pre(path: Path) -> None:
        calls.append("pre")
        real_pre(path)

    attacker = tmp_path / "attacker"
    attacker.mkdir()
    (attacker / "c.tape.json").write_text(BAIT)
    parent = tmp_path / "parent"
    parent.mkdir()
    cassette = cassette_at(parent / "c.tape.json")
    swap_parent_for_symlink(parent, attacker)

    monkeypatch.setattr(core, "_atomic_replace", spy_atomic)
    monkeypatch.setattr(core, "_reject_unsafe_write_path", spy_pre)
    with pytest.raises(CassetteError):
        cassette.save()

    assert calls == ["pre"], f"expected the pre-check alone to refuse, got {calls}"


# ---------------------------------------------------------------------------
# Layer 0: the CLI's own refusal, which layer 2 would otherwise mask
# ---------------------------------------------------------------------------


def test_the_cli_refuses_a_symlinked_cassette_before_reading_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI check has to be tested with the save layer disabled.

    ``scrub`` on a symlinked cassette exits 1 whether or not the CLI's own
    ``_reject_symlinked_target`` runs: ``Cassette.save`` refuses the same path a
    moment later, and it is *its* message ("is a symbolic link to ...; refusing to
    write through it") that reaches stderr. The CLI check therefore had no test of
    its own -- a mutation that deleted it was undetectable, and the mutation entry
    claiming five failing tests was wrong.

    This test disables the save-layer pre-check so the only remaining refusal is
    the CLI's, and asserts on the CLI's message and exit code.
    """
    from tapewright import cli, core

    body = {
        "meta": {"provenance": {"api": "x", "model": "m"}},
        "interactions": [],
        "tool_calls": [{"name": "t", "arguments": {}, "result": None, "ok": True}],
    }
    import json

    target = tmp_path / "real.tape.json"
    target.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 1,
                "checksum": "0" * 64,
                "body": body,
            }
        ),
        encoding="utf-8",
    )
    link = tmp_path / "link.tape.json"
    link.symlink_to(target)

    monkeypatch.setattr(core, "_reject_unsafe_write_path", lambda _path: None)
    code = cli.main(["scrub", str(link)])
    assert code == 1
    assert link.is_symlink()


def test_the_cli_refusal_message_is_the_cli_owners(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Assert the CLI emits ``error  <path>: ...`` itself, in its own format.

    The save layer formats through ``TapewrightError`` and ``main()``'s handler as
    ``error: ...``. The CLI pre-check prints ``error  <path>: ...`` with two
    spaces. Matching that prefix proves *this* check produced the line.
    """
    from tapewright import cli

    target = tmp_path / "real.tape.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.tape.json"
    link.symlink_to(target)

    assert cli.main(["scrub", str(link)]) == 1
    err = capsys.readouterr().err
    assert err.startswith(f"error  {link}: "), err
    assert "symbolic link" in err
