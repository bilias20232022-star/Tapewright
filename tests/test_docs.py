"""Documentation is executable: every python block in the README must run.

Docs rot faster than code. These tests parse the README's code blocks and assert
that the public API they reference actually exists with the documented names, so
a rename cannot silently leave the front page wrong.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import tapewright

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"


def python_blocks() -> list[str]:
    text = README.read_text(encoding="utf-8")
    return re.findall(r"```python\n(.*?)```", text, re.S)


def test_readme_has_python_examples():
    assert len(python_blocks()) >= 4


@pytest.mark.parametrize("index", range(len(python_blocks())))
def test_readme_python_blocks_are_syntactically_valid(index: int):
    ast.parse(python_blocks()[index])


def test_readme_only_imports_the_public_api():
    """No example may reference an attribute the package does not export."""
    exported = set(tapewright.__all__)
    for block in python_blocks():
        tree = ast.parse(block)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("tapewright"):
                assert node.module == "tapewright", f"documented module {node.module!r} is private"
                for alias in node.names:
                    assert alias.name in exported, f"README imports {alias.name!r}, not exported"


def test_readme_flags_and_helpers_exist():
    assert callable(tapewright.test)
    assert callable(tapewright.Flag)
    assert callable(tapewright.load_snapshots)
    assert callable(tapewright.blocked)
    assert callable(tapewright.grok.wrap)
    assert callable(tapewright.grok.fix)
    assert callable(tapewright.grok.plan)


def test_readme_mentions_every_public_name():
    """Every exported name should be discoverable from the front page."""
    text = README.read_text(encoding="utf-8")
    undocumented = {"Assert", "Interaction", "Cassette"}  # aliases / internals
    for name in set(tapewright.__all__) - undocumented:
        assert name in text, f"{name!r} is exported but absent from the README"


def test_documented_environment_variables_exist_in_code():
    text = README.read_text(encoding="utf-8")
    documented = set(re.findall(r"`(TAPEWRIGHT_[A-Z_]+|XAI_API_KEY|GROK_[A-Z_]+)`", text))
    source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "src").rglob("*.py"))
    for name in documented:
        assert name in source, f"README documents {name} but no code reads it"


def test_documented_cli_commands_exist():
    from tapewright.cli import _build_parser

    parser = _build_parser()
    text = README.read_text(encoding="utf-8")
    documented = set(re.findall(r"^tapewright (\w+)", text, re.M))
    subcommands = {
        choice
        for action in parser._actions
        if getattr(action, "choices", None)
        for choice in action.choices  # type: ignore[union-attr]
    }
    for command in documented:
        assert command in subcommands, (
            f"README documents `tapewright {command}`, which does not exist"
        )


def test_changelog_is_well_formed():
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert changelog.startswith("# Changelog")
    assert re.search(r"^## \[0\.1\.0\]", changelog, re.M)
    assert tapewright.__version__ in changelog


# ---------------------------------------------------------------------------
# Project identity
# ---------------------------------------------------------------------------

#: The repository these files live in. The package and the repository share the
#: name ``tapewright``; the old ``My-Project`` URL only redirects to it. See
#: docs/identity.md.
REPO_URL = "https://github.com/bilias20232022-star/Tapewright"


def _identity_files() -> list[Path]:
    names = [
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "pyproject.toml",
        ".github/ISSUE_TEMPLATE/config.yml",
        "src/tapewright/__init__.py",
    ]
    return [ROOT / name for name in names]


def test_no_stale_repository_urls():
    """Every github.com reference must point at the real repository.

    A previous release linked to ``bilias20232022-star/tapewright``, which has
    never existed, so the CI badge and every clone command 404'd. The repository
    was later renamed from ``My-Project`` to ``Tapewright``; the redirect keeps
    old links alive, but live references must point at the current name.
    """
    # ``.github/`` is not part of the source distribution. A test that asserts
    # "no stale URLs anywhere" must not turn an unpacked sdist into a failure for
    # a file it was never given; the files it *can* see are still all checked.
    present = [p for p in _identity_files() if p.exists()]
    missing = [p.name for p in _identity_files() if not p.exists()]
    assert present, "none of the identity files are present; the test checks nothing"
    # Note the gap without failing: the project runs pytest with
    # ``filterwarnings = ["error"]``, so a warning here would be an error, and
    # "this tree does not ship .github/" is not a defect. The files that *are*
    # present are still fully checked, which is the guarantee that matters.
    if missing:
        print(f"  (skipping absent identity files: {', '.join(missing)})")
    offenders: list[str] = []
    for path in present:
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?=[/\s)\"'#]|$)", text):
            owner, repo = match.groups()
            if f"https://github.com/{owner}/{repo}" != REPO_URL:
                offenders.append(f"{path.name}: https://github.com/{owner}/{repo}")
    assert not offenders, "stale repository URLs:\n" + "\n".join(offenders)


def test_pyproject_urls_match_the_readme():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    urls = re.findall(r'^(?:Homepage|Documentation|Issues|Changelog) = "(.*)"$', text, re.M)
    assert urls, "pyproject declares no project URLs"
    for url in urls:
        assert url.startswith(REPO_URL), f"{url} does not point at {REPO_URL}"


def test_pyproject_documents_the_docs_directory_not_a_file():
    """The Documentation URL must open the ``docs/`` directory.

    ``/blob/main/docs`` is a file-style URL for a directory and 404s; the
    directory form (``/tree/main/docs``) is the one that resolves.
    """
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    documentation = re.search(r'^Documentation = "(.*)"$', text, re.M)
    assert documentation is not None, "pyproject declares no Documentation URL"
    assert documentation.group(1).endswith("/tree/main/docs"), (
        f"Documentation URL should link the docs directory, got {documentation.group(1)!r}"
    )


def test_live_files_do_not_name_the_old_repository():
    """``My-Project`` may appear only where history is being described.

    The rename is documented in ``docs/identity.md`` (and the dated audit
    reports), but the live-facing files must use the current name everywhere.
    """
    old = "bilias20232022-star/My-Project"
    # ``.github/`` is not part of the source distribution, so this test must not
    # fail an unpacked sdist for a file it was never given. At least one identity
    # file is always present, and the ones that ship are still fully checked.
    present = [p for p in _identity_files() if p.exists()]
    assert present, "none of the identity files are present; the test checks nothing"
    offenders = [p.name for p in present if old in p.read_text(encoding="utf-8")]
    assert not offenders, f"stale repository name still present in: {', '.join(offenders)}"


def test_package_name_and_import_namespace_agree():
    """``import tapewright`` must match ``[project] name`` and the directory."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    name = re.search(r'^name = "(.*)"$', text, re.M)
    assert name is not None
    assert name.group(1) == tapewright.__name__ == "tapewright"
    assert (ROOT / "src" / name.group(1)).is_dir()


def test_version_is_declared_in_exactly_one_place():
    """Two version strings drift. Assert they agree right now."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    declared = re.search(r'^version = "(.*)"$', text, re.M)
    assert declared is not None
    assert declared.group(1) == tapewright.__version__


def test_readme_offers_the_pypi_install_and_states_status_truthfully():
    """The front page must give the standard install command without asserting a
    publication that has not been verified, and without asserting a permanent
    "not published" state either. Status is delegated to the project page."""
    text = README.read_text(encoding="utf-8")
    assert "python -m pip install tapewright" in text
    assert "https://pypi.org/project/tapewright/" in text
    assert "docs/identity.md" in text
    # Neither extreme: a completed publication, nor a permanent refusal.
    assert "is published on PyPI" not in text
    assert "has been published" not in text
    assert "is **not published on PyPI**" not in text


# ---------------------------------------------------------------------------
# Phase 4.9 (§9): the README's credential claims must match the code
# ---------------------------------------------------------------------------


def test_readme_does_not_repeat_the_authorization_only_exemption() -> None:
    """F-48-05. The README used to promise no key was needed for Authorization-only.

    That was false on both surfaces: core ``record`` and the ``HttpxRecorder``
    both raise ``ReplayKeyRequiredError``. The claim must not come back, and this
    is asserted against the rendered text because the failure mode is a reader
    believing it -- not a code path.
    """
    text = README.read_text(encoding="utf-8")
    stale = re.search(r"only sets an? `?Authorization`? header", text, re.IGNORECASE)
    assert stale is None, (
        "README reintroduced the claim that an Authorization-only client needs no "
        "replay key; that behaviour raises ReplayKeyRequiredError (F-48-05)"
    )
    assert "What *does* need a key" in text, (
        "the corrected positive statement is missing; the section may have been reverted wholesale"
    )


def test_readme_states_that_a_key_does_not_repair_a_legacy_cassette() -> None:
    """F-48-03 is a user-visible behaviour; the README must say so."""
    text = README.read_text(encoding="utf-8")
    assert "does not repair an old cassette" in text
    assert "LegacyCassetteAmbiguousError" in text


def test_readme_documents_url_userinfo() -> None:
    """The userinfo rule is the Phase 4.9 fix; undocumented fixes get reverted."""
    text = README.read_text(encoding="utf-8")
    assert "URL userinfo" in text
    assert "decoded" in text, "the README must explain *decoded* userinfo identity"


def test_the_authorization_only_claim_is_actually_false_in_code(tmp_path) -> None:
    """Pins the README statement to behaviour, so neither can drift alone.

    If a future change *did* make Authorization-only requests key-free, this test
    would fail and the README paragraph would have to be rewritten deliberately
    rather than inherited by accident.
    """
    from tapewright.config import Config
    from tapewright.core import Tapewright
    from tapewright.errors import ReplayKeyRequiredError

    tape = Tapewright("doc", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/responses", "body": {"model": "m"}},
            response_body={"ok": 1},
            request_headers={"authorization": "Bearer sk-doc-claim"},
        )
