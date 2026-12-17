"""The release path is security-sensitive: it holds an identity that can publish.

These assertions are deliberately textual rather than YAML-parsed. PyYAML is not
a dev dependency (the dependency-floor job installs it for its own purposes), and
a test that only runs where an optional parser happens to be installed would
silently stop guarding the workflow.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / ".github" / "workflows" / "release.yml"

# The release workflow governs the repository, not the shipped distribution, so
# an sdist has no reason to contain it. Asserting on a missing file would fail
# the sdist's own suite -- the class of breakage that shipped once already --
# and asserting nothing would hide the gap, so the module skips with one
# explicit reason instead of failing or passing vacuously.
if not RELEASE.is_file():
    pytest.skip(
        "the sdist does not ship .github/; the release workflow is a repository concern",
        allow_module_level=True,
    )

_SHA = re.compile(r"@[0-9a-f]{40}\b")


def _lines() -> list[str]:
    return RELEASE.read_text(encoding="utf-8").splitlines()


def _uses() -> list[str]:
    found = []
    for line in _lines():
        match = re.match(r"^\s*(?:-\s+)?uses:\s*(\S.*)$", line)
        if match:
            found.append(match.group(1).strip())
    return found


def test_release_workflow_exists():
    assert RELEASE.is_file(), "the release workflow is missing"


def test_every_external_action_is_pinned_to_a_commit_sha():
    """A mutable tag can be moved; a SHA cannot change under us."""
    actions = [u for u in _uses() if not u.startswith("./")]
    assert actions, "the release workflow runs no actions"
    unpinned = [u for u in actions if not _SHA.search(u)]
    assert not unpinned, f"unpinned action references: {unpinned}"


def test_pinned_actions_name_the_release_they_came_from():
    """The SHA alone is opaque; the comment is the readable half of the pin."""
    for use in _uses():
        if _SHA.search(use):
            assert "#" in use, f"pinned action without a version comment: {use}"


PINNED_ACTIONS = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7"),
    "actions/setup-python": ("6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "v7"),
    "actions/upload-artifact": ("bbbca2ddaa5d8feaa63e36b76fdaad77386f024f", "v7.0.0"),
    "actions/download-artifact": ("37930b1c2abaa49bbe596cd826c3c89aef350131", "v7"),
    "pypa/gh-action-pypi-publish": ("7245906fb61fa33a13554f9d5fb856fe61758086", "release/v1.14"),
}


def test_each_action_uses_the_verified_release_commit():
    """Every pin must match the release it was verified against, not merely look
    like a SHA. A comment that names the wrong release is how a v4.6.2 commit
    came to be labelled v7."""
    uses = _uses()
    assert len(uses) == 8, uses
    for repo, (sha, label) in PINNED_ACTIONS.items():
        found = [use for use in uses if use.startswith(repo + "@")]
        assert found, f"{repo} is not used"
        for use in found:
            assert use.startswith(f"{repo}@{sha}"), f"{use!r} uses the wrong commit for {repo}"
            assert use.endswith(f"# {label}"), f"{use!r} documents the wrong release for {repo}"


def test_the_publisher_action_is_pinned_and_identified():
    publishers = [u for u in _uses() if "gh-action-pypi-publish" in u]
    assert len(publishers) == 1
    assert _SHA.search(publishers[0])
    assert "release/v1" in publishers[0], "the publisher's release line is undocumented"


def test_publish_uses_trusted_publishing_identity():
    text = RELEASE.read_text(encoding="utf-8")
    publish = text.split("\n  publish:", 1)[1]
    assert "id-token: write" in publish
    assert "environment:" in publish
    assert "name: pypi" in publish


def test_build_never_holds_the_publishing_identity():
    """A compromised build step must not be able to upload."""
    text = RELEASE.read_text(encoding="utf-8")
    build = text.split("\n  verify:", 1)[0]
    assert "id-token" not in build
    assert "secrets." not in build


def test_publish_does_not_depend_on_a_long_lived_token():
    """OIDC is the mechanism; a token fallback would quietly become the path of
    least resistance and would put a long-lived credential in GitHub."""
    text = RELEASE.read_text(encoding="utf-8")
    assert "PYPI_API_TOKEN" not in text
    assert "secrets." not in text
    publish = text.split("\n  publish:", 1)[1]
    assert "password:" not in publish


def test_pending_publisher_semantics_are_documented():
    """The pending publisher can exist before the project; the header must say
    so, and must not claim it reserves the name."""
    header = RELEASE.read_text(encoding="utf-8").split("\n", 1)[1].split("on:", 1)[0]
    assert "pending publisher" in header
    assert "before the project exists" in header
    assert "does **not** reserve" in header


def test_no_silent_skip_when_the_version_already_exists():
    """`skip-existing` turns a failed upload into a green run."""
    assert "skip-existing" not in RELEASE.read_text(encoding="utf-8")


def test_publish_refuses_an_existing_version_before_uploading():
    text = RELEASE.read_text(encoding="utf-8")
    publish = text.split("\n  publish:", 1)[1]
    assert "pypi.org/pypi/tapewright/" in publish
    assert "already exists" in publish


def test_publish_needs_both_build_and_verify():
    text = RELEASE.read_text(encoding="utf-8")
    publish = text.split("\n  publish:", 1)[1]
    needs = re.search(r"needs:\s*\[([^\]]+)\]", publish)
    assert needs is not None, "publish must declare its dependencies"
    assert "build" in needs.group(1)
    assert "verify" in needs.group(1)


def test_tag_and_package_version_must_match():
    text = RELEASE.read_text(encoding="utf-8")
    assert "does not match package version" in text
    assert "tapewright.__version__" in text


def test_release_is_pinned_to_a_full_sha_rather_than_a_branch():
    """The publisher has no version tags; a branch name is not a pin."""
    text = RELEASE.read_text(encoding="utf-8")
    assert "pypa/gh-action-pypi-publish@release/v1\n" not in text


def test_the_workflow_never_prints_a_token():
    text = RELEASE.read_text(encoding="utf-8")
    assert "echo $PYPI" not in text
    assert "print($PYPI" not in text


def test_publish_action_receives_only_distribution_files():
    """The publisher action globs every file in packages-dir.

    ``dist/SHA256SUMS`` is a digest manifest, not a distribution. Twine rejects
    it with ``InvalidDistribution`` after the OIDC exchange has already created
    the project, leaving an empty PyPI project behind. The publish job must
    therefore upload from an isolated directory that contains only the wheel
    and the sdist.
    """
    text = RELEASE.read_text(encoding="utf-8")
    publish = text.split("\n  publish:", 1)[1]
    assert "packages-dir: dist-publish" in publish
    assert "cp dist/*.whl dist/*.tar.gz dist-publish/" in publish
    assert "sha256sum -c SHA256SUMS" in publish
    # The action must never be pointed at the directory that holds the manifest.
    assert "packages-dir: dist\n" not in publish
    assert "packages-dir: dist/" not in publish
    # The isolation step must run before the action that globs packages-dir.
    isolation = publish.index("Separate the distributions from the digest manifest")
    action = publish.index("pypa/gh-action-pypi-publish")
    assert isolation < action


def test_twine_rejects_the_digest_manifest_as_a_distribution(tmp_path):
    """Pin the failure mode that made the tag-triggered publish fail.

    Twine 7.0.0 is the version pinned in the publisher action's runtime. Its
    PackageFile loader classifies by extension and raises InvalidDistribution
    for a file with no known distribution suffix; it never contacts PyPI.
    """
    from twine import exceptions
    from twine.package import PackageFile

    manifest = tmp_path / "SHA256SUMS"
    manifest.write_text("0" * 64 + "  tapewright-0.2.2.tar.gz\n", encoding="utf-8")
    with pytest.raises(exceptions.InvalidDistribution, match="Unknown distribution format"):
        PackageFile.from_filename(str(manifest), None)


def _isolation_script() -> str:
    """Extract the publish job's digest-manifest isolation step."""
    text = RELEASE.read_text(encoding="utf-8")
    publish = text.split("\n  publish:", 1)[1]
    match = re.search(
        r"- name: Separate the distributions from the digest manifest\n"
        r"\s+run: \|\n"
        r"((?:\s{10,}.*\n)+)",
        publish,
    )
    assert match is not None, "the isolation step is missing"
    return textwrap.dedent(match.group(1))


def test_isolation_step_copies_only_verified_distributions(tmp_path):
    """Exercise the shell step, not merely its spelling in the YAML."""
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required to exercise the release shell step")

    script = _isolation_script()
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "tapewright-0.2.2-py3-none-any.whl"
    sdist = dist / "tapewright-0.2.2.tar.gz"
    wheel.write_bytes(b"wheel-bytes")
    sdist.write_bytes(b"sdist-bytes")
    digest_lines = [
        f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}",
        f"{hashlib.sha256(sdist.read_bytes()).hexdigest()}  {sdist.name}",
    ]
    (dist / "SHA256SUMS").write_text("\n".join(digest_lines) + "\n", encoding="utf-8")

    # A stale file must not survive into the upload directory.
    stale = tmp_path / "dist-publish"
    stale.mkdir()
    (stale / "stale.txt").write_text("stale", encoding="utf-8")

    subprocess.run([bash, "-e", "-o", "pipefail", "-c", script], cwd=tmp_path, check=True)
    assert sorted(path.name for path in stale.iterdir()) == [wheel.name, sdist.name]


def test_isolation_step_fails_when_a_distribution_is_missing(tmp_path):
    """A missing wheel or sdist must fail the step, not silently upload one file."""
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required to exercise the release shell step")

    script = _isolation_script()
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "tapewright-0.2.2-py3-none-any.whl"
    wheel.write_bytes(b"wheel-bytes")
    (dist / "SHA256SUMS").write_text(
        f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}\n", encoding="utf-8"
    )

    result = subprocess.run(
        [bash, "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "expected exactly one wheel and one sdist" in result.stdout + result.stderr


def test_isolation_step_rejects_a_tampered_manifest(tmp_path):
    """A manifest that does not match the bytes must stop the step."""
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required to exercise the release shell step")

    script = _isolation_script()
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "tapewright-0.2.2-py3-none-any.whl").write_bytes(b"wheel-bytes")
    (dist / "tapewright-0.2.2.tar.gz").write_bytes(b"sdist-bytes")
    (dist / "SHA256SUMS").write_text(
        "0" * 64 + "  tapewright-0.2.2-py3-none-any.whl\n", encoding="utf-8"
    )

    result = subprocess.run(
        [bash, "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "FAILED" in result.stdout or "WARNING" in result.stdout


def test_isolation_step_rejects_duplicate_distributions(tmp_path):
    """Two wheels (or two sdists) must fail closed rather than upload both."""
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required to exercise the release shell step")

    script = _isolation_script()
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "tapewright-0.2.2-py3-none-any.whl"
    wheel.write_bytes(b"wheel-bytes")
    (dist / "tapewright-0.2.2-py3-none-any-2.whl").write_bytes(b"other-wheel")
    sdist = dist / "tapewright-0.2.2.tar.gz"
    sdist.write_bytes(b"sdist-bytes")
    (dist / "SHA256SUMS").write_text(
        "\n".join(
            [
                f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}",
                f"{hashlib.sha256(sdist.read_bytes()).hexdigest()}  {sdist.name}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    result = subprocess.run(
        [bash, "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "expected exactly one wheel and one sdist" in result.stdout + result.stderr
    assert not any((tmp_path / "dist-publish").iterdir())
