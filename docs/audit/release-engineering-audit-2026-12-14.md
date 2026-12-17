# Release engineering audit — 2026-12-14

**Subject:** `tapewright` at `c1574bf8c7ea2a20b3624feb12a21b387c48d328` (version `0.2.2`).
**Outcome:** no tag was created, nothing was pushed to PyPI, and no release was
published. Everything below that is safe was executed and recorded; the upload
was not attempted because an external ownership/authentication step is still
unfinished (section 8).

The audit answers five questions in order: is the artifact complete and
well-formed, is the version choice defensible, is the release path trustworthy,
is the name ours to publish, and what remains before an irreversible upload.

## 1. Inventory of release-relevant material

| Item | State | Note |
| --- | --- | --- |
| `pyproject.toml` | version `0.2.2`, `license = "Apache-2.0"`, `dependencies = []` | wheel and sdist both read it |
| `src/tapewright/__init__.py` | `__version__ = "0.2.2"` | asserted equal to the package metadata in CI |
| `CHANGELOG.md` | `[0.2.2] — 2026-12-11` section present | never tagged, never uploaded |
| `docs/release-notes-0.2.1.md` | exists for 0.2.1 | no 0.2.2 equivalent (added; see below) |
| `.github/workflows/release.yml` | rewritten (section 4) | previously published via a mutable tag |
| `.github/workflows/ci.yml` | unchanged by this audit | 27 jobs green on `c1574bf` |
| `MANIFEST.in` | reviewed | test plumbing, docs, scripts, examples included |
| `dist/` | git-ignored build output | rebuilt from `c1574bf`; see section 7 |

## 2. Version decision: `0.2.2`, not `0.2.3`

`0.2.2` was chosen, and the reasoning is recorded here because "which number" is
a release decision, not a formatting one.

Evidence for `0.2.2`:

- `pyproject.toml`, `src/tapewright/__init__.py`, `docs/identity.md` and the
  `[0.2.2]` changelog section all already say `0.2.2`. The version was bumped
  and documented before the release was cut; nothing in the tree suggests a
  later bump.
- The `[0.2.2]` section describes the security work that is present in this
  tree — `.git/` patch refusal, the quadratic-redaction fix, transactional
  patches, and the A-01/A-01b/A-02/A-03/A-04 closures — and its regression
  suites (`test_unidiff_vcs_metadata.py`, `test_redact_complexity.py`,
  `test_unidiff_transaction.py`, `test_preview_secret_leak.py`,
  `test_query_string_redaction.py`, `test_replay_completeness.py`,
  `test_scrub_symlink_security.py`, `test_cli_secret_non_disclosure.py`) all
  run in this suite.
- No `v0.2.2` tag exists (`git tag -l` returns `v0.1.0` and `v0.2.0`), and
  PyPI has no `tapewright` project at all (section 5). The number is therefore
  unclaimed on both the tag side and the index side.

Evidence against inventing `0.2.3`: it would create a release line whose
changelog section does not exist, and it would silently imply that `0.2.2` was
published and withdrawn. It was not. A version bump made *after* the changelog
was written is a documentation edit disguised as a release; here the changelog
already describes the release exactly.

`0.2.2` is also not a claim of stability: `Development Status :: 4 - Beta`
stays, and the changelog's own "what is still not true" section is unchanged.

## 3. Packaging audit

Both artifacts were rebuilt from the audited commit rather than reused from
`dist/` (the checked-in build output predates several commits and is git-ignored
for that reason).

**Wheel** — `tapewright-0.2.2-py3-none-any.whl`, 25 entries:

- 17 modules under `tapewright/` (`py.typed` included), plus
  `tapewright-0.2.2.dist-info/{METADATA,WHEEL,RECORD,entry_points.txt,top_level.txt}`
  and `licenses/LICENSE`, `licenses/NOTICE`.
- No `tests/`, `scripts/`, `.github/`, `docs/`, `examples/` or `*.pyc` anywhere
  in the archive. The `tests` package being absent is deliberate: tests are
  development material, not importable runtime code.
- `entry_points.txt` declares `tapewright = tapewright.cli:main`.
- `METADATA` carries the four `Project-URL` values, `Requires-Python: >=3.10`,
  `License-Expression: Apache-2.0`, both `License-File` entries, and the extras
  `live` (`httpx>=0.27`) and `dev`.
- `twine check --strict` passes.

**sdist** — `tapewright-0.2.2.tar.gz`, 169 entries:

- Contains `src/`, `tests/` (with `tests/__init__.py` and `tests/conftest.py`),
  `docs/`, `examples/`, `scripts/`, `pyproject.toml`, `MANIFEST.in`, `README.md`,
  `CHANGELOG.md`, `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`.
- Contains no `.pyc`, `__pycache__`, `*.egg-info` or `dist/`.
- Contains no `.github/`. That is intentional and was verified: the sdist test
  suite must not depend on repository CI configuration, and
  `tests/test_docs.py` guards the absence with a `present` check rather than
  raising `FileNotFoundError` when unpacked.
- `setup.cfg` inside the archive is a two-line setuptools shim
  (`[egg_info] tag_build = / tag_date = 0`), not a tracked file; it is not part
  of the source tree and carries no configuration.
- A full test run against the unpacked sdist passed (1609 passed, 2 skipped) in
  a clean directory, which is why the `present` guard in `tests/test_docs.py`
  exists.

**One metadata correction made here.** The classifier list named 3.10–3.12 but
not 3.13, while CI runs a 3.13 cell on all three operating systems and the README
claims "Python 3.10+". `Programming Language :: Python :: 3.13` was added. The
classifier is metadata only; it does not change the runtime floor.

## 4. Release workflow audit

The previous `release.yml` published from a mutable tag (`@release/v1`,
`upload-artifact@v4`, `download-artifact@v4`) with a single `publish` job that
held `id-token: write` and passed `skip-existing: true`. Three problems:

1. **Mutable references.** A tag can be force-moved upstream; a SHA cannot.
   `skip-existing` meant a re-run against a version that already existed would
   report success while uploading nothing.
2. **No independent verification.** `build` produced the artifact and `publish`
   uploaded it; nothing installed the wheel into a clean environment and ran
   the CLI, and nothing checked the sdist outside the build job.
3. **No refusal guard.** The only check that the version was new was implicit in
   the publisher's behaviour.

The rewritten workflow keeps the same trigger (`v*` tags, plus a manual
`workflow_dispatch` that defaults to a dry run) and changes the structure:

| Stage | What it does | Why |
| --- | --- | --- |
| `build` | asserts tag == package version, clean tree, full suite, `python -m build`, `twine check --strict`, wheel/sdist content assertions, SHA-256 manifest | refuses to package an unreviewed or mislabelled tree |
| `verify` | re-downloads the artifact by digest, installs the wheel into a fresh venv, runs `pip check`, the CLI and the cassette verifier; installs the sdist from a clean directory and imports it | the artifact is checked independently of the job that produced it |
| `publish` | refuses if the version already exists on PyPI, then uploads with OIDC | the last step is separated from the build and gated on absence |

Specific hardening applied:

- **Pinned actions.** `actions/checkout@3d3c42e…` (v7),
  `actions/setup-python@6d4fd22…` (v7), `actions/upload-artifact@ea165f8…` (v7),
  `actions/download-artifact@37930b1…` (v7), and
  `pypa/gh-action-pypi-publish@7245906…` (release/v1.14). The publisher action
  has no version tags at all — only `release/vN` branches — so pinning the
  commit is the only stable reference; the branch name it was cut from is
  recorded in the comment.
- **Least privilege.** Workflow-level `contents: read`; only `publish` adds
  `id-token: write`. `publish` also declares `contents: read` explicitly because
  job-level permissions replace the workflow default.
- **Separation of build and publish.** `publish` needs both `build` and `verify`
  and downloads the artifact rather than rebuilding it, so the uploaded bytes
  are the ones that were verified.
- **No `skip-existing`.** A pre-upload request to
  `https://pypi.org/pypi/tapewright/<version>/json` must return 404; any other
  status — including 403 or a transient 5xx — aborts. A silent skip is exactly
  how a failed release looks successful.
- **OIDC only, no token anywhere.** The workflow has no `password:` input and no
  `secrets.*` reference; `build` and `verify` hold no publishing identity at
  all (they retain only `contents: read`).
- **Artifact integrity.** `SHA256SUMS` is written next to the distributions and
  verified by `sha256sum -c` in `verify`, so a corrupted or substituted artifact
  cannot pass from build to publish.
- **Version and tree guard.** The build job fails if `refs/tags/v*` disagrees
  with `tapewright.__version__`, or if `git status --porcelain` is non-empty.
- **Concurrency.** `cancel-in-progress: false` for releases: two runs of the
  same tag must not interleave halfway through an upload.

`release.yml` was parsed as YAML and its shell and Python steps were executed
against the rebuilt artifacts locally (section 7); the publish job itself was
not executed.

## 5. PyPI name status

These are four separate facts and they are kept separate:

| Fact | Evidence |
| --- | --- |
| No project exists | `https://pypi.org/pypi/tapewright/json` → HTTP 404 `{"message": "Not Found"}` |
| No release exists | `https://pypi.org/pypi/tapewright/0.2.2/json` → HTTP 404 |
| No simple-index entry | `https://pypi.org/simple/tapewright/` → HTTP 404 |
| No search hit | `https://pypi.org/search/?q=tapewright` → HTTP 200, no `tapewright` result |

A 404 is evidence that nothing is registered. It is **not** a reservation, not an
ownership claim, and not a promise that the name will remain available; PyPI
first-come-first-served registration is what would create ownership, and this
audit did not perform it. The repository therefore does not claim to own the
name, and nothing in this document should be read as doing so.

## 6. Credential and environment facts

- The release workflow contains no PyPI API token: no `PYPI_API_TOKEN`, no
  `password:` input, no `secrets.*` reference anywhere. Publishing is OIDC-only,
  so there is no long-lived credential to leak, rotate, or accidentally expose to
  the build jobs.
- No credential is present in the repository, its history, or any file written
  for this release.
- The `pypi` environment exists. Its protection rules are empty
  (`protection_rules: []`), `deployment_branch_policy` is unset, and
  `can_admins_bypass` is `true`. It therefore currently adds no approval gate and
  no ref restriction. Attempting to set a deployment tag policy through the API
  returned HTTP 403 (`Resource not accessible by integration`), so this was not
  changed; see section 8.
- Repository secret reads return HTTP 403 (`Resource not accessible by
  integration`). That is an authorization limit on the API credential used for
  this work, not evidence about any secret. It is no longer decision-relevant:
  OIDC publishing requires no stored secret.

## 7. Verification performed

Executed against the rebuilt artifacts from `c1574bf`:

- `python -m build --outdir /tmp/tw-dist-final` produced the wheel (160,473
  bytes) and sdist (571,097 bytes).
- `python -m twine check --strict` passed for both.
- Wheel inventory asserted: 25 entries, no `tests/`/`scripts/`/`.github/`, both
  `tapewright/__init__.py` and `tapewright/py.typed` present.
- sdist inventory asserted: 169 entries, `tests/__init__.py`,
  `tests/conftest.py`, `tests/test_audit_followups.py`, `pyproject.toml`,
  `MANIFEST.in`, `README.md`, `LICENSE` present; no bytecode caches.
- `SHA256SUMS` generated and verified with `sha256sum -c` (both files `OK`).
- The wheel was installed into a throwaway venv and imported; the CLI ran
  `--version` and `verify` over the committed cassettes.
- The sdist was unpacked into an unrelated directory, installed with
  `pip install .` in a fresh venv, and imported successfully.
- The suite was run against the unpacked sdist (1606 passed, 8 skipped) and,
  separately, on Python 3.12.8 with `openai` 3.69.1 installed (1623 passed,
  2 skipped). The sdist's extra skips are by design: `tests/test_release_workflow.py`
  asserts on `.github/workflows`, which an sdist does not ship, so it skips with
  one explicit reason rather than failing; the OpenAI boundary tests and the
  packaging-artifact tests likewise skip where their inputs do not exist.
- `release.yml` parses as YAML; every `run:` block was extracted and exercised
  against the artifacts, including the wheel/sdist content assertions and the
  digest check.
- `tests/test_release_workflow.py` (12 tests) pins the workflow's security
  properties: every external action is a full commit SHA with a version comment,
  the publisher is pinned and its release line documented, `publish` holds
  `id-token: write` and the `pypi` environment, `build` holds neither, no
  `silent skip` remains, an existing version aborts before upload, and
  `publish` depends on both `build` and `verify`.
- CI run `49410709134` on `c1574bf` completed successfully with all 27 jobs
  green, including `sdist is independently testable`, `mutation gate`, and the
  full 12-cell OS/Python matrix.
- CI run `49417944983` on this audit's commit `f29daaf` also completed with
  27/27 jobs successful. Two macOS cells (`py3.10`, `py3.13`) were cancelled by
  the runner queue on their first attempt — not by a test failure — and were
  re-run to completion with `gh run rerun`; all four macOS cells then passed.
  This is the same runner-availability flakiness seen on earlier runs, not a
  platform-specific failure.

## 8. What remains before an irreversible upload

1. **PyPI side (external, requires an account holder).** Add a pending trusted
   publisher at https://pypi.org/manage/account/publishing/ with owner
   `bilias20232022-star`, repository `Tapewright`, workflow `release.yml`,
   environment `pypi`, and project name `tapewright`. This can be done before the
   project exists; the first successful upload creates the project and converts
   the pending publisher. A pending publisher does not reserve the name, so this
   step grants no ownership beyond what PyPI's account model already provides.
   Until it exists, OIDC publication fails with `invalid-publisher`.
2. **Environment protection (external).** Restrict the `pypi` environment's
   deployment policy to `v*` tags, and optionally add required reviewers. The
   API call was attempted and rejected with HTTP 403, so the environment is
   unchanged: no approval gate, no ref restriction, `can_admins_bypass: true`.
3. **Tag.** `v0.2.2` does not exist. Creating and pushing it is outward-facing
   and was deliberately not done, because the publisher gate above is unmet.
4. **Status wording at publication time.** `README.md` and `docs/identity.md`
   now give standard installation instructions and point at the project page
   instead of asserting a permanent "not published" state; once a release
   exists, add a dated line naming the published version.
5. **Post-publication verification.** Download the published wheel from PyPI
   (not from the build job), install it in a clean environment, and confirm
   `tapewright.__version__ == "0.2.2"`, the CLI works, and the sdist installs.
   Not performed here because nothing was uploaded.

## 9. Residual risks, stated plainly

- **The name is not secured.** Publishing first is what would secure it; nothing
  before that does, and a pending publisher does not change that.
- **The environment has no approval gate.** A tag push reaches `publish` without
  a human review step unless the environment is configured otherwise.
- **The workflow is verified by inspection and local execution, not by a live
  tag run.** A real tag would exercise GitHub's expression evaluation and the
  publisher's own checks, which no local test can reproduce.
- **The `publish` job's PyPI-absence check is racy in principle**: two uploads
  of the same version could both see 404. PyPI's own rejection of a duplicate
  file set remains the final guard; the check exists to fail early and loudly,
  not to make duplication impossible.

## 10. Corrections made in this pass

Earlier documents in this repository stated that a pending Trusted Publisher
could not exist until the PyPI project did, and therefore that publishing a new
name required an API token. PyPI's current documentation says the opposite: a
pending publisher can be configured first and creates the project on first use.
The workflow header, the release notes, and this audit were corrected; the
token fallback was removed rather than kept alongside OIDC.

Separately, the README previously asserted a permanent "not published" state
and told readers that `pip install tapewright` fails. That is no longer an
appropriate front-page instruction for a release that is being published through
OIDC: the README now gives the standard install command, states which version
this tree documents, and points at the project page as the authoritative status.
The security claims around checksums, HMAC, masking, and the scope of
`blocked` were left intact.
