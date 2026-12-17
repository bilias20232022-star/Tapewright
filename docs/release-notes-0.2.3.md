# `tapewright` 0.2.3 — release notes

**Status:** release candidate prepared; no `v0.2.3` tag has been created and
nothing has been uploaded to PyPI. Tag creation and publication require a
separate, explicit authorization from the repository owner.

## Highlights

- `commit(mode="once")` now honours its documented contract: it writes a
  cassette only when the file does not already exist, and never replaces an
  existing recording.
- The release pipeline uploads distributions only. A digest manifest next to
  the wheel and sdist no longer reaches the upload step — the failure mode that
  left an empty project row on PyPI after the `v0.2.2` publication attempt.

## Fixed

- **`commit(mode="once")` could overwrite an existing cassette.** The mode was
  mapped to `record` before any existence check, so a second `commit(mode="once")`
  against a path that already held a recording silently replaced it with a longer
  one, discarding the earlier steps from the file. Exact impact: anyone relying
  on `once` as a write-once guard lost the original recording without warning.
  The corrected behaviour is: if the cassette file exists, it is left
  byte-for-byte untouched, the pending interactions are dropped rather than
  merged, and `commit` returns `None`. Regression coverage:
  `tests/test_core.py::test_commit_once_does_not_overwrite_an_existing_cassette`
  (passes with the guard, fails without it).

## Reliability and security

- No user-facing security behaviour changed in this release. The redaction,
  integrity (SHA-256 checksum and optional HMAC-SHA256), key-handling and
  filesystem-safety properties are unchanged from `0.2.2`.
- The one runtime correction above is a data-loss fix: `once` mode is now safe
  against accidental replacement of an existing recording.

## Developer and release engineering

These changes affect repository automation, not the installed package:

- The `publish` job of `.github/workflows/release.yml` now verifies
  `dist/SHA256SUMS`, stages exactly one wheel and one sdist into a rebuilt
  `dist-publish/` directory (failing closed on missing or duplicate
  distributions), re-verifies the copied bytes against the manifest, and
  uploads from that isolated directory. The digest manifest is never handed to
  twine, which would reject it as `InvalidDistribution` after the OIDC
  exchange had already taken place.
- Behavioural regression tests execute the staging script itself and pin the
  failure modes: stale staging contents must not survive, missing or duplicate
  distributions must fail before any upload, and a tampered or zeroed manifest
  must be rejected (`tests/test_release_workflow.py`).
- CI matrix (three operating systems × four Python versions, P0 suites,
  mutation gate, lint/types/packaging) is unchanged.

## Compatibility

- **Python support:** unchanged; CPython 3.10–3.13 (and the same interpreter
  range as `0.2.2`).
- **Public API:** no changes. The corrected `once` behaviour conforms to the
  contract that was always documented; code that depended on the overwrite
  behaviour was relying on a defect.
- **Cassette schema:** unchanged. Cassettes written by `0.2.2` load unchanged;
  cassettes written by `0.2.3` load under `0.2.2`.
- **Dependencies:** unchanged. Zero runtime dependencies; the `live` and `dev`
  extras are unchanged.
- **Known behavioural implications:** `commit(mode="once")` on an existing
  cassette now returns `None` instead of a path, and drops the pending
  interactions.

## Migration

None required. No breaking changes, no schema migration, no configuration
changes. The only observable difference is the corrected `once`-mode behaviour
described above.

## Historical publication note

- The `v0.2.2` tag exists (pointing at `1cf7467`), but `0.2.2` was **not**
  published to PyPI: the tag-triggered release run built and verified its
  artifacts and then failed in the publish step before any file was uploaded.
- As of this writing, `https://pypi.org/pypi/tapewright/json` returns 404 and
  the simple index for `tapewright` is an empty project record with zero
  distribution links — an empty record is not a publication and does not
  reserve the name.
- `0.2.3` is therefore prepared as the proposed first successful publication of
  the `tapewright` name. Whether and when to cut `v0.2.3` and authorize the
  publication is the owner's decision, separate from this preparation.
