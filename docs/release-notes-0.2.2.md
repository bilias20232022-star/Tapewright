# tapewright 0.2.2 — release notes

**Status: prepared; publication is executed by the `release` workflow from the
`v0.2.2` tag.** This file is the source for the GitHub release notes. It contains
no claim that anything has been uploaded; the packaging and publication gates
are recorded in
[`docs/audit/release-engineering-audit-2026-12-14.md`](audit/release-engineering-audit-2026-12-14.md)
and the release report.

**Publication status (2026-12-15):** the first production attempt built and
verified the artifacts, then the publish job failed before any file was accepted
by PyPI. The tag was not moved or recreated; see
[`docs/release/0.2.2-release-report.md`](release/0.2.2-release-report.md) §H–§K.

`0.2.2` closes the defects found by the independent adversarial audit of `0.2.1`,
plus a fifth disclosure path found while fixing them, and three further defects
that a second, phase-scoped pass rated P0 — two of them reachable from
untrusted recorded content. There are no new features, no new runtime
dependencies, and no public API change.

## Security

- **A generated patch could rewrite `.git/` and execute code (Critical).** `.git`
  was an ordinary directory under the workspace, so a model-authored diff could
  add `core.fsmonitor` or `core.hooksPath` to `.git/config`, install
  `.git/hooks/pre-commit`, or repoint a linked worktree's `gitdir` file — code
  execution on the next Git invocation. Any path component named `.git`, `.hg`,
  `.svn`, `.bzr` or `.jj` (case-folded, both separators) and `.gitmodules` is
  now refused before parsing and re-checked immediately before each rename.
  `.github` and other dot-directories are unaffected. Proven against real
  repositories and real `git commit` in `tests/test_unidiff_vcs_metadata.py`.
- **Userinfo redaction was quadratic (High).** The previous regular expression
  retried a greedy word-run at every start position, so 32 KB of word characters
  cost 3.4 s and 64 KB cost 14 s on every record, load, `lint` and `scrub` — a
  denial of service on untrusted recorded content. A single-pass scanner now
  does the same job: 32 KB takes about 5 ms, 256 KB about 41 ms, with no case in
  40,000 fuzzed inputs where it masks less than the old pattern.
- **Multi-file patches were not transactional (High).** A failure writing the
  second file left the first rewritten, contradicting the all-or-nothing claim;
  modes were reset to `0600`; `/dev/null` could be created as a real path and
  overwrite an existing file; and FIFOs and directories were accepted as
  targets. `apply_patch` now validates every target, stages every output before
  the first replacement, preserves modes, refuses non-regular targets, requires
  an exact sentinel match, and restores earlier files from backups when a later
  replacement fails — naming what could not be restored if the rollback itself
  fails. Crash atomicity is explicitly **not** claimed: there is no journal and
  no fsync barrier, and `os.replace` is atomic per file, not across files.
- **Secret previews leaked characters (High).** A preview returned
  `ab***ef` for values between 7 and 32 characters, contradicting its own
  docstring. For a seven-character secret that left three characters hidden. A
  finding now reports the JSON path and the length only; the only characters
  that can appear are a published issuer prefix from a literal allowlist.
- **A content oracle in `PatchError`.** A refused patch quoted both lines it
  compared, so a model could aim a deliberately wrong hunk at any line of any
  file the patch named and read the real line back out of the error. Messages
  now carry the file, the line number and the *shape* of the mismatch, never
  either line; `UnicodeDecodeError`, whose `.object` holds the whole file
  buffer, is converted to a `PatchError` with the buffer kept outside the
  `except` block.
- **A refused patch created directories inside `.git`.** Staging created parent
  directories before the write-phase recheck refused the target. The target and
  every directory about to be created are now validated before the first
  `mkdir`, against the resolved path.
- **A failed transaction left empty directories behind.** `mkdir(parents=True)`
  reports nothing about the intermediate directories it created. The transaction
  now records exactly the directories it created and removes those on failure —
  newest first, only while empty, never through a symlink, never one that
  existed before. A directory another process has filled is kept deliberately.
- **A failed transaction dropped permissions.** A rollback that recreated a
  deleted file was leaving it at the process default mode rather than the mode
  it had; the mode is now restored explicitly.

## Fixed

- **URL query-string credentials were invisible to `scrub` and `lint`.** A key in
  `?api_key=…` is inside a string, under no sensitive key, and matches no vendor
  prefix, so it survived both commands — and `lint` then reported the file as
  `ok`. Both now share one rule over an explicit parameter allowlist, covering
  repeated parameters, fragments, userinfo, percent-encoding, URL-in-URL nesting
  and URLs embedded in prose or JSON strings. Innocent parameters (`keys`,
  `keyword`, an empty `api_key=`) are left untouched.
- **`scrub` on a symlink orphaned the real file.** `os.replace` replaces the link,
  not its target, so scrub reported success while the secret stayed on disk at
  the original path. `scrub` now refuses a symlinked cassette — or one inside a
  symlinked directory — with exit 1, leaving link and target untouched. Reading
  through a link is still allowed.
- **`fully_replayed` was true when a recorded call was skipped.** It now means
  non-vacuous, every invoked call replayed, nothing executed live, nothing
  unmatched, nothing failed, *and* the recording fully consumed. The report
  exposes `entries`, `consumed`, `unconsumed`, `unconsumed_names`,
  `all_invoked_calls_replayed` and `all_recorded_calls_consumed`; a summary now
  reads `1 tool call(s): 1 replayed, 0 executed, 1 not replayed`.
- **A cache-miss message printed request content.** Up to 240 characters of raw
  request JSON reached stderr with only `authorization` redacted, so a credential
  in a URL query string was printed in full. The message now reports endpoint,
  item counts and step.

## Changed

- `verify`, `lint`, `sign` and `scrub` keep their existing behaviour; recovery is
  reachable only through the new command, which no other path calls.
- `Interaction` gained an optional `sensitive_key_unkeyed` field, written only
  when true, so existing cassettes stay byte-identical.
- The `README` no longer tells readers to `pip install tapewright`; the package is
  not on PyPI yet and the command would fail.

## Tests

`scripts/mutation_check.py` re-introduces each closed defect and asserts its
regression suite fails; all mutations are detected and the script verifies the
working tree is unchanged afterwards. New suites include
`test_preview_secret_leak.py`, `test_query_string_redaction.py`,
`test_replay_completeness.py`, `test_scrub_symlink_security.py` and
`test_cli_secret_non_disclosure.py`.
