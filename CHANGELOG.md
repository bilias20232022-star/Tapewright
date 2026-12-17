# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3] — 2026-12-17

The next patch release after `0.2.2`. The `v0.2.2` tag exists, but that version
was never uploaded to PyPI — the tagged release run failed in its publish step
before any file was accepted — so `0.2.3` is prepared as the first version this
project intends to publish. No `v0.2.3` tag exists yet; tag creation and
publication remain a separate, explicitly authorized step.

### Fixed
- **`commit(mode="once")` no longer overwrites an existing cassette.** The mode was
  mapped to `record` before the existence check, so a tape that already had a
  recording was replaced by a longer one — contradicting the documented contract
  ("written only if it did not exist") and discarding the earlier steps from the
  file. An existing path is now left byte-for-byte untouched and the pending
  interactions are dropped rather than merged. Covered by
  `tests/test_core.py::test_commit_once_does_not_overwrite_an_existing_cassette`,
  which fails against the previous behaviour.

### Release engineering
- **The publish step uploads distributions only.** Twine rejects the
  `SHA256SUMS` digest manifest as `InvalidDistribution`, and because that check
  runs after the OIDC exchange it left an empty `tapewright` project row on PyPI
  behind. The publish job now verifies `dist/SHA256SUMS`, recreates a
  `dist-publish/` staging directory, fails closed unless the build produced
  exactly one wheel and one sdist, re-verifies the copied bytes against the
  manifest, and points the upload action at that directory. Covered by
  behavioural tests in `tests/test_release_workflow.py` (stale staging contents,
  missing or duplicate distributions, and tampered or zeroed manifests must fail
  before any upload). This hardens repository automation only; the installed
  package is unaffected.

### Documentation
- Historical source audit of `v0.2.0` (`docs/audit/v0.2.0-historical-audit.md`).
- Release-readiness assessment for this version (`docs/release/0.2.3-readiness.md`).

## [Unreleased] — Phase 4.11 concurrency and classification remediation

Fixes the two findings the Phase 4.10 independent audit left open, and corrects a
claim in the 4.9 entry. Not tagged and not published.

### Security
- **F-48-02: secret classification is no longer caller-supplied.** The flag was a
  `compare=False` dataclass field, so `dataclasses.replace(i, secret_bearing=False)`
  produced an object that compared *equal* to the genuine one; a userinfo request
  recorded with it went to the unkeyed path and a second caller could be served the
  first caller's response. `secret_bearing` is now a read-only property derived from
  the captured request (decoded URL userinfo, credential headers, and a declared
  flag honoured only in the stricter direction). Identities additionally carry a
  tamper-evident seal so a post-construction edit of that evidence is *detected*,
  and `record` cross-checks the identity against the request it is about to write.
  The boundary is documented in `docs/security.md`, including the residual that a
  caller who recomputes the seal is inside the trust boundary by definition.

### Fixed
- **F-48-04: `ToolLedger` admission could deadlock indefinitely.** A non-reentrant
  `threading.Condition` was acquired with an unbounded `with` statement *before* the
  documented `timeout` was armed, so four public routes hung forever: a nested
  `begin_transition`, `call()` inside a transition, `set_mode()` inside a
  transition, and a `mode_provider` that transitioned while `call()` read the mode.
  Every acquisition now detects same-thread re-entry and raises
  `ReentrantTransitionError` immediately, and the remaining acquisitions are
  bounded. `mode_provider` and `epoch_provider` no longer run while the admission
  lock is held, so a callback that touches the ledger cannot deadlock its caller.
  Configured `transition_timeout` now bounds the lock acquisition as well as the
  state waits.

### Fixed
- **Malformed cassettes fail as cassettes, not as tracebacks.** `Cassette.load`
  now rejects a non-object `body` (previously `body: []` loaded as an empty
  cassette and `body: "x"` raised `AttributeError`), a non-list
  `interactions`/`tool_calls` field, and a non-object `meta` (previously dropped
  silently). `inspect` and `diff` no longer crash on a request body that is a
  list, and `sign --check` refuses JSON that is not a tapewright cassette instead
  of reporting it as unsigned or raising `AttributeError`.
- **The HTTPX adapter preserves non-JSON responses.** A plain-text, binary or
  JSON-array body was stored as `{"raw_text": ...}` and replayed as
  `application/json`; it is now stored base64-encoded with its media type, so
  replay returns the original bytes and `content-type`.
- **The test decorator restores the recorded request shape.** A rebuilt default
  client kept `api_style="responses"` and the default base URL, so a cassette
  recorded in chat style (or against a proxy) could never match its key and
  replayed with `CacheMissError`. `api_style`, `base_url` and `server_side_state`
  now come from the cassette's provenance (which records the latter two).
- **Appending to a signed cassette no longer drops its MAC.** A rewrite
  recomputes the checksum, so `save()` now re-signs when `TAPEWRIGHT_MAC_KEY` is
  set and refuses — rather than silently downgrading the file to checksum-only —
  when it is not.
- **Bare username userinfo is masked.** `https://alice@host/x` carries the wire
  credential `alice:` (RFC 7617 sends it with an empty password), the same
  octets `https://alice:@host/x` produces; it was left verbatim and reported no
  finding. It is now masked and reported like any other userinfo.
- **Hunk headers are validated against the patch body.** `new_start` was parsed
  and never checked, so `@@ -1,1 +99,1 @@` applied at line 1. Placement still
  follows the old side, but a header whose new-side position contradicts the
  carried lines (and git's running line-count delta) is refused.
- **Tool arguments may arrive already parsed.** `json.loads` on a dict raised
  `TypeError` out of the `tool_call` loop; a dict is now used directly and a
  non-object payload is reported to the model as an invalid-arguments result.

### Changed
- `ToolLedger` evaluates the mode *before* taking the admission lock. A
  `mode_provider` that changes mode is now supported rather than deadlocking; a
  `mode_provider` that *transitions* by calling `begin_transition` is rejected.

## [Unreleased] — Phase 4.9 credential-identity remediation

Fixes the findings of the independent Phase 4.8 adversarial audit. Not tagged and
not published; it remains open for a separate Phase 4.10 review.

### Security
- **F-48-01 (Critical): URL userinfo did not participate in request identity.**
  `_canonical_authority` parsed the userinfo and set `secret_bearing`, then dropped
  it, so a keyed fingerprint over `https://alice:pw@host/` and
  `https://bob:pw2@host/` was identical. Reproduced end-to-end: a `GrokClient`
  with the *same* `api_key` but bob's proxy userinfo replayed alice's private
  response with the network disabled. The credential now reaches the keyed HMAC
  as a fourth component under its own domain label
  (`tapewright/credential-userinfo/v1`), in the **decoded** form RFC 7617 and
  `httpx` actually authenticate with. Userinfo remains absent from the stored
  request, from provenance, from `lint`/`scrub` output and from exceptions.
- **F-48-03 (Medium): a replay key made a legacy ambiguous cassette replayable.**
  The guard asked only `replay_key_from_env() is None`, so *any* configured key
  turned "this old fingerprint is untrustworthy" into "serve it". A key cannot
  retroactively authenticate a fingerprint computed without one — the credential
  it would cover was destroyed at record time. The refusal is now unconditional
  and raises `LegacyCassetteAmbiguousError` (a `ReplayKeyRequiredError`, so
  existing handlers still work). Ordinary legacy cassettes still replay.
- **F-48-02 (Low reachability, cross-tenant impact) — *not* fixed by this entry.**
  The 4.9 change made the *keyed* credential component derive from
  `credential_userinfo` rather than from the flag. It did **not** close the unkeyed
  path, and this entry originally claimed it did. The Phase 4.10 audit showed a
  forged `secret_bearing=False` still recorded a userinfo request unkeyed and still
  served one caller's response to another. Superseded by Phase 4.11 below; the
  false claim is recorded here rather than deleted so the changelog does not read
  as though the guarantee was never broken.

### Documentation
- **F-48-05:** `README.md` claimed "a client that only sets an `Authorization`
  header" needs no replay key. That was false on both surfaces (core `record` and
  `HttpxRecorder` both raise `ReplayKeyRequiredError`). Replaced with an explicit
  list of what does and does not need a key, plus sections on URL userinfo, on why
  setting a key does not repair a legacy cassette, and on key rotation.
- `docs/design/replay-fingerprints.md` documents the credential component, the
  decoded-userinfo rule and the legacy migration table.

### Tests
- 58 new behavioural tests across `tests/test_userinfo_identity.py`,
  `tests/test_userinfo_grok_identity.py`, `tests/test_userinfo_httpx_adapter.py`
  and `tests/test_legacy_fingerprint_safety.py`. The Grok and HTTPX tests record
  against a real local server, stop it, and replay with a transport that raises on
  any network access; every "different credential misses" assertion is paired with
  a same-credential baseline so it cannot pass vacuously.
- Mutation gate extended 60 -> 70 with ten targeted controls for this remediation.

## [Unreleased] — Phase 4.1 security corrections

Resolves the seven findings from the Phase 4 audit of PR #10. The audit concluded
REQUEST CHANGES; every finding is addressed here with a regression test that is
proven to fail against the old code. Full evidence:
[`docs/audit/phase-4.1-remediation.md`](docs/audit/phase-4.1-remediation.md).

This release is **not** tagged or published. It remains open for independent
review.

### Security
- **N6 (High, release-blocking): replay returned another request's answer.** The
  unkeyed cache key hashed the *redacted* request, so `api_key=AAA` and
  `api_key=BBB` produced one key; replaying BBB matched AAA's interaction and
  returned AAA's response with a success status, and `lint` reported `ok`.
  Recording such an interaction now requires a replay key and is refused without
  one; replay of a previously written one refuses *before* consuming anything;
  `lint` fails at default strictness. Authentication headers and secrets inside
  longer prose are exempt, so ordinary recordings are unaffected. See
  [`docs/design/replay-fingerprints.md`](docs/design/replay-fingerprints.md).
- **N1 (High): a credential-bearing key was treated as a field name.** A key such
  as `https://…?api_key=my-api-secret` was classified as the *name* of a
  sensitive field, so the key was kept and only its value masked — the secret
  survived record → lint → scrub → replay while lint called the file clean. Keys
  are now split by shape; data is masked wholesale, field names behave as before.
- **N2 (High): provenance escaped the URL policy.** userinfo inside a
  percent-encoded nested URL was never visited and an opaque fragment was never
  inspected. Both are now handled by the one shared policy — nested encoding is
  unwrapped two layers, anchors and SPA routes keep their shape, and prose such as
  `issue #42` is untouched.
- **F-11 residual (High): a held `ToolLedger` executed live tools during replay.**
  A handle obtained while recording and used after `set_mode("replay")` ran the
  live tool and reported a live hit. It now raises `StaleLedgerError` before any
  tool body runs; the tape's mode is read through a provider and guarded by an
  epoch bumped on every switch.

### Added
- **`tapewright recover`** — the only command that recomputes a cassette
  checksum, for accepting a *deliberate* edit. It separates corruption,
  tampering, deliberate edits and a wrong key; requires `--reason`, a distinct
  `--output` and `--acknowledge-unauthenticated`; drops a MAC that does not
  verify; refuses a body edited after signing unless `--accept-tampering`; writes
  atomically and validates its own output. Design:
  [`docs/design/cassette-recovery.md`](docs/design/cassette-recovery.md).
- `TAPEWRIGHT_REPLAY_KEY` is documented in the README with its behaviour,
  portability, migration path and the reason it is an HMAC rather than a bare
  hash.

### Fixed
- **N3 (High): the documented recovery path did not work.** Both the hint and the
  docs said to delete the checksum and run `sign`, and `sign` refused a cassette
  without a checksum. The hint now names `recover`.
- **N4 (Low–Med): `sign` attested to a stale checksum.** It accepted any document
  with a `checksum` string and, for a stale one, wrote a fresh MAC, exited 0 and
  printed "signed" while `verify` then reported CORRUPT. It now validates
  structure, verifies the stored checksum against the body, refuses stale and
  tampered documents, never recomputes a checksum, and prints success only after
  the written file re-verifies.
- **N5 (Med): six working `openai` releases were excluded.** The constraint is now
  `!=1.99.0`. Verified per release (1.66.0 floor, 1.98.0, 1.99.0 broken, 1.99.1,
  1.99.2, 1.99.9, 2.0.0) and measured in CI for all eight boundary versions,
  including an assertion that 1.99.0 is still broken.

### Changed
- `verify`, `lint`, `sign` and `scrub` keep their existing behaviour; recovery is
  reachable only through the new command, which no other path calls.
- `Interaction` gained an optional `sensitive_key_unkeyed` field, written only
  when true, so existing cassettes are byte-identical.

## [0.2.2] — 2026-12-11

Closes the four defects found by the independent adversarial audit of 0.2.1, plus a
fifth disclosure path found while fixing them, and three further defects (F-01,
F-06, F-09) that a second, phase-scoped pass rated P0 — two of them code
execution and a denial of service reachable from untrusted recorded content. No
new features, no new dependencies, and no public API change.

### Security
- **F-01 (Critical): a generated patch could rewrite `.git/` and execute code.**
  `.git` was an ordinary directory under the workspace, so a model-authored diff
  could add `core.fsmonitor`/`core.hooksPath` to `.git/config`, install
  `.git/hooks/pre-commit`, or repoint a linked worktree's `gitdir` file — code
  execution on the next Git command. Any path component named `.git`, `.hg`,
  `.svn`, `.bzr` or `.jj` (case-folded, both separators) and `.gitmodules` is
  now refused before parsing, and re-checked immediately before each rename.
  `.github` and other dot-directories are unaffected. Proven against real
  repositories and real `git commit` in `tests/test_unidiff_vcs_metadata.py`.
- **F-06 (High): userinfo redaction was quadratic.** The regular expression
  retried a greedy word-run at every start position, so 32 KB of word characters
  cost 3.4 s and 64 KB cost 14 s on every record, load, `lint` and `scrub` — a
  denial of service on untrusted recorded content. Replaced with a single-pass
  scanner whose character classes match the old pattern exactly; 32 KB is now
  5 ms and 256 KB is 41 ms, with zero cases (out of 40 000 fuzzed inputs) where
  the new scanner masks less. `tests/test_redact_complexity.py` measures the
  scaling in a child process and counts `str.find` positions.
- **F-09 (High): multi-file patches were not transactional.** A failure writing
  the second file left the first rewritten, contradicting this document's
  all-or-nothing claim; modes were also reset to `0600`, `/dev/null` could be
  created as a real path and overwrite an existing file, and FIFOs and
  directories were accepted as targets. `apply_patch` now validates every target,
  stages every output before the first replacement, preserves modes, refuses
  non-regular targets, requires an exact sentinel match, and restores earlier
  files from backups when a later replacement fails — naming what could not be
  restored if the rollback itself fails. Crash atomicity is explicitly *not*
  claimed (no journal/fsync). `tests/test_unidiff_transaction.py` injects faults
  into the real `os.replace`/`os.fdopen`/`unlink` calls.
  The first Windows matrix run after this fix was red: a read-only destination
  cannot be replaced there (`WinError 5`) and a read-only temp cannot be
  unlinked, so the mode is now deferred until after the rename instead of being
  put on the staged file; and a rollback that recreates a deleted file was
  leaving it at the process default mode rather than the mode it had. Both are
  covered by tests that fail against the unfixed code, and the P0 suite and its
  skip audit now run on Windows as well as Linux.
- **A-01 (High): secret previews leaked four characters.** `_preview` returned
  `ab***ef` for any value between 7 and 32 characters, contradicting its own
  docstring ("never the value itself"). For a 7-character secret that left three
  characters hidden — 36³ candidates. A finding now reports the JSON path and the
  length only. The only characters that can appear are a published issuer prefix
  from a literal allowlist (`sk-proj-*`, `ghp_*`, `AIza*`, `AKIA*`, …). Nothing is
  inferred from an unrecognised value.
- **A-01b: `CacheMissError` printed raw request JSON.** Found during this work, not
  in the prior report. Up to 240 characters of recorded request content went to
  stderr with only the `authorization` header redacted, so a credential in a URL
  query string was printed in full. It now reports endpoint, item counts and step.
- **A-02 (Medium): credentials in URL query strings were invisible.** A key in
  `?api_key=…` survived `scrub`, and `lint` then reported the file as `ok`. Both
  commands share one new rule over an explicit parameter allowlist, covering
  repeated parameters, fragments, userinfo, percent-encoding, URL-in-URL nesting,
  and URLs embedded in prose or JSON strings. Innocent parameters are preserved.
- **A-04 (Medium): `scrub` on a symlink orphaned the real file.** `os.replace`
  replaces the link, not its target, so scrub reported success while the secret
  stayed on disk at the original path. `scrub` now refuses a symlinked cassette —
  or one inside a symlinked directory — with exit 1, leaving link and target
  untouched. Reading through a link is still allowed.

- **A content oracle in `PatchError`, found by the Phase 3.1 audit (pre-existing,
  not introduced by this release, but fixed here).** A refused patch quoted both
  lines it compared: `cannot remove line 2 of c.txt: expected 'WRONG_GUESS',
  found 'DB_PASSWORD=…'`. `apply_patch` consumes model-authored diffs, so a model
  could aim a deliberately wrong hunk at any line of any file the patch may name
  and read the real line back out of the error — no safety check had to fail, the
  disclosure happened in the diagnostic after every check had correctly refused
  the write. Messages now carry the file, the line number and the *shape* of the
  mismatch and never either line. `UnicodeDecodeError`, whose `.object` holds the
  whole file buffer, is converted to a `PatchError` with the read kept outside
  the `except` block so the buffer is not reachable through `__context__` either.
  `tests/test_patch_error_non_disclosure.py` walks a file line by line and
  searches `str()`, `repr()`, `args`, the cause/context chain, the formatted
  traceback, CLI stderr and `grok.fix()`'s propagated error for a unique marker.
- **A refused patch created directories inside `.git` (F-01 residue).** Staging
  created parent directories before the write-phase recheck refused the target,
  so `alias/newdir/f.txt` with `alias` → `.git` left `.git/newdir` behind (and at
  greater depth `.git/a/b/c`, `.git/objects/evil`, `.git/worktrees/x`). No file
  was written, but the metadata directory was modified. The target and every
  directory about to be created are now validated before the first `mkdir`,
  against the resolved path; the recheck immediately before each rename remains.
  `tests/test_unidiff_vcs_metadata.py` compares whole trees, directories
  included.
- **A failed transaction left empty directories behind, contradicting this
  document.** "A staging failure leaves the tree untouched" was false:
  `mkdir(parents=True)` reports nothing about the intermediate directories it
  created. The transaction now records exactly the directories it created and
  removes those on failure — newest first, only while empty, never through a
  symlink, never one that existed before. A directory another process has filled
  is kept, and that is the intended outcome rather than a retry case. The
  file rollback runs first, because a directory still holding a file awaiting
  restoration cannot be removed.

### Changed
- **A-03 (Medium): `fully_replayed` distinguishes replayed calls from unconsumed
  recordings.** It was true when an agent skipped a recorded call entirely. The
  report now exposes `entries`, `consumed`, `unconsumed`, `unconsumed_names`,
  `all_invoked_calls_replayed`, `all_recorded_calls_consumed` and `vacuous`;
  `fully_replayed` requires all of them. `digest()` and `summary()` include the new
  fields, and a summary now says `1 not replayed`.
- Backward compatible: a hand-built `LedgerReport(calls=…, replayed=…, executed=…)`
  still works; the consumption fields default to "not tracked" rather than silently
  claiming completeness.

### Tests
- `scripts/mutation_check.py` re-introduces each closed defect and asserts its
  regression suite fails. All six mutations are detected, and the script verifies
  the working tree is unchanged afterwards. A mutation that is not detected fails
  the script, so it can gate a release.
- New suites: `test_preview_secret_leak.py` (65), `test_query_string_redaction.py`
  (39), `test_replay_completeness.py` (16), `test_scrub_symlink_security.py` (18),
  `test_cli_secret_non_disclosure.py` (7).

## [0.2.1] — 2026-12-11

Security and correctness remediation. No new features; the public API is
unchanged except where noted below.

### Security
- **Tool exceptions leaked credentials into cassettes.** `ToolLedger._execute`
  recorded `error=str(exc)` without redaction, so an upstream 401 that quoted the
  API key, or a URL error embedding it, wrote the key to disk. Exception text now
  passes through the same redactor as every other recorded string, including
  chained causes.
- **`Cassette.load()` performed no redaction.** A cassette recorded before a rule
  existed, or hand-edited, replayed its secrets into a running process. Loading
  now scrubs interactions, metadata and tool calls, as defence in depth.
- **`tapewright scrub` ignored tool calls**, so the documented "scrub a cassette
  before committing it" workflow skipped exactly the results most likely to hold
  customer data. Scrub now covers `body.tool_calls`, re-scans the file after
  writing, and writes atomically. `--check` reports without writing.
- **`tapewright lint` only looked at text.** A credential under a sensitive key but
  matching no pattern passed. Lint now walks document structure, and
  `--fail-on any` makes findings fail CI (exit 1).
- **Scrub and lint reports echoed the secrets they found.** `_preview()` printed
  the first 31 characters of a detected value into stdout, which lands in CI logs.
  It now prints length and shape only.
- **The structural key vocabulary missed camelCase and hyphenated spellings.**
  `apiSecret`, `secretKey`, `privateKey`, `AccessKey`, `x-auth-token` and
  `mac_key` all passed through. Keys are now folded for case, `_` and `-`, with a
  short credential-suffix list, and a test pins that real body fields
  (`max_output_tokens`, `total_tokens`) are untouched.
- **A redaction marker suppressed further findings.** `_masked()` accepted any
  string containing `[REDACTED]`, so a value scrub had already proven still held a
  second credential passed lint. It is now an exact match, and a structure counts
  as masked only when every leaf is.

### Changed
- **`LedgerReport.fully_replayed` is now a real guarantee.** It previously meant
  "some calls replayed"; a run where one call replayed and five executed was
  reported as fully replayed. It is now `calls > 0 and replayed == calls and
  executed == 0 and not unmatched and not failed`. `LedgerReport.failed` exposes
  failed call names, and `digest()`/`summary()` include them.
- **Strict MAC mode rejects a signed-but-unverified cassette.**
  `TAPEWRIGHT_REQUIRE_MAC=1` checked that a MAC was *present*, not that it could be
  *checked*; with no `TAPEWRIGHT_MAC_KEY` set, `tapewright verify` printed
  "signed, not verified" and exited 0. Integrity states are now explicit
  (unsigned, unverified, authenticated, forged, unsupported) and strict mode
  requires authentication. Lenient mode still tolerates an uncheckable MAC.
- **Every request states its retention posture.** The tool-calling path omitted
  `store`, and the continuation sent `previous_response_id` without it. Since
  `store` defaults to **true** with 30-day retention upstream, omitting it opted
  *into* retention on exactly the requests carrying a user's tool results.
  `GrokClient(server_side_state=...)` now selects `"client"` (default: `store:
  false`, full transcript resent) or `"previous_response_id"` (`store: true`,
  only tool outputs resent). Retention is documented in `docs/security.md`.

### Fixed
- The README quickstart showed the wrong default mode relative to `config.py`.
- Doc contradictions about what a checksum proves (`docs/security.md`, ADR 0002).

### Tests
- Eight permanent regression suites, each verified to fail against `062a59e`:
  `test_tool_exception_redaction`, `test_cassette_load_redaction`,
  `test_cli_scrub_tools`, `test_cli_structural_lint`,
  `test_ledger_replay_invariants`, `test_http_retry_safety`,
  `test_hmac_strict_verification`, `test_privacy_configuration`.

## [Unreleased]

### Added
- **Tool execution recording and replay** (`tapewright.tools`). Replay now
  reproduces tool *results* instead of re-running tool *bodies*, so a replayed
  agent cannot repeat an external side effect. Includes failure replay, result
  projection with honest warnings, sealed ledgers, and audit heuristics.
- **Behavioural diff** (`tapewright.diff`, `tapewright diff`). Compare two
  recordings and report changed model text, changed tool arguments, changed
  results and changed call sequences, ignoring volatile metadata.
- **`tapewright tools`** — list recorded invocations and audit them; `--strict`
  for CI, `--json` for artifacts.
- **`AmbiguousRequestError`** and `retry_uncertain` / `TAPEWRIGHT_RETRY_UNCERTAIN`.
- **Authenticated cassette integrity** (`tapewright.integrity`): optional
  HMAC-SHA256 over the checksum via `TAPEWRIGHT_MAC_KEY`, `TAPEWRIGHT_REQUIRE_MAC`,
  and a `tapewright sign` command. `tapewright verify` now reports whether a
  cassette is *authenticated* as a separate question from whether it is intact.

### Fixed
- **Documentation overclaimed what a checksum proves.** `docs/security.md` and
  ADR 0002 described the SHA-256 body checksum as protection against forgery. It
  only defeats an editor who forgets to update it. The docs now separate
  corruption detection, integrity, authentication and provenance, and a test
  demonstrates the gap the HMAC closes.
- `docs/identity.md`, `.github/workflows/release.yml`, and a `tools`/`diff`
  section in the README.

### Changed
- **Retries no longer repeat a POST whose outcome is unknown.** A read timeout or
  a connection lost mid-response may mean the request already executed and was
  billed; it now raises `AmbiguousRequestError` after one attempt instead of
  retrying blindly. Failures where nothing was sent (connection refused) are
  still retried, as are explicit 429/5xx/408/409/425 answers.
- Cassette **schema 2** adds `body.tool_calls`. Schema 1 cassettes still load and
  replay model interactions unchanged; a tool call against one is refused rather
  than executed.
- The README no longer tells readers to `pip install tapewright`; the package is
  not on PyPI yet and the command would fail.

### Fixed
- **`apply_patch` reported OS-native paths.** It returned `str(Path.relative_to(...))`,
  which yields `app\payments.py` on Windows, while the patch headers callers compare
  against are always POSIX. Changed paths are now reported with `as_posix()`, so the
  documented contract holds on every platform.
- **Cassettes recorded on Linux could not replay on Windows.** ``read_text()``
  without an encoding decodes with the locale codec (UTF-8 on Linux/macOS,
  cp1252 on Windows), and the examples read the fixture repo that way. The same
  bytes became different prompt text, so the request fingerprint differed, so
  replay raised ``CacheMissError`` on Windows for a recording that was perfectly
  valid. All shipped readers now declare UTF-8, and a static test fails if any
  `src/` or `examples/` module reads text without declaring an encoding.
- The test suite wrote fixtures with the locale encoding (cp1252 on Windows) and read
  them back expecting UTF-8, so the Unicode round-trip test failed on Windows for a
  reason that had nothing to do with the diff engine. Tests now state `utf-8`
  explicitly, which also documents the guarantee the library makes.
- CI: the dependency-audit job failed on every run because `pip-audit` tried to
  look up the locally editable `tapewright` on PyPI. It now audits the resolved
  dependency set (`pip freeze --exclude-editable`) instead.
- CI: the Windows test job failed where the runner cannot create symlinks
  (Developer Mode and admin rights are not guaranteed). The symlink-refusal test
  now skips with an explicit reason on such platforms rather than reporting an
  untestable guard as a failure.
- CI: `actions/checkout` and `actions/setup-python` were pinned to versions that
  still target Node.js 20, which GitHub runners now force onto Node.js 24 and
  report as deprecated. Bumped to `checkout@v7` and `setup-python@v7`.

### Removed
- The CodeQL workflow. It could never pass: `analyze` requires code scanning to be
  enabled in the repository settings, which is an admin action, so the job failed
  with "Code scanning is not enabled for this repository" on every run. A check
  that is permanently red teaches people to ignore CI; the workflow is preserved
  in the `v0.1.0` tag and `SECURITY.md` documents what is and is not scanned.

### Planned
- Streaming responses recorded as chunk sequences. (0.2.0 records a stream as one
  body and replays it as one chunk; see `docs/sdk-integration.md`.)
- ~~`tapewright diff` between two cassettes.~~ Shipped in 0.2.0.
- Cost summary from recorded `usage` blocks.
- `xai-sdk` (gRPC) transport adapter. Still not planned: it needs a second
  recorder and on-disk format. 0.2.0 covers the OpenAI SDK through `HttpxRecorder`.

## [0.2.0] — 2026-12-12

Tool-level replay, behavioural diffing, honest integrity, and a verified SDK
adapter. Every entry below has a test.

### Security

- **Redaction now covers what actually appears in a cassette.** The default set
  was three regexes (`Bearer`, `xai-`, `sk-`); a probe with realistic credential
  shapes found 18 of 24 survived, including GitHub PATs, AWS access keys, JWTs,
  PEM private keys, and every email address. There are now 25 patterns across
  provider prefixes, generic shapes, and PII, plus card-number validation so
  timestamps are not eaten.
- Redaction has a **false-positive budget and a test for it**: 0 of 24 legitimate
  strings (timestamps, commit SHAs, URLs, git remotes, base64 images, non-ASCII
  text) are damaged. An over-eager redactor gets disabled, which protects nothing.
- PII masking is **on by default**; an entropy heuristic is available behind
  `TAPEWRIGHT_REDACT_ENTROPY=1`. `tapewright scrub` now reports what it found
  before rewriting, so "0 findings after" is not the only signal.
- Documented the consequence honestly: replay returns redacted text, not the
  original, because the cassette stores the redacted body.

### Added
- **Tool execution recording and replay** (`tapewright.tools`). Replay reproduces
  tool *results* instead of re-running tool *bodies*, so a replayed agent cannot
  repeat an external side effect. Includes failure replay, result projection with
  honest warnings, sealed ledgers and audit heuristics.
- **Behavioural diff** (`tapewright.diff`, `tapewright diff`) — changed model
  text, tool arguments, tool results and call sequences, with volatile metadata
  ignored.
- **`tapewright tools`** — list recorded invocations and audit them; `--strict`
  for CI, `--json` for artifacts.
- **`HttpxRecorder`** — record *any* httpx-based SDK, including the OpenAI SDK
  pointed at `api.x.ai`, by handing it as the client's transport. Verified
  against the real `openai` package: record hits the network once, replay hits it
  zero times and fails closed on drift.
- **Authenticated cassette integrity** (`tapewright.integrity`): optional
  HMAC-SHA256 over the checksum via `TAPEWRIGHT_MAC_KEY`, `TAPEWRIGHT_REQUIRE_MAC`
  and `tapewright sign`.
- **`AmbiguousRequestError`**, `retry_uncertain`, `TAPEWRIGHT_RETRY_UNCERTAIN`.
- `docs/identity.md`, `docs/sdk-integration.md`, `docs/tool-replay.md`,
  `.github/workflows/release.yml`.

### Changed
- **Retries no longer repeat a POST whose outcome is unknown.** A read timeout or
  a connection lost mid-response may mean the request already executed and was
  billed; it now raises `AmbiguousRequestError` after one attempt. Failures where
  nothing was sent are still retried, as are 429/5xx/408/409/425 answers.
- Cassette **schema 2** adds `body.tool_calls`. Schema 1 cassettes still load;
  a tool call against one is refused rather than executed.
- `tapewright verify` reports authentication as a separate question from
  integrity, and never upgrades "could not check" into "fine".
- Minimum dev dependency set now includes `openai`, so the SDK adapter test runs
  in CI instead of skipping.

### Fixed
- **Documentation overclaimed what a checksum proves.** It only defeats an editor
  who forgets to recompute it. The docs now separate corruption detection,
  integrity, authentication and provenance.
- The README told readers to `pip install tapewright`; the package is not on PyPI
  and the command fails. It now documents the source install and a test enforces
  the difference.
- Every documented URL pointed at a repository that never existed and returned
  404; all now resolve, enforced by a test.

## [0.1.0] — 2026-12-11

First public release.

### Added
- **Record/replay engine** (`tapewright.core`): ordered interactions with
  SHA-256 request fingerprints and positional replay; checksummed,
  schema-versioned cassettes; atomic writes; autosave after each recorded call.
- **Grok client** (`tapewright.grok`): `ask`, `json`, `plan`, `fix`, `tool_call`
  over the Responses API (Chat Completions optional), retries with backoff,
  function calling, schema-constrained JSON, and a two-stage repair agent.
- **Strict unified-diff applier** (`tapewright.unidiff`): rejects path traversal,
  absolute paths, symlinks, mode/rename/binary changes and inconsistent hunk
  headers; refuses version-control metadata; applies as a staged transaction.
- **Behaviour assertions** (`Snapshots`): tool call counts and arguments, JSON
  paths with wildcards, assistant text, request inspection.
- **Test integration**: `@tapewright.test`, `Flag`, `tapewright.blocked`,
  `load_snapshots`.
- **Redaction**: sensitive-key masking and regex scrubbing on write and read.
- **Sealing**: freeze a cassette's call graph so replay fails on new calls.
- **CLI**: `inspect`, `verify`, `lint`, `scrub`.
- **Examples**: a runnable fixture repo, a real Grok recording script, an offline
  replay script, a fully simulated demo, and a committed recipe test.
- **Docs**: architecture, security model, design decisions, and four ADRs.
- **CI**: ruff (lint + format), mypy strict, pytest on 3.10–3.12, coverage gate,
  package build, cassette verification, and `pip-audit`.

### Notes
- Verified against the Grok API documentation as published on 2026-12-11:
  `/v1/responses` as the primary interface, function tools in the Responses
  format, and `text.format` JSON schema structured outputs.
- The sample cassettes committed under `examples/` were produced with a scripted
  transport (clearly labelled in their metadata) so that the repository's own
  test suite is hermetic. They are replaced by real recordings when you run
  `examples/01_record_fix.py` or `examples/recipe/record.py`.
