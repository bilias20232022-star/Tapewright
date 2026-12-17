# Phase 4.5 — Focused Security Remediation

Scope: fix the defects reproduced against `386e460`, in code, and verify the
result in a clean environment. This document records what was verified rather
than what was intended. Every claim below was produced by a command in the
"Commands and outcomes" section, run in this working tree.

**This is not a release declaration.** The artefacts described here have not been
adversarially reviewed. Phase 4.6 is a separate independent review of the commit
this document describes.

---

## 1. Where the work started

| Item | Value |
| --- | --- |
| Starting commit | `386e460e3cefa43d4b2ef08931478bb8166192ff` |
| Parent of that commit | `b8e733d1fb3db1b8f10b0bb0c1aca4c22dcca056` |
| Branch | `arena/fb343ba1-my-project` |
| Base of the branch | `2cfcd18ef002b8558d87096fa3a629221a905417` (`main`) |
| Working tree at start | clean |
| Commits made | **none** — the work is uncommitted in the working tree |

The checkout contained the audited source. A reflog check and a `git cat-file`
on the commit named in an earlier report (`206c790`) both failed: that object does
not exist in this repository, and nothing in this phase depends on it.

## 2. Root cause and fix, per defect

### A-4.4-01 (Critical) — HTTPX request identity was lossy

**Reproduced.** `HttpxRecorder` built its cache key from the request body and a
handful of fields, so two requests differing only in host, port, scheme, query,
or a response-relevant header produced the *same* key, and the second was served
the first one's response.

**Root cause.** There was no identity object at all. Key construction was spread
across call sites, each of which decided for itself which parts of a request
mattered. Because the allowlist was implicit, every field not thought of was
silently dropped — and silently dropping a header is indistinguishable from
asserting that the header cannot affect the response.

**Fix.** A new module, `src/tapewright/identity.py`, defines `RequestIdentity`
and `request_identity()`. It captures method, scheme, host (case-folded and
IDNA-normalised), port (with default-vs-explicit distinguished), path, query,
body, and an ordered tuple of identity headers.

Three decisions are load-bearing and are tested directly:

- **Duplicate query parameters are not sorted.** `?a=1&a=2` and `?a=2&a=1` can
  differ for a first-value-wins server, so reordering them would be an
  equivalence claim the library cannot back. `_canonical_query` is documented as
  a deliberate no-op.
- **Headers absent from the allowlist are not silently discarded.** They are
  captured into a per-request extension slot rather than being dropped.
- **No raw credential enters an unkeyed digest.** `CREDENTIAL_HEADERS`
  (`authorization`, `proxy-authorization`, `cookie`) are excluded from the cache
  key and covered by the keyed HMAC instead. A request carrying one under an
  unkeyed configuration is refused, not hashed.

`HttpxRecorder` keeps `_identity`, `_stored_request` and `_provenance_url`, so a
provenance URL goes through the redactor before it is written.

### A-4.4-02 (Critical) — partial redaction was inferred from the output string

**Reproduced.** The old predicate compared a redacted value to the literal
`"[REDACTED]"`. That is true only when the *whole leaf* was masked. A credential
removed from inside a URL — `https://h/x?api_key=SECRET` — leaves a residue that
is not equal to the mask, so the predicate said "nothing sensitive here", and the
interaction was written unkeyed with an identity still containing the secret's
influence.

**Root cause.** Sensitivity was being guessed from what the output *looked like*
rather than taken from what the redaction pipeline *did*. Any redaction that
changed part of a string was invisible to the decision.

**Fix.** Two layers.

1. `redact.py` now emits `Transformation` metadata alongside the redacted value:
   what kind of change was made, whether it is credential-related, whether it was
   partial, where in the tree it happened (a path like `[1].b[0]`), and whether it
   can affect identity. `redact_with_metadata()` returns the pair, and the
   existing `value()` is a thin wrapper over it, so callers that do not need the
   metadata are unaffected.
2. `src/tapewright/transforms.py` turns that report into a `Verdict` via
   `classify()`. `core.py` consults `Analysis.blocks_unkeyed`, which is
   `verdict != CLEAN`.

Consequences, each covered by a test:

- Unkeyed, a load-bearing redaction is refused **before** the interaction is
  appended and before the file is written. Nothing reaches disk.
- Keyed, the HMAC is taken over the *unredacted* identity, so two distinct
  credentials produce two distinct fingerprints.
- A recorded interaction that carries the ambiguity marker refuses replay under
  no key **before** the cursor is consulted, so a refusal never consumes a
  recording.
- Harmless redactions — a redaction that cannot affect identity — are still
  accepted. The change narrows guessing; it does not reject ordinary work.

**A second, separate leak found while fixing this.** The stored identity kept the
query string in its own JSON field with no scheme, so `redact.text()` never
scanned it: a bare `api_key=SECRET` reached the cassette unmasked. The fix is in
`redact.py` — `_sanitize_bare_query()` with an anchored `_BARE_QUERY_SHAPE`
regex — not in `core.py`, and not by weakening the test. Prose such as
`x = 1` is untouched; a keyed query is masked to `api_key=[REDACTED]`.

### A-4.4-03 (High) — the replay cursor advanced before validation

**Reproduced.** `next_interaction` incremented `_cursor` first and compared keys
afterwards, so a cache miss permanently consumed a recording. The symptom
presented as cassette corruption rather than as a bug.

**Fix.** Read-validate-consume is one critical section under `Cassette._lock`:

1. read the candidate at the cursor;
2. apply the sensitive-marker restriction;
3. compare the cache key;
4. apply the remaining conditions;
5. only then advance the cursor and mark the interaction used.

Every refusal path leaves the cassette exactly as it found it. The lock is what
makes this hold under concurrent callers; `test_cursor_transaction.py` asserts
that only one thread can be inside the claim at a time, so deleting the lock
fails a test rather than passing silently.

**Two further races found by these tests, both fixed:**

- `_open()` loaded the cassette lazily without a lock. Two threads replaying for
  the first time could both load, and the second `rewind()` reset a cursor the
  first had already advanced. Now guarded by `_open_lock` with a double check.
- `total` read `self._cassette` *before* calling `_open()`, so a replay tape that
  had not been touched reported `0` interactions. `_open()` is now called
  unconditionally.

### F11 (High) — the ToolLedger mode transition was a TOCTOU

**Reproduced.** `set_mode` checked the mode, and the tool call read the mode
again before running its body. A call could pass the check, be descheduled, have
the mode switched underneath it, and then run a live body during replay. A second
pre-body check does not close this: it moves the window, it does not remove it.

**Fix.** A linearization contract built from a condition variable, an admission
gate and a live-lease counter:

- `ToolLedger.begin_transition(timeout=...)` blocks new admissions, then waits for
  in-flight live executions to drain. `Tapewright.set_mode` runs `_apply_mode`
  inside it, with `transition_timeout` (default 30s) as the bound.
- A live call takes a lease under the admission lock, so the mode it observed is
  the mode it runs under.
- The lease is released in a `finally`, so a raising tool body, a redaction
  failure, a projection failure and a replay mismatch all release it. A leaked
  lease would make every later transition wait for its timeout.
- A stale ledger handle fails before user code runs; a reentrant transition from
  inside a body fails fast instead of deadlocking.

The test that proves this actually calls `set_mode` — a test named after a
transition that never performs one is not evidence.

### Lint and legacy safety (A-4.4-04)

Absence of a marker is not evidence of safety. A legacy cassette written before
the marker existed may have had its request partly redacted, in which case its
unkeyed fingerprint cannot distinguish two credentials.

- `_credential_evidence(node, location="")` walks a stored request and returns
  *paths*, never values. `_unkeyed_credential_evidence(cassette)` counts the
  affected interactions.
- The old `_looks_redacted_unkeyed` predicate is gone. It was whole-leaf-only —
  the same defect as A-4.4-02, in the linter.
- A legacy partial redaction is now an **error** at the default `--fail-on`, not a
  warning. The message names locations: `credential redaction detected at:
  body.api_key`.
- The CLI distinguishes four separate questions, and the tests record exit code,
  stdout and stderr for each: the file **parses**, `lint` finds no policy
  violation, `verify` confirms the **checksum**, and none of those claims that the
  cassette is **replay-safe**. A checksum-valid cassette that is unsafe to replay
  is a case with its own test.

### SEC-1 — HTTP Basic credentials

The previous claim that Basic auth was covered was false: a dict value under a
recognised header *name* was masked, and a Basic credential anywhere else — in a
string, a serialized payload, a custom header, a diagnostic — passed through.

**Fix.** `_BASIC_SCHEME`, `_decode_basic()` and `_mask_basic_credentials()` in
`redact.py`, wired into `text()`, `findings()` and `key_findings()`.

The detector is deliberately narrow, because an over-broad one is worse than none:
it fires only when the base64 payload **decodes to `user:password`**. Decoding
successfully is not the test. Refused as credentials: a payload with no colon, a
hash, a plain base64 string, prose containing the word "Basic", an empty
username, invalid base64, non-UTF-8 bytes. Accepted: an empty password (`user:`,
legal per RFC 7617), a password containing colons, URL-safe base64, and a payload
with the padding stripped. The scheme token survives masking, so a record still
shows that auth happened.

## 3. Identity design

`RequestIdentity` is a frozen dataclass whose `to_dict()` is ordered and stable.
`stable_json()` is the only serialisation used for hashing, so key computation is
reproducible across runs.

Normalisation is applied only where the RFC says two spellings are the same
thing, and nowhere else:

| Component | Normalisation | Why |
| --- | --- | --- |
| method | case-folded | HTTP methods are case-sensitive by spec, but every server treats them uniformly; the fold matches practical behaviour |
| scheme | lower-cased | RFC 3986 §6.2.2.1 |
| host | lower-cased, IDNA-encoded | RFC 3986 §6.2.2.1; Unicode hosts must agree with their A-label form |
| port | default distinguished from explicit | `https://h/x` and `https://h:443/x` are recorded differently, because a proxy may treat them differently |
| path | **not** normalised | case-sensitive; `%2F` is not `/` |
| query | **not** normalised, order preserved | duplicate parameters and their order can be semantic |
| headers | ordered, case-insensitive names, duplicates preserved | a repeated header is not the same request as a single one |

Unkeyed digests contain no raw credential: `CREDENTIAL_HEADERS` are excluded from
the cache key and refused outright when no key is configured. Keyed digests are
HMAC-SHA256 over the canonical JSON of the unredacted identity.

## 4. Redaction design

Redaction is a pipeline that reports what it did, not a function that returns a
string. `Transformation` records the kind of change, whether it was
credential-related, whether it was partial, its path in the tree, and whether it
can affect identity. `classify()` reduces a list of them to a `Verdict`.

Decision rule: `blocks_unkeyed = verdict != CLEAN`. This is a statement about the
pipeline's report, never about the residue. Two consequences follow: a partial
redaction can no longer be mistaken for no redaction, and a harmless redaction no
longer forces a key.

## 5. Cursor semantics

The cursor is a transaction marker, not a counter.

- A refusal of any kind — key mismatch, missing key on a marked interaction,
  exhaustion, malformed metadata — leaves the cursor where it was.
- A success advances it exactly once, and the interaction is marked used in the
  same critical section.
- Replay is positional: the *n*-th call is matched against the *n*-th recording.
  This was already the contract; the tests now state it explicitly rather than
  assuming an out-of-order lookup that never existed.

## 6. Concurrency contract

| Surface | Guarantee | Mechanism |
| --- | --- | --- |
| cassette load | one load, one rewind | `_open_lock`, double-checked |
| replay claim | exactly one thread serves an interaction | `Cassette._lock` over read-validate-consume |
| mode transition | no live body is running when it returns, and none starts after | admission gate + lease drain + condition variable |
| lease lifetime | released on every exit path including exceptions | `finally` |
| reentrant transition | fails fast | explicit check, not a blocking wait |

## 7. Lint policy

`lint` answers "does this cassette violate a configured policy". It does not
answer "is this cassette safe to replay", and it never claims to. The four
questions — parse, lint, integrity, replay safety — have separate entry points
and separate tests.

At the default `--fail-on`, a legacy cassette whose request was partly redacted
is an **error**. `--fail-on error` and `--fail-on any` both fail it;
`--fail-on never` does not. A keyed cassette that legitimately contains a
credential lints clean, because the HMAC makes its fingerprint unguessable.

## 7a. Test inventory

Six security suites were added or extended for this phase. All are registered in
`scripts/skip_audit_inventory.py` as audited suites, so the strict audit fails if
any of them stops running.

| Suite | Tests | Protects |
| --- | --- | --- |
| `tests/test_request_identity.py` | 34 | every response-relevant dimension changes identity; duplicate query parameters are never sorted |
| `tests/test_partial_redaction_identity.py` | 30 | transformation metadata at arbitrary depth; unkeyed refusal before persist; keyed distinctness; legacy and malformed shapes |
| `tests/test_cursor_transaction.py` | 9 | a refusal never moves the cursor; only one thread is inside the claim; exhaustion is side-effect free |
| `tests/test_ledger_admission.py` | 13 | `set_mode` actually invoked mid-flight; lease released on every exception path; no deadlock; stale and reentrant handles |
| `tests/test_basic_auth_credentials.py` | 31 | `user:password` masked wherever it appears; hashes, prose and colon-free base64 left alone |
| `tests/test_lint_legacy_policy.py` | 10 | exit code, stdout and stderr for default lint, `--fail-on error`, `--fail-on any`, legacy ambiguous, ordinary, keyed and malformed |

## 8. Commands and outcomes

Environment: **Debian GNU/Linux 12 (bookworm), Linux 6.1.158, x86_64,
CPython 3.11.2** in a fresh `.venv`.

| Command | Outcome |
| --- | --- |
| `pytest -q` | **1338 passed, 2 skipped** (with `dist/` present, so the two packaging-inspection tests run) |
| `pytest --junitxml` + `scripts/check_p0_skips.py --strict` | **exit 0** — 35 audited suites, 2 skips, 0 unexpected, 0 missing |
| `ruff check .` | All checks passed |
| `ruff format --check .` | 117 files already formatted |
| `mypy --strict src/tapewright` | Success: no issues found in 16 source files |
| `python -m build` | wheel + sdist built |
| `twine check --strict dist/*` | PASSED for both artefacts |
| suite against installed **wheel** | 1331 passed, 5 skipped, 4 deselected |
| suite against installed **sdist** | 1331 passed, 5 skipped, 4 deselected |
| `scripts/mutation_check.py` | **48/48 detected**, tree byte-identical afterwards |

The four deselected tests in the artefact runs read `src/` from a source checkout
(`test_package_name_and_import_namespace_agree`,
`test_documented_environment_variables_exist_in_code`, the mutation-anchor
harness, and a demo that shells out to a source-relative script). They are
checkout-specific by construction and are not packaging failures; the wheel
contains only `tapewright/`, with no tests or audit documents.

The live-API skip (`test_live_grok_roundtrip`) was not allowlisted at `386e460`,
so the strict audit failed there for a reason unrelated to this phase. A
`RULE_LIVE_API_OPT_IN` rule now records it as data-dependent with a written
justification. The skip is genuinely opt-in and the contract it documents is
asserted separately against a local server.

Ruff also reformatted five Markdown files. That is whitespace-only churn from the
formatter, not a documentation edit, and it is called out here so a reviewer does
not read it as a scope change.

## 9. Mutation table

Every mutation names the behaviour it removes, the test expected to catch it, and
the tests that did. "Detected" means at least one *targeted* test failed because
of that mutation; unrelated failures are not counted and a mutation whose suite
fails to collect is reported as a collection error, not as a detection.

| ID | Modified behaviour | Expected killer | Failing tests | Detected |
| --- | --- | --- | --- | --- |
| A441-01 | identity loses scheme and authority | `test_request_identity.py::test_every_response_relevant_component_changes_the_identity` | 4 | yes |
| A441-02 | identity loses the query | same | 1 | yes |
| A441-03 | response-relevant headers no longer covered | `test_request_identity.py` header cases | 6 | yes |
| A442-01 | whole-leaf-only detection restored | `test_partial_redaction_identity.py` | 11 | yes |
| A442-02 | partial credential recorded unkeyed | `test_partial_redaction_identity.py` | 9 | yes |
| A443-01 | cursor advances before key comparison | `test_cursor_transaction.py` | 6 | yes |
| A443-02 | lock dropped from validate-and-consume | `test_cursor_transaction.py::test_only_one_thread_can_be_inside_the_claim_at_a_time` | 1 | yes |
| F11-01b | TOCTOU mode race restored | `test_ledger_admission.py` | 4 | yes |
| F11-01c | admission lease never acquired | `test_ledger_admission.py` | 11 | yes |
| SEC1-01 | Basic credential detection removed | `test_basic_auth_credentials.py` | 16 | yes |
| A444-01 | legacy lint downgraded to a warning | `test_lint_legacy_policy.py` | 5 | yes |
| A444-02 | legacy credential evidence not detected | `test_lint_legacy_policy.py` | 5 | yes |

All 36 pre-existing mutations remain detected, including the three whose anchors
had gone stale (N2-02 in `redact.py`, N6-03 and A-01b in `core.py`). Those were
re-pointed at the code as it now reads, not deleted. N2-02 previously removed a
block and left an orphaned statement, so it produced a collection error rather
than a behavioural failure; it now removes the masking body and fails 3 targeted
tests.

**48 mutations, 48 detected, tree byte-identical after the run.**

## 10. Packaging

- `tapewright-0.2.2-py3-none-any.whl` and `tapewright-0.2.2.tar.gz` build cleanly.
- `twine check --strict` passes both.
- Both install into a fresh venv and the suite passes against the installed
  package.
- The wheel ships `tapewright/` and metadata only: no tests, no audit documents.
- `py.typed` is included, and strict mypy passes, so the annotations are real.

## 11. What was not verified

- **Platforms.** Everything above ran on Linux x86_64 only. Windows, macOS,
  Python 3.10, 3.12 and 3.13 are **unverified**. The junction and execute-bit
  tests skip off Windows by design and their rules are allowlisted; that is a
  statement about the allowlist, not evidence that the Windows path works.
- **CI.** No workflow was run against this tree. There is no CI result for this
  phase, and none is claimed.
- **Review.** No adversarial review has happened. Nothing here has been pushed,
  merged, tagged or published, and no PR metadata was changed.

## 12. Remaining findings

Carried forward, not fixed in this phase:

1. Replay remains strictly positional. This is the documented contract, but it
   means a test suite that reorders its calls cannot replay against a recording
   made in a different order. Worth stating in user-facing docs if it is not
   already.
2. `key_for()` is config-scoped, so keys computed on one tape are not comparable
   with keys on another. Correct, but easy to misuse; a short docstring warning
   would help.
3. The credential-evidence scanner walks the whole request tree on every lint of
   a legacy cassette. Correct, but linear in cassette size with no early exit.
4. The identity's extension slot for non-allowlisted headers is captured but not
   yet consulted by any decision. It exists so the information is not lost; a
   later phase should decide whether it belongs in the key.
