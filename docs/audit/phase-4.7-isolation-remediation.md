# Phase 4.7 — Critical Tenant-Isolation and Credential-Identity Remediation

**Implementation report.** No commit, push, tag, merge or PR metadata was created.
No release declaration is made here.

| | |
|---|---|
| Base commit (HEAD) | `386e460e3cefa43d4b2ef08931478bb8166192ff` (verified `git rev-parse HEAD`) |
| Branch | `arena/fb343ba1-my-project` |
| Merge-base with `main` | `2cfcd18ef002b8558d87096fa3a629221a905417` |
| Pre-4.7 combined fingerprint | `9d104c94e34571ff8caae969334146c4820eb067e25da123fe773afac3c788cc` |
| Pre-4.7 src fingerprint | `2ed42a75427216f0f0c1a0754a9e5fd02db194ecabd0a0822a960cc36f3db922` |
| **Post-4.7 tracked-diff fingerprint** | `6eccb4be606062a63c14989e51653180b4fd0c4c49bbda36fbd8b764adfa2d4b` |
| **Post-4.7 combined fingerprint** | `2423cd332477774a3136448f5eb5b621634b4604ecc5f8ff3782b7b1603a021d` (computed over the whole tree **excluding this report**, since a file cannot contain its own hash) |
| **Post-4.7 src tree fingerprint** | `44a16b623447aa6afdeae83b6f79bf5e83bf6220f0350c026193cde1697709b7` |
| **Post-4.7 tests tree fingerprint** | `afc0ae177aca51f148ae38bf1c9911b31c235b5d83f5109b47827bb975cf3728` |
| Python | 3.11.2 |
| OS / kernel / arch | Debian GNU/Linux 12 (bookworm) / Linux 6.1.158+ / x86_64 |

Ranges are given only as abbreviations of the full digests printed above; every
digest was produced by the commands in §10 and none is invented.

---

## 1. Fixed

### 1.1 Response-relevant headers can no longer collide (F-4.6-01, CRITICAL)

`src/tapewright/identity.py` inverted the header policy from allowlist to
**capture-all with a documented denylist**:

* `EXCLUDED_HEADERS` is a `dict[str, str]` — name → written reason. An exclusion
  is a reviewed equivalence claim, not a place to hide, and
  `test_every_excluded_header_still_states_a_reason` fails on an empty reason.
* Every non-excluded header participates, whether or not it appears in
  `IDENTITY_HEADERS`. `IDENTITY_HEADERS` is retained only as documentation of
  headers the library models explicitly.
* Duplicate values are preserved in order (sequence input is not collapsed into a
  mapping); names are lower-cased per RFC 9110 while **values stay
  case-sensitive**; an empty value differs from an absent header.
* Transport-generated headers (`Host`, `Connection`, `Accept-Encoding`, …) are
  excluded with reasons so ordinary replay stays stable.

### 1.2 A second, previously unreported collision in the unkeyed key path (NEW)

While writing the Scenario A tests I found that `request_key` built the unkeyed
fingerprint as:

```python
{**identity_material, "headers": list(headers or {})}
```

The `headers` argument carries **credential** headers only, so this *replaced*
the identity's captured headers with an empty list whenever no credential was
present. Two requests differing only in `X-Tenant-ID` therefore produced one
cache key — the original F-4.6-01 defect reintroduced through the fix. Measured
before the repair: both tenants → `903e2e5df0be038d`.

Repaired by merging instead of replacing (`_merge_header_forms`), so nothing the
identity captured can be dropped, and credential headers are excluded from the
**unkeyed** digest (no offline oracle; keyless replay still finds its own
recording). Verified after: distinct keys. This is recorded as a **new finding**
because Phase 4.6 did not report it.

### 1.3 Credentials: refuse, or separate by HMAC (F-4.6-02, CRITICAL)

* `_differs_under_redaction` now returns `True` for a credential header. It
  previously `continue`d — a silent claim that a credential cannot distinguish
  requests, which is how `Bearer alice` recorded and `Bearer bob` replayed.
  Applies to both the `Mapping` and sequence branches.
* `record()` refuses **before** persisting; `assert_replay_safe` refuses **before**
  the cursor moves (`test_…_before_consuming` asserts `used == 0`).
* Keyed mode adds `_credential_digest_part()`: HMAC-SHA256 under the
  domain label `tapewright/credential-identity/v1`, per header name, so two
  credentials never share a key and the raw value never reaches the cassette.
* `secret_bearing` is `compare=False` **deliberately**, and the report says so:
  it is a handling instruction, not a distinguishing component. The thing that
  would distinguish requests — the credential — is excluded from unkeyed digests
  and covered by the HMAC under a key. Restoring `compare=True` broke
  `test_userinfo_is_never_part_of_the_identity`, which is correct behaviour for a
  policy flag; the decision is documented in the field docstring.

### 1.4 Basic auth: length is not validity (F-4.6-04, HIGH)

`_BASIC_SCHEME` floor lowered from `{8,}` to `{4,}`. `dTpw` (base64 of `u:p`) is
4 characters and was invisible to the masker, so a valid credential reached disk.
Validity is now decided by decoding to `user:password`, not by length:
`u:p`, `a:1`, `user:`, `u:pa:ss`, non-ASCII, and unpadded payloads all mask;
`:pw`, `nocolon`, invalid base64 and 3-character strings do not. Prose is
unaffected — `plan`, `auth`, `here`, `includes`, `requests`, `data` all decode to
non-UTF-8 and `basic/value` is not valid base64 (measured, §9).

### 1.5 The adapter contract (F-4.6-03, HIGH, and positional bypass)

* `grok.py` computes a real `RequestIdentity`, passes `headers=` and `identity=`
  to `key_for`, threads the identity into `_record_exchange` and into
  `assert_replay_safe`, and carries `api_key`/`cwd` across `_install_tape`
  rebuilds. Previously it sent a Bearer token but keyed on `{path, body}`.
* `record()` distinguishes `headers` (response headers, never affect matching)
  from `request_headers` (request credential headers, do affect matching under a
  key). A test pins the distinction because supplying the wrong one produced a
  stored interaction its own key could not find.
* Enforcement lives in `Tapewright`, not only in the HTTPX adapter:
  `test_the_core_refuses_a_keyless_credential_record` bypasses the adapter
  entirely and still gets a refusal with nothing written.

### 1.6 Deep nesting is a diagnostic, not a traceback (F-4.6-05, MEDIUM)

New `src/tapewright/depth.py` with one policy (`MAX_NESTING_DEPTH = 200`),
`depth_of`, `check_depth`, `walk_depth`.

Two enforcement points, because one is not enough: a **textual pre-check**
(`_reject_excessive_nesting`, 900 brackets) runs *before* `json.loads`, since the
C decoder raises `RecursionError` near 1000 levels and a post-parse check is
unreachable for exactly the input it must catch. It is wired into both
`Cassette.load` and `cli._raw_document`, so `lint`, `scrub`, `record` and
`replay` all refuse with `CassetteError` and exit 1. The recursive scanners
(`cli._credential_evidence`, `redact._masked`) were rewritten iteratively so no
single walker can overflow on its own.

Measured (§9): 0.05 ms at depth 50, 1.0 ms at 900, 0.58 ms to *reject* depth 5000;
peak ~1 KiB; scan cost flat at 0.035 µs/byte across a 20× size range (linear, not
quadratic); process RSS 20 MiB.

### 1.7 The `unmodelled` field was decorative and is gone (F-4.6-07)

`RequestIdentity.unmodelled` was never assigned by any code path — a field that
made the identity look able to report an unknown dimension while never doing so.
Rather than keep a slot and add a test that pretends it works, it was **removed**.
The capture-all header policy means there is no unmodelled dimension to report;
`request_identity` refuses rather than reporting incompleteness into a field
nobody reads.

---

## 2. Partially fixed

| Item | State |
|---|---|
| F-4.6-06 (lint O(n), 67 MB cap) | Not a defect and not claimed as one. Re-measured only to show the new depth guard is linear; no DoS claim is made from an O(n) scan. |
| F-4.6-07 false doc claims | The "extension slot" and "refused, not hashed" claims are corrected in code and docstrings. `docs/security.md` and `docs/behaviour-diff.md` were touched for the replay-key consequence; a full documentation sweep is not claimed. |
| F-4.6-08 `sensitive_key_unkeyed` unreachable | Not addressed. Still unreachable; no behaviour depends on it. |

---

## 3. Unresolved

1. **Keyless replay of a credential-bearing cassette is impossible by design.**
   Cassettes recorded with a credential now require `TAPEWRIGHT_REPLAY_KEY` to
   replay. This is the intended consequence, but it is a **breaking change** for
   any existing keyless cassette containing an `Authorization` header. The
   failure mode is a loud `ReplayKeyRequiredError`/`CacheMissError`, never a wrong
   answer — but users must be told.
2. **`grok` now requires a credential identity to be consistent between record
   and replay.** Replaying with a different `api_key` (or with none, against a
   recording made with one) is a cache miss. Four upstream tests encoded the old
   behaviour and were updated; the demo example now records and replays with the
   same identity.
3. **F-4.6-08** as above.
4. No cross-platform claim: all evidence is from Debian 12 / Linux 6.1.158 /
   Python 3.11.2 at this revision. Windows/macOS/other-Python were not run.

---

## 4. Newly discovered

1. **The identity/header replacement collision (§1.2)** — a live cross-tenant
   key collision in the *unkeyed* path, found by the mutation gate and by writing
   Scenario A tests. Fixed.
2. **`grok` recorded with one key and replayed with another** — `_record_exchange`
   did not receive the identity `_post` had computed, so a keyed cassette was
   unfindable by its own recording client. Fixed.
3. **`_install_tape` dropped `api_key` and `cwd`** when the `@tapewright.test`
   decorator rebuilt the default client, so a decorated test's replay could not
   match its own record. Fixed.
4. **`_headers()` ignored `XAI_API_KEY`** when building the identity, so record
   (env key) and replay (no env key) disagreed. Fixed.
5. **A malformed `base_url` crashed the client** (`urlsplit` → `ValueError`
   "Invalid IPv6 URL") because `_identity` parsed eagerly. Fixed: the client
   degrades to an opaque path while `request_identity` itself stays strict.
6. **Mutation-gate gaps:** three of my first-draft tests passed under mutation
   for the wrong reason (`P47-02`, `P47-06`, `P47-10`). Each was rewritten to
   establish a baseline first; see §8.

---

## 5. The seven questions

**1. Can two requests that differ only in a custom header collide?**
**No, for any header not in the documented denylist.** Ten headers were driven
end-to-end through an attached `HttpxRecorder` against a real local server —
`X-Tenant-ID`, `X-Api-Version`, `X-Feature-Flag`, `X-Gateway-Route`,
`X-Auth-Scheme`, `X-Goog-User-Project`, `X-Organization-ID`, `X-Region`,
`X-Customer-Plan`, and `X-This-Header-Did-Not-Exist-When-The-Library-Was-Written`
— and every one produced a cache miss rather than the other tenant's response
(`test_a_response_relevant_header_never_replays_across_values`, 10 cases).
The header is also asserted to be present in the identity, so the miss cannot be
an accident of key construction.

**2. Can two different Bearer credentials share a recorded response?**
**No.** Unkeyed: the record refuses before writing (`[]` files on disk) and the
replay refuses before consuming (`used == 0`), across `Authorization`,
`Proxy-Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token`,
`X-Amz-Security-Token`. Keyed: `Bearer alice` replays its own recording,
`Bearer bob` gets `CacheMissError`. The raw token was confirmed absent from the
cassette, and five distinct credentials produced five distinct identities.

**3. Can a short Basic credential reach disk unmasked?**
**No.** `Authorization: Basic dTpw` is masked through `text()`, `value()`, the
record path, serialisation and lint; `dTpw` does not appear in the written
cassette, which contains `[REDACTED]`. `:pw`, `nocolon`, invalid base64 and
3-character strings are correctly left alone.

**4. Is there an adapter bypass?**
**No for the paths tested.** `grok` now computes and passes an identity; the core
refuses a credential-bearing record with no adapter involved; `record()`'s
`headers` vs `request_headers` split is pinned by a test. The remaining
lower-level entry point (`Tapewright.record(request=…)` with no headers) cannot
be refused, because a JSON envelope carries no credential — an adapter that
declares credentials is obliged to pass them, and a structural test fails if an
adapter module stops mentioning identity.

**5. Is there a positional-replay bypass?**
**No.** `assert_replay_safe` and `_load_bearing_unkeyed` both take the headers and
identity as parameters, and both branches of `_differs_under_redaction` are
covered. Mutation `P47-11` (deleting the raise) is killed by
`test_the_core_refuses_positional_replay_of_a_credential`.

**6. Is lint safe on deeply nested input?**
**Yes, at the measured depths.** Depth 50 and 150 lint clean; 400, 900 and 5000
all exit 1 with `nests deeper than` and no traceback and no `RecursionError`.
`scrub` and `Cassette.load` are covered too. A 4000-interaction, 1 MB, shallow
cassette still loads (proving the limit is depth, not size), and a 30 KB
5000-deep cassette is rejected — showing the guard runs before parsing.

**7. In any path I tested, was one tenant ever served another's response?**
**No, after the fixes.** Before two of them, yes: the header collision reproduced
at `903e2e5df0be038d` for both tenants (§1.2), and `Bearer bob` could replay
`Bearer alice`'s recording (F-4.6-02) before `_differs_under_redaction` stopped
skipping credentials. Both are now covered by tests that fail if the behaviour
returns.

---

## 6. Regression test IDs

New suites (all tests use an **attached** transport where a transport is
involved; none relies on a detached probe):

* `tests/test_header_identity_isolation.py` — 32 tests (Scenario A)
* `tests/test_credential_identity.py` — 46 tests (Scenarios B, C)
* `tests/test_deep_nesting.py` — 20 tests (Scenario E)
* `tests/test_adapter_contract.py` — 12 tests (Scenario D)

Corrected tests that had encoded the vulnerable behaviour, with the reason in
each docstring:

* `tests/test_partial_redaction_identity.py::test_an_authorization_header_alone_is_not_load_bearing` → `…_requires_a_key`
* `tests/test_replay_key_fail_closed.py::test_an_authentication_header_alone_needs_no_key` → `…_needs_a_key`
* `tests/test_request_identity.py::test_userinfo_is_never_part_of_the_identity` — restored to pass
* `tests/test_httpx_adapter.py::test_openai_sdk_records_and_replays` — sets a replay key
* `tests/test_grok.py` — 6 tests replay with the credential they recorded with
* `tests/test_cassette_load_redaction.py` — probe asks the client for the same key inputs `ask()` uses
* `tests/test_flags.py`, `tests/conftest.py` — per-module replay key for credentialed clients
* `examples/04_side_effect_demo.py` — sets a replay key and replays with the same identity

---

## 7. Mutation results

**60/60 detected; working tree byte-identical afterwards**
(`6eccb4be…` before and after, verified in the same shell).

The 12 Phase 4.7 mutations:

| ID | Mutation | Killed by |
|---|---|---|
| P47-01 | drop unknown request headers | 3 tests in `test_header_identity_isolation.py` |
| P47-02 | make the header component decorative in `to_dict` | 2 tests (serialised identity drives the key) |
| P47-03 | skip `x-tenant-id` specifically | 2 tests |
| P47-04 | exclude everything not on a fixed list | 3 tests |
| P47-05 | remove the keyless refusal | `test_the_core_refuses…` / `test_load_bearing_unkeyed…` |
| P47-06 | treat a credential header as safe to omit | 1 test (opaque value isolates the header branch) |
| P47-07 | restore the silent Authorization exclusion | 1 test (`secret_bearing` per header) |
| P47-08 | restore the `{8,}` Basic floor | 4 tests |
| P47-09 | let a short Basic credential reach disk | 5 tests |
| P47-10 | remove the grok identity | 2 tests (separation **and** replay) |
| P47-11 | remove the positional replay refusal | 1 test |
| P47-12 | remove the deep-nesting pre-check | 2 tests |

Each is killed by a directly-relevant test; no unrelated exception or import
failure counts as detection. Three first-draft mutations survived and the *tests*
were fixed, not the thresholds:

* **P47-02** — `to_dict` is only one of two paths into the key, so emptying it
  left equality intact. Added tests that assert the serialised identity carries
  headers and drives the cache key.
* **P47-06** — the behavioural suite was satisfied by value-based redaction
  analysis. Added a test that uses an opaque value matching no pattern, so only
  the header-classification branch can satisfy it.
* **P47-10** — the original test was a source-text scan for `identity=`, which a
  mutation satisfies while discarding the identity. Replaced with a behavioural
  test that first proves the *same* credential replays, then that a different one
  misses.

---

## 8. Verification commands and results

```
git rev-parse HEAD                     -> 386e460e3cefa43d4b2ef08931478bb8166192ff
python -V                              -> Python 3.11.2
pytest -q                              -> 1448 passed, 2 skipped in 32.66s
ruff check .                           -> All checks passed!
ruff format --check .                  -> 122 files already formatted
mypy --strict src/tapewright           -> Success: no issues found in 17 source files
scripts/mutation_check.py              -> OK: all 60 mutations detected; tree unchanged
scripts/check_p0_skips.py report.xml --strict
                                       -> 2 skipped, 0 unexpected; 0 suite(s) missing
python -m build --wheel --sdist        -> tapewright-0.2.2-py3-none-any.whl + .tar.gz
twine check --strict dist/*            -> PASSED (wheel), PASSED (sdist)
```

Installed-artifact runs, in clean venvs (`/tmp/p47wheel`, `/tmp/p47sdist`),
    after installing `httpx` and `openai`:

```
wheel: 1448 passed, 2 skipped   (exact parity with the source tree)
sdist: 1448 passed, 2 skipped   (exact parity with the source tree)
```

### The 1335/5 vs 1338/2 question, answered exactly

The difference is **three skips**, not three failures, and it is caused by the
*snapshot*, not the code. Reproduced here at this revision: the same tree **without**
`.git` and `dist` gives **1445 passed, 5 skipped**; **with** them it gives
**1448 passed, 2 skipped**. Same code, three extra skips.

The three tests are, exactly:

| Test | Reason it skips |
|---|---|
| `tests/test_packaging.py:82` | `no built wheel in ./dist (CI builds one separately)` |
| `tests/test_packaging.py:93` | `no built sdist in ./dist (CI builds one separately)` |
| `tests/test_tools.py:645` | `not a git working tree` |

All three pass in the real tree (verified: `test_packaging.py` + `test_tools.py`
→ 63 passed). The two remaining skips are permanent and justified:
`test_scrub_symlink_security.py::test_scrub_refuses_a_windows_junction`
(Windows-only reparse point) and `test_transport.py::test_live_grok_roundtrip`
(opt-in live API check).

---

## 9. Measurements

Depth guard (`_reject_excessive_nesting`), Debian 12 / Py 3.11.2:

| Input | Bytes | Time | Peak |
|---|---|---|---|
| depth 50 | 306 | 0.052 ms | 1.0 KiB |
| depth 400 (accepted) | 2 406 | 0.269 ms | 0.2 KiB |
| depth 900 (accepted) | 5 406 | 1.025 ms | 0.2 KiB |
| depth 5000 (rejected) | 30 006 | 0.579 ms | 0.9 KiB |

Linear, not quadratic — 0.0358, 0.0349, 0.0347 µs/byte at 8.9 KB, 38.9 KB and
164.9 KB. Process RSS 20 MiB. **No DoS claim is made**: a linear scan with a
small constant is not a vulnerability, and the earlier O(n) lint observation
stands as an observation only.

## 10. How each digest was produced

```bash
# tracked diff
git diff | sha256sum
# combined: tracked diff + every untracked file's contents, EXCLUDING this report
# (a file cannot contain its own digest; the exclusion is explicit, not a guess)
{ git diff; git status --short | grep '^??' | awk '{print $2}' \
    | grep -v 'phase-4.7-isolation-remediation.md' | sort \
    | while read f; do echo "=== $f ==="; cat "$f"; done; } | sha256sum
# src / tests trees
find src -name '*.py' -not -path '*/__pycache__/*' | sort | xargs sha256sum | sha256sum
find tests -name '*.py' -not -path '*/__pycache__/*' | sort | xargs sha256sum | sha256sum
```

## 11. Scope, formatting and what was not done

* 34 tracked files modified (+1886 / −270); 15 untracked files added, of which
  `src/tapewright/depth.py`, the four new test suites, and three earlier-phase
  artifacts are new. `docs/audit/phase-4.4-…` and `phase-4.5-…` were already
  present from earlier phases.
* **No format-only changes.** Every modified file has non-whitespace changes
  (`git diff -w` is non-empty for all 34). `ruff format` was run and it
  reformatted 15 files that were already being modified for behaviour; no file
  was reformatted purely for style, and one mutation anchor was re-wrapped
  afterwards to match.
* Existing user work was preserved; nothing was discarded or reverted.
* **No commit, push, merge, tag, publish, or PR metadata change.** No release
  declaration is made.
* Suitable as input to Phase 4.8. **Not declared release ready.**
