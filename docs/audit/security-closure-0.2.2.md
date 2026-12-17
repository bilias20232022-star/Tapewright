# Tapewright 0.2.2 — Security Closure Report

**Branch:** `security/closure-0.2.2` (7 commits, based on `origin/main` @ `e914a48`, v0.2.1)
**Scope:** A-01, A-02, A-03, A-04 from the 0.2.1 adversarial audit, plus one disclosure path found during remediation.
**Verdict:** All four audited defects closed, plus one new one. 769 passed, 1 skipped, 0 failed. All six mutation tests detected. **No unresolved Critical or High findings.**

---

## A. Executive Summary

Four security defects were reported against 0.2.1 and all four are closed. A fifth, unreported path leaked recorded request content through `CacheMissError` and was found and closed while remediating A-01.

Each fix was driven by a failing test written before the code changed. The tests were then shown to *work* by re-introducing each defect and confirming failure — a step 0.2.1 itself skipped, which is why a security test could pass while the leak it described was live.

| # | Finding | Severity | Status |
|---|---|---|---|
| A-01 | Secret previews exposed first and last 2 characters | **High** | Fixed, mutation-verified |
| A-01b | `CacheMissError` printed up to 240 chars of raw request JSON | **High** | Fixed, mutation-verified |
| A-02 | Credentials in URL query strings invisible to scrub and lint | Medium | Fixed, mutation-verified |
| A-03 | `fully_replayed` true when a recorded call was skipped | Medium | Fixed, mutation-verified |
| A-04 | `scrub` on a symlink reported success, left the secret on disk | Medium | Fixed, mutation-verified |

Two things are worth stating plainly, because both are easy to overclaim:

- **A-01b was not in the audit.** The audit's own 18 exploits missed it. It was found by asking what *else* formats a request for display, not by re-reading the report. Its absence from the prior review is a limitation of that review, not evidence that the review was thorough.
- **Only Linux was executed.** macOS and Windows behaviour is inferred from the filesystem primitives used and pinned by tests, not observed. Section F says exactly which claim rests on what.

---

## B. Baseline

Established before any source file changed, from a separate worktree with a separate venv, with the imported package location and Git commit printed in every run.

| Item | Value |
|---|---|
| Base commit | `e914a48` — "0.2.1", tag `v0.2.1` |
| Baseline suite | **622 passed, 1 skipped** |
| Skip reason | live-API test, requires `TAPEWRIGHT_LIVE_TEST=1` and a real key |
| Regressions written first | 5 files, 153 tests → **72 failed, 81 passed** |
| A-01 failures | 15 failed / 62 passed |
| A-02 failures | 34 failed / 5 passed |
| A-03 failures | 14 failed / 2 passed |
| A-04 failures | 8 failed / 8 passed |

The pre-fix failure counts are the proof that the tests are aimed at the defects: every failing test failed for the reported reason, and each was reproduced against a real cassette or CLI invocation rather than a mock.

---

## C. A-01 — Secret previews (High)

**Root cause.** `redact._preview` returned `value[:2] + "*" * (len-4) + value[-2:]` for values of 7–32 characters. Its own docstring said it never returned the value. For a 7-character secret it hid three characters, leaving 36³ candidates — brute-forceable. `tapewright scrub` printed these previews to stdout, i.e. the tool built to keep secrets out of cassettes wrote them into CI logs.

**Fix.** A preview now reports the JSON path and the value's length: `sensitive key .api_key: <20 chars>`. The only characters that can appear are a published issuer prefix drawn from a **literal allowlist** of 27 documented prefixes (`sk-proj-`, `ghp_`, `AIza`, `AKIA`, `xoxb-`, …), rendered as `<51 chars, sk-proj-*>`.

**Why an allowlist and not inference.** Inferring a "vendor prefix" from the value's first segment leaked: the value `first-line-of-a-secret` produced `first-*`. An allowlist cannot leak because every entry is public by construction.

**Verification.** 65 tests. Reviewer A independently hunted for leaks across opaque, `sk-`, `ghp_`, 8-character, Cyrillic and percent-encoded values through `scrub` and `lint`, including a 4-character sliding-window scan. The only windows found were `sk-p` / `ghp_` — the published prefix itself — with the secret suffix confirmed absent.

**Related fix, A-01b.** `describe_request_mismatch` replaced `preview()` in `CacheMissError`. It reports endpoint, item count and step, never content, because a request body can carry a credential in a shape the redactor does not recognise.

---

## D. A-02 — URL query-string credentials (Medium)

**Root cause.** A credential in `?api_key=SEKRET` is inside a string, under no sensitive key, and matches no vendor prefix — so it defeated every rule. It survived `scrub`, and `lint` then reported the file `ok`. Scrub and lint disagreed about the same file.

**Fix.** `SENSITIVE_QUERY_PARAMS` is an explicit allowlist of ~31 parameter names, compared case-insensitively after removing `_`/`-` and percent-decoding the name. Values become `[REDACTED]` in place.

Handled: repeated parameters, fragments, `user:pass@` userinfo, percent-encoded names (`%61pi%5Fkey`), percent-encoded values, URL-inside-URL (`?next=https://…?api_key=…`, depth-bounded at 4), and URLs embedded in prose or JSON.

Not over-eager: `keys`, `keyword`, `monkey`, `hockey` and empty `api_key=` are untouched, because an over-eager redactor gets switched off and protects nothing.

**Shared policy.** `scrub` and `lint` go through the same `Redactor`, so a scrubbed file always passes lint — the disagreement was the finding, not a symptom.

**Verification.** 39 tests. Differential: 0.2.1 leaves the secret in the file (`survives scrub: True`); 0.2.2 removes it (`False`).

---

## E. A-03 — Replay completeness (Medium)

**Root cause.** `fully_replayed` was `calls > 0 and executed == 0`. An agent that replayed 2 of 3 recorded calls produced `calls=2, replayed=2, executed=0, unmatched=[]` and the property said *complete*. `unmatched` counts calls the agent made that were not recorded — so a silently **dropped side effect** looked like a faithful replay.

**Fix.** The two questions are now separate and named:

- **A — were all calls the agent made replayed?** `all_invoked_calls_replayed`
- **B — was the recording fully consumed?** `all_recorded_calls_consumed`

Supporting state: `entries`, `consumed`, `unconsumed`, `unconsumed_names`, `vacuous`, plus `has_unmatched_calls`, `has_unconsumed_recorded_calls`, `has_live_executions`.

`fully_replayed` keeps **one documented meaning**: non-vacuous, every invoked call replayed, nothing executed live, nothing unmatched, nothing failed, **and** the recording fully consumed. `digest()` and `summary()` expose the new fields; a summary now reads `1 tool call(s): 1 replayed, 0 executed, 1 not replayed`.

**Compatibility.** A hand-built `LedgerReport(calls=…, replayed=…)` still works; `entries`/`consumed` default to `None`, meaning *not tracked* rather than silently claiming completeness.

**Note on two pre-existing tests.** Two tests in `test_ledger_replay_invariants.py` built reports with no consumption state and correctly began to fail. They were made *explicit* (`entries=3, consumed=3`), not weakened, and a third test was added covering the skipped-recording case at that level. The mutation test confirms the whole set fails when the old logic returns.

**Verification.** 16 tests, including **through the public replay workflow**, as required — not only hand-built reports. Reviewer C drove nine states: full, skip-last, skip-first, extra call, zero recordings, zero calls, duplicate calls, live execution, and digest JSON-safety.

---

## F. A-04 — Symlink handling (Medium)

**Root cause.** `Cassette.save` writes a temp file and `os.replace`s it into place, which replaces the **link**, not its target. `tapewright scrub link.tape.json` printed `scrubbed … 1 tool call(s)`, exited 0, turned the link into a regular file, and left the real cassette — and its secrets — on disk at the original path.

**Fix: reject, do not follow.**
- A symlinked cassette is refused, exit 1, message naming the target.
- A cassette inside a symlinked directory is refused too, since the temp file is created in and replaced into that directory.
- Link and target are both left untouched; nothing is deleted; no secret appears in the message.
- Reading through a link (`lint`, `verify`, `inspect`) still works — only the write is dangerous.

**Why reject.** Following the link leaves a TOCTOU window between resolve and replace that cannot be closed portably, and an attacker who controls the link controls where the write lands. Rejection has no such window.

**A false positive caught and fixed.** The first implementation compared `Path.resolve()` to the spelled path. That is a *string* test, and the platform legitimately rewrites names without a symlink: Windows expands 8.3 short names (`PROGRA~1`), and macOS resolves `/tmp` through `/private/tmp`. Both would have refused ordinary cassettes. The check is now a **literal test on the parent's own directory entry** (`parent.is_symlink()`), plus an explicit exemption for the platform temp root — a link there is made by the OS and cannot be repointed by an attacker, while a link *below* it is still refused.

**Verification.** 19 tests. Reviewer B attacked eight ways: link→file, link→link→file chain, link to `/etc/passwd`, broken link, relative link, path traversal, permission preservation, leftover temp files, and a **concurrent link-swapping race** (50 swaps during scrub). No findings.

**Cross-platform status — stated precisely.**

| Claim | Basis |
|---|---|
| Linux (CPython 3.11) | **Executed.** 769 passed. |
| `parent.is_symlink()` is exact on Windows/macOS | Reasoned from documented `lstat` semantics; not executed |
| macOS `/tmp` exemption | **Simulated** (temp dir that is itself a symlink) and pinned by a test; not run on macOS |
| Windows 8.3 short names | Reasoned only — no short-name filesystem was available |

Requires-python is `>=3.10`; only 3.11 was available here. 3.10, 3.12, 3.13 and Windows/macOS are **not verified** and should not be reported as such.

---

## G. Overall Security Assessment

The 0.2.1 audit's central critique was structural: protections were tested by tests that could not fail. That critique is now addressed at the root, not patched around.

- Six mutations, each re-introducing a closed defect, each detected, with the tree digest-verified unchanged afterwards. The script exits non-zero on an undetected mutation, so it can gate a release.
- `scripts/mutation_check.py` documents *why* A-01b is a two-part mutant: restoring the raw dump alone does not reproduce the leak because the A-02 sanitiser still masks the value. That is defence in depth working; calling it "not detected" would have been a false alarm about the test.
- Independent review in four adversarial roles (secure-diagnostics, filesystem, agent-reliability, test-infrastructure) produced **no unaddressed findings**.

**Residual risk, honestly:**

1. **Redaction is pattern-based.** A credential in an unrecognised shape, under no sensitive key, in no allowlisted parameter, and matching no vendor prefix, will not be redacted. This is inherent; 0.2.2 narrows the gap but does not close it.
2. **The sensitive-parameter allowlist is finite.** `?foo_token=` with a name not on the list is not caught.
3. **TOCTOU below the checked component.** The check inspects the parent directory entry; a sufficiently privileged attacker racing within that directory is not fully excluded. Rejection removes the *scrub-specific* window but is not a general filesystem guarantee.
4. **`CacheMissError` is content-free by policy**, so a mismatched request is diagnosed by endpoint and item count only. This is a deliberate usability trade.

---

## H. Test Evidence

Run from a **clean clone** with a fresh venv (`769 passed, 1 skipped`), package resolved to the clone's own `src/`, version reported `0.2.2`.

| Suite | Result |
|---|---|
| `test_preview_secret_leak.py` | 65 passed |
| `test_query_string_redaction.py` | 39 passed |
| `test_replay_completeness.py` | 16 passed |
| `test_scrub_symlink_security.py` | 19 passed |
| `test_cli_secret_non_disclosure.py` | 7 passed |
| **Full suite** | **769 passed, 1 skipped, 0 failed** |
| `ruff check` / `ruff format --check` / `mypy` | clean / clean (45 files) / no issues in 14 files |

**Mutation evidence — `scripts/mutation_check.py`:**

| Mutation | Tests failing | Verdict |
|---|---|---|
| A-01 restore first-2/last-2 preview | 12 | DETECTED |
| A-01b raw request dump + blind URL redaction | 1 | DETECTED |
| A-02 disable query-string redaction | 33 | DETECTED |
| A-02b remove URL rule from findings | 2 | DETECTED |
| A-03 drop consumed-recording condition | 3 | DETECTED |
| A-04 stop rejecting symlinked targets | 9 | DETECTED |

**Not executed, and not counted as passing:**

- The live-API test (1 skip) — requires a real key and network egress. *Skipped, never run.*
- Mutation testing of `_sanitize_query` internals beyond the two listed mutants.
- Any test on Python 3.10/3.12/3.13, macOS or Windows.
- Load, fuzzing and property-based testing beyond the hand-written adversarial cases.

---

## I. GitHub Publication

Pushed to `origin/security/closure-0.2.2` — **7 commits**, 16 files changed, 2083 insertions, 47 deletions. `main` and tag `v0.2.1` untouched; no force-push, no history rewrite.

```
df752d3 fix(A-04): exempt the platform temp directory from the parent-link check
e0026c6 test: mutation evidence, four-reviewer verification, docs and 0.2.2 metadata
6b17c62 fix(A-04): refuse to scrub through a symbolic link
f82db2e fix(A-03): separate 'all calls replayed' from 'recording fully consumed'
81cb237 fix(A-02): redact credentials in URL query strings, and teach lint the same rule
832c174 fix(A-01): remove partial secret previews entirely
4d35d3e test: reproduce A-01..A-04 and the CacheMissError leak (all failing)
```

The tests-only commit lands first, so the diff reads as reproduce → fix → prove.

**No PR has been opened.** The mission's gate is a release-ready 0.2.2 behind a passing gate, and opening the PR is a separate decision that should be made with this report in hand. Nothing has been published to PyPI; `tapewright` is not on PyPI (HTTP 404, confirmed during the audit).

---

## J. Release Readiness

| Gate | Status |
|---|---|
| No secret previews remain | **Pass** — length + published prefix only; 4-char window scan clean |
| URL query credentials detected and sanitized | **Pass** — 39 tests, differential confirmed |
| Lint detects unsanitized sensitive URLs | **Pass** — same `Redactor` as scrub, mutation A-02b |
| Replay semantics unambiguous | **Pass** — questions A and B named separately |
| Skipped recorded calls correctly reported | **Pass** — `unconsumed`/`unconsumed_names`/`summary()` |
| Scrub handles symlinks safely | **Pass** — reject, 19 tests, race-tested |
| No sensitive diagnostics printed | **Pass** — including the new `describe_request_mismatch` |
| All four regressions detect their vulnerability under mutation | **Pass** — 6/6 detected |
| Existing protections still work | **Pass** — 769 passed, 1 documented skip |
| Full suite passes | **Pass** — from a clean clone |
| Cross-platform verified *or* limits documented | **Partial** — limits documented in F; only Linux executed |
| README / security docs accurate | **Pass** — stale `<51 chars, sk-*>` description replaced |
| No unresolved Critical/High | **Pass** |

**Ready for review.** Not ready to tag: the cross-platform row is documented, not verified, and 0.2.2 has not had the second independent adversarial review the mission asks for. I would not call it shipped on my own evidence alone.

---

## K. Final Score

| Dimension | Score | Rationale |
|---|---|---|
| Vulnerability remediation | 9/10 | All four closed at root cause; A-01b found beyond the audit |
| Test quality | 9/10 | Written first, mutation-verified, no weakened assertions; 1 skip is honest |
| Root-cause depth | 9/10 | Fixed the reasoning error, not just the symptom (string vs. literal test; A/B semantics) |
| Backward compatibility | 8/10 | A-03 semantics changed by necessity; documented, defaults preserve old construction |
| Cross-platform coverage | 5/10 | Only Linux executed; macOS/Windows reasoned and pinned, not observed |
| Documentation | 9/10 | Pre-existing inaccuracy corrected rather than appended to |
| Independent verification | 8/10 | Four adversarial roles, no findings; a true second audit is still outstanding |
| Process discipline | 9/10 | Failing test first, honest counts, commits reflect logic, no overclaiming |

**Overall: 8.3 / 10.**

The strongest part is that the fixes target the *reason* the defects existed — a security test that could not fail, a semantic property that answered the wrong question, a string comparison standing in for a filesystem check. The weakest part is that "cross-platform" here means "reasoned about carefully on one platform." That is a real limitation, and it is the reason this is 8.3 rather than 9.
