# Tapewright 0.2.2 — Cross-Platform Verification & Second Independent Audit

**Branch:** `security/closure-0.2.2` · **Verified commit:** `726f38a`
**Baseline:** `origin/main` = `e914a48` (v0.2.1) · **PR:** #8
**Verdict:** All gates pass on 12/12 native runners. Three new findings were raised by the second review and two are fixed; one Windows platform limit is documented and tested rather than hidden.
**Recommendation: ready for release after the listed non-critical limitations are accepted.**

---

## A. Repository State

| Item | Value |
|---|---|
| Default branch | `main` @ `e914a48` — untouched throughout |
| Baseline | `e914a48` = v0.2.1; tags `v0.1.0`, `v0.2.0` only |
| Security branch | `security/closure-0.2.2` |
| Verified commit | `726f38a` — the commit all CI results below refer to |
| Pull request | [#8 Security/closure 0.2.2](https://github.com/bilias20232022-star/My-Project/pull/8) — **open, not merged** |
| Commits on branch | 18 |

**Environment note, stated because it affected the work.** The local checkout handed to this session
was not the branch it reported. `git status` showed one tracked file (`README.md`) at an orphan commit
`0db2b01 "Initial commit"` with 87 source files untracked, while the real work lived on
`origin/security/closure-0.2.2`. The working tree was byte-identical to that branch
(`diff -rq` → 0 differences), so rather than duplicate 18 commits onto the orphan branch — which the
mission explicitly forbids — all work was done in a clean worktree pinned to
`origin/security/closure-0.2.2`, with a fresh venv per phase. Nothing was force-pushed, no history was
rewritten, no branch was deleted.

---

## B. Cross-Platform Matrix

Twelve native GitHub-hosted runner configurations, workflow run
[48984874743](https://github.com/bilias20232022-star/My-Project/actions/runs/48984874743) at commit
`726f38a`. Counts are read from the JUnit report each cell publishes, not from console scraping.

| Runner | Python | Passed | Failed | Skipped | Errored |
|---|---|---|---|---|---|
| ubuntu-latest | 3.10 | 777 | 0 | 2 | 0 |
| ubuntu-latest | 3.11 | 777 | 0 | 2 | 0 |
| ubuntu-latest | 3.12 | 777 | 0 | 2 | 0 |
| ubuntu-latest | 3.13 | 777 | 0 | 2 | 0 |
| macos-latest | 3.10 | 777 | 0 | 2 | 0 |
| macos-latest | 3.11 | 777 | 0 | 2 | 0 |
| macos-latest | 3.12 | 777 | 0 | 2 | 0 |
| macos-latest | 3.13 | 777 | 0 | 2 | 0 |
| windows-latest | 3.10 | 775 | 0 | 4 | 0 |
| windows-latest | 3.11 | 775 | 0 | 4 | 0 |
| windows-latest | 3.12 | 775 | 0 | 4 | 0 |
| windows-latest | 3.13 | 775 | 0 | 4 | 0 |

Auxiliary jobs, all green: mutation gate, lint/types/packaging, cassette integrity, dependency audit.

**Skipped tests — enumerated, never counted as passing:**

| Test | Linux | macOS | Windows |
|---|---|---|---|
| `test_live_grok_roundtrip` (needs a real API key) | skipped | skipped | skipped |
| `test_scrub_refuses_a_windows_junction` | skipped (Windows-only) | skipped | **ran** |
| `test_a_regular_file_keeps_its_permissions` (POSIX bits) | ran | ran | skipped |
| `test_a_read_only_target_is_refused` (POSIX bits) | ran | ran | skipped |
| `test_an_unwritable_directory_reports_an_error` (POSIX bits) | ran | ran | skipped |

**Not executed, and not claimed:** no release build was published, no PyPI upload was attempted, and
no platform other than these three was run.

**Matrix scope decision.** `requires-python` is `>=3.10` and the classifiers listed 3.10–3.12. 3.13 was
added to the matrix anyway because `>=3.10` means 3.13 installs, and 3.13 changed `pathlib`/`isjunction`
behaviour. Testing an installable-but-unlisted version is cheaper than discovering it in a user's issue.
Classifiers were left unchanged — that is a packaging decision for the maintainer, not a security fix.

---

## C. A-04 Filesystem Analysis

**How the final component is checked.** `_is_link_like()` is the single predicate, used at both the
cassette and the parent-directory call sites:

1. `os.path.isjunction(path)` where available (CPython 3.12+, exact for Windows junctions);
2. on Windows, `lstat().st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT`, which also catches mount
   points and other reparse tags;
3. `is_symlink()`, which is `S_ISLNK(lstat().st_mode)` and the only meaningful test on POSIX.

**lstat-style behaviour.** Yes — `is_symlink()` is `lstat`-based, so it does not follow the link. That
is exactly why it misses junctions: since Python 3.8 `os.path.islink` deliberately returns False for
them. This is the defect the native Windows runners exposed.

**Atomic replacement.** The temp file is created with `tempfile.mkstemp(dir=parent)` and the rename is
performed **relative to a descriptor on the parent directory** opened with `O_DIRECTORY|O_NOFOLLOW`,
via `os.rename(..., src_dir_fd=fd, dst_dir_fd=fd)`. A path-based `os.replace` re-resolves every
component at rename time, which is what makes the parent-swap race possible.

**TOCTOU — what was actually found.** A deterministic construction (not a coin-flip race) shows the gap
in the path-based version: check passes on a real directory → directory is replaced by a symlink →
`os.replace` writes the scrubbed document into the attacker's file. A 25-trial live race hit 0/25,
which is precisely why the deterministic version matters; a race that is merely hard to win is not a
race that is closed. The descriptor-bound rename closes it on POSIX: tested, and it refuses with a clear
error rather than following the link.

**Temporary-directory handling.** The exemption exists because macOS resolves `/tmp` through
`/private/tmp`; refusing every cassette there would break an ordinary setup. It is keyed on the
canonical platform temp path, **not** on what a path resolves to. The first implementation resolved both
sides, so any symlink pointing at the temp directory inherited it — an exemption an attacker could
manufacture. Narrowed, with a test. It never affected final-component detection, which is separate and
unconditional: a link directly inside the temp directory is still refused (verified).

**Windows.** Junctions are detected and refused — tested natively with `mklink /J` on all four Windows
cells. The parent-swap race is **not** closed there: Windows `os.rename` has no `dir_fd` support, so the
fallback is `os.replace`. This is recorded, tested as a limitation, and documented.

**macOS.** The `/tmp` → `/private/tmp` exemption is exercised natively on all four cells. Case
sensitivity and Unicode filenames are covered by tests that ran on macOS runners.

**Linux.** Symlink races, permission bits, directory replacement, relative paths and temp behaviour all
run natively; the four POSIX permission tests execute here and are skipped on Windows.

---

## D. Security Fix Verification

| # | Reproduction | Fix | Regression test | Mutation | Status |
|---|---|---|---|---|---|
| A-01 | 7–32 char value previewed as `ab***ef` | length + published issuer prefix only | `test_preview_secret_leak.py` (65) | A-01 | **Verified** |
| A-01b | `CacheMissError` printed 240 chars of request JSON | `describe_request_mismatch`, now also sanitising query + userinfo | `test_cli_secret_non_disclosure.py` (11) | A-01b | **Verified** |
| A-02 | `?api_key=…` survived scrub; lint said `ok` | shared allowlist sanitiser over scrub and lint | `test_query_string_redaction.py` (39) | A-02, A-02b | **Verified** |
| A-03 | `fully_replayed` true with a call skipped | questions A and B separated | `test_replay_completeness.py` (16) | A-03 | **Verified** |
| A-04 | scrub on a symlink left the real file's secret | refuse; junction-aware; descriptor-bound rename | `test_scrub_symlink_security.py` (27) | A-04, A-04e, A-04j, A-04t | **Verified** |

---

## E. Previous Vulnerability Status

The 0.2.1 protections remain effective: tool-exception redaction, redaction on cassette load, complete
scrubbing of tool calls, structural lint detection, HMAC strict verification, and no duplicate POST
retries. Reviewer D confirmed a tampered cassette fails `verify`; a strict verify of an unsigned
cassette exits 2; and the transport has an explicit POST/retry guard. Nothing in this branch reopens a
closed finding.

---

## F. New Findings

All three were raised by the second independent review and are **new** — none of them was in the 0.2.1
audit, and the first one was not caught by the previous 0.2.2 report either.

| # | Severity | Finding | Status |
|---|---|---|---|
| **N-02** | **High** | `describe_request_mismatch` returned the request path verbatim; `/v1/x?api_key=…` leaked the key into `CacheMissError`. The helper's docstring justified this with "the path is an endpoint, not a credential" — false | **Fixed** |
| **N-03** | Medium | The docs claimed the URL sanitiser handled `user:pass@` userinfo. It did not — `_sanitize_replacement_url` only ever looked at query strings; userinfo was a separate rule inside `Redactor.text()`. The guarantee was overstated | **Fixed** — shared `_redact_userinfo_in_urls()` helper |
| **N-04** | Medium (POSIX) / Low (Windows) | Parent-directory swap between check and write redirects the atomic rename (TOCTOU). Path-based `os.replace` re-resolves components | **Fixed on POSIX**; Windows limit documented and tested |
| — | Low | An unwritable cassette directory raised a raw traceback instead of a clean error. Exit status was already correct | **Fixed** |
| — | Low | The temp-dir exemption was resolvable-path based, so attacker-made links inherited it. No exploit was found — the final-component check is separate and unconditional — but the trust boundary was wider than its justification | **Fixed** |

**N-04 deserves its severity caveat in both directions.** On POSIX it is closed. On Windows the same
race is open and I could not close it: `os.rename` there accepts no `dir_fd`, and the documented
alternative (`ReplaceFile`) does not provide it either. I have not invented a workaround, and I have not
claimed race-freedom.

---

## G. Test Isolation

Every phase used a fresh clone/worktree and a fresh venv, and printed identity before trusting a result:

- source-tree runs: `inspect.getfile(tapewright)` resolved inside the checkout, never `site-packages`;
- version asserted `0.2.2` in a CI step, so a stale editable install fails the job;
- wheel installed into `/tmp/artcheck`: module at `/tmp/artcheck/lib/python3.11/site-packages/`,
  `'site-packages' in path` True, `'verify_sec' not in path` True, `tapewright 0.2.2` from `/`;
- sdist installed into `/tmp/sdistcheck`: same checks, same result;
- on the installed wheel: scrub exit 0 with no key in output, file clean, lint `ok`, symlink refused
  with link intact, and a partial replay reporting `fully_replayed: False` with `unconsumed_names:
  ['b']`;
- a stray `pytest.log` from local experimentation was accidentally committed and then removed, and CI
  scratch files are now ignored.

---

## H. Mutation Evidence

`scripts/mutation_check.py`, now also enforced by its own CI job so the claim cannot decay.

| Mutation | Tests failing | Verdict |
|---|---|---|
| A-01 restore first-2/last-2 preview | 12 | DETECTED |
| A-01b raw request dump + blind URL redaction | 1 | DETECTED |
| A-02 disable query-string redaction | 33 | DETECTED |
| A-02b remove URL rule from findings | 2 | DETECTED |
| A-03 drop consumed-recording condition | 3 | DETECTED |
| A-04t path-based `os.replace` (parent swap) | 1 | DETECTED |
| A-04j `is_symlink()` only (misses junctions) | 1 | DETECTED |
| A-04e resolve()-based temp exemption | 1 | DETECTED |
| A-04 stop rejecting symlinked targets | 9 | DETECTED |

**9/9 detected**, with the source digest verified unchanged afterwards.

Two mutations are honestly two-part or narrow-scope, and both are documented in the script:
A-01b needs the A-02 sanitiser blind as well, because with only the raw dump restored the key is still
masked (defence in depth working — reporting that as "not detected" would be a false alarm about the
test).

**A mutation test of my own testing.** Two of my new regression tests initially passed against the
broken code — the junction test called `scrub` in a subprocess that could not see the `monkeypatch`, and
then returned `True` for every path so the parent check fired instead of the final-component check. Both
were fixed by driving `cli.main()` in-process and marking only the cassette. A test that passes against
the broken code proves nothing.

---

## I. CI Verification

Commit `726f38a`, run `48984874743`, 16/16 jobs successful. Jobs, in order of the run:

| Job | Conclusion | Runner |
|---|---|---|
| py3.13 on ubuntu-latest | success | GitHub Actions |
| py3.13 on windows-latest | success | GitHub Actions |
| py3.13 on macos-latest | success | GitHub Actions |
| py3.12 on ubuntu-latest / windows-latest / macos-latest | success | GitHub Actions |
| py3.11 on ubuntu-latest / windows-latest / macos-latest | success | GitHub Actions |
| py3.10 on ubuntu-latest / windows-latest / macos-latest | success | GitHub Actions |
| mutation gate | success | ubuntu-latest |
| lint, types, packaging | success | ubuntu-latest |
| cassette integrity | success | ubuntu-latest |
| dependency audit | success | ubuntu-latest |

**CI bugs found and fixed while getting there**, recorded because they were real and cost real runs:

1. All 12 cells failed with `IndentationError` — the capability probe used a heredoc whose body kept the
   YAML indentation. Reproduced locally with both shapes side by side before fixing.
2. All 12 cells passed the tests but failed the job — the new annotation step used
   `grep ... | while read` under GitHub's `bash -e -o pipefail`, and a grep with no matches exits 1.
   A diagnostic must not be able to fail a green run; it now cannot.
3. The annotation reported "no summary line" for every cell — pytest suppresses its counts line when
   `-rs` and `--cov` are combined. Scraping progress dots over-counted (792 vs a true 776) because the
   coverage table contains dots. Counts now come from `--junitxml`.
4. All four Windows cells failed on the TOCTOU test — a genuine portability defect, not a CI bug. See G.

Job logs are redirected by GitHub to blob storage this environment could not reach (`EOF` on every
fetch). Every result above therefore came from the jobs API and from the check annotations the workflow
publishes, not from a log I could not read.

---

## J. GitHub PR Status

**[#8 Security/closure 0.2.2](https://github.com/bilias20232022-star/My-Project/pull/8)** — open,
targeting `main`, head `726f38a`. **Not merged. Not marked ready. No release created. Nothing uploaded
to PyPI.**

The PR description carries the change summary, findings, root causes, tests, matrix results and
remaining limitations. `main` remains at `e914a48`; the decision to merge belongs to a maintainer.

---

## K. Final Release Recommendation

### **Ready after the listed non-critical limitations.**

Gates 1–13 of the mission's release criteria are met **except** the parts of (6) that cannot be satisfied:
the parent-swap race is closed on Linux and macOS and open on Windows, and it was closed here only after
a real Windows run exposed that my POSIX reasoning was wrong. What remains is not a failure to test — it
was tested, natively, and the result is a documented platform limit with a test that asserts it and will
fail the day it changes.

Why not "ready": one Medium/Low finding (N-04) remains open on a supported platform, and I will not call
a platform fully protected when I know it is not.

Why not "not ready": no Critical or High finding is open, every fix is mutation-verified, the full matrix
is green, and the residual risks are ordinary ones for this class of tool — pattern-based redaction, a
finite parameter allowlist, and a TOCTOU window that requires a local attacker who can already write to
the cassette's directory.

**Conditions I would attach to a release:** note the Windows parent-swap limit in the release notes;
do not upgrade the "race-free" wording anywhere; keep the mutation job mandatory.

---

## L. Final Assessment

| Dimension | Score | Evidence |
|---|---|---|
| Security | 8.5/10 | Five defects closed at root cause plus three found in review; one documented platform limit remains |
| Replay correctness | 9/10 | Public-workflow tests; no field claims completeness with recordings unconsumed |
| Secret handling | 8.5/10 | No previews, no window leaks in a 4-char scan; one leak found in the round-two path and fixed |
| Filesystem safety | 8/10 | Junction-aware, descriptor-bound rename on POSIX; Windows parent-swap open and documented |
| Cross-platform compatibility | 9/10 | 12/12 native cells; the one defect only real runners could find, they found |
| API reliability | 8.5/10 | HMAC strict mode, no POST retry duplication, clean error paths |
| Test quality | 9/10 | Written before fixes, mutation-verified 9/9, no weakened assertions; two of my own tests were caught being vacuous and repaired |
| Packaging | 8.5/10 | Wheel and sdist built and installed outside the tree and exercised; classifiers not updated for 3.13 |
| Documentation | 8.5/10 | Stale and overstated claims corrected, including two in my own earlier report |
| Open-source readiness | 9/10 | PR reviewable, history logical, CI enforced, nothing force-pushed or released early |

### Overall: **8.6 / 10**

The strongest evidence is not the green matrix; it is that the matrix **failed first**, on exactly the
platform whose behaviour I had reasoned was equivalent, and the failure was a real defect rather than a
flake. That is the difference between verifying a security guarantee and asserting one.

The weakest area is unchanged from the previous report and should not be softened: redaction is
pattern-based, so an unrecognised credential shape under an unrecognised key name is not caught, and the
Windows parent-swap window is genuinely open.
