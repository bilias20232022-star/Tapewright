# Phase 4.11.5 — Repository Reconciliation, Publication Audit & Branch Governance

**Task type:** repository integrity and publication. No implementation changes.
**Date:** 2026-12-13.

---

## A. Executive summary

# **SUCCESSFULLY RECONCILED**

The repository was **not** already synchronized, and the reason mattered more than
the missing commits.

`main` was at `2cfcd18` and did **not** contain the Phase 4.1 remediation. Every
audit from Phase 4.4 through Phase 4.11 was performed against **`386e460`** — the
tip of `release/0.2.2-remediation`, which was already open as **PR #10** and had
never been merged. On top of that, the Phase 4.7 / 4.8 / 4.9 / 4.11 implementation
existed **only in a local working tree** — including `src/tapewright/identity.py`,
which was *untracked*.

So for seven phases the repository contained **reports describing code that was not
in the repository**. Phase 4.10 stated the audits' base commit was `386e460`; the
workspace clone was shallow and that object had been lost, which is why it could not
be verified at the time. It is verified now.

Reconciliation: one canonical integration branch cut from the audited base, one
consolidating commit, one documentation commit, one draft PR. **`main` was not
modified.**

---

## B. Phase publication matrix

Status is derived from **content checks against real remote trees** (source files,
symbols, and test bodies compared between `origin/main`, `origin/release/0.2.2-remediation`
and the local tree), never from report presence or filenames.

| Phase | Source | Tests | Docs | GitHub location | Status |
| --- | --- | --- | --- | --- | --- |
| 4.1 integrity / redaction / CLI (F-02…F-21) | yes | yes | yes | `release/0.2.2-remediation` | **PRESENT IN ANOTHER BRANCH** (PR #10, unmerged) |
| 4.4 N1–N6 redaction, keyless refusal | yes | yes | yes | `release/0.2.2-remediation` | **PRESENT IN ANOTHER BRANCH** |
| 4.5 keyed fingerprint | yes | yes | yes | `release/0.2.2-remediation` | **PRESENT IN ANOTHER BRANCH** |
| 4.7 header identity isolation | yes | yes | yes | `integration/phase-reconciliation` | **was PRESENT LOCALLY ONLY → now published** |
| 4.8 ledger admission / mode switching | yes | yes | yes | `integration/phase-reconciliation` | **was PRESENT LOCALLY ONLY → now published** |
| 4.9 URL userinfo (F-48-01/03) | yes | yes | yes | `integration/phase-reconciliation` | **was PRESENT LOCALLY ONLY → now published** |
| 4.10 independent audit | n/a | n/a | yes | `integration/phase-reconciliation` | report published (audit produces no code) |
| 4.11 re-entrancy + classification (F-48-04/02) | yes | yes | yes | `integration/phase-reconciliation` | **was PRESENT LOCALLY ONLY → now published** |
| 4.11.5 reconciliation | n/a | n/a | yes | `integration/phase-reconciliation` | this report |

### B.1 Evidence for the "was local only" classification

Phase 4.11's report claimed HEAD `2cfcd18`, 6 modified, 3 added, no push. Verified:

```
local files matching origin/main     : 0
local files matching 386e460         : 10
local files matching neither         : 33   (the phase work)
files present locally but ABSENT from main : 13 test files, incl.
  tests/test_n1_n2_redaction.py, tests/test_replay_key_fail_closed.py,
  tests/test_ledger_admission.py, tests/test_mode_switching.py
```

`git cat-file -e origin/main:tests/test_n1_n2_redaction.py` → **absent**. The Phase
4.11 report's "no commit or push was performed" was therefore accurate, and so was
the Phase 4.9 claim of the same. **The work genuinely was not on GitHub.**

### B.2 Nothing was lost

Files in `386e460` missing from the local tree: **0**. Files in `main` missing from
`386e460`: **0**. The local tree is a strict superset of the audited base, so the
consolidation could not drop anything.

---

## C. Branch comparison matrix

All five remote branches, measured after `git fetch --unshallow` (117 commits):

| Branch | Latest SHA | Ahead of main | Behind main | Unique commits | Conflicts | Recommendation |
| --- | --- | --- | --- | --- | --- | --- |
| `main` | `2cfcd18` | 0 | 0 | — | — | untouched |
| `release/0.2.2-remediation` | `386e460` | **20** | 0 | 20 | none (descendant of main) | keep; it is PR #10, and the audits' base |
| `arena/40c48da3-my-project` | `e239cdd` | 0 | 46 | **0** | none | keep as provenance |
| `arena/30002d02-my-project` | `fc06606` | 0 | 1 | **0** | none | keep as provenance |
| `security/closure-0.2.2` | `edcf36d` | 0 | 12 | **0** | none | keep as provenance |
| `integration/phase-reconciliation` | `231fc02` | **22** | 0 | 22 | none | **canonical integration branch** |

Decisive test for "is there anything to integrate from the old branches":

```
git rev-list --count origin/arena/40c48da3-my-project --not --all   -> 0
git rev-list --count origin/arena/30002d02-my-project   --not --all -> 0
git rev-list --count origin/security/closure-0.2.2      --not --all -> 0
git merge-base --is-ancestor <each> origin/release/0.2.2-remediation -> TRUE for all three
```

**All three tips are ancestors of `386e460`.** They contain no work that is not
already in the release base, so nothing was integrated from them and nothing was
deleted.

---

## D. Three-branch relationship analysis

This is the part that names alone would have got wrong.

**They are not three competing branches. They are two merged historical snapshots
plus one never-merged branch that everything else depends on.**

**`main` (`2cfcd18`)** is the merge of PR #9. It contains PRs #3, #4, #5, #6, #7
(the `0.2.0`/`0.2.1` line) and #8 (`security/closure-0.2.2`) and #9
(`arena/30002d02-my-project`). It does **not** contain the Phase 4.1 remediation.

**`arena/40c48da3-my-project` (`e239cdd`)** is the oldest of the three and is
**fully merged into `main`** through PRs #3–#7. It is 46 commits *behind* `main`
and has 0 unique commits. It is the historical `0.2.0`→`0.2.1` development line, not
live work.

**`arena/30002d02-my-project` (`fc06606`)** is **fully merged into `main`** via
PR #9. It is 1 commit behind `main` (the merge commit itself) and has 0 unique
commits. It is the post-audit remediation line that `main` already contains.

**`release/0.2.2-remediation` (`386e460`)** is the odd one out and the actual
finding: it is **20 commits ahead of `main`**, a strict descendant, and open as
**PR #10** (`MERGEABLE`, `CLEAN`). This branch holds the entire Phase 4.1–4.5 body
of work that Phases 4.4–4.11 audited.

**Therefore:** the two `arena/*` branches are *duplicated history already in
`main`* — harmless, retained as provenance. The genuine gap was never an `arena/*`
branch; it was that `main` had stopped one PR short, and that Phases 4.7–4.11 were
never committed at all.

Semantic conflict check: because `386e460` is a strict descendant of `main`, there is
**no divergent implementation of anything**. No two branches implement the same
security fix independently, so no behavioural comparison between competing fixes was
required — and I did not perform one, because none existed.

---

## E. Integration record

| Item | Value |
| --- | --- |
| Canonical integration branch | `integration/phase-reconciliation` (did not exist; created) |
| Base | `386e460e3cefa43d4b2ef08931478bb8166192ff` — **verified to be the audited base** |
| Consolidating commit | `b62889f34df115c3983aa31af02928bd49afc204` |
| Governance commit | `231fc025a1209d3301bf5d8da39611aeef7193f9` |
| Remote verification | `ls-remote` = `231fc02…`; GitHub API = `231fc02…`; fresh clone = `231fc02…` |

**What the base choice implies.** Cutting from `386e460` rather than `main` means the
20 commits of PR #10 appear in this branch as *ancestors*. They are **not
re-created** — no Phase 4.1–4.5 commit was duplicated, because no Phase 4.1–4.5
commit was authored in this phase. The branch is a strict descendant of `main`
(22 ahead / 0 behind), so it merges cleanly whenever it is approved.

**Delta relative to `386e460`:** 65 files, **+12,509 / −285**, **0 deletions**.

- **27 new files**: `src/tapewright/{identity,depth,transforms}.py`, **16 test
  suites** (4.7 isolation, 4.8 admission/cursor/deep-nesting, 4.9 userinfo/legacy,
  4.11 reentrancy/forgery, and the adapter/credential/identity contract suites), 7
  audit reports, and `docs/branch-governance.md`.
  (Only 3 of the 10 audit reports are *new* relative to `386e460`; the other 7 were
  already on that branch.)
- 38 updated files: `core.py`, `tools.py`, `errors.py`, `redact.py`, `grok.py`,
  `httpx_adapter.py`, docs, changelog, and the Phase 4.1–4.5 tests that the newer
  phases extended.
- All **10 audit reports** under `docs/audit/`, so every claim is reproducible from
  the repository alone.

**Skipped as duplicates:** everything on the three merged branches (§C). **Nothing
was integrated from them.**

**Unresolved conflicts:** none. No ambiguous portion required escalation.

**Deliberately excluded:** `dist/`, `__pycache__`, `*.egg-info`, `*.pyc`. `.env` does
not exist; `.env.example` is placeholder-only and was already published.

**Secret scan:** 5 files matched secret-shaped patterns. All are pre-existing fake
test fixtures — `sk-abcdefghijklmnopqrstuvwxyz0123` (in `test_cli.py`, `test_config.py`,
`test_core.py`, `test_cassette_trust.py`) and a truncated PEM header in
`test_redact.py`. I confirmed each is **already published in `main` and/or
`386e460`**, so the scan found nothing new. No real credential, key or token was
added.

**Working-tree safety.** The local working tree could not be `git checkout`-ed onto
another branch (untracked files would be overwritten). Rather than move or discard
user work, both commits were built with a **temporary index** (`GIT_INDEX_FILE`), so
the working tree and the checked-out branch never changed. Verified afterwards: your
149 original files are byte-identical; the only difference is the new governance doc.

---

## F. Pull request

**Draft PR #11** — https://github.com/bilias20232022-star/My-Project/pull/11

`integration/phase-reconciliation` → `main`, `isDraft: true`, head `231fc02…`,
`mergeable: MERGEABLE`. Not merged, as instructed.

PR #10 remains open and untouched. It is not superseded: #11 *contains* #10's
commits, but deciding #10's fate is a review action, not mine.

---

## G. Remaining risks

1. **`main` is still the pre-Phase-4.1 state.** Until PR #11 is approved and merged,
   the default branch does not reflect the audited source. This is the intended
   state, but any consumer tracking `main` is behind by 22 commits.
2. **Two open PRs now target `main`** (#10 and #11) and #11 contains #10. Reviewers
   must not merge both; merging #11 makes #10 redundant. I did not close #10, because
   closing it is a governance decision.
3. **PR #10 is not a draft.** It is mergeable and could be merged by anyone with
   write access, which would move `main` without the Phase 4.12 audit. Converting it
   to draft or closing it is a human decision — I did not modify another PR's metadata.
4. **The F-48-02 residual is unresolved by design.** The tamper seal is a plain
   SHA-256; a caller who recomputes it defeats it. Documented in `docs/security.md`
   and §C.5 of the Phase 4.11 report. The Phase 4.12 auditor should attack it.
5. **Platform coverage is Linux / CPython 3.11.2 only.** Two skips are structural (a
   Windows-only junction test, a live-API test needing credentials); two more skip
   only when `./dist` is absent.
6. **Historical commit provenance is incomplete for Phase 4.7–4.11.** That work was
   never committed, so it has no per-phase commit history. It is preserved as one
   consolidating commit with a message enumerating the phases. The original
   per-phase granularity is unrecoverable and I did not fabricate it.
7. **The Phase 4.8/4.10 audit reports cite `A410-SRC-V1` / `4c56a6b6`, which were
   computed against a git object (`386e460`) that this environment had lost.** Now
   that full history is fetched, `386e460` exists locally, but I did not recompute
   those historical fingerprints — doing so would be re-writing audit evidence.

---

## H. Final git state

| Item | Value |
| --- | --- |
| Session branch `HEAD` | `2cfcd18ef002b8558d87096fa3a629221a905417` (**unchanged**) |
| Current branch | `arena/fb343ba1-my-project` (**unchanged**) |
| Working tree | 43 modified / 42 untracked — **your work, untouched**; +1 new file (`docs/branch-governance.md`) |
| `origin/main` | `2cfcd18ef002b8558d87096fa3a629221a905417` — **not modified, not merged** |
| `origin/release/0.2.2-remediation` | `386e460e3cefa43d4b2ef08931478bb8166192ff` — unchanged |
| `origin/arena/40c48da3-my-project` | `e239cdd3bbe2e77e26c526a2e5a4c44390319797` — preserved |
| `origin/arena/30002d02-my-project` | `fc06606565f62d65d770a600389d1c8d62d02b64` — preserved |
| `origin/security/closure-0.2.2` | `edcf36d78a58ee61bed55e54f964055ac91d684e` — preserved |
| `origin/integration/phase-reconciliation` | `231fc025a1209d3301bf5d8da39611aeef7193f9` — **new** |

**Exact pushes performed:** one push of one new ref:

```
b62889f..231fc02  integration/phase-reconciliation -> integration/phase-reconciliation
```

(first push created `b62889f`; second was a fast-forward to `231fc02`.)

**Exact commits created:** two, both on the integration branch only.

**Files published:** 150 in the branch tree (149 consolidated + `docs/branch-governance.md`).

**Not performed:** no force-push, no history rewrite, no branch deletion, no reset, no
direct push to `main`, no merge into `main`, no change to any other branch, no
modification of another PR's metadata, no tag.

**Verified, not assumed:** remote SHA confirmed by `git ls-remote`, by the GitHub API,
and by a fresh `git clone` from GitHub into a clean directory, in which the full suite
passes (`1558 passed, 4 skipped`) and the Phase 4.11 files are present.

---

## Verification results (on published commit `231fc02`, cloned from GitHub)

| Check | Result |
| --- | --- |
| Full suite | **1558 passed, 4 skipped**, exit 0 |
| Full suite with `./dist` present | **1560 passed, 2 skipped** |
| Targeted security + concurrency (153 tests) | pass |
| `ruff check` | All checks passed |
| `ruff format --check` | 133 files formatted |
| `mypy --strict` | Success, 17 files |
| Mutation gate | **80/80 detected**, tree byte-identical afterwards |
| Wheel + sdist | built; `twine check --strict` PASSED both |
| `git diff --check` | clean |
| Secret scan | 5 hits, all pre-existing fake fixtures already on `main`/`386e460` |
| Branch comparison after push | `ls-remote` = API = fresh clone = `231fc02…` |
