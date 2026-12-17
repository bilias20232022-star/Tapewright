# Branch governance for AI-assisted development

This document records the mandatory operating rules for any AI agent or human
working on Tapewright. It exists because Phase 4.11.5 found that **the audited
source had never been on `main`**, and that two completed remediation phases
existed only as uncommitted local work.

## The incident this prevents

At the start of Phase 4.11.5 the repository looked healthy — reports for Phases
4.1 through 4.11 were all present. They were not:

- `main` was at `2cfcd18` and did **not** contain the Phase 4.1 remediation.
  Every audit from Phase 4.4 onward was performed against `386e460`, the tip of
  `release/0.2.2-remediation` — a branch that was already open as **PR #10** and
  had never been merged.
- Phase 4.7, 4.8 and 4.9 implementation work existed **only in a local working
  tree**. Phase 4.9's `src/tapewright/identity.py` was an *untracked* file.
- A local `git status` showing "43 modified / 39 untracked" looked like normal
  work-in-progress. It was actually the entire difference between the published
  `main` and the audited source.

**A report on GitHub does not prove its implementation is on GitHub.** Status was
inferred from documents rather than from tree contents, and stayed wrong for
seven phases.

## Branch roles

| Branch | Role |
| --- | --- |
| `main` | Official stable branch. Receives changes **only** after an independent audit and explicit human approval. |
| `integration/phase-reconciliation` | **The single canonical integration branch.** All approved in-progress project work converges here. |
| `release/*`, `security/*`, `arena/*` | Historical evidence branches. Preserved, never deleted without review. |

## Rules

1. **No AI agent works directly on `main`.** No direct pushes, no local merges
   into `main`, no force-pushes, no history rewrites.
2. **Only one canonical integration branch** receives consolidated work:
   `integration/phase-reconciliation`. Do not create a second one.
3. **Every independent task uses its own feature branch**, branched from the
   current integration branch.
4. **Every feature branch names its intended base** in its first commit message or
   PR description.
5. **Fetch and compare before starting.** Run `git fetch origin --prune` and diff
   against the latest integration branch *before* writing code. Do not trust your
   local view of a remote branch.
6. **Do not independently publish the same implementation.** Check the phase
   inventory below before starting a remediation.
7. **Declare the files you intend to modify** before you modify them.
8. **Coordinate overlapping work** before merging. Two branches touching the same
   file are a coordination event, not a merge conflict to resolve by convenience.
9. **Feature work returns to integration only after review and tests.**
10. **`main` receives changes only after the required independent audit** and
    explicit approval.
11. **Existing branches are not deleted merely because they look redundant.** The
    `arena/*` branches have zero unique commits but are retained as provenance for
    how the project reached its current state.
12. **Review before deleting anything**, even a branch that appears obsolete.

## Preventing the specific failure

Before claiming any phase is complete:

```bash
# 1. Is the implementation actually on a remote branch?
git fetch origin --prune
git ls-tree -r --name-only origin/integration/phase-reconciliation | grep <new_file>

# 2. Does the remote content match what you tested?
git diff --stat origin/integration/phase-reconciliation -- src/ tests/

# 3. Is anything in your working tree not committed anywhere?
git status --porcelain
```

Rules of thumb that caught this bug:

- **Verify by content, not by filename.** A test file with the right name can exist
  with different contents, or exist only locally.
- **`git status` is not a publication check.** Modified-vs-`HEAD` says nothing about
  whether `HEAD` is anywhere near the remote integration branch.
- **A report is evidence of intent, not of presence.** Diff the actual source.
- **Check upstream branches, not just `main`.** Work can be correctly published to
  an unmerged branch — that is `PRESENT IN ANOTHER BRANCH`, not `PRESENT IN MAIN`.

## Phase inventory (as of Phase 4.11.5)

| Phase | Implemented on | Report |
| --- | --- | --- |
| 4.1 — integrity/redaction/CLI corrections | `release/0.2.2-remediation` (PR #10) | `phase-4.1-remediation.md` |
| 4.4 — N1–N6 redaction, keyless refusal | `release/0.2.2-remediation` | `phase-4.4-independent-verification.md` |
| 4.5 — keyed fingerprint | `release/0.2.2-remediation` | `phase-4.5-remediation.md` |
| 4.7 — header identity isolation | `integration/phase-reconciliation` | `phase-4.7-isolation-remediation.md` |
| 4.8 — ledger admission, mode switching | `integration/phase-reconciliation` | `phase-4.8-independent-final-audit.md` |
| 4.9 — URL userinfo, legacy ambiguity | `integration/phase-reconciliation` | `phase-4.9-userinfo-remediation.md` |
| 4.10 — independent audit (no code) | n/a | `phase-4.10-independent-final-audit.md` |
| 4.11 — re-entrancy, non-forgable classification | `integration/phase-reconciliation` | `phase-4.11-remediation.md` |
| 4.11.5 — reconciliation and publication | `integration/phase-reconciliation` (PR #11) | this document |

Phases 4.7–4.11 are reachable from `main` only through
`integration/phase-reconciliation` (PR #11). Until PR #11 merges, `main` remains
the pre-4.1 state and **must not** be treated as the audited source.
