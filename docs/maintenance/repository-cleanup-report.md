# Repository cleanup and public-presentation report

**Date:** 2026-12-17 (UTC). Branch consolidation, verified deletion of integrated
branches, and public-facing presentation cleanup for
`bilias20232022-star/Tapewright`, after the `0.2.3` publication.

---

## 1. Initial state (before cleanup)

- **Initial `main` SHA:** `8bc95358c050cd9a72ed0797c5df5bb4a1bd3eea`
  (152 commits; latest CI run `49991634944`, `completed/success`).
- **Remote branches (5):** `main`, `arena/7a3f19ac-tapewright`, `fix/commit-once-contract`,
  `fix/publish-isolation-hardening`, `release/0.2.3-preparation` (tips in §2).
- **Pull requests:** 18 total — 16 merged (#3–#17 plus the two 0.2.x-era
  consolidations), 2 closed unmerged (#1, #2 — dependabot action bumps,
  superseded by later updates). Open PRs: 0. Open issues: 0.
- **Tags:** `v0.1.0` (`502b3b2d…`), `v0.2.0` (→ `1dfadf13…`), `v0.2.2` (→
  `1cf74678…`), `v0.2.3` (→ `cc061883…`). **GitHub Releases:** `v0.1.0`,
  `v0.2.0`, `v0.2.3`.
- **Settings:** default branch `main`; public; merge/squash/rebase allowed;
  `delete_branch_on_merge: false`; description accurate; 12 topics; homepage
  empty; issues enabled; wiki disabled. **Rulesets:** none.
  **Branch protection:** not readable with this token (HTTP 403).
  **GitHub Pages:** none. **Deployments:** `pypi` environment only
  (tag refs `v0.2.0`, `v0.2.2` ×2, `v0.2.3`) — no branch-based deployments.
- **Workflows:** `CI` (push to `main`, PRs, dispatch), `Release` (`v*` tags,
  dispatch), `Dependabot` (pip weekly, github-actions weekly).
- **Labels (13):** standard GitHub set plus `github_actions`/`dependencies`
  (used by dependabot); no duplicates.
- **Contributor surface:** `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`,
  `LICENSE`, `NOTICE`, `.github/ISSUE_TEMPLATE/` (bug_report.yml,
  feature_request.yml, config.yml), `.github/pull_request_template.md`.

## 2. Branch audit

Compared against `origin/main` = `8bc95358…` at audit time. "Unique" = commits
and patches (`git cherry`) not represented in `main`.

| Branch | Tip SHA | Last commit | Ahead | Behind | PR | Tip CI | Class | Reason |
|---|---|---|---|---|---|---|---|---|
| `main` | `8bc95358c050cd9a72ed0797c5df5bb4a1bd3eea` | 2026-12-17 · docs(release): record the completed 0.2.3 publication | — | — | — | success | **KEEP** | Default branch; stable, tested, supported state |
| `arena/7a3f19ac-tapewright` | `56b1e16579f29d43e01a7d09cc2f5faca9d9c419` | 2026-12-16 · docs(release): record that the hardened fix reached main | 0 | 12 | #15 MERGED (`db2f7d16`) | success | **DELETE** | Strict ancestor of `main`; zero unique commits and zero unique patches; merged via PR #15; no automation or deployment references it |
| `fix/commit-once-contract` | `2fd974a1ca3fb38d34303f2269672a705124ed18` | 2026-12-16 · docs(audit): record the publish-path hardening and the CI evidence | 0 | 8 | #16 MERGED (`e1b6ae2e`) | success | **DELETE** | Strict ancestor; zero unique; merged via PR #16 |
| `fix/publish-isolation-hardening` | `43f93f1c6d85ed79a6697d34e274e41750609adc` | 2026-12-16 · fix(release): harden the publish staging step | 0 | 15 | #14 MERGED (`207752a5`) | success | **DELETE** | Strict ancestor; zero unique; merged via PR #14 |
| `release/0.2.3-preparation` | `68ed0d7bbf6907393ecc065d397b9c0ff671ba62` | 2026-12-17 · fix(tests): do not require workflow files in an sdist tree | 0 | 3 | #17 MERGED (`0bed6a0c`) | success | **DELETE** | Strict ancestor; zero unique; merged via PR #17 |

Historical references checked: `fix/core` **does not exist** on the remote (it
was a local workspace name during development and was never pushed); there is
nothing to inspect or delete. `release/0.2.3-preparation` and
`fix/commit-once-contract` existed exactly as historical reports described.

**Duplicates/redundancy:** none beyond the merged PR branches themselves. All
PRs used merge commits, so the original SHAs are preserved in `main`'s history;
`git cherry` showed no patch-equivalent-but-unmerged work anywhere. No
squash-merged PR left patch content outside `main`'s ancestry.

## 3. Actions performed

1. **Deleted four remote branches** — each deletion was gated by a fresh
   `git merge-base --is-ancestor <tip> origin/main` check immediately before
   `git push origin --delete <branch>`, executed one at a time. Evidence that no
   unique work was lost: every tip is a strict ancestor of `main` (0 unique
   commits, 0 unique patches), every associated PR is MERGED with that exact tip
   as merge parent, and `main`'s history retains the original commit SHAs. The
   deleted refs are recoverable by SHA from this report if ever needed.
2. **Merged PR #18** (`docs/repo-cleanup-presentation` → `main`, merge commit
   `50373d5c5a6b23d9711ca83d5d7545aceaf2f2e1`) and deleted its head branch
   after verifying the merge. No PR was closed unmerged in this cleanup.
3. **Local environment:** deleted two merged local branches
   (`docs/0.2.3-final-report`, `release/0.2.3-preparation` — each gated the
   same way), pruned stale remote-tracking refs, fast-forwarded local `main`,
   and normalized `remote.origin.fetch` to the standard all-heads refspec. The
   session working tree (branch `arena/7a3f19ac-tapewright`, with its
   pre-existing uncommitted snapshot changes) was left untouched.
4. **CI-reliability fix (tests only):** CI on PR #18's first head failed
   `test_processing_time_scales_linearly_not_quadratically` on a contended
   macOS arm64 runner (38.4× ratio from a 1.7 ms baseline; the suite took 104 s
   vs ~48 s; the deterministic scanner test passed; the same commit passed the
   other eleven matrix cells; a targeted rerun went green). The measurement now
   takes the minimum of three timed samples — noise-robust, with every
   threshold unchanged, so quadratic behaviour is still detected. Committed as
   `367ea9d`.
5. **Settings:** attempted `delete_branch_on_merge = true` and a homepage URL —
   both rejected (HTTP 403, "Resource not accessible by integration"); recorded
   as owner-side recommendations in §8. Nothing else in settings was changed.
6. **Documentation:** see §5.

## 4. Final branch structure

- **Default branch:** `main` (unchanged).
- **Permanent branches:** `main` — the single long-lived development and
  stable-release branch.
- **Temporary work branches:** none remaining; new work should use
  `feat/…`, `fix/…`, `security/…`, `docs/…`, `chore/…`, merge via PR, and the
  head branch should be deleted after merge.
- **Total remote branches: 1** (`main`).
- **Release history:** exclusively via tags (`v0.1.0`, `v0.2.0`, `v0.2.2`
  historical/unpublished, `v0.2.3` published) and GitHub Releases. No permanent
  `develop`/`staging`/`release/*` branches — no parallel maintenance line is
  currently demonstrated.

## 5. Public-facing cleanup

- **README:** removed the stale pending-publication wording ("next: `v0.2.3`,
  cut … when publication is authorized", "Until that upload completes…"); the
  install section now states the published reality (`pip install tapewright` is
  the supported install, source checkout is for contributors) and keeps the
  pinned facts (`0.2.3` documented/tested version, project page as the
  authority). Added a PyPI version badge beside the CI badge. All 13 local
  links verified; no code examples or API descriptions were changed.
- **`docs/identity.md`:** the failed `v0.2.2` narrative is preserved verbatim as
  dated evidence; added a dated "Update: `0.2.3` published" section with the
  attested publisher identity.
- **Documentation navigation:** added `docs/README.md` indexing the existing
  categories (user guides, reference, examples, development/contribution,
  release history & audit evidence, maintenance). No document was moved or
  deleted: the tree already has clean category directories (`audit/`,
  `decisions/`, `design/`, `release/`, `review/`), and historical files carry
  inbound links from tests and audit records — moves would risk those links for
  no functional gain.
- **Contributor instructions:** `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `SECURITY.md`, `LICENSE`, `NOTICE`, bug/feature issue templates and the PR
  template were audited and found accurate (setup, test commands, supported
  Python versions, bug-reporting guidance all present). No changes needed.
- **Labels:** kept all 13 (no duplicates; `dependencies`/`github_actions`
  referenced by dependabot automation). Nothing removed.
- **About section:** the repository description is accurate for `0.2.3` and was
  kept; topics (12) are relevant and were kept. Homepage link: see §8 (API
  rejected the change).

## 6. Preservation verification

- `v0.2.3` unchanged: tag object `df2028504e6b21a6b9d0711fdb96ad5f8e64fd68`
  → `cc0618838469db36f79e6dd4b85c6da91016b48e`.
- `v0.2.2` unchanged: `1afda3fe9bd06e6402cfd79dbb97664a86840668` →
  `1cf746782a14d70f7b8eba3d65723ae4d639ee53`. `v0.2.0`, `v0.1.0` unchanged.
- All GitHub Releases remain available (`v0.1.0`, `v0.2.0`, `v0.2.3`).
- PyPI `tapewright 0.2.3` remains published and installable (JSON 200; wheel +
  sdist present).
- No production publication was triggered: the `Release` workflow ran only where
  this report says it did (none during cleanup); `release.yml`, the `pypi`
  environment and Trusted Publishing configuration were not touched; no package
  version, API, or published file changed.

## 7. CI and final state

| Evidence | Run | Result |
|---|---|---|
| PR #18 CI (head `367ea9de`) | [`50000668848`](https://github.com/bilias20232022-star/Tapewright/actions/runs/50000668848) | **success, 27/27**, attempt 1 |
| Post-merge CI on `50373d5c5a6b23d9711ca83d5d7545aceaf2f2e1` | [`50003037765`](https://github.com/bilias20232022-star/Tapewright/actions/runs/50003037765) | **success, 27/27**, attempt 1 |

- **Final `main` SHA:** the commit adding this file (identify with
  `git log -1 --format=%H -- docs/maintenance/repository-cleanup-report.md`); its
  parent is `50373d5c5a6b23d9711ca83d5d7545aceaf2f2e1` and its own CI run is the
  most recent `CI` run on `main` in the Actions history (checked after it
  landed; a run ID cannot be embedded in the commit it describes).
- Working tree used for the cleanup: clean at every commit point; remote and
  local `main` synchronized; the pre-existing session snapshot tree remains
  preserved untouched.

## 8. Recommendations (owner-side)

1. **Enable automatic deletion of merged head branches**
   (Settings → General → Pull Requests). The API rejects this token's attempt
   (`delete_branch_on_merge` PATCH → HTTP 403). Until then, delete head branches
   after each PR merge as done in §3.
2. **Set the repository homepage** to `https://pypi.org/project/tapewright/`
   (About section) — the same API limitation (403) applies.
3. **Protect `main`** with a ruleset or branch protection: block force-pushes
   and branch deletion; consider requiring the `lint, types, packaging`, P0
   suite and `mutation gate` checks before merging PRs. Do not add mandatory
   human-review requirements that conflict with the owner's workflow. (Both the
   branch-protection and ruleset write paths are 403 for this token; the ruleset
   list is currently empty.)
4. Optional: dependabot PRs #1/#2 were closed unmerged (superseded); the weekly
   dependabot schedule remains active and will re-propose updates as needed.
