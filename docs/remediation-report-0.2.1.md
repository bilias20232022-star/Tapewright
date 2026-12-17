# tapewright 0.2.1 — remediation report

Independent security and reliability pass over `tapewright` 0.2.0. Scope was
remediation only: no new features. Ordered by the brief: security → replay
integrity → duplicate side effects → misleading guarantees → regression tests →
verification → release.

| | |
| --- | --- |
| Baseline audited | `062a59e` (`main` at `v0.2.0`) |
| Branch | `arena/40c48da3-my-project` |
| Commits | 5 on top of baseline |
| Final state | **621 passed, 1 skipped**; `ruff check`, `ruff format --check`, `mypy` clean |
| Version | `0.2.0` → `0.2.1` |

---

## A. Baseline

Checked out `062a59e` and ran the existing suite before changing anything:
**440 passed, 1 skipped**; ruff and mypy clean. The suite was green and the
codebase was still leaking credentials — which is the finding that shaped the
rest of this work. Existing tests asserted that redaction *ran*; none asserted
what it *left behind*, and none exercised the load or lint paths at all.

Reproduction for each finding was written as a probe script against that commit
before any source changed. Every claim below is a reproduced behaviour, not a
reading of the code.

**A note on method.** Two mistakes were made and corrected, both recorded here
because they affect how much the evidence is worth:

1. An early attempt to test the baseline did `git checkout 062a59e -- src/` in
   place. That reverts the working tree but leaves commits intact, and because the
   environment uses an editable install, a Python process started from any other
   directory silently imports the *working* tree. A first harness built this way
   reported a false negative — ten tests "passing" at baseline that in fact passed
   because the fixed code was imported. The harness was rewritten to use a
   throwaway `git worktree` plus `PYTHONPATH` pointing at the baseline `src/`, and
   it now prints which file it imported before running. All baseline numbers below
   come from that version.
2. Some early test files called an existing pytest fixture as a function. Pytest
   reports that as a failure, which would have looked like the fix working when it
   was a test bug. Fixed; those tests now take the fixture as a parameter.

---

## B. Findings

Eleven findings from the brief, plus four raised by the review pass on the new
code. Severity is impact-if-shipped, not effort.

### P0 — secrets escaped to disk

| # | Finding | Repro (at baseline) | Root cause | Fix | Verified by |
| --- | --- | --- | --- | --- | --- |
| 4 | Tool exceptions recorded unredacted | `sk-proj-…`, a `Bearer` token and an email all present in `tool_calls[].error` | `_execute` passed `error=str(exc)` straight to the record; `arguments` and `result` went through `self._redact` but the error path did not | exception text routed through the same redactor, chained causes included | `test_tool_exception_redaction.py` (10) — **6 fail at baseline** |
| 5 | `Cassette.load()` redacted nothing | hand-written cassette with a secret loads and replays it into the process | `load()` never constructed a `Redactor`, contradicting `docs/security.md` | load scrubs interactions, metadata and tool calls | `test_cassette_load_redaction.py` (16) — **12 fail** |
| 6 | `scrub` skipped tool calls | prints "re-scrubbed 1 interaction(s)", leaves all three tool-call secrets | iterated `cassette.interactions` only; `cassette.tool_calls` untouched | scrub covers tool calls, re-scans after write, atomic replace, `--check` | `test_cli_scrub_tools.py` (20) — **10 fail** |
| 7 | `lint` only read text | exit 0 on `{"api_key": "THIS-IS-A-SECRET-WITH-AN-UNCOMMON-FORMAT"}` | `redactor.text(raw)` matches shapes, never structure | structural walk; `--fail-on any` exits 1 | `test_cli_structural_lint.py` (23) — **12 fail** |

### P1 — wrong answers about state

| # | Finding | Repro | Root cause | Fix | Verified by |
| --- | --- | --- | --- | --- | --- |
| 8 | `fully_replayed` was false | `calls=1, replayed=0, unmatched=1` ⇒ `True` | predicate was `calls > 0 and executed == 0`, ignoring `replayed`, `unmatched` and swallowed errors | `calls > 0 and replayed == calls and executed == 0 and not unmatched and not failed`; `failed` exposed on the report and in `digest()`/`summary()` | `test_ledger_replay_invariants.py` (15) — **9 fail** |
| 9 | Retried POSTs whose outcome was unknown | 500/502/503/504 retried unconditionally | `_RETRYABLE_STATUS` lumped "definitely not executed" with "unknown". Upstream documents **no** idempotency key, and RFC 9110 §9.2.2 forbids blind retry of a non-idempotent request | 429 stays certain-and-retryable; 408/409/425/5xx raise `AmbiguousRequestError` unless `retry_ambiguous` is set | `test_http_retry_safety.py` (29) — **17 fail** |
| 10 | Strict MAC mode accepted unverified cassettes | signed cassette, no key, `TAPEWRIGHT_REQUIRE_MAC=1` ⇒ **exit 0** | strict mode checked *presence*, not *verification* | explicit states (unsigned / unverified / authenticated / forged / unsupported); strict requires authentication; lenient still tolerates an uncheckable MAC | `test_hmac_strict_verification.py` (23) — **10 fail** |
| 11 | Retention opted in silently on tool loops | `ask()` sends `store: false`; the tool continuation sends `previous_response_id` and omits `store` | `store` defaults to **true** with 30-day retention upstream, so omitting it on the tool path retained exactly the requests carrying a user's tool results | `GrokClient(server_side_state=...)`: `"client"` (default — `store:false`, transcript resent) or `"previous_response_id"` (`store:true`, tool outputs only). Every request states the field | `test_privacy_configuration.py` (15) — **14 fail** |

### P2 — documentation

| # | Finding | Fix |
| --- | --- | --- |
| 12 | README quickstart showed the wrong default mode relative to `config.py` | corrected, and `tests/test_docs.py` enforces the pairing |
| 13 | `docs/security.md` and ADR 0002 described the SHA-256 checksum as protection against forgery | separated corruption detection, integrity, authentication and provenance |

### Findings raised by the independent review

Not in the brief. Found by attacking the new code after remediation — recorded
rather than folded in silently. All four were introduced or exposed by 0.2.1.

| # | Sev | Finding | Root cause | Test |
| --- | --- | --- | --- | --- |
| 14 | P1 | Scrub and lint **printed the secrets they found** (first 31 characters) to stdout | `_preview` returned a value prefix as a "fingerprint". The tool built to keep secrets out of cassettes wrote them into CI logs | `test_scrub_does_not_print_secret_values` |
| 15 | P1 | Structural masking missed camelCase and hyphenated keys — `apiSecret`, `secretKey`, `privateKey`, `AccessKey`, `x-auth-token`, `mac_key` all passed through | lookup was `key.lower()`, which cannot see `-` or case boundaries. The structural layer is the *only* catcher of an opaque secret matching no pattern | 14 parametrised cases |
| 16 | P1 | A redaction marker suppressed further findings: `"[REDACTED] ghp_…"` returned `findings == []` | `_masked` matched any string *containing* the marker; scrub substitutes per match and leaves exactly that string, so lint reported clean on a value scrub had just proven dirty | `test_a_marker_does_not_hide_another_secret_behind_it` |
| 17 | P3 | A scrubbed cassette still shows its key names (`"api_key": "[REDACTED]"`) | inherent to value-level redaction; documented as a residual limitation instead of hidden | `docs/findings-0.2.1.md` |

**Every one of these was a real defect, not a test artefact.** #14 and #16 are
worth emphasis: #14 was introduced by the P0 fix itself, and #16 was introduced by
#14's remedy. The review pass is what caught them, which is the argument for
having one.

---

## C. New findings

Beyond the brief's list, and beyond #14–#17 above, the review established:

- **The test suite could not have caught any of the P0s.** 440 green tests, four
  live credential leaks. Coverage measured the wrong thing: it asserted that a
  redactor was *called*, never what survived. Nine of the new tests pass at
  baseline precisely because they assert the *absence* of a value, which no
  existing test did.
- **Retry defaults were already correct** (`retry_ambiguous=False`,
  `max_retries=3`). Finding 9 was about which statuses were classified *certain*,
  not about the retry knob. Worth stating so the fix is not credited with more
  than it did.
- **`Cassette.load()` verifies before scrubbing**, which I checked specifically:
  scrubbing first would break the checksum and the MAC, turning every legitimate
  cassette into an integrity failure.
- **MAC comparison already used `hmac.compare_digest`.** Checked for a timing
  side channel; none.
- **`sign` with no key exits non-zero** rather than raising — it is a CLI path, and
  `main()` catches `TapewrightError`. Tested as behaviour (exit code, no file
  written) rather than as exception type.

---

## D. Technical changes

The P0s were not four bugs. They were **four divergent implementations of one
concept**: `ToolLedger._execute` redacted arguments and results but not errors;
`Interaction.scrubbed` handled interactions but not tool calls; `Cassette.load`
did nothing; `_cmd_lint` applied text patterns to raw JSON. Each had a different
blind spot because each was written separately.

So the fix is convergence, not four patches. Everything now obtains its policy
from `Config.redactor()` and walks content through one structural function:

- `core.py` — `_resolve_redactor()`, `_scrub_meta()`; `load()` scrubs interactions,
  metadata and tool calls.
- `tools.py` — `ToolCall.scrubbed()`, `_redact_text()`, `_describe_exception()`
  (walks `__cause__`/`__context__`); rewritten `fully_replayed`.
- `redact.py` — `_normalise_key()` and `_is_sensitive_key()` with a folded
  vocabulary and a deliberately short credential-suffix list; `findings()` aware
  of already-masked values; `_preview()` reporting shape only; `_masked()` as an
  exact match.
- `cli.py` — `_raw_document()` / `_scan_document()` shared by `lint` and `scrub`;
  atomic write via temp + `os.replace`; `--check`.
- `integrity.py` — explicit status states and `failure()`.
- `transport.py` — certain vs ambiguous status sets.
- `grok.py` — `server_side_state`, `_privacy_fields()`, and `key_for` calls that
  include `api_style` so record and replay derive the same cache key.

The one design tension worth naming: **the suffix rule vs. false positives.**
Masking every key containing `token` would have eaten `token_count` and
`max_tokens`. Over-redaction is not a safe default — a policy that mangles real
data is one people disable, and a disabled policy protects nothing. The suffix
list is kept short and a test pins that a realistic Grok response is returned
byte for byte.

---

## E. Test results

| Suite | Tests | Fail at `062a59e` |
| --- | --- | --- |
| `test_tool_exception_redaction.py` | 10 | 6 |
| `test_cassette_load_redaction.py` | 16 | 12 |
| `test_cli_scrub_tools.py` | 20 | 10 |
| `test_cli_structural_lint.py` | 23 | 12 |
| `test_ledger_replay_invariants.py` | 15 | 9 |
| `test_http_retry_safety.py` | 29 | 17 |
| `test_hmac_strict_verification.py` | 23 | 10 |
| `test_privacy_configuration.py` | 15 | 14 |
| `test_redact.py` (review additions) | +17 | 16 |
| **Whole suite** | **621 passed, 1 skipped** | 440 passed, 1 skipped |

Baseline failure counts were produced by `.probe/regression_proof.sh <file>`,
which creates a throwaway worktree at `062a59e`, copies in the named test file,
runs pytest with `PYTHONPATH` pointing at the baseline `src/`, prints the path it
imported, and removes the worktree. Counts come from `grep '^FAILED'`, not from a
summary line — an earlier attempt to parse the summary line was defeated by ANSI
escape codes and reported zero for every file, which would have looked like the
tests proving nothing.

**The one skipped test** is `tests/test_transport.py::test_live_api`, which
requires `TAPEWRIGHT_LIVE_TEST=1` and `XAI_API_KEY`. It was skipped at baseline and
is skipped now. **No live API call was made at any point in this work** — no spend,
and no live integration result is claimed anywhere in this report.

Two pre-existing tests asserted the *leaky* behaviour and were rewritten, not
weakened: `test_findings_report_what_a_cassette_still_contains` and
`test_scrub_reports_what_it_found_then_leaves_nothing`. Both now assert the secret
is absent, which is a strictly stronger claim than the one they made before.

---

## F. Security assessment

**What is now true.** A credential reaching a tool's exception text, a cassette
on disk, `load()`, `scrub` or `lint` is redacted by one policy. A sensitive key is
caught whatever its spelling. A report never prints a value. A partially masked
string is still a finding.

**What is still true, and should not be glossed.** Redaction is
pattern-plus-vocabulary: a secret in an unusual shape, under an ordinary key,
in text, is missed. The entropy layer that would catch it is **off by default**
because it eats commit hashes; enable `TAPEWRIGHT_REDACT_ENTROPY=1` against real
customer data. `lint` is a backstop, not a proof. A cassette after scrubbing still
shows its key names (finding 17). Authentication is optional: without
`TAPEWRIGHT_MAC_KEY` a cassette is only checksum-verified, which detects
corruption and not forgery. And nothing here changes what xAI retains when you set
`store: true` — the client-posture default asks for `store: false`, which is a
*request*, not a guarantee.

**Residual risk ranking:** unusual-format secrets in free text (mitigated only by
entropy mode) > forged cassettes without an HMAC key > key names being visible.
None are new in 0.2.1; the first two were equally true in 0.2.0 and are now
documented as such.

---

## G. API and privacy

**Compatible.** `ask()`, `tool_call()`, `Cassette`, `ToolLedger`, the CLI verbs and
the on-disk schema are unchanged. Cassettes written by 0.2.0 load unchanged.

**Changed, in ways a caller could notice:**

- `fully_replayed` is now `False` in cases where it used to be `True`. That is the
  fix; a caller relying on the old value was relying on a wrong answer.
- `LedgerReport` gains `failed`.
- `GrokClient(server_side_state=...)` is a new keyword argument, defaulting to the
  more private posture. An unknown value raises `ConfigError` rather than being
  ignored.
- Ambiguous HTTP outcomes now raise `AmbiguousRequestError` instead of retrying.
  Callers who want the old behaviour opt in explicitly.
- Strict MAC mode rejects signed-but-unverified cassettes, so a deployment with
  `TAPEWRIGHT_REQUIRE_MAC=1` and no key now fails — correctly, but it will fail
  after the upgrade if it was previously relying on the hole.

**Privacy.** Default posture sends `store: false` and resends the transcript, so
conversation state stays client-side. `previous_response_id` requires `store: true`
and therefore 30-day server-side retention; it is opt-in and documented as such in
`docs/security.md`. The request itself is best-effort: it is xAI's retention
policy that governs, and the docs say so.

---

## H. GitHub changes

Branch `arena/40c48da3-my-project`, 5 commits on top of `062a59e`, pushed; pull
request open against `main`.

| Commit | Content |
| --- | --- |
| `73f6516` | P0 security core — one redaction policy for exceptions, load, scrub, lint |
| `0be8cd5` | Privacy: state retention on every request, client-side history by default; README fixes |
| `f6b725a` | Reporting no longer echoes secrets; the eight regression suites |
| `58aa9d1` | The two review findings — key spelling, marker suppression |
| `8af1a17` | Version 0.2.1, CHANGELOG, findings 14–17, docs |

No force-push, no history rewrite, no branch or release deleted, no merge
performed. The PR is left for review rather than self-merged.

---

## I. Release

Version bumped to `0.2.1` in `pyproject.toml` and `__version__`; `CHANGELOG.md`
has a full `[0.2.1]` section.

**Artifacts built and inspected locally:**

- `tapewright-0.2.1-py3-none-any.whl` — 22 files, all under `tapewright/` or
  `dist-info`, `py.typed` included, **no tests**.
- `tapewright-0.2.1.tar.gz` — `src/`, `tests/`, `docs/`; no `__pycache__`, `.pyc`,
  `.venv`, `.git` or `.probe`.
- `twine check --strict` passes on both.
- The wheel was installed into a **clean venv** and checked there: reports
  `0.2.1`, imports from `site-packages` (not the source tree), carries the
  normalised key vocabulary, `pip check` clean. This matters because the editable
  install in the working environment makes "it works here" meaningless.

**The release pipeline itself was verified in CI, not assumed.** I ran
`.github/workflows/release.yml` via `workflow_dispatch` with `dry_run=true`
against `main` (run
[48973877496](https://github.com/bilias20232022-star/My-Project/actions/runs/48973877496)).
Every build step passed — test suite, `python -m build`, `twine check --strict`,
wheel installed into a clean venv and used, artifact uploaded — and the `publish`
job was correctly skipped. The tag/version match check is the one step that only
runs on a real tag; the same comparison was executed locally and matches
(`tag=0.2.1 package=0.2.1`).

So the packaging path is proven end to end **except the upload**, which I
deliberately did not attempt.

### Why there is no tag, GitHub release, or PyPI upload

This was a decision, and the evidence for it is on the record:

- `tapewright` returns **HTTP 404** from the PyPI JSON API — it has never been
  published.
- The repository has a `pypi` environment, but I cannot read its secrets (403), and
  I must not ask for credentials.
- The **v0.2.0 tag's own release run failed** (run
  [48911354955](https://github.com/bilias20232022-star/My-Project/actions/runs/48911354955)):
  `build` succeeded, `publish to PyPI` failed. Whatever publisher setup was
  intended, it does not currently work.

Pushing `v0.2.1` would therefore trigger a publish that fails on the evidence
above — creating a third failing release run and, if a GitHub release were cut from
it, advertising a version nobody can install. Declining to do that is the point of
"do not publish until all gates pass". **The fix needed is repository
configuration, not code**; `release.yml` already documents both routes
(trusted publishing preferred, or `PYPI_API_TOKEN`).

### What remains for a release owner

```bash
# 1. On PyPI: add a pending trusted publisher for this repo,
#    workflow `release.yml`, environment `pypi`.  (Or set PYPI_API_TOKEN.)
# 2. Then, from main at 27a7e3c:
git tag -a v0.2.1 -m "tapewright 0.2.1" && git push origin v0.2.1
gh release create v0.2.1 --title "tapewright 0.2.1" --notes-file docs/release-notes-0.2.1.md
```

The two distribution artifacts already exist and are verified; step 2 rebuilds
them in CI identically. I have not created `docs/release-notes-0.2.1.md`; the
`[0.2.1]` CHANGELOG section is the source for it.

---

## J. Final score

**Security: substantially improved, not solved.** Four P0 leaks closed at the
point where they escaped, converged on one policy. A second review pass then found
three more defects, two of them introduced by the fixes themselves — which is the
honest shape of this kind of work and the reason the review was done after the
fixes rather than before.

**Correctness: two claims that were false are now true and tested.**
`fully_replayed` no longer lies; strict MAC mode no longer certifies the
unchecked.

**Side effects: the duplicate-POST class is closed at the client.** Ambiguous
outcomes raise instead of retrying. No idempotency key exists upstream, so this
is the only correct client-side answer, and it is a refusal rather than a
guarantee.

**Guarantees: what the docs claim now matches what the code does**, and in the
two places where the honest answer is "less than you'd like" — entropy off by
default, authentication optional — the docs say so.

**What I would do next, and did not do here** because both are features:

1. **Encrypt cassettes.** Key-name visibility (finding 17) is unfixable by
   redaction. A cassette is a recording of a real interaction; the only way to
   make its structure private is to encrypt it.
2. **A `TAPEWRIGHT_MAC_KEY`-required mode for teams**, so forgery resistance is
   the default in CI rather than an opt-in someone forgets.

**Overall: 0.2.1 is a genuine security improvement over 0.2.0, with the limits
stated rather than papered over.** The most useful thing it ships is not a fix
but the nine-suites-and-`regression_proof.sh` pattern: each defect now has a test
that provably failed before it was fixed, which is what stops the next iteration
from quietly reintroducing it.
