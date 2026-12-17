# Phase 4.1 remediation evidence — 0.2.2 security corrections

Branch `release/0.2.2-remediation`, PR [#10](https://github.com/bilias20232022-star/My-Project/pull/10).
Baseline at start of work: `4598f0f`. Head after this work: `b8e733d`.
This document records what changed and the evidence for it; the audit that
prompted it concluded **REQUEST CHANGES / NOT RELEASE READY**.

Every figure below was produced by running the command shown. Where a result is
native (this machine) rather than remote CI, it says so.

## Findings and their status

| ID | Severity | Was | Now | Evidence |
|---|---|---|---|---|
| N1 | High | A mapping key holding a URL with a credential was classified as a sensitive field *name*. The key was kept verbatim and only its value masked, so `?api_key=my-api-secret` stayed in the cassette through record → lint → scrub → replay, and lint called the file clean. | Keys are split by shape. Field names (`api_key`, `X-Api-Key`) keep their value-masking behaviour; anything containing URL/separator/assignment characters is masked wholesale. | §1 |
| N2 | High | Provenance was sanitised by the shared policy, but that policy skipped userinfo inside percent-encoded nested URLs and never inspected an opaque fragment. | userinfo is masked at every nesting level, encoding is unwrapped two layers, and an opaque fragment in a real URL is masked. One policy, no provenance-only variant. | §2 |
| N3 | High | The documented recovery path did not work: the hint said to delete the checksum and run `sign`, and `sign` refused a cassette without a checksum. | New `tapewright recover` is the only command that recomputes a checksum. It classifies the four causes, requires `--reason`, `--output` and `--acknowledge-unauthenticated`, drops a bad MAC, refuses tampering unless overridden, and validates its own output. | §3 |
| N4 | Low–Med | `sign_document` accepted any document with a `checksum` string; given a stale one it exited 0 printing "signed", then `verify` reported CORRUPT. | It validates structure, verifies the stored checksum against the body, refuses stale and tampered documents with a hint pointing at `recover`, and never recomputes. The CLI prints success only after re-reading and verifying the written file. | §4 |
| N5 | Med | `!=1.99.*` excluded six working releases to dodge one broken one. | `!=1.99.0`, verified per release, and CI measures all eight boundary versions. | §5 |
| N6 | High | One unkeyed interaction recorded for `api_key=AAA` served AAA's answer to `api_key=BBB` and reported success; lint said `ok`. | Recording such an interaction without a replay key is refused; replay of one refuses before consuming anything; lint fails at default strictness. | §6 |
| F-11 residual | High | A `ToolLedger` held across `set_mode` executed the live tool during replay. | The ledger reads its mode through a provider and carries an epoch; a stale handle raises `StaleLedgerError` before any tool body runs. | §7 |

## 1. N1 — key classification

The old classifier matched a credential-sounding suffix against the whole key,
so `https://api.example.com/v1/x?api_key=my-api-secret` looked like a *field
name*. Note the value ends in a credential word: that is what triggered the bug,
and it is why an early version of the new tests did **not** catch it (§8).

Native, `tapewright scrub` on a hand-written pre-fix cassette:

```
before: {"https://api.example.com/v1/x?api_key=my-api-secret": 1}
after : {"[REDACTED]": 1}
response preserved: True
lint on pre-scrub file rc=1
scrub rc=0
lint after scrub    rc=0
verify              rc=0
```

The lint finding names the parameter, never the value. Ordinary field names are
unaffected: `{"api_key": "value"}` → `{"api_key": "[REDACTED]"}`.

## 2. N2 — provenance

Native, recording with six base URLs and checking the serialized cassette:

| base_url | provenance recorded | secret present |
|---|---|---|
| `https://api.x.ai/v1#SECRETFRAG` | `https://api.x.ai/v1#[REDACTED]` | no |
| `https://u:SECRET@proxy.example.com/v1` | `https://[REDACTED]@proxy.example.com/v1` | no |
| `https://api.x.ai/v1?api_key=SECRET` | `https://api.x.ai/v1?api_key=[REDACTED]` | no |
| `...?next=https%3A%2F%2Fu%3ASECRET%40h%2Fx` | `...?next=https://[REDACTED]@h/x` | no |
| `...?next=https%253A%252F%252Fu%253ASECRET...` | `...?next=https://[REDACTED]@h/x` | no |
| `https://api.x.ai/v1` | unchanged | — |

Safe hosts stay readable in every masked case. Malformed URLs (`https://[::1:bad/…`,
`https://h/x?a=%`, `https://:8080/v1`) do not crash. A 40-layer nested URL
sanitises in under 2 s (measured 0.000 s) and a 200 KB run with no URL is
0.000 s, so there is no recursion or resource blow-up.

## 3. N3 — recovery

Native, four cases against the real CLI:

| case | input | result |
|---|---|---|
| 1 | checksum mismatch, no MAC | recovered, exit 0 |
| 2 | mismatch, MAC valid for the *stored* checksum (body moved after signing) | **refused**, exit 1, names `--accept-tampering`; accepted with the flag |
| 3 | mismatch, invalid MAC | recovered, MAC dropped, "authentication NONE" printed |
| 4 | checksum and MAC both valid | "nothing to recover", exit 0, **no file written** |

Guards verified: missing acknowledgement → exit 2, no file; empty `--reason` →
exit 2; `--output` equal to the input (including through a symlink) → exit 2 with
the input byte-identical; existing `--output` needs `--force`.

The output carries:

```json
"recovery": {
  "recovered_at": "2026-…Z",
  "reason": "endpoint renamed upstream",
  "source_checksum": "<the invalid stored checksum>",
  "authenticated_before": false
}
```

and is re-read, schema-checked and checksum-validated before the success line.
`scrub` and `sign` still refuse the same input, and their hint names `recover`.

## 4. N4 — signing

`tapewright sign` on a stale-checksum cassette: exit 1, no `mac` written, hint
naming `tapewright recover`. A document edited after signing gets a distinct
"modified after the cassette was signed" message. A document that is not a
cassette is refused even when its body and checksum agree with each other.
Signing a consistent cassette still prints "signed" and verifies.

## 5. N5 — openai boundary

**Native, measured twice** (the second time in fresh virtualenvs, because the
first pass ran against pre-existing ones):

| version | `tests/test_httpx_adapter.py` | note |
|---|---|---|
| 1.65.5 | FAIL | no `.responses`; below the floor, correctly unsupported |
| 1.66.0 | PASS | declared floor |
| 1.98.0 | PASS | |
| 1.99.0 | FAIL | `openai.OpenAI()` raises `ImportError: cannot import name 'ResponseReasoningSummaryDoneEvent'` |
| 1.99.1 | PASS | |
| 1.99.2 | PASS | after the test stopped depending on `Response.output_text` |
| 1.99.9 | PASS | |
| 2.0.0 | PASS | |

1.99.2 exposed a defect in the *test*, not the library: `Response.output_text` is
absent there even with a plain transport, while the response parses correctly.
The test now reads the parsed structure, so it measures record/replay rather than
which accessor a patch ships.

**Remote CI** measures the same eight versions; all eight cells pass, including
the 1.99.0 cell, which asserts the exclusion is still justified.

## 6. N6 — replay correctness (release-blocking)

The defect, with the actual bytes:

```
cassette stores request : {"model": "m", "api_key": "[REDACTED]"}
key for api_key=AAA     : 992a1f838343c802…
key for api_key=BBB     : 992a1f838343c802…
keys identical          : True  <- the collision
BBB would have received : {'answer': "THIS IS AAA'S ANSWER"}
```

At this head the same cassette refuses:

```
refused: ReplayKeyRequiredError
  code : replay_key_required
cursor consumed by the refusal: 0
```

With `TAPEWRIGHT_REPLAY_KEY` set, `fingerprint_version` is 1 and the keys differ:
`df79eff6b7a04bdc…` (AAA) vs `44bc2bdb2e750b52…` (BBB).

Where the refusal happens:

- **record** — a load-bearing redacted value with no key configured is refused
  and nothing is written;
- **replay, request-aware** — `assert_replay_safe` runs before the cursor
  advances, covering cassettes written before this check existed;
- **replay, request-independent** — a stored `sensitive_key_unkeyed` marker is
  refused when no key is set, which also closes a direct public `tape.replay(key)`;
- **lint** — a marked interaction is an **error** (exit 1 at default
  `--fail-on error`); a pre-marker cassette showing a fully-masked credential is
  a warning that fails only under `--fail-on any`.

Single-entry lint results (native):

```
marked single-entry unkeyed sensitive cassette : error, rc=1
legacy masked (pre-marker)                     : warn,  rc=0 default / rc=1 --fail-on any
ordinary unkeyed cassette                      : ok,    rc=0 (also under --fail-on any)
```

No message contains the credential. Exemptions that keep the default usable:
authentication headers (they identify the caller, not the request) and partial
scrubs of prose (the surrounding text still identifies the request).

## 7. F-11 residual — ToolLedger

Native, the exact sequence that used to run a live tool:

```
ledger mode at acquisition: record
tape mode now: replay | ledger.mode still: record   (before the fix)
LIVE TOOL EXECUTED                                   (before the fix)

now: REFUSED: StaleLedgerError; live side effect happened: False
```

Also verified: replay→live refuses; every handle from one tape refuses; a handle
from tape A is unaffected by tape B switching mode; a directly constructed
`ToolLedger("replay")` keeps its own mode; 4 threads × 200 calls against a replay
tape executed **0** live tools.

## 8. What the mutation gate caught

Eleven mutations were added for these findings. On the first run **N1-01 was NOT
DETECTED**: the new tests used markers ending in `-MARKER`, which never triggered
the old suffix classifier, so they would have passed against the vulnerable code.
They were strengthened until 9 tests catch it. N4-02 needed a case isolating the
format gate from the checks that follow it.

Current state, native: **36/36 mutations detected, tree byte-identical
afterwards**. Remote: the `mutation gate` job passes.

## 9. Verification summary

Native (this machine, Python 3.11):

| check | result |
|---|---|
| full suite, clean environment | 1209 passed, 4 skipped |
| 16 named security suites | all green |
| mutation gate | 36/36 detected, tree unchanged |
| skip audit, `--strict` | 29 audited suites, 0 unexpected, 0 missing |
| ruff check / format | clean |
| mypy | 14 files, no issues |
| repo cassettes `verify` + `lint --fail-on any` | pass |
| wheel + sdist, `twine --strict` | PASSED both |
| sdist suite | 1205 passed, 8 skipped |
| openai boundary | as in §5 |

Remote CI, run [49119991979](https://github.com/bilias20232022-star/My-Project/actions/runs/49119991979)
at `b8e733d`: **27/27 checks success** — 12 native OS × Python cells
(ubuntu/macos/windows × 3.10/3.11/3.12/3.13), 8 openai boundary cells, P0 on two
platforms, cassette integrity, dependency audit, lint/types/packaging, mutation
gate, sdist.

## 10. Limitations

- **Unkeyed mode is still collision-prone by construction.** The fix is to
  refuse the ambiguous cases, not to make an unkeyed key able to distinguish
  them. Teams wanting correctness use a replay key.
- **Cassettes written before the marker cannot be classified exactly.** Lint can
  only report that a whole value was masked. Re-recording is the only correct
  migration.
- **`recover` establishes a local checksum only.** It does not sign, and its
  output is explicitly unauthenticated until a team signs it with its key.
- **No Ed25519 signatures.** Documented as out of scope rather than half-shipped.
- **A skip-audit oddity predates this work**: `test_live_grok_roundtrip` is
  reported as an unexpected skip when `TAPEWRIGHT_LIVE_TEST` is set in the
  environment. Reproduced identically at `4598f0f`, so it is not caused by these
  changes and was left alone rather than papered over.
