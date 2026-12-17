# Findings for 0.2.1

Baseline audited: commit `062a59e` (branch `arena/40c48da3-my-project`, identical to
`main` at `v0.2.0`). Every finding below was reproduced against that commit before
any code changed. Reproduction scripts live in `.probe/` (gitignored).

## Architectural root cause

Three separate, divergent implementations of "apply redaction to cassette
content" existed:

| Path | Covers interactions | Covers tool calls |
| --- | --- | --- |
| `ToolLedger._execute` (record time) | n/a | arguments + result, **not `error`** |
| `Interaction.scrubbed` (used by `scrub`) | yes | n/a |
| `Cassette.load` (read time) | **nothing** | **nothing** |
| `_cmd_lint` (`redactor.text(raw)`) | text only, **no structure** | **nothing** |

Each had a different blind spot. The fixes below converge them on one function.

## Findings

| # | Sev | File / function | Reproduced | Root cause |
| - | --- | --- | --- | --- |
| 4 | P0 | `tools.py` `ToolLedger._execute` | yes — `sk-proj-`, `Bearer`, email all present in `tool_calls[].error` | `error=f"{type(exc).__name__}: {exc}"` never passes through `self._redact`; `arguments`/`result` do |
| 5 | P0 | `core.py` `Cassette.load` | yes — hand-written cassette with a secret loads with the secret intact | `load()` never constructs a `Redactor`; contradicts `docs/security.md` line 72 |
| 6 | P0 | `cli.py` `_cmd_scrub` | yes — prints "re-scrubbed 1 interaction(s)", leaves all 3 tool-call secrets | iterates `cassette.interactions` only; `cassette.tool_calls` never touched |
| 7 | P0 | `cli.py` `_cmd_lint` | yes — exit 0 on `{"api_key": "THIS-IS-A-SECRET-WITH-AN-UNCOMMON-FORMAT"}` and on a secret in `tool_calls` | `redactor.text(raw)` matches text patterns only; no structural scan; raw JSON text includes `tool_calls` but no pattern matches |
| 8 | P1 | `tools.py` `LedgerReport.fully_replayed` | yes — calls=1, replayed=0, unmatched=1 ⇒ `True` | `calls > 0 and executed == 0`; ignores `replayed`, `unmatched`, and swallowed errors |
| 9 | P1 | `transport.py` `post_json` | yes — 500/502/503/504 unconditionally retried | `_RETRYABLE_STATUS` includes 5xx. A 5xx does not prove the server did not execute the request; xAI documents **no** idempotency key (RFC 9110 §9.2.2 forbids blind retry) |
| 10 | P1 | `integrity.py` + `cli.py verify` | yes — signed cassette, no key, `TAPEWRIGHT_REQUIRE_MAC=1` ⇒ **exit 0** | `verify` returns success whenever `mac_valid is not False`; strict mode only checks *presence*, not *verification*. `Cassette.load` likewise accepts it |
| 11 | P1 | `grok.py` `tool_call` continuation | yes — `ask()` sends `store: false`; continuation sends `previous_response_id` and omits `store` | `store` defaults to **true** (upstream docs), so every tool continuation is retained server-side for 30 days despite the documented privacy posture |
| 12 | P2 | README quick start | yes — `pytest -q` first run in replay mode with no cassette | docs describe record-then-replay but never state that the default mode is `replay` |
| 13 | P2 | docs | see separate section | doc/behaviour drift after the 0.2.0 changes |

## Upstream API facts established (not assumed)

From `docs.grok.com/developers/rest-api-reference/inference/responses`:

- `store` — *"Whether to store the input message(s) and model response for later
  retrieval."* **default: true**.
- *"New responses will be stored for 30 days and then permanently deleted."*
- `previous_response_id` continues a conversation *without repeating prior context*
  — i.e. it depends on server-side state.
- The official OpenAI-style function-calling example sends `previous_response_id`
  **without** `store`; the TypeScript example instead resends history inline. Both
  are valid; only one keeps the conversation out of server storage.
- **No idempotency-key request header is documented** for any endpoint.

## Findings raised by the independent review

These were not in the original brief. They were found by attacking the *new*
0.2.1 code after the P0/P1 remediation, and are recorded here rather than quietly
folded in. Each has a failing-at-baseline test like the others.

| # | Sev | File / function | Reproduced | Root cause |
| - | --- | --- | --- | --- |
| 14 | P1 | `redact.py` `_preview` | yes — `tapewright scrub` printed `sk-proj-AbC…` (31 chars of the key) to stdout | `_preview` returned `value[:31]` as a human-readable fingerprint. The tool built to keep secrets out of cassettes wrote them into CI logs — the exact harm it exists to prevent |
| 15 | P1 | `redact.py` `value` / key lookup | yes — `{"apiSecret": "opaque", "x-auth-token": "opaque", "mac_key": "opaque"}` all returned unredacted | structural matching used `key.lower()`, which cannot see camelCase or hyphenation. The structural layer is the *only* catcher of an opaque secret that matches no pattern, so the hole covered real credentials |
| 16 | P1 | `redact.py` `_masked` | yes — `"[REDACTED] sk-proj-…"` returned `findings == []`, though `scrub` (which substitutes per match) leaves exactly that string | `_masked` accepted any string *containing* the marker. Lint then reported clean on a value scrub had just proven still held a live key — a false assurance in the documented scrub-then-lint workflow |
| 17 | P3 | `cli.py` `_cmd_scrub` | n/a — design choice, recorded for honesty | masking a sensitive *value* leaves the sensitive *key name*. Initially this made a scrubbed file fail lint forever; `_masked`-aware `findings` fixes convergence, but the key name itself remains visible. Documented below rather than hidden |

### Residual limitation, stated rather than fixed

Finding 17 is inherent to a value-level redactor: a cassette after scrubbing still
contains `"api_key": "[REDACTED]"`. The *name* survives. That is intentional — the
name is what tells a reader the field was present — but it means:

- Cassette structure is visible to anyone who can read the file. Redact by
  excluding whole interactions, not by hoping a key name is ambiguous.
- `[REDACTED]` is a literal, not an escape. A user string that happens to contain
  it is indistinguishable from a masked one; the exact-match rule makes a
  *partially* masked string still a finding, but a string that is nothing but the
  marker cannot be told apart from a real redaction.

Both are acceptable for a cassette — the alternative is encryption, which is out
of scope for 0.2.1 and would be a feature.
