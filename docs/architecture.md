# Architecture

`tapewright` has one job: make a model call replayable, and make the recorded
call graph inspectable. Everything else follows from those two constraints.

## Module map

```text
                    ┌─────────────────────────────┐
   your code ──────▶│  grok.GrokClient            │
                    │  ask / json / plan / fix    │
                    └───────────┬─────────────────┘
                                │ _build_body()
                                ▼
                    ┌─────────────────────────────┐
                    │  GrokClient._post()         │  the one decision point:
                    │  replay?  record?  live?    │  mode dispatch
                    └──────┬───────────────┬──────┘
                           │               │
             replay        │               │  record / live
                           ▼               ▼
        ┌──────────────────────┐   ┌──────────────────────┐
        │ core.Cassette        │   │ transport.Transport  │  HttpTransport
        │ positional matching  │   │ post_json()          │  FakeTransport
        └──────────┬───────────┘   └──────────┬───────────┘
                   │                         │
                   ▼                         ▼
        ┌──────────────────────┐   ┌──────────────────────┐
        │ core.Snapshots       │   │ core.Tapewright      │
        │ assertions           │   │ redact → fingerprint │
        └──────────────────────┘   │ → append → autosave  │
                                   └──────────────────────┘
```

| Module | Responsibility | Does not |
|---|---|---|
| `core.py` | Cassette format, fingerprints, positional replay, `Snapshots`, commit/autosave | Know anything about HTTP or Grok |
| `grok.py` | Request shaping, mode dispatch, the repair agent | Write files, parse diffs |
| `unidiff.py` | Parse and apply unified diffs safely | Make network calls |
| `transport.py` | HTTP with bounded retries; a fake transport | Know about cassettes |
| `test.py` | `@tapewright.test`, `Flag`, pytest integration | Touch the network |
| `redact.py` | Mask secrets in JSON and text | Decide what to record |
| `cli.py` | `inspect` / `verify` / `lint` / `scrub` | Replay agents |
| `config.py` | Modes, paths, env precedence, validation | — |

The dependency graph is acyclic and points inward: `grok.py` imports `core.py`;
`core.py` imports nothing from the package except `errors`, `config`, `redact`.

## Data flow: one recorded call

1. `GrokClient._post(body, key_parts)` builds `request = {"path": …, "body": …}`.
2. `Tapewright.key_for(request, extra=key_parts)`:
   - applies redaction first (so a scrubbed cassette still yields a live key),
   - canonicalises to sorted-key JSON,
   - SHA-256 over `(request, extra)` with a `\0` separator.
3. Mode dispatch:
   - `replay`/`once` → `Cassette.next_interaction(key)`; a mismatch raises
     `CacheMissError` naming the expected and actual step.
   - `record`/`once` → `Transport.post_json`, then `Tapewright.record(...)`,
     which redacts the response, appends, and **autosaves** (a crashed run never
     loses a paid recording).
   - `live`/`passthrough` → transport only.

## Why position matters

Replay is a cursor, not a lookup table. Step *n* of the current run must equal
step *n* of the recording. Consequences:

- **Duplicates are preserved.** Two identical classifier calls are two steps and
  replay in order. A dictionary keyed by request would silently return the first
  answer twice.
- **Drift is a hard error.** If the agent takes a different branch, the cursor
  reaches a fingerprint with no match. The error names which call diverged.
- **A different *number* of calls is visible.** `tapewright.test` reports
  leftover recorded interactions as stale-cassette warnings.

The cost: a legitimately changed agent needs a re-record. That is the intended
trade — the alternative is a test that passes while testing something else.

## Cassette format

```json
{
  "format": "tapewright.cassette",
  "schema_version": 1,
  "checksum": "<sha256 of the canonical body>",
  "body": {
    "meta": {"created_at": "…", "provenance": {"model": "grok-4.7", "style": "responses"}},
    "interactions": [
      {"cache_key": "…", "request": {"path": "/responses", "body": {…}},
       "response": {"status": 200, "headers": {…}, "body": {…}}}
    ]
  }
}
```

Design notes:

- **The checksum is over `body`, not over the file.** Reformatting or touching the
  metadata does not break verification; changing a recorded response does.
- **`schema_version` is checked on load** and fails loudly, so an old client never
  misreads a new file.
- **Provenance records the model.** Replay adopts the recorded model as its
  default, which removes the most common cause of spurious cache misses while
  still failing loudly if you explicitly ask for a different model.
- **Write path is atomic**: `mkstemp` in the same directory, then `os.replace`.
  Interrupting a recording cannot corrupt an existing cassette.

## Redaction

Two layers, applied at record time and again at load time:

1. **Structural**: any object key in `SENSITIVE_KEYS` (`api_key`, `authorization`,
   `token`, `password`, …) is masked whole, wherever it appears in a nested body.
   Keys are normalised — case, `_` and `-` folded — before matching, so
   `apiSecret` and `x-auth-token` are covered as well as `api_key`.
2. **Textual**: conservative regexes for bearer tokens and long `xai-`/`sk-` blobs.

Patterns are deliberately *conservative*: a bare `xai-abc123` example in a
documentation string is left intact, because over-redaction destroys a
cassette's value while a real key always arrives under a known key or with high
entropy. `tapewright lint` is the backstop for committed cassettes.

## The repair agent

`grok.fix()` is two model calls and a local transaction:

```text
plan  = json(prompt, PLAN_SCHEMA)          # schema-guaranteed structure
patch = ask(fix_prompt(plan))              # unified diff, or NO_PATCH
apply = unidiff.apply_patch(tree, patch)   # validated, staged, rolled back on failure
```

The diff never goes through `git apply`, a shell, or a subprocess. Parsing it in
Python means the path rules are ours and are testable without a repository.
`applied` is empty whenever the tree was not modified — in replay mode by
default, because a replayed patch proves the recorded call graph, not the
current contents of the files.

## Failure modes and diagnostics

| Failure | Exception | Message carries |
|---|---|---|
| Replay hit a request that was never recorded | `CacheMissError` | step index, recorded vs actual, remediation hint |
| Cassette edited by hand | `CassetteIntegrityError` | expected vs actual checksum prefix |
| Wrong schema version | `CassetteError` | both versions |
| Missing key in record/live | `ConfigError` | the variable name, and that replay needs no key |
| API 401/429/4xx/5xx | `TapewrightError` (`code=api_NNN`) | API message plus a specific hint |
| Patch does not apply | `PatchError` | file, line number, expected vs found text |
| Sealed cassette saw a new call | `DuplicateCallSealError` | that the call graph changed |

Every error derives from `TapewrightError`, so an application can catch the whole
family without catching `Exception`.

## Testing the architecture

The suite is deliberately shaped like the risk profile:

- `tests/test_core.py` — the replay state machine, including tampering and
  duplicate-call preservation.
- `tests/test_unidiff.py` — adversarial: traversal, symlinks, modes, lying hunks,
  partial application.
- `tests/test_grok.py` — request shaping, both API styles, tool loops, API errors.
- `tests/test_transport.py` — retry policy, non-JSON bodies, opt-in live test.
- `tests/test_cli.py` — every subcommand plus its failure exit codes.
- `examples/recipe/` — an end-to-end agent run replayed with Tapewright's transport guarded.

Nothing in the default suite needs a key or a network. That is enforced, not
assumed: `tapewright.blocked` is used in the replay tests, and the one live test is
skipped unless `TAPEWRIGHT_LIVE_TEST` is set.
