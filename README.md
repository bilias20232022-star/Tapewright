# tapewright

**Record once, replay forever: deterministic, offline, CI-safe tests for Grok agents.**

[![CI](https://github.com/bilias20232022-star/Tapewright/actions/workflows/ci.yml/badge.svg)](https://github.com/bilias20232022-star/Tapewright/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/tapewright)](https://pypi.org/project/tapewright/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Typed](https://img.shields.io/badge/typing-mypy%20strict-brightgreen)](pyproject.toml)

`tapewright` makes an LLM agent testable the way a database is testable: you
record one real run against the Grok API, commit the recording, and from then on
the agent runs offline in milliseconds with no key, no live API calls, no cost
and no flakiness — while assertions still check *how the agent behaved*, not just
what it printed.

```python
# agent.py — the code under test. No test hooks, no mocks, no dependency injection.
from tapewright import grok

# The default mode is replay, deliberately: a test suite that forgot to configure
# anything spends nothing and needs no key. Record the first run explicitly.
grok.wrap("refund-flow", mode="record")  # first run: calls Grok, writes the cassette
# grok.wrap("refund-flow")                # every run after: pure replay, no live calls
result = grok.fix("expired cards 500 instead of 422", context=files)
```

```python
# tests/test_agent.py — a real pytest test, offline and deterministic
import tapewright
from tapewright import Flag


@tapewright.test(
    cassette="refund-flow",
    check=[
        Flag("planned, then patched", lambda t: t.count == 2),
        Flag("patch stays at the boundary", lambda t: t.has_path("output[1].content[0].text")),
    ],
)
def test_refund_agent():
    import agent

    agent.run()
```

```text
$ pytest -q
.                                                                        [100%]
1 passed in 0.04s        # no live calls, no key, no tokens, no flaky model
```

---

## The problem

Agent code is easy to write and miserable to test. Three specific failures, all
of which I hit while building agents on the Grok API:

1. **You cannot assert on non-determinism.** Every CI run re-prompts the model.
   Byte-identical output is not a property LLM sampling provides, so a green
   build today says nothing about tomorrow.
2. **Tests cost money and leak credentials.** A test suite that calls a paid API
   on every push needs a secret in CI, enforces a budget on your tests, and turns
   a rate limit into a red build.
3. **The interesting behaviour is invisible.** The value of an agent is *which
   tools it calls, with which arguments, in what order*. A snapshot of the final
   string throws that away.

Existing record/replay tools for LLMs mostly solve (2) — they cache responses so
tests are cheap. They tend to miss (1) and (3): they match requests loosely, so a
changed prompt silently gets an old answer; and they expose the recorded
conversation only as opaque JSON, so assertions on tool usage are awkward.

## The approach

`tapewright` records **the full request/response pair for every model call**, in
order, in a checksummed JSON cassette — and replays it *positionally*.

| Decision | Why it matters |
|---|---|
| **Strict positional replay** | Step *n* must match the recorded fingerprint of step *n*. A changed prompt is a hard `CacheMissError`, never a stale answer. |
| **Fingerprints include the request body** | The model, the schema, the tool declarations and the prompt are all part of the key. Changing any of them is drift, and drift is loud. |
| **Checksummed cassettes** | A hand-edited cassette fails to load: the body is covered by a SHA-256 checksum, so an edit that leaves it untouched is caught. A checksum detects accidental or unauthorized changes only when the expected checksum cannot also be modified; an editor who can rewrite the file can recompute it, so it is not a signature. With `TAPEWRIGHT_MAC_KEY`, an HMAC over the checksum authenticates the cassette against anyone who does not hold the secret key. |
| **Redaction on write *and* on read** | `Bearer` tokens, `xai-…`/`sk-…` keys and any field named `api_key`/`authorization`/… are masked before touching disk. |
| **The call graph is the assertion surface** | `t.calls("lookup_order")`, `t.tool_args("refund")`, `t.has_path("output[0]…")`, `t.text()`. |

```text
             record                                   replay
  ┌────────────┐   POST /v1/responses   ┌──────────────────┐
  │  your code │ ─────────────────────▶ │  Grok API        │
  └─────┬──────┘                        └──────────────────┘
        │  (request, response)                      │
        ▼                                           │
  ┌──────────────────────┐                  (never contacted again)
  │ cassette.json        │  checksum + redaction       ▲
  │  step 0: plan        │ ────────────────────────────┘
  │  step 1: patch       │
  └──────────────────────┘
```

## What it does

- **Record and replay Grok calls.** Responses API by default, Chat Completions
  when you need it, and any `httpx`-based SDK — including the OpenAI SDK pointed
  at `api.x.ai` — through `HttpxRecorder`. See
  [docs/sdk-integration.md](docs/sdk-integration.md) for a table of what is
  verified and, explicitly, what is not (gRPC `xai-sdk` is out of scope).
- **Replay tools too, not just the model.** A recorded tool is answered from the
  cassette during replay, so a replayed agent cannot send a second email or charge
  a card twice. See [docs/tool-replay.md](docs/tool-replay.md).
- **Diff two runs** (`tapewright diff`) to see what changed in behaviour rather
  than in JSON: model text, tool arguments, tool results, call order.
- **Two-stage agent built in.** `grok.plan()` (schema-constrained JSON) and
  `grok.fix()` (plan → unified diff → validated apply), which is exactly the
  shape of most "repair this bug" agents.
- **A unified-diff applier you can trust with model output.** Refuses path
  traversal, absolute paths, symlinks, version-control metadata (`.git`, `.hg`,
  `.svn`, `.bzr`, `.jj`, `.gitmodules`), mode changes, renames, binary patches
  and non-regular targets; verifies every context line; stages every output
  before touching a file and rolls back if a later write fails (per-file
  `os.replace` is atomic; the multi-file case is transactional, not
  crash-atomic — see `docs/security.md`).
- **Assertions on behaviour.** Tool call counts and arguments, JSON paths, text,
  request contents — with failures reported through pytest.
- **`tapewright` CLI.** `inspect`, `verify`, `lint` (secret scan), `scrub`.

## Install

Install the released package from PyPI:

```bash
python -m pip install tapewright
```

The core has **zero runtime dependencies**. `httpx` is needed only for live
calls and is shipped as an optional extra:

```bash
python -m pip install 'tapewright[live]'
```

`0.2.3` is the version this repository documents and tests. Releases are built,
verified and uploaded by the `release` workflow from the matching `v*` tag using
OIDC Trusted Publishing — no long-lived credential is stored. The authoritative
statement of what is currently available is the project page:

<https://pypi.org/project/tapewright/>

Availability, ownership, and publication are kept as separate facts in
[docs/identity.md](docs/identity.md).

To work on the library itself, install from a source checkout:

```bash
git clone https://github.com/bilias20232022-star/Tapewright
cd Tapewright
python -m pip install -e .
```

Requires Python 3.10+.

## Quick start (no API key needed)

The repository ships a **simulated** cassette so you can see the whole loop
before spending a token:

```bash
git clone https://github.com/bilias20232022-star/Tapewright
cd Tapewright && pip install -e '.[dev]'

python examples/03_offline_demo.py     # record (simulated) → replay, transport guarded
pytest examples/recipe -q              # 3 passed, fully offline
tapewright inspect examples/.tapewright/demo-simulated.tape.json
```

`examples/03_offline_demo.py` is explicit about what is simulated: the model
strings come from the script, not from Grok. `examples/01_record_fix.py` is the
real thing.

## Record once, then replay

The default mode is **`replay`**. That is a safety choice, not an oversight: a
test suite that inherited `record` from the environment would spend money and hit
the network without anyone asking it to. The consequence is worth stating plainly:

| Situation | What happens |
| --- | --- |
| `replay`, cassette missing | `CacheMissError` — nothing was called, nothing was spent |
| `replay`, request not in cassette | `CacheMissError`, naming the request and the cassette |
| `replay`, request matches | served from disk; no socket, no key |
| `record` | calls the API and appends to the cassette |
| `once` | replays if the cassette matches, records when it does not |
| `live` | always calls the API, never writes a cassette |
| `passthrough` | calls the API and writes nothing (for ad-hoc scripts) |

So the first run of a new agent is:

```bash
TAPEWRIGHT_MODE=record python agent.py     # records, writes .tapewright/refund-flow.tape.json
git add .tapewright/refund-flow.tape.json  # review it, then commit it
TAPEWRIGHT_MODE=replay pytest -q           # deterministic forever after
```

Review the cassette before committing it: `tapewright inspect` prints what it
contains, `tapewright lint --fail-on any` fails if a secret survived redaction,
and `tapewright tools` lists the tool calls it recorded.

## The demonstration that matters

Model-response caching is a solved problem. The unsolved one is that a replayed
agent still *does things*. Run this:

```bash
python examples/04_side_effect_demo.py
```

It records an agent whose tool appends a row to a real file, then replays it with
Tapewright's transport guarded by `tapewright.blocked` and the tool re-armed to
raise if called:

```
[1/4] Recording the agent against a scripted model transport…
      outbox rows: 1
[3/4] Replaying with Tapewright's transport blocked and no API key…
      outbox rows: 1
[4/4] Checking the claims…
      PASS  the model response was reproduced exactly
      PASS  replay executed zero tool bodies
      PASS  the outbox still has exactly one row
      PASS  the ledger served the call from the cassette
      PASS  nothing was executed live
```

A model-response cache would print the same answer and create a **second
ticket**. That difference is the tool ledger, and it is what this project exists
to provide. The script is scripted-model (no key, no cost) and says so; the
mechanism it exercises is identical with a real Grok recording.

## Quick start (with a real key)

```bash
export XAI_API_KEY=xai-...            # console.x.ai — never commit this
python examples/01_record_fix.py      # one real run, writes a cassette
python examples/02_replay_fix.py      # offline, no key, no live calls
```

You now have `examples/.tapewright/fix-expired-card.tape.json`. Commit it. It is
a few kilobytes, it contains no secrets, and it makes that agent run
reproducible for everyone who clones the repo.

## Use it in your own project

```python
# agent.py
from tapewright import grok

grok.wrap("refund-flow", dir="tapes")  # TAPEWRIGHT_MODE decides record vs replay
result = grok.fix(problem, context={"app/payments.py": source})
```

```python
# tests/test_agent.py
import tapewright


def test_refund_agent():
    from agent import run

    tapewright.grok.configure(dir="tapes")  # replay by default
    snapshots = tapewright.load_snapshots("tapes/refund-flow.tape.json")
    assert snapshots.calls("lookup_order") == 1
    assert snapshots.tool_args("lookup_order")[0]["order_id"] == "4821"
```

Record once in CI with a manual workflow, commit the cassette, and every later
run is offline.

### Modes

| Mode | Behaviour | Use |
|---|---|---|
| `replay` *(default)* | Serves from the cassette; no live HTTP request through Tapewright. A miss is an error. | CI, unit tests, local dev |
| `record` | Calls the API and overwrites the cassette. | When behaviour is meant to change |
| `once` | Replays if a cassette exists, otherwise records. | First-run onboarding |
| `live` | Calls the API, records nothing. | Production |
| `passthrough` | Calls the API, ignores cassettes. | Debugging |

Set with `TAPEWRIGHT_MODE=record`, or `mode=` in `grok.wrap()`.

## Grok integration

Verified against the official docs on **2026-12-11**:

- `POST https://api.x.ai/v1/responses` is the primary interface; Chat Completions
  is the older, documented-as-predecessor sibling. `tapewright` defaults to
  Responses and supports both (`api_style="chat"`).
- Default model is `grok-4.7`, overridable via `GROK_MODEL` or `model=`; there is
  no hardcoded model list anywhere in the code.
- **Function calling** uses the Responses tool format
  (`{"type": "function", "name", "description", "parameters"}`) and `grok.tool_call()`
  runs the loop locally, returning tool errors *to the model* rather than raising.
- **Structured outputs** use `text.format = {"type": "json_schema", ...}`, and
  `grok.plan()` validates the returned JSON against the schema it sent.
- **Encrypted reasoning** is left to the caller: `ask()` sends `store: false` and
  does not assume server-side state; `previous_response_id` is used only inside
  `tool_call()`'s continuation, matching the documented pattern.
- **Retries distinguish certain from uncertain failures.** A 429/5xx/408/409/425
  is an answer: the server declined, so retrying is a new attempt. A connection
  that was never made is safe to retry too. But a read timeout or a connection
  lost mid-response may mean the request already ran and was billed, so it is
  **not retried** — it raises `AmbiguousRequestError` with an explanation. xAI
  documents no idempotency-key mechanism, so a retry cannot be made safe
  server-side. Opt in with `retry_uncertain=True` (or
  `TAPEWRIGHT_RETRY_UNCERTAIN=1`) if duplicate generations are acceptable.
- 4xx is never retried: a malformed request will not succeed on the second try.
- Bounded exponential backoff with jitter, `Retry-After` honoured and capped.

```bash
pip install xai-sdk                     # not required by tapewright, but supported
export GROK_MODEL=grok-4.7              # any model id your team can use
```

## Example: plan → patch → verify, recorded

```python
plan = grok.plan("expired cards return 500", context=files)  # Plan(summary, steps, risk)
result = grok.fix("expired cards return 500", context=files)  # FixResult(plan, patch, applied, …)
```

```
plan:  Map ExpiredCard to HTTP 402 at the API boundary instead of letting it become a 500.
patch: changed app/api.py (+1/-1)
```

The diff is applied by `tapewright.unidiff`, not `git apply`, so a prompt
injection in the model's output cannot write outside the workspace or follow a
symlink. See [Security](#security).

## Behaviour assertions

```python
from tapewright import Flag

snapshots = tapewright.load_snapshots("tapes/refund-flow.tape.json")

snapshots.count  # model calls recorded
snapshots.calls("lookup_order")  # tool calls by name
snapshots.tool_args("refund")[0]["amount"]  # parsed tool arguments
snapshots.has_path("output[0].content[0].text")  # wildcards: output[*].content[*].text
snapshots.text()  # all assistant text
snapshots.requests[0]["body"]["model"]  # what was actually sent
```

Flags turn these into pass/fail with an explanation, and report through pytest:

```python
@tapewright.test(
    cassette="refund-flow",
    check=[
        Flag("looks the order up once", lambda t: t.calls("lookup_order") == 1),
        Flag("never refunds twice", lambda t: t.calls("refund") <= 1),
        Flag("explains a refusal", lambda t: ("policy" in t.text()) or "no explanation"),
    ],
)
def test_refund_policy():
    import agent

    agent.run()
```

A flag's check receives `Snapshots` and may return `True`/`False`, a tuple of
`(bool, explanation)`, or an explanation string on failure. Exceptions inside a
check are reported as failures, never as errors that hide the rest of the suite.

Inside a test body, `tapewright.fail(condition, "what went wrong")` gives you the
same reporting without a flag, and unlike `assert` it survives `python -O`.

## CLI

```bash
tapewright inspect tapes/refund-flow.tape.json          # human summary
tapewright inspect tapes/refund-flow.tape.json --json   # machine-readable
tapewright verify tapes/*.tape.json                     # checksums; non-zero exits fail CI
tapewright lint tapes/*.tape.json --fail-on any         # checksum + secret scan + provenance
tapewright scrub tapes/old.tape.json                    # re-apply redaction rules in place
tapewright sign tapes/*.tape.json                       # HMAC-SHA256 (needs TAPEWRIGHT_MAC_KEY)
tapewright sign --check tapes/*.tape.json               # report signature status, write nothing
```

`verify` reports what it established, not what you hoped: `authenticated`,
`unsigned`, `signed, not verified`, `CORRUPT` or `FORGED`.

### Recovering a cassette whose checksum no longer matches

A checksum mismatch has four possible causes — corruption, tampering, a
deliberate edit, a wrong key — and only one of them should be "fixed" by
rewriting the file. `recover` is the only command that will recompute a
checksum; `scrub` and `sign` both refuse a body that does not match its stored
checksum, and neither can be used to launder one.

```bash
tapewright recover tapes/edited.tape.json \
    --reason "endpoint renamed upstream" \
    --output tapes/edited.fixed.tape.json \
    --acknowledge-unauthenticated
```

It classifies what it found first, refuses a body that was edited *after* signing
unless you pass `--accept-tampering`, drops any MAC that does not verify, writes
atomically to a new file, and records the reason and the old checksum in the
output's metadata. Run `tapewright sign` afterwards to re-establish trust. See
[`docs/design/cassette-recovery.md`](docs/design/cassette-recovery.md).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `TAPEWRIGHT_MODE` | `replay` | `replay` \| `record` \| `once` \| `live` \| `passthrough` |
| `TAPEWRIGHT_RETRY_UNCERTAIN` | unset | `1` retries POSTs whose outcome is unknown (may duplicate a billed call) |
| `TAPEWRIGHT_DIR` | `.tapewright` | Cassette directory |
| `TAPEWRIGHT_REPLAY_KEY` | falls back to `TAPEWRIGHT_MAC_KEY` | Team-shared secret for cache keys; **required** to record a request that carries a credential (see below) |
| `TAPEWRIGHT_MAC_KEY` | unset | Shared secret for cassette signatures (`sign` / `verify`) |
| `TAPEWRIGHT_REQUIRE_MAC` | unset | `1` makes a missing signature a verification failure |
| `TAPEWRIGHT_REDACT` | — | Extra regexes, `;`-separated, applied before writing |
| `XAI_API_KEY` | — | Required only for record/live modes |
| `GROK_MODEL` | `grok-4.7` (or the model a cassette records) | Model id |
| `GROK_API_BASE` | `https://api.x.ai/v1` | API root (proxies, regional endpoints) |

## Replay keys: why some recordings need one

Redaction replaces every credential with `[REDACTED]`. That is right for a file
you commit, and it creates one problem the rest of this section is about: after
redaction, `api_key=AAA` and `api_key=BBB` look identical. A cache key computed
over the redacted request is therefore *also* identical, and a cassette recorded
for one request would answer the other. Silently. With a success status.

**Tapewright refuses instead.** If a request's identity depends on a value that
redaction removed, recording it without a replay key raises
`ReplayKeyRequiredError` and writes nothing:

```
error: this cassette was recorded without a replay key, and the request being
replayed differs from the recording only in a value that redaction removed —
serving it could return the wrong response
  hint: Set TAPEWRIGHT_REPLAY_KEY ... then re-record the cassette.
```

Set a team secret and the problem disappears:

```bash
export TAPEWRIGHT_REPLAY_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
```

Cache keys then become `HMAC-SHA256(key, canonical unredacted request)`:

- **distinct credentials never collide** — AAA and BBB get different keys;
- **nothing secret is stored** — the cassette holds a keyed digest, not the value;
- **HMAC, not a plain hash**, because a bare `SHA-256` over a low-entropy secret
  (an 8-digit key, a short password) can be enumerated offline by anyone holding
  the cassette. That would turn "we redacted the secret" into "we published a
  check for it";
- **the key is independent of the redaction policy**, so improving a rule does not
  invalidate every cassette.

**Portability.** A cassette recorded with a key replays only for holders of that
key; anyone else gets a cache miss naming the key requirement. That is the
deliberate trade for correctness — share the key the same way you share the
cassettes.

**What does *not* need a key.** Only requests that carry no credential at all:
`model`, `input`, a tenant header, a trace id. A secret that appears *inside* a
longer string (prose containing a token) does not make the request ambiguous
either, because the surrounding text still identifies it.

**What *does* need a key — including `Authorization`.** A request that carries a
credential needs the key. That explicitly includes a client whose *only*
credential is an `Authorization` header: `Bearer`, `Basic`, a custom scheme, a
`Cookie`, a `Proxy-Authorization` header, an `X-Api-Key`, and URL userinfo all
count. Earlier releases documented the opposite ("a client that only sets an
`Authorization` header does not need a key"); that was wrong, and recording such
a request without a key now raises `ReplayKeyRequiredError` before anything is
written. The header identifies the caller *and* is something the server can
branch on, so a cassette keyed without it cannot tell two callers apart.

**URL userinfo** (`https://user:password@host/` and `https://user@host/`) is
treated as a credential, not as part of the address:

- it is **removed from the recorded request** and never appears in the cassette,
  in provenance, in `lint` output, in `scrub` output, or in an exception;
- under a replay key its **decoded** value participates in the cache key through
  an HMAC with its own domain label, so two proxy credentials produce two
  different keys even when the `api_key` is identical. The decoded form is the
  one the HTTP client actually authenticates with — `%63` and `c` are the same
  credential, and `alice@host` and `alice:@host` are the same credential, because
  both send `Basic base64("alice:")`;
- without a replay key it is **refused**, the same as any other credential;
- supplying *both* userinfo and an explicit `Authorization` header yields a
  third, distinct key. Nothing is silently dropped, so `httpx`'s rule that
  userinfo overrides the header cannot make two different requests collide.

**Migrating an existing cassette.**

1. Run `tapewright lint`. A cassette recorded before 0.2.3 that masked a whole
   value is reported — an error if it carries the per-interaction marker, a
   warning otherwise — because the information needed to clear it was never
   recorded.
2. Set `TAPEWRIGHT_REPLAY_KEY` and re-record. Re-recording is the only correct
   migration: the original credential is gone, so an old file cannot be fixed.
3. Cassettes of ordinary requests replay unchanged and need no migration.

**Setting a key does not repair an old cassette.** An interaction marked
`sensitive_key_unkeyed` was keyed without a replay key over a credential that
redaction then destroyed. Adding `TAPEWRIGHT_REPLAY_KEY` today cannot recompute
the keyed fingerprint of a request whose credential is no longer in the file, so
the interaction is refused with `LegacyCassetteAmbiguousError` **whether or not a
key is configured**. Nothing "upgrades" it; a key is not a retroactive signature.
Re-record it. This refusal consumes no interaction, so the cassette is left
exactly as it was found.

**Rotating the key** invalidates every cassette recorded under the old one: a key
is not a version marker, and there is no fallback to the previous key. Plan a
re-record when you rotate, and share the key out-of-band the same way you share
the cassettes.

**Missing key on a keyed cassette** is a cache miss, never a silent success. A
refusal also consumes no interaction, so attempting a replay that is refused
leaves the cursor where it was.

See [`docs/design/replay-fingerprints.md`](docs/design/replay-fingerprints.md)
for the full design and [`docs/design/cassette-recovery.md`](docs/design/cassette-recovery.md)
for what to do when a cassette's checksum no longer matches.

## Errors

Everything raises a subclass of `tapewright.TapewrightError`, so an application can
catch the whole family without touching `Exception`:

| Exception | Raised when |
|---|---|
| `CacheMissError` | replay saw a request that was never recorded |
| `CassetteIntegrityError` | a cassette was edited by hand (checksum mismatch) |
| `CassetteError` | a cassette is corrupt, foreign, or of an unknown schema version |
| `ConfigError` | bad or missing configuration (mode, timeout, `XAI_API_KEY`) |
| `DuplicateCallSealError` | a sealed cassette saw a call outside its recording |
| `TestFailure` | a `@tapewright.test` flag failed (works under pytest and plain scripts) |

`compare(left, right)` (also `tapewright diff`) reports behavioural changes
between two recordings; `HttpxRecorder` is the httpx transport adapter.

`ToolLedger` records tool invocations; `ToolReplayError` means an agent called a
tool the recording cannot satisfy (the real tool was **not** executed). Both are
reachable from the package root for `except` clauses and type hints.

Each carries a `hint` with the next step, and `code` for programmatic handling.

## Security

Model output is untrusted input and cassettes are committed artifacts, so both
get treated that way.

- **Patches**: parsed and applied by `tapewright.unidiff`; path traversal,
  absolute paths, symlinks, mode/rename/binary metadata and lying hunk headers are
  refused, and a patch either applies completely or not at all.
- **Secrets**: reduced before they are written, not guaranteed absent. Key-name
  masking replaces values under sensitive keys (`api_key`, `authorization`, …);
  regex rules cover known token shapes and URL credentials; both run on record
  and again on load. `tapewright lint` re-scans committed cassettes and `scrub`
  rewrites them. Limitations: an unknown secret under a benign key, or a value
  that matches no rule, is written verbatim; previews and exception messages are
  deliberately conservative but are not a cryptographic boundary. Do not commit
  real credentials.
- **Replay does not call the network through Tapewright**: in `replay`/`once`
  mode `GrokClient._post` and `HttpxRecorder` serve from the cassette before
  touching a transport. `tapewright.blocked` is a narrower guard — it
  monkey-patches `HttpTransport.post_json` to raise, so an accidental Tapewright
  HTTP call fails loudly. It is **not** a process-wide network sandbox: it does
  not intercept `httpx` clients, the OpenAI SDK, `requests`, raw sockets, or DNS,
  and it cannot stop code that bypasses Tapewright's transport. The repository's
  replay tests use it to catch Tapewright transport calls, not to prove that a
  process is offline.
- **Supply chain**: zero runtime dependencies in the core. `httpx` is an optional
  extra used only for live calls.

Report vulnerabilities per [SECURITY.md](SECURITY.md).

## Testing

```bash
pip install -e '.[dev]'
pytest -q                        # hermetic suite, no live calls, no key
ruff check src tests examples
ruff format --check src tests examples
mypy                             # strict mode
pytest --cov=tapewright
```

The suite covers the record/replay state machine, checksum tampering, redaction,
positional matching, cache-miss diagnostics, tool-call loops, transport retries,
the diff engine's adversarial cases, the CLI, and an end-to-end repair that
replays with Tapewright's transport guarded by `tapewright.blocked`. One live test
exists and is opt-in:
`TAPEWRIGHT_LIVE_TEST=1 XAI_API_KEY=... pytest -k live`.

## Repository layout

```
src/tapewright/
  core.py       cassettes, fingerprints, positional replay, snapshots
  grok.py       Grok client: ask/json/plan/fix/tool_call, record-or-replay
  unidiff.py    strict unified-diff parser and atomic applier
  transport.py  httpx transport with bounded retries; fake transport for tests
  test.py       @tapewright.test, Flag, pytest integration
  redact.py     secret masking
  cli.py        inspect / verify / lint / scrub
  config.py     environment and explicit configuration
examples/
  fixture-repo/ a small service with one failing test (the repair target)
  01_record_fix.py    real run against Grok, writes a cassette
  02_replay_fix.py    replays it with the transport guarded
  03_offline_demo.py  simulated recording, so the loop works with no key
  recipe/             a committed regression test for an agent run
docs/
  architecture.md  security.md  design-decisions.md
```

## Design decisions

The reasoning behind positional replay, checksummed cassettes, the custom diff
applier and the zero-dependency core is written down in
[docs/design-decisions.md](docs/design-decisions.md), with the alternatives that
were rejected and why.

## Limitations

- **Cassettes pin behaviour, not truth.** If the recorded answer was wrong, replay
  reproduces the wrong answer faithfully. Re-record when the expected behaviour
  changes.
- **Positional matching is strict by design.** An agent that legitimately calls the
  model a different number of times needs a new recording. `CacheMissError` says
  exactly where.
- **HTTP layer only.** If you use the gRPC-based `xai-sdk`, route calls through
  `GrokClient` or write a transport adapter; only the REST surface is recorded.
- **Cassettes are line-stable but not size-stable.** Long system prompts and large
  repo contexts make big cassettes; keep the context you record tight.

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md)
and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Good first issues are labelled
`good first issue`.

## Roadmap

- Streaming responses recorded as chunk sequences.
- A cassette diff command (`tapewright diff a.tape.json b.tape.json`) showing what
  behaviour changed between two recordings.
- Optional adapters: `xai-sdk` (gRPC), LangChain/Grok tools.
- Cost reporting from recorded `usage` blocks.

## License

Apache-2.0. See [LICENSE](LICENSE).
