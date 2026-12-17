# Release review — 0.2.0, 2026-12-12

This is the record of the review passes done before tagging 0.2.0. It exists
because "we reviewed it" is not a claim anyone can check. Each section names what
was probed, what the probe found, and what changed as a result.

Two rules were applied throughout:

- **A probe is a script, not an opinion.** Findings below are reproducible from
  the scenarios described, and where a finding produced a test, the test is named.
- **A test that cannot fail is not evidence.** Where a test was written, it was
  checked against a deliberately broken version of the code first. Two did not
  actually catch anything on the first try and were rewritten; both are called out.

---

## A. Claim accuracy

**Probed:** every compatibility statement in the README against an executed
pattern, not against memory.

**Found:** the README claimed "works with the official SDK patterns, the OpenAI
SDK pointed at `api.x.ai`, or raw `httpx`". Five of seven patterns worked; two did
not, and one of the "worked" claims had no test at all.

**Changed:** the OpenAI-SDK path is now implemented (`HttpxRecorder`) and verified
against the real `openai` package. `docs/sdk-integration.md` states the table and
declares gRPC `xai-sdk` out of scope with a reason. The README links to it instead
of summarising it.

## B. Provenance honesty

**Probed:** whether every committed cassette says where it came from.

**Found:** both shipped cassettes were labelled `simulated-grok`, and one carried
no explanation. A reader could reasonably have believed the samples came from Grok.

**Changed:** both cassettes now carry a note saying they are simulated and how to
replace them with a real recording. `test_every_committed_cassette_declares_its_provenance`
requires any cassette claiming a simulated model to explain itself, and only checks
*tracked* files so scratch cassettes from ad-hoc runs do not trip it.

## C. SDK compatibility

See A. Additionally: streamed responses are recorded whole and replayed as one
chunk, which is documented rather than glossed. A non-JSON body is passed through
while recording and refused on replay rather than replayed as garbage.

## D. Retry semantics

**Probed:** what happens when a POST times out after it may have been processed.

**Found:** the client retried, which can double-charge a user. xAI documents no
idempotency key, so a retry cannot be made safe server-side.

**Changed:** `AmbiguousRequestError` is raised instead of retrying, with a hint
that names `TAPEWRIGHT_RETRY_UNCERTAIN=1`. Retrying a 429 or a pre-send connection
failure is still automatic, because those are safe.

## E. Integrity

**Probed:** what a checksum actually protects against.

**Found:** a checksum detects corruption and accidental edits. It does not stop a
determined editor, because recomputing the checksum is a one-liner. The docs said
"resistant to silent forgery", which was false.

**Changed:** §4 of `docs/security.md` rewritten around the distinction;
`docs/decisions/0002` amended; optional HMAC added, with `verify` reporting
`unsigned (tamper-evident, not tamper-proof)` rather than a pass.
`test_a_checksum_alone_does_not_detect_a_determined_editor` demonstrates the gap
by editing a body and recomputing the checksum.

**Second bug found here:** `__ENV_MAC_KEY_HINT` (double underscore) meant the
tamper path raised `NameError` instead of reporting forgery. It was only reachable
on a *mismatch*, so no passing test had ever executed it.

## F. Redaction

**Probed:** 24 realistic credential and PII shapes against the default rules.

**Found:** 18 of 24 survived — GitHub PATs, AWS keys, Google keys, Stripe keys,
Slack tokens, JWTs, PEM private keys, and every email address. Cassettes are
committed, so each was a leak into git history.

**Changed:** 25 patterns across provider prefixes, generic shapes, and PII.
`config.redact_pii` (on) and `config.redact_entropy` (off) are switches;
`tapewright scrub` reports what it found before rewriting.

The counter-constraint mattered as much: a second probe ran 24 *legitimate*
strings (timestamps, commit SHAs, UUIDs, URLs, git remotes, base64 image data,
file paths, non-ASCII prose). The first implementation damaged one — `git@host:path`
matched the email rule — and it was fixed. Card masking now requires a Luhn pass so
timestamps survive. **Current state: 0 of 24 legitimate strings damaged.**
`tests/test_redact.py` asserts both directions, because an over-eager redactor gets
switched off and then protects nothing.

**Documented consequence:** the cassette stores the redacted body, so replay returns
`contact [REDACTED]`. Surprising, deliberate, and asserted in two tests.

## G. Hostile input

**Probed:** oversized files, truncation, well-checksummed but malformed bodies,
cassette names that escape their directory, patch traversal, secrets in tool
results, secrets in tool exception messages, secrets in prompts.

**Found:** eight passed. One did not — `json.loads` on an unbounded file, so a
15 MB cassette parsed without complaint and a hostile one would exhaust memory.

**Changed:** 64 MiB default limit with a hint naming `max_bytes=0`, plus regression
tests for all nine probes. The limit is asserted against the largest committed
cassette so nobody raises it casually.

## H. Tool-ledger semantics

**Probed:** reordered replay, failure-then-success replay, extra calls past the end,
sealed ledgers with changed arguments, mutating a recorded result afterwards,
replay of exhausted model calls.

**Found:** all correct. The ledger is deliberately sequential: a reordered call is
refused rather than matched out of order, because "the agent took a different path"
is exactly what the reviewer needs to know.

**Changed:** nothing in behaviour; these are now tests.

## I. Concurrency

**Probed:** 50 concurrent replays of one ledger, with context switches forced.

**Found:** a real latent bug. `_next_entry` read the cursor, indexed the recording,
and wrote the cursor back with no lock. Under the GIL this is *usually* fine — 200
threads produced no failure — but "usually" is not a guarantee, and the failure mode
is the dangerous one: with identical arguments, verification cannot tell a raced
cursor from a correct one, so a recorded call is served twice and another skipped.
A wrong answer, not an error.

**Changed:** a lock around the cursor and the lists.

**Note on the test:** the first version passed with *and* without the lock. It was
rewritten to yield the GIL at the exact point the cursor reads the recording, and
verified in both directions (fails at ~29 of 50 duplicated without the lock, passes
with it, ten runs in a row).

## J. Onboarding

**Probed:** a clean clone, `pip install -e '.[dev]'`, and following the README.

**Found:** `python -m tapewright.cli` crashed with `NameError: _cmd_tools is not
defined` — the `__main__` guard sat above the handler. The console script was
unaffected, which is why no test caught it. `make check` also failed because it
shelled out to a bare `tapewright` that was not on `PATH`.

**Changed:** guard moved and covered by two tests (one subprocess-runs the module;
one asserts every subcommand has a callable handler). Makefile targets use
`$(PYTHON) -m tapewright.cli`. Added `release-check`, which twine-checks the
artifacts and installs the wheel into a throwaway venv.

**And two Windows failures**, found only because a PR ran the matrix that a branch
push does not: a test compared `Path("/tmp/x")` to a POSIX literal, and a
subprocess test passed a hand-built `env=` that left Windows unable to start
Python. Both were test bugs, both fixed.

---

## What is still not true

Stated here rather than left implied:

- **No live Grok call has been made from this repository.** There is no API key and
  the sandbox has no egress. The opt-in live test exists and is skipped. The
  contract it would check is documented; it is not verified.
- **Not all forms of dishonest cassette are detected.** Re-recording a cassette
  produces a valid one. Signing raises the cost; it does not remove it.
- **Redaction is pattern-based.** An unrecognised credential format, or a random
  identifier inside prose, survives unless the entropy layer is enabled.
- **Streaming is flattened.** Timing and chunk boundaries are not replayed.
- **The gRPC SDK is not supported.** Deliberately, and documented.
- **The behavioural diff does not judge.** It reports what moved; whether it moved
  the right way is a human decision.
