# Design decisions

A record of the choices that shape the project, including the alternatives that
were rejected. The four load-bearing ones also have ADRs in
[`decisions/`](decisions/).

---

## D1. Positional replay instead of request-hash lookup

**Context.** An agent makes a sequence of calls. Some are identical to each other
(two classifications of the same text); some differ only in accumulated context.

**Options.**

| Option | Duplicate identical calls | Detects branch drift | Implementation cost |
|---|---|---|---|
| Hash → response map | Broken: returns the first answer twice | Silently returns a stale answer | Low |
| Loose matching (ignoring prompt fields) | Works | Not detected | Medium, and fragile |
| **Ordered list + per-step fingerprint** | Correct | `CacheMissError` naming the step | Low |

**Decision.** Ordered list, strict per-step match. Duplicates are two steps; a
changed request is a hard error.

**Consequence.** A legitimately different agent run needs a re-record. That is the
right failure: a test that quietly answers an old question is worse than a test
that fails.

---

## D2. The fingerprint covers the whole request body

**Context.** What counts as "the same request"?

**Options.**

1. Model + normalised user message. Cheap, but a changed system prompt or a changed
   tool schema replays the old answer — the exact silent-wrong-answer failure.
2. Model + full message list. Catches prompt and history changes.
3. **Full request body + explicit `key_parts`.** Catches schema, tool declarations,
   sampling parameters and API style.

**Decision.** Option 3. `extra_key_parts` disambiguates cases where the body alone
is ambiguous (for example, a structured-output call whose body is otherwise
identical to a text call).

**Consequence.** Sampling parameters become part of the contract. Changing
`temperature` between record and replay is a miss. That is intentional: it *is* a
different request.

---

## D3. A custom unified-diff applier instead of `git apply`

**Context.** The agent's output is written to the user's tree.

**Options.**

| Option | Security | Portability | Failure clarity |
|---|---|---|---|
| `subprocess(["git","apply"])` | Accepts modes, renames, symlinks; repository-dependent | Requires git | Git's messages |
| A third-party patch library | Depends on the library | Varies | Varies |
| **Own parser, ~200 lines** | Rules we control and test | Pure Python | Names the file and line |

**Decision.** Own parser, no shell, no subprocess, staged writes with rollback
(parse-time atomicity, not crash atomicity).

**Consequence.** We support plain text edits only. That is a feature: an agent that
tries to change a file mode or rename a file is doing something we should see in
review, not silently accept.

---

## D4. Checksummed cassettes

**Context.** Cassettes are committed and reviewed. They are also the evidence a
test relies on.

**Options.** Plain JSON (editable, forgeable) vs. checksummed JSON (verifiable,
still diffable) vs. binary format (verifiable, unreviewable).

**Decision.** JSON with a SHA-256 over the canonical body, verified on load.

**Consequence.** Metadata and whitespace can change without invalidating a
recording; a changed response cannot. `verify=False` exists for repair tooling and
is explicit.

---

## D5. Zero runtime dependencies

**Context.** A test-time library is installed into every downstream CI.

**Options.** Depend on `httpx` + `pydantic` unconditionally, or keep the core
dependency-free and make HTTP an extra.

**Decision.** No runtime dependencies. `httpx` is `[live]`, imported lazily.

**Consequence.** A little hand-written JSON canonicalisation and validation
(~40 lines) instead of a schema library. Worth it: the library installs anywhere,
audits clean, and its supply-chain surface is nil.

---

## D6. Cassettes record HTTP, not SDK calls

**Context.** Users may call Grok through the OpenAI SDK, the official `xai-sdk`,
Vercel AI SDK, or raw HTTP.

**Options.** Wrap a specific SDK (tight integration, narrow audience) or record at
the HTTP boundary (broad, transport-agnostic).

**Decision.** HTTP, behind a `Transport` protocol.

**Consequence.** The gRPC-based `xai-sdk` is not recorded out of the box; a
transport adapter would be needed. Documented in *Limitations*, and the first item
on the contribution roadmap.

---

## D7. Teach the repair agent, not just the recorder

**Context.** `tapewright` could be a pure recorder. But its most convincing
demonstration is an agent whose behaviour is worth pinning.

**Options.** A generic recorder with no example, or a recorder plus a small,
realistic two-stage agent (`plan` → `fix`) that exercises structured outputs,
function calling, and the diff applier.

**Decision.** Ship the agent as first-class API (`grok.plan`, `grok.fix`) and as
the worked example.

**Consequence.** Slightly larger surface to maintain. In exchange, the project
demonstrates the pattern it exists to support, end to end, with tests.

---

## D8. Sample cassettes are simulated and labelled

**Context.** The repository's own CI must pass without a key, and a cassette is
required for the end-to-end recipe test.

**Options.** Ship no cassette (recipe test always skips), ship a fake but
unlabelled cassette (dishonest), or ship a clearly labelled simulated cassette
produced by a scripted transport.

**Decision.** The third. Provenance metadata contains an explicit note; the demo
script says which strings are simulated; the recording scripts overwrite them with
real recordings.

**Consequence.** The repository is honest about what was and was not produced by
the model, and the recipe test still proves the replay machinery works.
