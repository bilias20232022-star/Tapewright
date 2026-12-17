# Design: recovering a cassette whose integrity check fails

Status: implemented in 0.2.3 (Phase 4.1, N3 and N4).
Audience: anyone who has seen `tapewright verify` report `CORRUPT`, `FORGED` or
`UNVERIFIED`, and anyone maintaining the commands that produce those reports.

## The problem

`verify` establishes facts. It does not, and cannot, decide what to do next,
because the same `CORRUPT` line has four completely different causes:

| what happened | who did it | correct response |
| --- | --- | --- |
| disk corruption, bad merge, truncated download | nobody | restore from a trusted copy |
| someone edited the body to make a test pass | an adversary | reject the cassette; investigate |
| a legitimate deliberate edit (new endpoint, fixed fixture) | a teammate | establish a *new* trust point, deliberately |
| a teammate signed with a different key | a teammate | get the right key; do not re-sign |

A tool that "fixes" the file automatically conflates the last two cases with the
first two. A tool that only prints `CORRUPT` leaves the user to hand-edit JSON,
and hand-editing is how cassette integrity stops meaning anything. The 0.2.2
advice did exactly this: it said to delete the `checksum` and `mac` fields and
run `tapewright sign` — and `sign` then refused with
`cannot sign a cassette without a checksum`. The documented recovery path did
not work.

**A missing or invalid MAC means the cassette is unauthenticated. It is not
"none the worse for wear".** Recovery must make that loss of assurance explicit,
never paper over it.

## Design

### One explicit command, reachable no other way

```
tapewright recover <cassette> --reason "text" --output <path>
```

`recover` is the *only* command that will recompute a checksum. `scrub` and
`sign` continue to refuse a body that does not match its stored checksum
(`_refuse_to_launder`), so the existing protection is untouched: recovery is a
deliberate, named act rather than a side effect of a routine command.

`recover` is **not** wired into any other code path. Nothing in `record`,
`replay`, `verify`, `lint`, `scrub` or `sign` calls it.

### The four cases are separated explicitly

`recover` classifies what it found *before* writing anything, and prints which
case applies:

1. **checksum mismatch, no MAC** — accidental corruption *or* an edit. The tool
   cannot tell them apart lexically, so it says so and asks the operator to
   choose.
2. **checksum mismatch, MAC present and valid for the *stored* checksum** — the
   body was altered after signing. This is tampering, and `recover` refuses
   unless `--accept-tampering` is given.
3. **checksum mismatch, MAC present and invalid** — tampering with the checksum
   too, or a different key. Refused; no override.
4. **checksum and MAC both valid** — nothing to recover. `recover` exits 0
   without writing, so the command is safe to run speculatively.

### Required acknowledgement

Writing requires **all** of:

* `--reason` with non-empty text (recorded into the cassette's metadata);
* `--output` naming a path that is not the input file;
* `--acknowledge-unauthenticated`, because the result carries no MAC that
  anyone else has verified.

The acknowledgement is required even when the input was unsigned: the output of
`recover` is a cassette whose checksum was written by the recovery tool, and
nothing distinguishes it from a cassette someone else edited unless that fact is
visible. `recover` therefore records, in the output's metadata:

```json
"recovery": {
  "recovered_at": "2026-12-13T10:00:00Z",
  "reason": "endpoint renamed upstream; fixture updated",
  "source_checksum": "<the invalid stored checksum>",
  "authenticated_before": false
}
```

`authenticated_before` is `false` whenever the input's integrity did not verify,
which is the only case `recover` accepts.

### Never overwrite

* The input file is opened read-only and re-checked (bytes compared) after the
  output is written; `recover` fails rather than reporting success if its input
  changed underneath it.
* `--output` must not exist unless `--force` is given explicitly, and `--force`
  is refused when the target is the input file by any path spelling
  (symlink or `..` resolved before comparison).
* The write is atomic (`_atomic_replace`), so a crash cannot leave a
  half-written cassette that claims a valid checksum.

### Validation the output must pass

Before `recover` exits 0 the output is:

1. schema-validated (`format`, `schema_version`, `body`);
2. re-read from disk;
3. checked to have a checksum that matches the body it was written with;
4. checked to contain the recovery marker above.

If any of these fail, `recover` reports failure and does not delete the
partial output.

### Explicitly removing a bad MAC

`recover` **drops** the `mac` field. A MAC that does not verify is not evidence
of anything, and carrying it forward would leave the output looking signed while
being rejectable — the worst of both. The command prints that the output is
unauthenticated and that `tapewright sign` is how a team re-establishes trust.
It does not sign automatically: signing is a separate, keyed act.

`recover` therefore also cannot be used to "launder" — it refuses tampered
inputs by default, records what it did, and its output is visibly marked.

### Unreachable from `scrub` and `sign`

`_refuse_to_launder` is unchanged. `sign` gains a structural precondition
instead of a recovery path (see below), so the two commands never converge on
recovery behaviour.

## N4 in the same design: `sign` refuses stale documents

`sign_document` previously accepted any document with a `checksum` string. Given
a cassette whose body had been edited and whose checksum left alone, it wrote a
fresh MAC over the *stale* checksum and exited 0 printing "signed". Every later
`verify` then reported `CORRUPT`, so the tool had printed success for an
operation that produced a cassette nobody could use.

`sign` now:

1. validates structure (`format`, `schema_version`, `body`, and a string
   `checksum`);
2. verifies the stored checksum against the body;
3. refuses with an actionable error that points at `tapewright recover` when the
   checksum is stale, and names the two legitimate causes (the file changed after
   it was written, or the checksum was edited);
4. never recomputes a checksum — that is `recover`'s job and requires an
   acknowledgement;
5. prints its success line only after the file has been written and the result
   re-verified from disk.

A stale but *MAC-valid* document gets a distinct message: the signature is real
but attests to contents the body no longer has, which means the body was edited
after signing.

## What is still out of scope

* **Ed25519 signatures.** Documented as out of scope rather than half-shipped.
* **Automatic classification of corruption vs tampering.** No lexical test can
  distinguish them; `recover` reports the evidence and requires the operator to
  state which case applies.
* **Merging a recovered cassette's trust.** `recover` establishes a local
  checksum only. A team that wants cryptographic assurance runs `sign` with its
  shared key afterwards, which is a separate, auditable step.
