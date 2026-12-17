# Design note: replay-key fingerprinting across redaction policies

Status: implemented in `src/tapewright/core.py` (`fingerprint`, `request_key`).
Findings: **F-07** (policy changes break replay) and **F-08** (distinct secrets collide).

## The problem

`fingerprint()` is `SHA-256` over the *redacted* canonical request. Two
consequences, both observed:

1. **F-08 — collision.** Redaction maps every value under a sensitive key to the
   same placeholder. `?api_key=AAA` and `?api_key=BBB` therefore produce an
   identical cache key. Replay can return the response recorded for a *different*
   request and report success. This is a silent-correctness failure, and a test
   suite that trusts it can assert the wrong thing.
2. **F-07 — brittleness.** Changing the redaction policy changes the redacted
   request, therefore the key, therefore nothing recorded earlier matches. A
   policy improvement silently invalidates every cassette.

The two pull in opposite directions, which is why they must be designed together:
F-08 wants the key to depend on the secret; F-07 wants the key to be independent
of the *policy that hides* the secret.

## What the key must and must not be

- **Must** distinguish requests that differ in any value, including sensitive ones.
- **Must not** store the secret, or anything from which a low-entropy secret can be
  recovered cheaply.
- **Must not** depend on the redaction policy, so a policy change does not
  invalidate cassettes.
- **Must** be stable enough that the same logical request matches its recording.

A plain unkeyed hash of the unredacted request fails the third requirement in the
worst way: for a low-entropy credential (an 8-digit key, a short password) an
attacker holding the cassette can enumerate candidates offline and confirm which
one was used. That converts "we redacted the secret" into "we published a check
for it". So the discriminator is **HMAC-SHA256 with a caller-supplied key**, not
a bare digest.

## The design

The cassette records **two** values:

| Field | Meaning |
|---|---|
| `cache_key` | The replay key actually used for matching. |
| `fingerprint_version` | Which algorithm produced it (`0` historic, `1` keyed, `2` unkeyed with identity). |
| `redaction_policy` | A digest of the redaction settings in force at record time. |

`fingerprint_version` is what makes the migration path explicit rather than
implicit, and `redaction_policy` is what turns a policy change from a silent miss
into a diagnosable one.

### Algorithm selection (`request_key`)

1. **Keyed mode** — `TAPEWRIGHT_REPLAY_KEY` (or, failing that,
   `TAPEWRIGHT_MAC_KEY`) is set → version `1`: `HMAC-SHA256(key, canonical
   unredacted request)`. Distinct secrets never collide, no secret is stored, and
   the result does not depend on the redaction policy at all. This is the
   recommended mode for teams that share a key.
2. **Unkeyed mode, cassette declares version `0`** (or predates the field) —
   the *historic* `SHA-256` over the redacted request, the empty header
   dictionary and the extra key parts. No identity takes part. This is what keeps
   every cassette ever recorded replayable.
3. **Unkeyed mode, current recordings** — version `2`: the same `SHA-256`, but
   with the request identity folded in, so two requests that differ only in a
   tenant header or a route no longer share one key (F-08 mitigation without a
   key). New recordings are written as version `2`.

Replay computes the function the cassette *names*. That is the point of the
field: when Phase 4.7 added the identity to the unkeyed branch without bumping
the version, every committed cassette computed a different key and
`examples/recipe` failed on all twelve CI cells. Version numbers are a promise
about the function, not a label.

### The credential component (Phase 4.9, F-48-01)

Version `1` folds a **credential component** into the hashed material, separate
from the request identity. It has four labelled sources:

| Source | Domain label | Material |
|---|---|---|
| `Authorization` | `tapewright/credential-identity/v1` + header name | header value |
| `Proxy-Authorization` | same | header value |
| `Cookie` | same | header value |
| `X-Api-Key` and friends | same | header value |
| **URL userinfo** | `tapewright/credential-userinfo/v1` | **decoded** `username:password` octets |

The userinfo row is the Phase 4.9 fix. Before it, `_canonical_authority` parsed
userinfo and set `secret_bearing`, but the value never reached the HMAC — the
stored identity was `{"headers": {}}`, so
`https://alice:pw@host/` and `https://bob:pw2@host/` produced **one** cache key and
bob replayed alice's recording.

**Why decoded, not the raw URL.** RFC 7617 defines the credential as
`base64(user ":" password)` over the *decoded* octets, and every client that
supports userinfo (including `httpx`, which is what this repository sends with)
converts the URL to that header. Hashing the raw spelling would therefore key on a
value no server authenticates with, and would make two spellings of one
credential (`ali%63e` / `alice`, `alice@host` / `alice:@host`) fail to replay each
other. The canonicaliser is verified byte-for-byte against what `httpx` actually
puts on the wire (`tests/test_userinfo_identity.py`), rather than against an
invented normalisation rule.

**Field boundaries.** The decoded form is `name + b":" + password`. After
percent-decoding, `:` cannot be escaped, so a username containing a colon is
indistinguishable from a username/password split — which is correct: RFC 7617 has
no post-decoding boundary, and both produce the same header. The component is
then HMAC'd as a whole octet string under its own domain label, so it can never
collide with a header credential that happens to hold the same bytes.

**Both sources are recorded.** Supplying a URL userinfo *and* an explicit
`Authorization` header yields a third distinct key. `httpx` lets userinfo override
the header; recording both is the conservative direction (two requests match only
if both agree) and it means no adapter-specific override rule can silently drop a
credential.

### Portability implication (stated plainly)

Keyed mode makes cassettes **portable only among holders of the key**. A
cassette recorded with key `K` will not replay for someone without `K`; they get
a `CacheMissError`. That is a deliberate trade: the alternative for a shared team
is a plain digest, which is guessable for low-entropy values. A team that does
not want a shared key stays on unkeyed mode and keeps today's behaviour,
including its collision hazard — which is now *reported* rather than silent (see
below) instead of being an unmarked trap.

### Migration policy

| `fingerprint_version` | Recorded by | Replays how |
|---|---|---|
| absent | ≤ 0.2.1 | as version `0` (redacted SHA-256); a missing field is not an error |
| `0` | 0.2.2 unkeyed | redacted SHA-256, no identity |
| `1` | 0.2.2 keyed | HMAC over the unredacted request; needs the same key |
| `2` | ≥ 0.2.3 unkeyed | redacted SHA-256 with the request identity folded in |
| anything else | a future build | **clear error**, not a silent miss |

**A key does not upgrade an old fingerprint** (Phase 4.9, F-48-03). An
interaction carrying `sensitive_key_unkeyed` was keyed without a replay key over a
credential that redaction then destroyed. Setting `TAPEWRIGHT_REPLAY_KEY` today
cannot recompute the keyed fingerprint, because the credential it would cover is
no longer in the file. The interaction is therefore refused with
`LegacyCassetteAmbiguousError` **whether or not a key is configured**, and the
refusal consumes no interaction. The previous guard asked only
`replay_key_from_env() is None`, which treated the presence of a key as proof that
an old unkeyed key had been keyed — it had not.

| Interaction | No key | Key configured |
|---|---|---|
| ordinary legacy, no credential ambiguity | replays | replays |
| `sensitive_key_unkeyed` (credential destroyed) | refused | **refused** (was: served) |
| keyed (version `1`) | misses | replays for holders of the key |

An unknown version raises `CassetteError` naming the version and the supported
set, because silently mis-matching is worse than refusing to replay.

### Detecting the residue of the collision instead of hiding it

Unkeyed mode can still collide by construction. Rather than pretend otherwise,
`Cassette` can report **ambiguous keys**: cache keys that map to more than one
distinct recorded request. `lint` surfaces them, so a cassette that contains a
latent false-positive match is visible at review time even when the team has not
adopted keyed mode.

## What this does *not* claim

- Unkeyed mode is still collision-prone. The fix is available, documented, and
  detectable, not silently applied.
- Keyed mode does not make cassettes tamper-proof; it only makes *key derivation*
  collision-free. Tamper evidence remains the checksum/MAC work (F-03/F-04).
- No secret is stored in either mode. Only a key, a policy digest, and the
  version are added.
