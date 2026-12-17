# 1. Record and replay at the HTTP boundary, positionally

- **Status:** accepted
- **Date:** 2026-12-11

## Context

Agent tests are non-deterministic, cost money, and need a secret. Caching model
responses makes tests cheap, but the usual implementation — a map from request
hash to response — breaks in two ways that matter:

1. Two identical requests in one run return the same cached answer, even when the
   real run returned different ones.
2. A changed prompt can still hit a loosely-matched entry, so the test passes while
   exercising different code.

## Decision

Record every (request, response) pair as an ordered list. Replay consumes the list
in order: step *n* must match the fingerprint of step *n*. A fingerprint is SHA-256
over the canonical request body plus explicit disambiguators.

## Consequences

- Duplicate calls replay correctly.
- Branch drift raises `CacheMissError` naming the step.
- A changed sampling parameter is a miss. Intentional.
- A legitimately changed agent requires a re-record; the CLI and error messages say
  so explicitly.
