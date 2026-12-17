# 4. The core has no runtime dependencies

- **Status:** accepted
- **Date:** 2026-12-11

## Context

A testing library is installed into other people's CI. Every dependency is a
supply-chain and maintenance liability, and `tapewright` itself is used *to* audit
behaviour — it should be easy to trust.

## Decision

No required runtime dependencies. `httpx` is an optional extra (`[live]`), imported
lazily. JSON canonicalisation and response shape parsing are implemented in ~60
lines with tests.

## Consequences

- `pip install tapewright` works in a bare environment.
- `import tapewright` never fails on a missing HTTP library.
- We own a small amount of code that a library might have provided — and its
  behaviour is pinned by tests.
