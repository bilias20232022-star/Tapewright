# 3. Model-authored diffs are applied by our own parser

- **Status:** accepted
- **Date:** 2026-12-11

## Context

The repair agent writes to the user's working tree. Its output is untrusted: it can
be influenced by repository content or prompt injection.

## Decision

Parse unified diffs in-process. Reject absolute paths, traversal, symlinks, mode
changes, renames, binary patches and inconsistent hunk headers. Verify every
context line. Compute all files in memory, then write with `mkstemp` + `os.replace`.

## Alternatives rejected

- `git apply`: accepts modes and symlinks, depends on repository state, and the
  rule set would live outside our tests.
- A general patch library: another dependency, and the security rules would still
  need review.

## Consequences

- Only plain text edits apply. An agent attempting anything else fails loudly.
- Partial application cannot happen.
- Every rule has a test in `tests/test_unidiff.py`.
