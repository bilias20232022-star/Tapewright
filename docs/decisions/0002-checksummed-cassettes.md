# 2. Cassettes are checksummed JSON

- **Status:** accepted
- **Date:** 2026-12-11

## Context

Cassettes are committed artifacts that tests trust. They must be reviewable in a
pull request (so: text) and resistant to silent forgery (so: verifiable).

## Decision

Store JSON with `format`, `schema_version`, a `checksum` (SHA-256 over the
canonical `body`), and the `body` itself. Verify on load. Expose `verify=False`
for tooling that repairs files.

## Consequences

- A hand-edited response fails to load with both checksum prefixes shown.
- Reformatting the file or editing metadata does not invalidate it.
- A schema change is rejected rather than misread.
- `tapewright scrub` must rewrite the checksum, which it does via the same save
  path as recording.

## Amendment (2026-12-12): what the checksum actually claims

The original text said a checksum makes cassettes "resistant to silent forgery".
That is true only against an editor who forgets to recompute it. A bare SHA-256
is a corruption detector, and calling it forgery protection was an overclaim.

The checksum is retained for what it genuinely does — catching truncation, merge
damage and careless edits, and letting a reviewer trust a cassette diff. An
optional `hmac-sha256` field over that checksum (see `tapewright.integrity`)
extends it to authenticated integrity for teams that share
`TAPEWRIGHT_MAC_KEY`. Digital signatures are out of scope and documented as a
boundary rather than partially implemented.

## Amendment (2026-12-12): what the checksum actually claims

The original text said a checksum makes cassettes "resistant to silent forgery".
That is true only against an editor who forgets to recompute it. A bare SHA-256
is a corruption detector, and calling it forgery protection was an overclaim.

The checksum is retained for what it genuinely does — catching truncation, merge
damage and careless edits, and letting a reviewer trust a cassette diff. An
optional `hmac-sha256` field over that checksum (see `tapewright.integrity`)
extends it to authenticated integrity for teams that share
`TAPEWRIGHT_MAC_KEY`. Digital signatures are out of scope and documented as a
boundary rather than partially implemented.
