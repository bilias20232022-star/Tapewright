tapewright 0.2.1 closes four credential-leak paths, two false guarantees, and a
class of duplicated side effects. No new features; the cassette schema and the
public API are unchanged.

**Upgrade if you record or replay tool calls, or share cassettes.** Several of the
fixed bugs only showed up on the tool path.

#### Breaking changes, all deliberate

- `fully_replayed` now tells the truth. It returns `False` where it used to
  (wrongly) return `True`; code relying on the old value relied on a wrong answer.
- Ambiguous HTTP outcomes raise `AmbiguousRequestError` instead of retrying.
  `GrokClient` reads `TAPEWRIGHT_RETRY_UNCERTAIN=1` to opt back in; if you build
  `HttpTransport` yourself, the equivalent keyword is `retry_ambiguous=True`.
- With `TAPEWRIGHT_REQUIRE_MAC=1` and no `TAPEWRIGHT_MAC_KEY`, a signed cassette is
  now refused. It used to be accepted while checking nothing.

#### New and changed

- `GrokClient(server_side_state="client" | "previous_response_id")`, defaulting to
  the posture that keeps conversation state off the server (`store: false`).
- `LedgerReport.failed` lists the tool calls that raised.

#### Security
- **Tool exceptions leaked credentials into cassettes.** `ToolLedger._execute`
  recorded `error=str(exc)` without redaction, so an upstream 401 that quoted the
  API key, or a URL error embedding it, wrote the key to disk. Exception text now
  passes through the same redactor as every other recorded string, including
  chained causes.
- **`Cassette.load()` performed no redaction.** A cassette recorded before a rule
  existed, or hand-edited, replayed its secrets into a running process. Loading
  now scrubs interactions, metadata and tool calls, as defence in depth.
- **`tapewright scrub` ignored tool calls**, so the documented "scrub a cassette
  before committing it" workflow skipped exactly the results most likely to hold
  customer data. Scrub now covers `body.tool_calls`, re-scans the file after
  writing, and writes atomically. `--check` reports without writing.
- **`tapewright lint` only looked at text.** A credential under a sensitive key but
  matching no pattern passed. Lint now walks document structure, and
  `--fail-on any` makes findings fail CI (exit 1).
- **Scrub and lint reports echoed the secrets they found.** `_preview()` printed
  the first 31 characters of a detected value into stdout, which lands in CI logs.
  It now prints length and shape only.
- **The structural key vocabulary missed camelCase and hyphenated spellings.**
  `apiSecret`, `secretKey`, `privateKey`, `AccessKey`, `x-auth-token` and
  `mac_key` all passed through. Keys are now folded for case, `_` and `-`, with a
  short credential-suffix list, and a test pins that real body fields
  (`max_output_tokens`, `total_tokens`) are untouched.
- **A redaction marker suppressed further findings.** `_masked()` accepted any
  string containing `[REDACTED]`, so a value scrub had already proven still held a
  second credential passed lint. It is now an exact match, and a structure counts
  as masked only when every leaf is.

#### Changed
- **`LedgerReport.fully_replayed` is now a real guarantee.** It previously meant
  "some calls replayed"; a run where one call replayed and five executed was
  reported as fully replayed. It is now `calls > 0 and replayed == calls and
  executed == 0 and not unmatched and not failed`. `LedgerReport.failed` exposes
  failed call names, and `digest()`/`summary()` include them.
- **Strict MAC mode rejects a signed-but-unverified cassette.**
  `TAPEWRIGHT_REQUIRE_MAC=1` checked that a MAC was *present*, not that it could be
  *checked*; with no `TAPEWRIGHT_MAC_KEY` set, `tapewright verify` printed
  "signed, not verified" and exited 0. Integrity states are now explicit
  (unsigned, unverified, authenticated, forged, unsupported) and strict mode
  requires authentication. Lenient mode still tolerates an uncheckable MAC.
- **Every request states its retention posture.** The tool-calling path omitted
  `store`, and the continuation sent `previous_response_id` without it. Since
  `store` defaults to **true** with 30-day retention upstream, omitting it opted
  *into* retention on exactly the requests carrying a user's tool results.
  `GrokClient(server_side_state=...)` now selects `"client"` (default: `store:
  false`, full transcript resent) or `"previous_response_id"` (`store: true`,
  only tool outputs resent). Retention is documented in `docs/security.md`.

#### Fixed
- The README quickstart showed the wrong default mode relative to `config.py`.
- Doc contradictions about what a checksum proves (`docs/security.md`, ADR 0002).

#### Tests
- Eight permanent regression suites, each verified to fail against `062a59e`:
  `test_tool_exception_redaction`, `test_cassette_load_redaction`,
  `test_cli_scrub_tools`, `test_cli_structural_lint`,
  `test_ledger_replay_invariants`, `test_http_retry_safety`,
  `test_hmac_strict_verification`, `test_privacy_configuration`.
