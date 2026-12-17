# Security notes

The security policy is in [SECURITY.md](../SECURITY.md). This document records
the reasoning behind the controls, for reviewers who want to check them.

## 1. Model output is untrusted input

The repair agent returns a unified diff that is then written to disk. That makes
a prompt injection in the model's output a filesystem write primitive. The
controls below are listed with the test that proves each one.

**Version-control metadata is not writable.** A patch that reached `.git/` could
set `core.fsmonitor` or `core.hooksPath` in `.git/config`, or drop a
`.git/hooks/pre-commit`, and either one executes a command on the next `git`
invocation. The rule is therefore a hard refusal, checked before anything is
computed:

```python
# src/tapewright/unidiff.py — _reject_version_control()
for part in _normalise_components(rel):  # splits on "/" *and* "\\"
    if part.casefold() in _VCS_NAMES:  # .git .hg .svn .bzr .jj
        raise PatchError("refusing to patch version-control metadata")
    if part.casefold() in _VCS_FILES:  # .gitmodules, .gitattributes, ...
        raise PatchError("refusing to patch version-control metadata")
```

- Separators are normalised first, so `.git\\config` is refused on every
  platform -- a POSIX-only check would accept it where it matters least.
- Names are compared case-folded, because `.GIT/config` *is* `.git/config` on
  Windows and macOS.
- A `.git` **file** (a linked worktree or submodule points at its metadata with
  `gitdir: …`) is covered by the same component rule.
- Exact names only: `.github/workflows/ci.yml` remains an ordinary patch target.
- The check runs again immediately before each rename, as defence in depth
  against a tree that changes while the outputs are staged.

Tests: `tests/test_unidiff_vcs_metadata.py` builds **real repositories**,
applies real generated patches, and then asks Git itself -- `git config --get
core.fsmonitor`, a real `git commit`, `git rev-parse --is-inside-work-tree` --
whether anything was reconfigured. A refused patch must also leave every file
byte-identical, which each test asserts with a whole-tree snapshot.

**What a patch may touch.** Every hunk header is checked against the number of
lines it carries, and every context and removal line is compared to the file, so
a stale or miscounted patch fails instead of applying to the wrong place. Targets
must be plain regular files: symlinks, directories, device nodes, FIFOs and
sockets are refused rather than followed, and `/dev/null` is treated strictly as
the diff-format sentinel for "no file on this side", never as a path that could
be created or overwritten.

**Application is transactional, with limits stated plainly.**

- *Parse-time:* every file is parsed, validated and applied in memory before the
  first write. A bad hunk, an unsafe path or a non-regular target changes
  nothing, not even a temp file.
- *Staging:* every output is written to a temp file beside its target before any
  target is replaced. A staging failure (full disk, read-only directory) leaves
  the tree untouched, **directories included**: the transaction records exactly
  the directories it created, and on failure removes those, newest first, and
  only while they are still empty. A pre-existing directory is never a candidate,
  and a directory another process has since written into is kept rather than
  emptied. Cleanup can only remove a directory that did not exist before the call
  and is still empty, so the "untouched" claim is exactly as strong as the
  mechanism. Directories created before a *parse-time* refusal are not a concern:
  nothing is created until staging begins, and staging validates the target and
  every directory it is about to create first.
- *Rollback:* if a replacement fails part-way, earlier targets are restored
  byte-for-byte from backups, created files are removed, and the original
  exception is re-raised. A file the patch *deleted* is recreated and then given
  the mode it had, because `write_bytes` alone would hand it the process default
  (`0666 & ~umask`) and silently widen a `0600` file to group-readable. Modes are
  captured in the same pass as the bytes, so a mode can never describe a file a
  concurrent writer has already replaced. If restoration itself fails, a
  `PatchError` names every file left changed -- the applier never reports success
  in that case.
- *Permissions:* a replaced file keeps its previous mode; the `0600` temp file
  never becomes the file's mode. A newly created file gets the process default.
  On Windows, where `chmod` only toggles the read-only attribute and a read-only
  destination cannot be replaced at all (`WinError 5`), the attribute is dropped
  for the duration of the rename and re-applied afterwards; putting it on the
  staged temp instead would make the patch fail on exactly the files it was
  trying to preserve.
- *Not claimed:* there is no journal and no fsync barrier, so a power loss or a
  killed process in the middle of the replacement loop can still leave some files
  replaced and others not. `os.replace` is atomic per file, not across files.
- *Not claimed: a directory that moves mid-patch.* The targets are revalidated
  immediately before each rename, so a tree moved *before* the first replacement
  leaves every target byte-identical. But if an attacker moves the directory
  *after* one replacement has already landed, that file is now inside a directory
  the process can no longer name, and the rollback cannot write its backup back
  by path. The applier then raises a `PatchError` naming the file it could not
  restore -- it does not report success and does not claim the tree is unchanged.
  Closing this needs directory file descriptors threaded through staging
  (POSIX-only, and deliberately not used for patch writes). Staged
  `.tapewright-*.tmp` files that move with the directory are inert residue: they
  are never treated as a target and never contain a partially written result.

Tests: `tests/test_unidiff_transaction.py` injects failures into the real
`os.replace`/`os.fdopen`/`unlink` calls -- not into the applier -- and asserts
exact bytes, existence and modes afterwards. Directory equality is asserted with
`tree()`, which counts directories as entries; the file-only comparison used
earlier could not see the residue it was meant to catch. `test_nothing_is_written_when_a_
later_hunk_fails` covers the parse-time case; the staging, rollback, creation,
deletion, permission, FIFO and double-fault paths each have their own test. The
Windows attribute deferral is covered without a Windows runner by swapping the
module's `os` reference for a stand-in whose `name` is `nt`; patching `os.name`
globally would instead make `pathlib` try to construct a `WindowsPath` and fail
on any POSIX host. Both of those tests were confirmed to fail against the code
before the fix, so neither is a tautology. The P0 suite and its skip audit run
on Windows as well as Linux in CI, because Windows is where the platform skips
actually occur.

`git apply --check` is never the only gate: a tree need not be a git repository,
and shelling out to `git apply` would accept file modes, renames and symlink
writes. Parsing in Python keeps the rule set small, explicit and testable.

## 2. Secrets

Written credentials come from one place: the `Authorization` header. Cassettes
record *requests*, so the risk is real if a caller embeds a key in a body.

- **Structural masking** (`redact.SENSITIVE_KEYS`) covers `api_key`, `authorization`,
  `access_token`, `password`, `client_secret`, `private_key`, `cookie`, … at any
  depth, whatever the value looks like. A real credential always arrives under
  some key, so this is the layer that catches an unfamiliar format.

  Key matching is **spelling-insensitive**: case, `_` and `-` are folded, so
  `apiKey`, `API-KEY` and `api_key` are one credential, and keys ending in
  `token`, `secret`, `password`, `apikey`, `privatekey` or `credential` are
  covered too (`x-auth-token`, `webhookSecret`, `refreshToken`). Only the
  normalised key is stored, so a vendor inventing a spelling gains nothing.
  The suffix rule is deliberately short: masking every key containing `token`
  would eat `token_count` and `max_tokens`, and a policy that mangles ordinary
  data is one people switch off. A test pins that real response fields are
  returned byte for byte.
- **Pattern scrubbing** covers 25 shapes in free text — any string leaf, tool
  result, or exception message:

  | Group | Examples |
  | --- | --- |
  | Provider prefixes | `sk-`, `sk-proj-`, `sk-ant-`, `xai-` (base62 **and** UUID), `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xoxb-`, `sk_live_`, `SG.`, `npm_`, `hf_` |
  | Generic shapes | `Bearer <token>`, JWTs, PEM private-key blocks, `scheme://user:pw@host` |
  | Personal data | email addresses, phone numbers, 16-digit card numbers, IBAN, US SSN |

Scrub and lint **never print what they found**. A report is routinely pasted into
a CI log or an issue, so a finding states the JSON path and the value's length
(`.api_key: <20 chars>`). The only characters that may appear are a *published
issuer prefix* from a literal allowlist (`<51 chars, sk-proj-*>`): vendors document
those, they identify which system to rotate, and they reveal nothing about the
credential itself. Nothing is ever inferred from an unrecognised value — an
attempt to derive a prefix from the first short segment turned the value
`first-line-of-a-secret` into `first-*`.

The same rule applies to error messages. `CacheMissError` describes a mismatched
request by endpoint, item count and step, never by its content, because a request
body can carry a credential in a shape the redactor does not recognise.

### URLs and query strings

A credential in `?api_key=…` is inside a string, not under a sensitive key, and it
matches no vendor prefix, so it needs its own rule. `redact.SENSITIVE_QUERY_PARAMS`
is an explicit allowlist of parameter names (`api_key`, `access_token`,
`client_secret`, `signature`, `code`, `key`, `X-Amz-Signature`, …), compared
case-insensitively after removing `_`/`-` and percent-decoding the name. Values are
replaced with `[REDACTED]` in place; innocent parameters are untouched, including
`keys`, `keyword` and an empty `api_key=`. The rule also covers repeated
parameters, query and fragment credential parameters, `user:pass@` userinfo,
percent-encoded names/values (including double-encoded names), and a URL nested
inside another URL's parameter (including percent-encoded nested URLs). The
sensitive-parameter allowlist is finite; an unrecognised parameter name is not
masked.

**Userinfo is scanned in linear time.** `scheme://user:password@host` is found by
a single forward pass (`_redact_userinfo_in_urls`), not a regular expression that
retries a greedy word-run at every position. The previous expression cost O(n²)
on input with no `://` — 32 KB of word characters took 3.4 s, 64 KB took 14 s —
and the redactor runs on every record, load, `lint` and `scrub`, so a cassette or
tool result could stall a CI job. The scanner walks the same character classes
the old pattern used, so nothing it masked is missed; the only differences are in
the safe direction (an empty username or password, which the old pattern left in
place, and a bare ``user@host``, which is now masked because ``user:`` is the
credential it puts on the wire). A bare username is not decoration: RFC 7617
sends it with an empty password, which is exactly the credential
``identity.canonical_userinfo_credential`` hashes.
place, is masked too). `tests/test_redact_complexity.py` measures the scaling in
a child process at 8–64 KB, pins the growth ratio, counts `str.find` positions,
and asserts that a credential is still found past every size threshold.

`scrub` and `lint` share this rule through the same `Redactor`, so a scrubbed file
always passes lint.

A value counts as already redacted only when the *whole* string is the
`[REDACTED]` marker. Substring matching let `"[REDACTED] and also ghp_…"` pass
lint — a string scrub had just demonstrated still held a live credential.

- **Cards are validated, phones are counted, prose is left alone.** Masking every
  16-digit run would eat timestamps; masking every digit run would eat the
  cassette. A card is masked only if it passes the Luhn checksum. This is not
  cosmetic: an over-eager redactor gets switched off, which protects nothing.
- **PII masking is on by default** (`redact_pii`), because a support-agent
  recording is exactly where a customer's email lands and cassettes are
  committed. Turn it off for a local run with `TAPEWRIGHT_REDACT_PII=0` when you
  need readable data in a cassette that will never leave the machine.
- **An optional entropy layer** (`TAPEWRIGHT_REDACT_ENTROPY=1`) masks long
  high-entropy tokens with no known prefix. Off by default: it occasionally eats
  a base64 blob, and hashes/UUIDs are explicitly spared.
- **Applied on every read, as well as at record time.** A cassette is untrusted
  input: it may predate the current rule set, have been written by another tool,
  or been edited by hand. `Cassette.load()` therefore runs the configured policy
  over interactions, tool arguments, tool results, tool error text and metadata
  before anything reaches the running process. This does not rewrite the file —
  `tapewright scrub` does that — it guarantees a secret cannot enter the process
  from disk.
- **One policy, not three.** `Config.redactor()` is the only constructor used by
  the recorder, the loader, `scrub` and `lint`. They previously built their own
  and disagreed: the loader applied nothing, `scrub` skipped tool calls entirely,
  and `lint` matched text patterns without looking at structure.
- **Structural, as well as textual.** A value under a key such as `api_key` is
  sensitive whatever it looks like, so `lint` and `scrub` walk the parsed
  document with `Redactor.findings()` rather than regexing the serialised file.
- **`tapewright scrub`** reports every finding it sees, rewrites every section
  of the cassette (interactions, tool arguments, results, error text,
  metadata), writes atomically via a temp file and `os.replace`, and re-scans
  afterwards — exiting non-zero if anything survives. Run `scrub --check` to
  see what is still exposed without writing.
- **`scrub` refuses to launder integrity.** Scrub rewrites a cassette and
  recomputes its checksum, so running it on a file whose checksum already
  failed would convert detected tampering into an apparently sound cassette.
  It therefore refuses, writing nothing and leaving the original bytes
  untouched, when:
  - the body does not match its stored checksum (corruption);
  - a MAC is present and does not match the contents (forgery, or the wrong
    key); or
  - a MAC is present but `TAPEWRIGHT_MAC_KEY` is unset, so the signature cannot
    be checked. A rewrite would silently drop a signature that was never
    verified.

  Refusals exit non-zero and name the reason. This is a refusal to *repair*,
  not a refusal to sanitise: a sound cassette, signed or not, is still
  scrubbed and re-sealed normally. To accept a deliberate hand-edit, remove the
  `checksum` and `mac` fields and run `tapewright sign` — an explicit act that
  establishes a new trust point rather than erasing the evidence of the old one.
- **A signature attests to the cassette, not merely to its checksum field.**
  The HMAC is computed over the stored checksum, so it stays valid if only the
  body is edited. `verify` and `sign --check` therefore evaluate the checksum
  *and* the MAC and require both: a matching HMAC over a stale checksum reports
  `CORRUPT (checksum mismatch; the signature covers the stored checksum, not the
  current body)`, never `authenticated`. The two commands always agree about the
  same file. `authentic` is true only when the body is intact and the MAC
  verified.
- **`tapewright lint`** fails CI if a committed cassette still matches a secret
  pattern.
- **The key value is not written into error messages.** `ConfigError` names the
  environment variable (`XAI_API_KEY`), not its value; `TapewrightError` wraps
  API messages after the transport has stripped the request. This is narrower
  than "never logged": the caller's own logging, a traceback from an unrelated
  frame, or a third-party client that echoes headers can still expose a secret,
  so keep credentials out of shared logs.

### The consequence you should know before your first recording

**Redaction is applied to the recorded body, so replay returns the redacted
text.** If the model answers `contact ada@example.com`, the cassette stores
`contact [REDACTED]`, and a replay sees that. A test that asserts on the raw
email passes while recording and fails on replay.

That is deliberate — the alternative is committing customer data — but it means
assertions belong on stable, non-personal facts, or the test records with
`redact_pii=False` and never commits that cassette. `tests/test_redact.py`
asserts both behaviours so neither is a surprise.

Fingerprints are computed **after** redaction by default, which is why two runs
with different rotated keys fingerprint identically: rotating a key does not
invalidate a cassette, and a leaked key can never influence a cache key.

That default has a flaw, though: redaction maps every value under a sensitive
key to the same placeholder, so `?api_key=AAA` and `?api_key=BBB` produce the
same fingerprint. Replay could then return the response recorded for a
*different* request and report success, and a policy change silently invalidated
every cassette. `TAPEWRIGHT_REPLAY_KEY` (or `TAPEWRIGHT_MAC_KEY`, reused) opts
into **keyed** mode, which HMACs the *unredacted* request: distinct secrets never
collide and the key no longer depends on the redaction policy.

The key is a caller-supplied secret rather than a bare hash on purpose. For a
low-entropy credential — an eight-digit key, a short password — an unkeyed
digest lets anyone holding the cassette enumerate candidates offline and confirm
which was used. HMAC makes the digest useless without the key.

The portability cost is stated plainly: a cassette recorded with key `K` replays
only for holders of `K`; everyone else gets a `CacheMissError`. Teams that cannot
share a key stay on unkeyed mode and keep the old behaviour, except that the
hazard is now *reported*: `tapewright lint` warns when one cache key matches more
than one distinct recorded request. Cassettes record which algorithm produced
their keys, and an unknown version is a hard error rather than a silent miss.
See `docs/design/replay-fingerprints.md`.

## 3. Replay does not reach Tapewright's transport

In `replay`/`once` mode, `_post` dispatches to the cassette and returns before
the transport is touched, so a replay does not perform a live HTTP request
through Tapewright. That is a property of the code path, not a process-wide
network guarantee.

As a belt-and-braces control, `tapewright.blocked` monkey-patches
`HttpTransport.post_json` to raise, and the project's own replay tests run with
it armed. It is deliberately narrow: it only covers Tapewright's transport.
External clients (`httpx`, the OpenAI SDK, `requests`), raw sockets and DNS are
not intercepted, so it cannot prove that a process is offline. A test that needs
to assert "no socket was opened" must assert at the socket layer, not by relying
on `blocked`.

The default mode is `replay`, not `record`. A test suite that forgot to configure
anything therefore spends nothing and cannot leak a key into CI logs.

## 4. Cassette integrity — and its limit

A SHA-256 checksum over the cassette body means a hand-edited recording fails to
load. It protects two real things:

- **Reviewability.** A reviewer reading a cassette diff can trust that the diff is
  what the model returned, not something edited locally.
- **Accident detection.** Truncated files, merge damage and bit rot are caught.

**It is not tamper-proofing, and earlier versions of this document implied it
was.** A checksum protects against editing the body *without* editing the
checksum. Anyone able to edit the file can recompute it. Demonstrated in
`tests/test_integrity.py::test_a_checksum_alone_does_not_detect_a_determined_editor`.

For the threat that actually matters here — a colleague, or a coding agent,
quietly rewriting a committed cassette so a failing test goes green — set
`TAPEWRIGHT_MAC_KEY` to a shared team secret. Cassettes are then saved with an
`hmac-sha256` field over the checksum, and loading verifies it in constant time:

| You have | You get |
| --- | --- |
| no key, unsigned cassette | `unsigned (checksum ok; tamper-evident, not tamper-proof)` |
| a key, signed cassette | `authenticated (HMAC-SHA256 verified)` |
| a key, cassette signed with a *different* key | load fails: `failed authentication` |
| a signed cassette, no key | `signed, not verified` — reported as unknown, never as a pass |
| `TAPEWRIGHT_REQUIRE_MAC=1`, unsigned cassette | load fails |

Rewriting a signed cassette — appending an interaction in `record` mode, sealing
it, or committing it — recomputes the checksum, so it either re-signs with the
same key or refuses. Dropping the MAC to turn an authenticated file into a merely
checksummed one is the downgrade `scrub` already refuses; the engine refuses it
for the same reason.
HMAC does not give you **non-repudiation**: every holder of the shared key can
produce a valid MAC, so it proves *the holder of the key wrote this*, not *this
specific person wrote this*. If you need independent provenance, sign the
cassette with an ed25519 key and distribute the public key out of band.
Tapewright does not implement signatures and deliberately does not pretend to: a
half-built signature scheme is worse than a clearly documented boundary.

`verify=False` exists for tooling (`scrub`, `inspect --no-verify`) and is explicit
at every call site.

## 5. Dependency surface

Core runtime dependencies: **none**. `httpx` is an extra used only for live calls
and is imported lazily, so `import tapewright` works in minimal environments.

CI runs `pip-audit` and Dependabot keeps the dev toolchain current. Actions are
pinned to major versions and the workflow uses the minimum `permissions:` needed.

## 6. What an attacker still gets

Honest limits:

- **Prompts are recorded after redaction, not verbatim.** Known secret shapes,
  PII, and familiar key names are masked. What still gets through: a credential
  in an unrecognised format, a random identifier inside prose, and — unless
  `TAPEWRIGHT_REDACT_ENTROPY=1` — a high-entropy string with no prefix. Review
  what `tapewright scrub --check` reports before you commit a new cassette.
- **Cassettes can be large.** They contain the repo context you send. Send the
  minimum context you need.
- **Replay reproduces a decision, not a truth.** A poisoned recording is a
  poisoned test. A checksum stops *editing*; an HMAC stops *replacement by
  someone without the key*; neither stops *re-recording*, which is visible in
  review as a changed cassette.
- **An HMAC key is only as good as its distribution.** A key committed to the
  same repository protects nothing.
- **The API endpoint is trusted.** If you point `GROK_API_BASE` at a hostile
  proxy, responses are recorded as-is.

## 7. Checklist for reviewers

```bash
git clone … && cd tapewright
pip install -e '.[dev]'
pytest -q                                   # must pass with no live calls
python examples/03_offline_demo.py          # must not need a key
tapewright lint examples/.tapewright/*.json
tapewright verify examples/.tapewright/*.json
grep -rn "XAI_API_KEY" src | grep -v "environ"
```

### Symbolic links, junctions and time-of-check/time-of-use

`tapewright scrub` and `tapewright sign` refuse a cassette path whose final
component or any ancestor directory is a symbolic link/junction, and exit non-zero
naming the link. The reason is mechanical: these commands write a temp file and
rename it into place, which replaces the *link*, not its target — so a naive
scrub/sign would report success while the real file kept its original contents.

**Windows junctions count as links.** `Path.is_symlink()` is
`S_ISLNK(lstat().st_mode)`, and a junction is a reparse point whose mode does not
carry `S_IFLNK`; since Python 3.8 `os.path.islink` deliberately returns False for
it. A check built only on `is_symlink()` is therefore correct on Linux and macOS
and open on Windows. `_is_link_like()` tests `os.path.isjunction` (3.12+), then the
`FILE_ATTRIBUTE_REPARSE_POINT` attribute on Windows, then `is_symlink()`. A test
creates a real junction with `mklink /J` on Windows runners and requires refusal;
it skips elsewhere with an explicit reason, which is recorded in CI.

**The rename is bound to a directory handle.** Rejecting a symlinked *path* does
not close the window on its own: `os.replace` re-resolves every component at the
moment of the rename, so a parent directory swapped for a symlink between the check
and the write redirects the write to the attacker's directory. On POSIX the
destination directory is opened with `O_NOFOLLOW` and the rename is performed
relative to that handle (`dir_fd`), so the write lands in the directory that was
checked or is refused. If the directory is not a plain directory at that moment the
write raises rather than following the link. The pre-write path check also rejects
symlink/junction components in the final name and in ancestor directories (except
the platform temp-dir path). This narrows but does not eliminate TOCTOU races on
POSIX; the residual window is documented below.

Rejecting is safer than resolving. Following the link leaves a
time-of-check/time-of-use window that cannot be closed portably, and an attacker
who controls the link controls where the write lands. Reading through a link
(`lint`, `verify`, `inspect`) remains allowed; only the write is dangerous.

The temp-directory exemption ignores a link in the *system* prefix, because macOS
resolves `/tmp` through `/private/tmp` and refusing every cassette there would break
an ordinary setup. It is keyed on the platform's canonical temp path, not on what a
path resolves to, so a symlink an attacker creates that happens to point at the temp
directory does not inherit the exemption.

**Platform limits, stated rather than implied.** The handle-bound rename is POSIX
only; Windows does not support `dir_fd` for `os.rename` and falls back to
`os.replace`. The cross-platform pre-check rejects a symlinked/junction ancestor
that is already present at write time (including a parent swapped to a symlink
before `save()`/scrub begins), but a true TOCTOU race in which an ancestor is
swapped between the pre-check and the final replace remains theoretically open on
Windows. The POSIX path also narrows, but cannot fully eliminate, TOCTOU windows
for ancestor-component swaps or for the final target being replaced between the
in-directory lstat check and rename; these cases require a local attacker with
write access to the cassette path's directory tree. Native runner results for the
matrix are recorded per platform; a platform that was not executed is not claimed.

## Secret classification is derived, and edits are detected

Whether a request carries a credential decides whether it may be recorded
*without* a replay key. That decision is never taken from a value a caller
supplies.

`RequestIdentity.secret_bearing` is a read-only property computed from the
request that was actually captured:

- the **decoded URL userinfo** (F-48-01), set by `request_identity` from the URL
  it parsed;
- any **credential header** (`Authorization`, `Proxy-Authorization`, `Cookie`,
  and the configured credential patterns), which are excluded from the digest and
  so are themselves evidence that a credential existed;
- a caller-supplied `declared_secret_bearing`, honoured **only in the stricter
  direction** — it can never make a request look safer.

These are ORed. Unknown or ambiguous classification fails **closed**: anything
that cannot be ruled out stays secret-bearing, and a secret-bearing request is
refused on the unkeyed path before anything is written.

### What changed in Phase 4.11 (F-48-02)

The flag used to be a `compare=False` dataclass field. A caller could do

```python
forged = dataclasses.replace(identity, secret_bearing=False)
```

and get an object that compared *equal* to the genuine one while claiming the
request was safe. Recording a `https://alice:pw@host/` request with it went to the
unkeyed path, and a second caller could then be served the first caller's
response. The audit rated reachability low — it needed an importable internal and
an undocumented keyword — but the disclosure was another tenant's data, so the
guarantee, not the convenience, was the problem.

Three layers now apply:

1. **the field is gone.** `secret_bearing` is a property with no setter;
   `replace(..., secret_bearing=False)` raises `TypeError`.
2. **a tamper-evident seal.** Every identity seals its credential evidence at
   construction, and `dataclasses.replace` re-runs `__init__`, so the incoming
   seal is folded into the new one. A post-construction edit of the evidence makes
   `identity.tampered` True, and a tampered identity is treated as
   secret-bearing.
3. **a request cross-check.** `record` compares the identity against the request
   that will actually be written. A userinfo URL there is evidence no identity
   field can erase, so the two disagreeing refuses the record.

### The honest boundary

The seal is a detector, not a proof of authenticity. It is a plain SHA-256, not an
HMAC, because a process-local secret would give false confidence against the
same-process adversary it targets. A caller who reads this source can recompute
the seal over edited evidence and reach a consistent object.

That residual is an **information-theoretic** limit rather than an oversight: once
`credential_userinfo`, `declared_secret_bearing` and the headers are all cleared,
the forged identity is byte-identical to one for a genuinely credential-free URL,
so no derived property can recover the truth. It can only be *detected*, which is
what the seal does.

Consequently the security boundary is stated in terms of who the adversary is:

| Adversary | In scope? |
| --- | --- |
| A normal caller using documented API | yes — the guarantee holds |
| A caller using undocumented but importable internals (`replace()`, `identity=`) | yes — detected by the seal, refused |
| A caller who recomputes the seal after reading this source | **no** — this is code execution inside the trust boundary; it is equivalent to editing the library |
| A malicious adapter or plugin | no — a plugin runs arbitrary code in-process and can call `record` with a forged request directly |

Nothing above weakens the F-48-01 guarantee (URL userinfo participates in the
keyed identity) or F-48-03 (a key cannot repair a legacy cassette): those remain
enforced and independently tested.
