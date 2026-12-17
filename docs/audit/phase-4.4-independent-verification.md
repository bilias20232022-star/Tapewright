# Phase 4.4 — Independent Adversarial Verification

**Status:** audit-only. No production code, commit, tag, or PR metadata was changed by this review.

**Bottom line:** the commit that the Phase 4.3 report describes (`206c790`, claimed parent `386e460`, 46/46 mutations, 1308 tests) **does not exist in this repository**. The report was written against a tree that was never pushed and is not reachable from any ref, pull request, or object. The audit was therefore performed against the only reachable remediation commit, `386e460`, and **the verdicts below apply to `386e460`, not to `206c790`.**

---

## 1. Identity verification

| Item | Expected by the report | Measured |
|---|---|---|
| Target commit | `206c790` | **does not exist** |
| Target parent | `386e460e3cefa43d4b2ef08931478bb8166192ff` | `386e460` is a real commit, but it is the *head*, not a parent |
| Original PR base | `2cfcd18` | matches `main` |
| Audited SHA | — | **`386e460e3cefa43d4b2ef08931478bb8166192ff`** |
| Audited commit's parent | — | `b8e733d1fb3db1b8f10b0bb0c1aca4c22dcca056` |
| Current branch (this workspace) | — | `arena/fb343ba1-my-project` @ `2cfcd18` |
| `main` SHA | — | `2cfcd18ef002b8558d87096fa3a629221a905417` (has **not** advanced) |
| Merge base (`386e460`, `main`) | — | `2cfcd18ef002b8558d87096fa3a629221a905417` |
| `release/0.2.2-remediation` | — | points to `386e460` |
| Commits ahead of `main` | — | 20 (open PR #10) |

### 1.1 `206c790` is absent, not merely unreferenced

Verified by four independent channels:

1. `git rev-parse 206c790^{commit}` → unresolvable.
2. `git verify-pack -v` over all three pack indexes in the object database → no prefix match.
3. `git fsck --lost-found --dangling --unreachable` → no output (nothing unreferenced is hiding).
4. GitHub REST `GET /repos/.../commits/206c790` → **HTTP 422**.

`git ls-remote origin` lists every remote ref; the only remediation ref is `refs/heads/release/0.2.2-remediation` = `386e460`.

### 1.2 The report's specific numbers do not match `386e460`

| Claim in the Phase 4.3 report | Measured at `386e460` |
|---|---|
| 1308 passed / 4 skipped | **1209 passed / 4 skipped** (clean clone) |
| 46/46 mutations | **36 mutations are defined**; 36/36 detected |
| "Acceptance scenarios A–E" | no such scenarios exist in the tree |
| Basic-auth shape detector | **no such code exists** |
| HTTPX identity = method·scheme·host·port·path·query·headers·body | **`{method, path, body}` only** |
| `set_mode` waits for admission leases, flips under a lock | **no lock, no leases** (see §4) |
| `e914a48` is not an ancestor of the remediation commit | **it is** an ancestor of both `386e460` and `main` |
| "Other environment sees `release/0.2.2-remediation@386e460`" | this is the **correct** observation |

The report also states `e914a48` "is a merge of PR #7 and is not an ancestor of the remediation commit." PR #7 is real and `e914a48` is its merge commit, but the ancestry claim is false — `e914a48` is on `main`'s history and therefore on `386e460`'s.

**Conclusion:** the report describes roughly +99 tests and +10 mutations over what is reachable, plus at least two subsystems that do not exist. Either `206c790` is an unpushed local commit, or the report describes an aspirational rather than an actual state. Either way **`206c790` cannot be audited**. A Git bundle or `git format-patch` of the exact commit is required before any code-level claim about it can be evaluated.

---

## 2. Independent reproduction at `386e460`

Fresh `git clone --no-hardlinks`, fresh `python3 -m venv`, `pip install -e '.[dev]'`. No implementation-agent environment, cache, or probe was reused.

| Check | Result |
|---|---|
| `pytest` full suite, clean clone | **1209 passed, 4 skipped** |
| wheel + sdist build | success (`tapewright-0.2.2{.whl,.tar.gz}`) |
| `twine check --strict` | **PASSED** both |
| suite against installed wheel | **1197 passed, 3 skipped** |
| suite against extracted sdist | **1205 passed, 8 skipped** |
| `ruff check src tests examples` | pass |
| `ruff format --check src tests examples` | pass (78 files) |
| `mypy` (strict config) | pass, 14 files |
| mutation gate | **36/36 detected**, working tree byte-identical afterwards |
| `tapewright verify` + `lint --fail-on any` on repo cassettes | pass |
| skip audit `--strict` | **exit 1** — see §2.1 |
| Python | 3.11.2 only (3.10 not available in this sandbox) |
| Platform | Debian 12, Linux 6.1, x86_64, 2 cores |

The `1308` figure is not reproducible from any reachable tree. The repository's own `docs/audit/phase-4.1-remediation.md:205` records **1209 passed, 4 skipped**, which matches this audit exactly.

### 2.1 The skip audit fails — but not because of this commit

`scripts/check_p0_skips.py report.xml --strict` exits **1** with
`[UNEXPECTED] tests/test_transport.py::test_live_grok_roundtrip`.

Reproduced identically at `4598f0f`, so it predates this work. The cause is a structural inconsistency: `scripts/skip_audit_inventory.py:430` declares the suite (`"Live-API check, skipped unless TAPEWRIGHT_LIVE_TEST=1."`) but the allowlist has no per-test entry for `test_live_grok_roundtrip`.

The report's claim that "skip audit passes" is **not reproducible** on a clean Linux environment. The docs acknowledge the oddity but do not fix it, and the "0 unexpected" line quoted in `phase-4.1-remediation.md` is not what a strict run produces here.

---

## 3. N6-R1 — credential redaction and replay ambiguity

**Verdict: PARTIALLY FIXED.** The marker mechanism is sound and fails closed where it fires. It fires far too narrowly.

### 3.1 What is genuinely fixed

- The per-interaction `sensitive_key_unkeyed` marker is written only when `True`, round-trips through `to_dict`/`from_dict`, and is *carried through* `scrubbed()` so `Cassette.load` cannot erase it on read.
- `Cassette.next_interaction` refuses a marked interaction **before** advancing the cursor and before `self._used.add(...)`.
- `record()` refuses **before** appending to `_pending`, before `_dirty`, and before `_autosave()`.
- `assert_replay_safe` is called at `grok.py:306`, ahead of the cursor.
- Keyed mode (HMAC-SHA256 over the *unredacted* request) genuinely separates credentials; the raw secret does not reach the cassette, provenance, logs, or exception text.
- Wrong key, missing key, and key rotation all fail closed as a `CacheMissError`, never a silent success.
- Exception messages and `lint` output contain no credential.

### 3.2 The defect: partial redaction is never "load-bearing"

`core.py:145` decides ambiguity with:

```python
return original != redacted and redacted.strip() == _REDACTION_MASK
```

That is true **only when the entire leaf became `[REDACTED]`**. The redactor, however, masks credentials *inside* URLs and prose:

```
"https://api/x?api_key=AAA"        -> "https://api/x?api_key=[REDACTED]"
"https://user:pw@api/x"            -> "https://[REDACTED]@api/x"
"https://api/x#SECRET"             -> "https://api/x#[REDACTED]"
```

None of these satisfy `redacted.strip() == "[REDACTED]"`, so `_load_bearing_unkeyed` returns `False`, the marker is never written, `record()` never refuses, `next_interaction` never refuses, and `lint` never warns. The docstring's rationale — "a secret inside a longer sentence is not load-bearing because the surrounding text still distinguishes the request" — does not hold for a URL, because the *entire* distinguishing component was the secret.

Measured (`probes/p13_doc_claims.py`):

| credential shape | record refused? | keys for AAA vs BBB differ? |
|---|---|---|
| `?api_key=AAA` | no | **no** |
| `?api_key=AAA&x=1` | no | **no** |
| `https://user:AAA@host` | no | **no** |
| `https://host#AAA` | no | **no** |
| nested-encoded URL | no | **no** |
| double-encoded URL | no | **no** |
| URL inside prose | no | **no** |
| whole-value leaf (`{"X-Api-Key": "AAA"}`) | **yes** | n/a |

### 3.3 End-to-end silent wrong answer (`probes/p6_collision_e2e.py`)

```
record  api_key=AAA   -> no refusal; stored request has ?api_key=[REDACTED]
replay  api_key=BBB   -> key identical (5600fbb37cb8081c)
                      -> SERVED {'answer': 'RESPONSE-FOR-TENANT-A'}
                      -> cursor advanced to 1 of 1
```

No exception. Success status. This is precisely the F-07/F-08 failure mode the README says is refused ("**Tapewright refuses instead**", README:406).

### 3.4 Legacy cassettes replay across credentials, and lint says `ok`

A faithfully reconstructed pre-marker cassette (`probes/p12_legacy_faithful.py`) whose URL credential was masked replays a *different* credential without error. `tapewright lint` and `lint --fail-on any` both print `ok` and exit 0 (`probes/p17_lint_legacy_url.py`).

This contradicts README:448 — "A cassette recorded before 0.2.3 that masked a whole value is reported". `_looks_redacted_unkeyed` (`cli.py:403`) has the same whole-value-only predicate, so the migration path the docs promise is silent for URL credentials.

`ambiguous_keys()` is also blind for this shape when storage did distinguish — see §3.5.

### 3.5 Lint cannot see the collision it is supposed to report

Recording two interactions with `?api_key=AAA` and `?api_key=BBB` yields **identical cache keys and byte-identical stored requests**. `ambiguous_keys()` groups by `stable_json(interaction.request)`, so the two collapse into *one* distinct request and the "N cache keys match more than one distinct request" warning never fires. Measured: `lint` exit 0, only an unrelated "no provenance" warning (`probes/p8_lint_blind.py`).

The monitoring mechanism therefore cannot detect the attack it was built to surface.

### 3.6 Documented-but-false safety property

`docs/security.md:274` and README:425 restate "two runs with different rotated keys fingerprint identically: **rotating a key does not invalidate a cassette**". In keyed mode `request_key` returns `keyed_fingerprint(key, ...)`; rotating the key changes every cache key and invalidates every cassette. This is documented as unchanged behaviour and is not. It is a documentation defect, not an exploit, but teams will plan key rotation on it.

---

## 4. HTTPX request identity — independent protocol audit

**Verdict: SEVERELY DEFECTIVE. The claimed identity tuple is not implemented.**

The report claims `method · scheme · host · port · path · query-pairs · allowlisted headers · body`. The implementation (`httpx_adapter.py:97`) is:

```python
request_key = {"method": request.method, "path": path, "body": body}
```

There is no scheme, host, port, query, header allowlist, or query canonicalization anywhere in the module. Host, query string, and every header are **not even stored** in the cassette.

### 4.1 Cross-origin collision (`probes/p1`, `p3`)

Record `POST https://alpha.example/v1/responses`; replay `POST https://beta.evil.example/v1/responses` → **SERVED the response recorded for alpha**.

Two requests differing in host, query (`?tenant=A` vs `?tenant=B`) and `x-tenant-id` produce **one** cache key.

### 4.2 Header identity, proven against a real server (`probes/p10`)

A deterministic local HTTP server returns different bodies per header. Record with `x-account-id: ACCOUNT-A`; replay with `x-account-id: ACCOUNT-B` and `accept-language: fr` →

```
reply: DATA-FOR-ACCOUNT=ACCOUNT-A|LANG=en|RANGE=-
```

No allowlist exists, so the question "what happens when a response-affecting header is absent from the allowlist" has the worst possible answer: every header is absent, and every header-insensitive collision is exploitable. There is **no test** in `tests/test_httpx_adapter.py` that varies host, origin, query, or any header.

### 4.3 Query canonicalization

No canonicalization is implemented at any layer. At the `grok` layer the query is opaque text inside `base_url` and is exact-match: `a=1&b=2` vs `b=2&a=1` are distinct; `a=1&a=1` vs `a=1` are distinct; duplicate-value order is preserved (`probes/p15`). No pair-sorting collision exists because no sorting exists. The report's description of a "query-pairs" component is fiction.

### 4.4 Adapter consistency

| adapter | identity inputs |
|---|---|
| `GrokClient._post` (`grok.py:298`) | `{path, body}`, plus caller-supplied `extra` key parts |
| `HttpxRecorder.handle_request` | `{method, path, body}` |

`key_for(..., headers=...)` supports headers, but **no production call site passes them** — `grok.py:299` and `httpx_adapter.py:98` both omit the argument. `_UNKEYABLE_HEADERS` excludes `authorization` and `proxy-authorization` from identity by design. `Cookie`, `Accept`, `Accept-Language`, `Content-Type`, `Content-Encoding`, `Range`, and conditional headers are neither allowlisted nor excluded — they simply never reach the key.

Neither adapter consults `assert_replay_safe` consistently: `GrokClient` does; `HttpxRecorder` does not.

---

## 5. Replay cursor corruption (new, high severity)

`core.py:787` advances the cursor *before* comparing keys:

```python
self._cursor = index + 1
if recorded.cache_key != cache_key:
    raise CacheMissError(...)
```

A cache **miss permanently consumes a recorded interaction**, and the corrupted cursor persists for the `Cassette` object's lifetime (autosaved immediately in record mode).

`probes/p2_cursor_consume.py`, two recorded interactions:

```
before miss : used=0 total=2
miss        : CacheMissError (correct)
after miss  : used=1 total=2      <-- consumed by the miss
replay #1   : CacheMissError      <-- the CORRECT request is now rejected
```

Consequences: any test that probes for an unrecorded call silently destroys the next recording, producing cascading false failures that look like cassette corruption. In reply to the audit brief's explicit question — *"Verify that replay refusal does not consume the cassette interaction"* — the answer for `ReplayKeyRequiredError` is **yes, it does not** (that check is correctly ordered), but for ordinary `CacheMissError` the answer is **no, it does**.

---

## 6. ToolLedger concurrency and linearizability

**Verdict: the report's description is fabricated; the actual guarantee is narrower than claimed.**

There is **no admission lease, no admission counter, and no lock in `set_mode`**. `grep -rn "lease\|admission\|in_flight\|admit" src/` returns nothing. `set_mode` (`core.py:1076`) is a plain `self._mode_epoch += 1; self._ledger = None` with no synchronisation.

The real protections are:

- an **epoch check performed before the tool body starts** (`_assert_not_stale` under `self._lock`);
- `next_interaction`-style ordering for the ledger cursor (cursor advanced only on a matched entry).

### 6.1 Deterministic proof the transition does not wait (`probes/p9`)

An `Event`-controlled tool body is admitted while live, then held running; `set_mode("replay")` is called from the main thread.

```
set_mode('replay') RETURNED while the live tool body was still running.
  tape.mode now          : replay
  live body still active : True
  side effect recorded   : ['BODY-EXECUTED']
```

The claimed invariant — *"the transition cannot complete while a prohibited live execution remains active"* — **does not hold**. A live side effect is in flight while `tape.mode == "replay"`.

### 6.2 The repository's own concurrency test does not test what it claims

`tests/test_tool_ledger_mode_safety.py::test_concurrent_calls_never_execute_live_during_replay` starts four threads, **never calls `set_mode`**, and swallows `StaleLedgerError` and `TapewrightError`. The tape is already in replay mode before the threads start, so the test does not exercise the race its name describes. No test anywhere calls `set_mode` concurrently with a tool call. The mutation `F11-01` is nevertheless genuinely killed (4 targeted failures), because the stale-handle path is separately covered.

### 6.3 Cases that are correctly handled

Sequential stale-handle refusal, reverse direction, per-tape epoch isolation, directly-constructed ledgers, lease-style lock release on exception in `_execute`/`_record`, and exception text redaction all behave correctly. The ledger cursor advances only on a matched entry, so it does not share the `Cassette` cursor defect.

---

## 7. Basic authentication and SEC-1

**Verdict: NOT IMPLEMENTED.** The report claims a shape detector requiring Base64 to decode to `user:password`. No such detector exists — there is no `base64`/`b64decode` call outside the JWT comment and no `Basic` literal in `src/`.

Measured (`Authorization: Basic dXNlcjpwYXNz`):

| input | redacted? |
|---|---|
| string `"Authorization: Basic dXNlcjpwYXNz"` | **no** |
| string `"Proxy-Authorization: Basic dXNlcjpwYXNz"` | **no** |
| string `"basic dXNlcjpwYXNz"` | **no** |
| string `"dXNlcjpwYXNzd29yZA=="` | **no** |
| `{"Authorization": "Basic ..."}` (dict) | yes, via the sensitive-*name* allowlist |
| `{"X-Anything": "Basic ..."}` | **no** |

Practical impact: Basic credentials are protected only when they arrive as a *dict value under a recognised header name*. Embedded in a string, a serialized payload, a URL, or a non-standard header, they are not redacted. Conversely, because no shape detector exists, there are no false positives and no leakage from the detector — the report's "leaks credentials / excessive false positives" questions are moot.

`Proxy-Authorization` is covered only by the name allowlist, not by any value-shape rule, and is explicitly excluded from request identity.

---

## 8. Lint contract and documentation

Measured at `386e460`:

| invocation | exit | behaviour |
|---|---|---|
| `lint <clean>` | 0 | `ok <path>` |
| `lint --fail-on error` (default) | 0 on warnings, 1 on errors | matches contract |
| `lint --fail-on any` | 1 on any warning | matches contract |
| marked unkeyed interaction | 1 | **error**, printed to stdout, secret not disclosed |
| `ambiguous_keys()` collision | 1 (warning) — but **only when stored requests differ** | silent for URL credentials (§3.5) |
| legacy whole-value mask | 0 with warning | correct |
| legacy URL mask | **0, `ok`** | **wrong** (§3.4) |
| malformed cassette | 1, message on stderr | correct |
| keyed cassette, wrong/missing key | cache miss, no secret leaked | correct |

Exit-code semantics are implemented correctly (`cli.py:527`). The failure is coverage, not policy.

### 8.1 Documentation vs measured behaviour

| claim | source | measured |
|---|---|---|
| "distinct credentials never collide" | README:425 | false for every URL/prose shape |
| "Tapewright refuses instead" | README:406 | false for URL shapes |
| "a cassette … that masked a whole value is reported" | README:448 | false; lint prints `ok` |
| "rotating a key does not invalidate a cassette" | docs/security.md:274 | false in keyed mode |
| 1308 tests / 46 mutations | phase-4.3 report | 1209 / 36 at `386e460`; `206c790` absent |
| skip audit passes | phase-4.3 report | exit 1 (`test_live_grok_roundtrip`) |

`lint` also does not distinguish "no policy violations found" from "integrity verified" or "replay safety established": a cassette that provably replays the wrong credential is reported `ok`. The four guarantees remain conflated.

---

## 9. Mutation gate audit

36 mutations are defined in `scripts/mutation_check.py` (not 46). Independent run on an isolated clone with its **own** virtualenv: **36/36 DETECTED**, working tree byte-identical afterwards (`git status --porcelain` empty, tree `1ebcfb30`).

> Methodological note: a first attempt reused a copied venv whose editable `.pth` still pointed at the source clone, so mutations were applied to a tree nothing imported and 35/36 appeared undetected. That run was discarded. The valid run rebuilt the venv inside the mutated checkout.

| id | behaviour changed | suite | failures |
|---|---|---|---|
| N1-01 | credential-bearing key → field name | `test_n1_n2_redaction.py` | 9 |
| N2-01 | stop masking nested-URL userinfo | same | 2 |
| N2-02 | stop masking opaque fragment | same | 3 |
| N3-01 | recompute checksum in place | `test_cassette_recovery.py` | 1 |
| N4-01 | sign with stale checksum | same | 4 |
| N4-02 | sign a non-cassette | same | 1 |
| N6-01 | serve a load-bearing unkeyed interaction | `test_replay_key_fail_closed.py` | 2 |
| N6-02 | record load-bearing without a key | same | 2 |
| N6-03 | request guard passes everything | same | 1 |
| F11-01 | stale ledger executes | `test_tool_ledger_mode_safety.py` | 4 |
| N5-01 | widen openai exclusion | `test_openai_version_boundary.py` | 1 |
| A-01 | restore 2/2 preview | `test_preview_secret_leak.py` | 12 |
| A-01b | raw dump + blind URL redaction | `test_cli_secret_non_disclosure.py` | 1 |
| A-02 | disable query redaction | `test_query_string_redaction.py` | 33 |
| A-02b | lint goes blind on URLs | same | 33 |
| A-03 | drop consumed-recording condition | `test_replay_completeness.py` | 3 |
| A-04t/j/e, A-04, A-04k | write-path/symlink guards | `test_write_layer_isolation.py`, `test_scrub_symlink_security.py` | 1–2 each |
| F-01a/b/c, F-09a–j | unidiff path + transaction guards | `test_unidiff_*` | 1–24 each |
| F-06a/b | quadratic regex / skip long input | `test_redact_complexity.py` | 15 / 3 |

All are killed by a *targeted* suite (`min_failures` is enforced), so unrelated failures are not being counted. **However, the gate's coverage is the gate's own blind spot:** no mutation targets (a) the `redacted.strip() == _REDACTION_MASK` predicate in `_redaction_is_load_bearing`, (b) the `{method, path, body}` tuple in `httpx_adapter`, (c) the cursor advance in `Cassette.next_interaction`, or (d) any `set_mode` synchronisation. These are exactly the regions this audit found broken. A mutation gate proves the tests can fail; it does not prove the properties are covered.

---

## 10. Packaging and compatibility

| item | result |
|---|---|
| wheel contents | 14 modules + `py.typed` + dist-info; no tests, no docs |
| `py.typed` | present in wheel, declared in `package-data` |
| sdist contents | source + tests (54 entries) + docs + `MANIFEST.in` |
| runtime dependencies | **none** (`dependencies = []`); `httpx` optional under `[live]` |
| `twine check --strict` | PASSED wheel and sdist |
| suite vs wheel | 1197 passed, 3 skipped |
| suite vs sdist | 1205 passed, 8 skipped |
| CLI | `tapewright {inspect,verify,lint,tools,diff,sign,scrub,recover}` functional |
| Python 3.11 | verified |
| Python 3.10 | **not verified** (no interpreter in this sandbox) |
| Windows / macOS | **not verified** (Linux only) |

No undeclared or platform-specific dependency was introduced. Windows/macOS claims in the repo's CI docs are out of scope for this audit and are **not** re-asserted here.

---

## 11. New-vulnerability search

| area | result |
|---|---|
| cross-tenant replay | **exploitable** — §4.1, §4.2, §3.3 |
| cache-key collision | **present** for URL/prose credentials, and cross-origin in `HttpxRecorder` |
| authentication confusion | `authorization`/`proxy-authorization` excluded from identity by design; no call site passes headers |
| secret disclosure | none found in cassette, provenance, cache key, logs, exceptions, lint, or mutation diagnostics |
| URL parsing inconsistency | redactor and identity disagree about what a URL credential is — root cause of §3 |
| replay cursor corruption | **present** — §5 |
| cassette integrity bypass | **not found**; F-03/F-04 hold (§12) |
| path traversal | `_safe_name` restricts to `[alnum-_.]`; no traversal found |
| symlink / filesystem races | guarded by `_reject_unsafe_write_path` over every ancestor; junction branch present |
| unsafe exception serialization | tool errors redacted via the same policy; verified non-leaking |
| denial of service | 64 MiB `Cassette.load` cap; redaction has a non-quadratic path (F-06 killed by mutation) |
| compatibility regression | `fingerprint_version` absent→legacy, unknown→hard error; correct |
| key rotation | fails closed as a cache miss — but contradicts the docs (§3.6) |

---

## 12. Status of the Phase 4.3 findings

| Finding | Status at `386e460` | Evidence |
|---|---|---|
| **F-02** secrets as dict keys | **FIXED** | N1-01 killed by 9 tests; key text masked wholesale, paths use `<redacted-key>` |
| **F-03** `sign --check` vs `verify` | **FIXED** | both exit 1 on tampered body and agree; `CORRUPT` distinguished from `FORGED` (`probes/p16`) |
| **F-04** `scrub` laundering | **FIXED** | scrub refuses, exit 1, file byte-identical, `verify` still fails (`probes/p16`) |
| **F-07 / F-08** credential collision | **PARTIALLY FIXED** | keyed mode correct; unkeyed mode collides for every URL/prose shape (§3.2–3.3) |
| **F-10** tool-exception replay | **FIXED** | replayed error reproduces the model-visible text |
| **F-11** stale ledger | **PARTIALLY FIXED** | sequential stale handle refuses; `set_mode` does not wait for in-flight live work (§6.1) |
| **N6** replay-ambiguity refusal | **PARTIALLY FIXED** | marker path sound and correctly ordered; predicate too narrow; lint blind |
| **N1/N2** key & nested-URL masking | **FIXED** | mutations killed |
| **SEC-1 / Basic auth** | **NOT IMPLEMENTED** | no detector exists |
| **HTTPX identity** | **NOT IMPLEMENTED AS CLAIMED** | `{method,path,body}` only |

---

## 13. Severity-ranked findings

| ID | Sev | Path | Reproduction | Impact | Required remediation |
|---|---|---|---|---|---|
| **A-4.4-01** | Critical | `httpx_adapter.py:97` | `probes/p1`, `p3`, `p10` | A request to **any** origin/path/query/header set replays another's recorded response. Cross-tenant data exposure. | Key on `(scheme, host, port, path, sorted query pairs, allowlisted headers, body)`; store them; add header/host mutations; refuse, don't guess. |
| **A-4.4-02** | Critical | `core.py:145` | `probes/p6`, `p13`, `p12` | Unkeyed replay serves the wrong tenant's response for **any** URL/prose credential, silently, exit 0. | Detect *component-level* redaction (URL authority, query value, fragment), not whole-leaf equality; mark and refuse. |
| **A-4.4-03** | High | `core.py:787` | `probes/p2` | A cache miss destroys a recorded interaction; the correct request is then rejected. | Compare `cache_key` **before** `self._cursor = index + 1`. |
| **A-4.4-04** | High | `cli.py:403`, `ambiguous_keys` | `probes/p8`, `p17` | `lint` prints `ok` for cassettes that provably replay the wrong credential; the documented migration path is silent. | Apply the same component-level predicate; add URL-shape fixtures; make `ok` mean what README claims. |
| **A-4.4-05** | Medium | `core.py:1076` | `probes/p9` | `set_mode` completes while a live tool body is mid-execution; `tape.mode` reads `replay` during a live side effect. | Either implement the claimed lease/admission, or document the narrower guarantee and enforce a re-check after `body()`. |
| **A-4.4-06** | Medium | `docs/security.md:274`, README:425/448 | §3.6, §8.1 | Docs promise properties the code does not hold (rotation invariance, refusal, lint reporting). | Correct the docs to measured behaviour; do not ship claims ahead of code. |
| **A-4.4-07** | Medium | `test_tool_ledger_mode_safety.py` | §6.2 | The named concurrency test never calls `set_mode`; it cannot fail for the reason it claims. | Add an `Event`-controlled deterministic test that fails when epoch checking is removed. |
| **A-4.4-08** | Low | `cli.py:403` | §2.1 | Skip audit cannot pass on a clean Linux run; "0 unexpected" is not reproducible. | Add the per-test allowlist entry or fix the suite's structural mismatch. |
| **A-4.4-09** | Info | — | §1 | `206c790`, 1308 tests, 46 mutations, Basic-auth detector, and the HTTPX identity tuple describe a tree that does not exist here. | Publish the exact commit or withdraw the claims. |

---

## 14. Verdicts

### PR decision — **REQUEST CHANGES**

Not `DO NOT MERGE`, because F-02/F-03/F-04/F-10 and the N1/N2 work are real, independently verified, and mutation-backed, and because the blocking defects are narrow and locatable. Not `APPROVE`, because A-4.4-01 and A-4.4-02 are silent cross-tenant wrong answers in the library's core promise, and A-4.4-03 corrupts state on an ordinary miss.

Merge-blocking: **A-4.4-01, A-4.4-02, A-4.4-03, A-4.4-04.**

### Release decision — **NOT RELEASE READY**

The package publishes claims (`distinct credentials never collide`, `Tapewright refuses instead`) that this audit falsified with a nine-line reproduction. `twine check` cannot see that; a security review can.

---

## 15. Unverified areas

- `206c790` — cannot be evaluated; absent from every reachable ref, pack, and the GitHub API.
- Python 3.10 (no interpreter available) and 3.12/3.13.
- Windows and macOS: junction handling, `os.replace` semantics, and the reparse-point branch were reviewed by code inspection and killed only by POSIX-runnable mutations.
- Remote CI results (GitHub Actions) were not re-run.
- The `openai` boundary (`N5-01`) was checked only through its mutation and unit suite.
- Timing-side-channel behaviour of redaction on adversarial inputs beyond the F-06 complexity tests.

---

## 16. Evidence index

Probes are reproducible from `/tmp/audit/probes/` against `386e460`: `p1` cross-origin, `p2` cursor corruption, `p3` identity tuple, `p6`/`p12` credential collision, `p8`/`p17` lint blindness, `p9` `set_mode` mid-execution, `p10` header server, `p13` shape matrix, `p16` integrity chain.

Environment: Debian 12, Linux 6.1.158, x86_64, 2 vCPU, Python 3.11.2.
