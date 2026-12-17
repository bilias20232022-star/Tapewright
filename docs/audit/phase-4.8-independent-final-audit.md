# Phase 4.8 — Independent Final Adversarial Audit

**Auditor role:** independent principal security auditor. The author's totals, mutation
score, reports and conclusions were treated as untrusted claims and re-derived from
behaviour. Claims below are labelled either **[REPRODUCED]** (I ran it myself) or
**[AUTHOR CLAIM]** (accepted only where I could not independently re-derive it).

**Audit date:** 2026-12-13
**Verdicts:** see §16 — **PR: REQUEST CHANGES**, **Release: NOT RELEASE READY**.

---

## 1. Frozen state and fingerprint

The audit was performed against a tree that is **not** commit `386e460`. It is
`386e460` plus the uncommitted Phase 4.7 working-tree edits. Referring to this state
as "`386e460`" would be inaccurate, so all results below are attributed to the
fingerprint, not the commit.

Canonical fingerprint (`P47-AUDIT-V1`):

```
combined = sha256(
    "P47-AUDIT-V1\n"
  + sha256(git diff --binary 386e460)              # 014757b9…e0203e
  + "\n"
  + sha256(manifest "STATUS\tpath\tblobsha256")    # 87651c32…6354
  + "\n"
  + sha256(sorted "path")                          # 537f7f73…7466
)
```

**`b2930227d1029b02276145348820107de1a2d2b25766a5d8d4c911a74e29c373`**

Composition: HEAD `2cfcd18` (squashed single-commit `main`), 34 tracked files differing
from `386e460`, 33 untracked files, **139 files** total. The same fingerprint was
recomputed at the end of the audit and was **byte-identical** — no source, test,
configuration or documentation file was modified during this audit, and no probe
left residue in the tree.

### Integrity note: a real methodological trap I hit

My first mutation run reported ~20 mutations "not detected". This was **my** setup
error, not a library defect: the audit virtualenv had been installed editable from
the byte-identical snapshot at `/tmp/audit48-snap`, so mutating the repository had no
effect on the code under test. After `pip install -e .` from the repository itself,
the same harness reported **60/60**. Anyone reproducing this must confirm
`tapewright.__file__` resolves inside the repository before trusting a mutation
result. I report this because the same mistake would make an auditor declare a
catastrophic false negative — or, in the other direction, a false pass.

---

## 2. Reproduction of the reported Phase 4.7 results

Fresh venv, Python 3.11.2, `pytest 9.2.0`, `httpx 0.29.0`, `openai 3.68.0`,
`ruff 0.17.7`, `mypy 2.4.1`, installed with `-e ".[dev]"`. No author venv, caches,
mutation outputs or installed packages were reused.

| Claim | Author | Independent result | Verdict |
|---|---|---|---|
| Full suite | 1448 passed / 2 skipped | **1448p / 2s** | [REPRODUCED] |
| Snapshot suite (no `dist/`) | 1445 passed / 5 skipped | **1445p / 5s** | [REPRODUCED] |
| Skip audit | 35 suites, 0 unexpected | **35 suites, 0 unexpected** (`check_p0_skips.py --strict`) | [REPRODUCED] |
| Lint / format / types | clean | **ruff, `ruff format --check`, `mypy --strict` clean** | [REPRODUCED] |
| Packaging | `twine check --strict` passed | **PASSED ×2** (wheel + sdist) | [REPRODUCED] |
| Mutation score | 60/60 | **60/60** | [REPRODUCED] (§13 for quality) |
| Skip sites | 3 | 3, identified: `test_packaging.py:82`, `:93`, `test_tools.py:645` | [REPRODUCED] |

The 1448↔1445 delta is entirely `dist/` presence, exactly as the author described. The
`test_tools.py:645` skip is "not a git working tree" and appears whenever the tests are
run outside a checkout.

---

## 3. Request identity — **the headline finding (F-48-01)**

Exercised through real local `http.server` instances with the real attached
`HttpxRecorder`, plus the public `GrokClient`, never by source inspection alone.

### 3.1 Custom headers — good

Ten response-relevant headers (`X-Tenant-ID`, `X-Api-Version`, `X-Feature-Flag`,
`X-Gateway-Route`, `X-Auth-Scheme`, `X-Goog-User-Project`, `X-Organization-ID`,
`X-Region`, `X-Customer-Plan`, `X-This-Header-Did-Not-Exist-When-The-Library-Was-Written`):
**10/10 separated or safely refused**. Tenant A records a response body containing
`ACME-ONLY-DATA`; tenant B is refused rather than served it. Duplicate headers and
reordered duplicates do not collide. Header-name case is normalised (`X-Tenant` and
`x-tenant` are the same header, correctly); header *values* remain case-sensitive.

Canonicalisation matrix (must-separate cases): value case, empty-vs-absent,
whitespace variation, duplicate order, duplicate count — **all correctly distinct**.

Denylist hygiene: the documented floor `IDENTITY_HEADERS` (26) and the denylist
`EXCLUDED_HEADERS` (18) have **no overlap**, so no "always part of identity" header can
be silently suppressed. (There is a vestigial, harmless `"accept-encoding-x": "unused"`
entry; `accept-encoding` itself is correctly treated as identity-relevant because a
server may `Vary` on it.)

### 3.2 Query, origin and **userinfo** — the defect

Query and origin semantics are sound: a real server probe of `/a`, `/a?q=1`, `/a?q=2`
recorded three interactions with three distinct keys. Scheme and port participate.
The single exception is **URL userinfo**, and it is a genuine cross-tenant hole.

**F-48-01 — URL userinfo does not participate in request identity.**

Two URLs that differ *only* in userinfo produce the *same* cache key in both modes:

- unkeyed: `https://alice:pw@h/x` and `https://bob:pw2@h/x` → `c81e728fa0decc90`
- `GrokClient` keyed → `a371c4f810bb`
- `HttpxRecorder` keyed → `f16bd01b017c5290`

Core-level proof: two `record()` calls issued under identities differing only in
userinfo were stored under **one** key, `7eb1e4a5b42fd31b`, twice in one cassette;
`replay(bob's key)` returned `{'who': 'alice'}`.

End-to-end proof against a real server (this is the reproduction that matters):

1. `GrokClient(api_key="shared-team-key", base_url="http://alice:alicepw@127.0.0.1:PORT/v1")`
   records a live response `ALICE-PRIVATE-PAYLOAD`.
2. The server is shut down. The replay client uses a transport that **raises on any
   network use**.
3. `GrokClient(api_key="shared-team-key", base_url="http://bob:bobpw@127.0.0.1:PORT/v1")`
   — a *different proxy credential*, same API key — returns
   **`ALICE-PRIVATE-PAYLOAD`**, offline.

The recorded interaction stores `headers: {}`: the Basic credential that the real HTTP
stack actually sent (`Authorization: Basic YWxpY2U6YWxpY2Vwdw==`) is **not** in the
stored identity, so it contributes nothing to the digest.

**The controlling docstring is false.** `identity.py` (~L232–244) states that the
credential "is covered by the HMAC'd credential component under a replay key instead."
It is not: `_credential_digest_part` HMACs **headers only**, and `to_dict()` omits
userinfo entirely. So the field that documents the safety argument for this exact case
asserts a property the code does not implement.

**Scope and mitigating facts (stated precisely, without inflation):**

- The defect is a **keying** failure, not a disclosure of the credential: userinfo is
  correctly redacted on disk. I verified `s3cretpw` and `alice` are **absent** from the
  cassette file.
- `secret_bearing` is correctly `True` for a userinfo request, so **unkeyed** mode
  refuses with `ReplayKeyRequiredError` and writes nothing. Exposure is confined to
  **keyed** deployments — precisely the deployments whose README advertises tenant
  isolation ("A cassette recorded with a key replays only for holders of that key").
- The **`HttpxRecorder` path escapes incidentally**: httpx materialises userinfo into an
  `Authorization: Basic …` header, which *is* HMAC'd, so bob gets `CacheMissError` with
  the cursor unmoved. That is luck, not design — it depends on a third-party library's
  URL handling. Contrast the two adapters: the recorder is safe by accident, the Grok
  client is unsafe by construction.
- **No regression test exists.** The only userinfo tests in the suite concern
  *redaction*. There is no test that two userinfo-differing credentials separate, which
  is why the mutation gate cannot see this: the gate mutates code that tests cover, and
  this code path has no test to break.

**Required action:** include URL userinfo in request identity as a credential
component (keyed HMAC, distinct domain prefix from the header component), or refuse to
accept a `base_url` carrying userinfo and require proxy credentials through headers.
Either way, add a baseline-plus-difference test (record as alice, replay as bob with
the network disabled) — a "different credential must miss" test is worthless without the
same-credential baseline that proves the fixture actually replays.

---

## 4. Credential identity (§4)

- **Keyless refusal [REPRODUCED].** Recording a Bearer-bearing request with no
  `TAPEWRIGHT_REPLAY_KEY` raises `ReplayKeyRequiredError` **before persistence** — no
  cassette file is created. Correct: an offline oracle is not written.
- **Keyed separation [REPRODUCED].** Alice records, replays and matches; bob (different
  Bearer, no network) gets `CacheMissError` with the cursor still at 0. Basic auth
  behaves the same (`7c43011c0cf2`: alice MATCH, bob miss, cursor 0).
- **HMAC inspection [REPRODUCED].** Domain string `b'tapewright/credential-identity/v1'`
  gives domain separation; per-header-name digests differ; the digest is
  replay-key-dependent (same token, different key → different cache key); it equals
  neither `sha256` nor `md5` of the value (so it is not a bare digest usable as a
  rainbow-table lookup); output is 64 hex characters; five distinct tokens → five
  distinct keys.
- **No secret on disk [REPRODUCED].** With a non-echoing server (an echoing fixture
  creates a false positive by putting the token in the *response body*), the raw token
  is absent from the cassette, stored request headers are only
  `accept / accept-encoding / content-type / host`, and no bare hash appears.
- **Schemes.** Basic, Proxy-Authorization, Cookies and custom schemes are covered by the
  credential-header machinery; `authorization`/`proxy-authorization`/`cookie` are
  excluded from the request digest and represented by the keyed component, which is the
  correct split.

---

## 5. Mandatory reconstruction: the `request_key` credential-header collision regression

I re-derived the Phase 4.7 regression rather than trusting its description.

- Keyed recording with distinct credential headers now yields distinct keys, and a
  wrong-credential replay misses.
- The unkeyed path **excludes** credential headers from the digest (a credential header
  never contributes a stable offline-oracle component) and instead **refuses**:
  `ReplayKeyRequiredError`.
- The specific failure mode — a credential header colliding into the same key so that a
  different credential replays — is **not** reproducible in either mode *through the
  documented API*, because unkeyed refusal removes the only mode in which a
  credential-blind key could be served. The one way I could reach a credential-blind
  keyed match is F-48-01 (userinfo), which is the same class of bug in a different
  request component.

**Verdict: the specific regression is fixed.** But the fix is component-specific rather
than structural — it protects *headers*, and the identical reasoning was not applied to
*userinfo*. That is exactly how F-48-01 survived Phase 4.7.

---

## 6. `secret_bearing` semantics vs the safety decisions it drives (F-48-02)

`secret_bearing` is `compare=False`, so it does not participate in equality, and the
redaction guard honours it blindly.

- `dataclasses.replace(identity, secret_bearing=False)` compares **equal** to the genuine
  object (`compare=False`).
- With `headers=None` the `_differs_under_redaction` guard returns **False**, so
  `t.record(..., identity=forged)` records a userinfo-bearing request **unkeyed**.
- With real credential headers present the guard returns **True** and the forgery is
  rescued.

**Severity LOW / defence-in-depth:** `RequestIdentity` is not in `__all__` and the
`identity=` parameter is undocumented, so this is not reachable from the documented API.
It is nonetheless a real weakening: the field's docstring argues `compare=False` is safe
because the field is "a handling instruction, not a distinguishing component" — true as
far as it goes, but a handling instruction that can be forged is a hazard. Prefer
deriving the flag inside the constructor rather than trusting the caller.

---

## 7. Adapter-wide safety contract call graph

Exercised at the public surface: `HttpxRecorder` (record and replay), `GrokClient`
(`ask`), and core `record`/`replay`/`key_for`.

| Surface | Identity built? | Refuses unkeyed credential | Separates keyed credentials |
|---|---|---|---|
| `HttpxRecorder` | yes (from live request) | yes | yes — including userinfo, **only** because httpx turns it into a Basic header |
| `GrokClient` | yes (from base_url + headers) | yes | **NO for userinfo (F-48-01)**; yes for `api_key` |
| core `record`/`replay` | caller-supplied | yes | yes for headers, **no for userinfo (F-48-01)** |

The contract "no adapter may hold a credential-blind key" holds for credential
*headers* on every surface and fails for userinfo on two of three. The Grok client
builds its own identity instead of deriving it from the outgoing request, and that
duality is where the two surfaces diverge.

---

## 8. Legacy cassette migration and breaking-change safety *(new finding, F-48-03)*

A cassette written before the replay-key change carries `sensitive_key_unkeyed: true`.

- `lint` reports it as an **error** with the correct remedy ("set `TAPEWRIGHT_REPLAY_KEY`
  and re-record") — good discoverability **[REPRODUCED]**.
- Load with no key: **refused**, `ReplayKeyRequiredError`, cursor 0 — good.
- **Load with *any* key set: served.** The guard is
  `if recorded.sensitive_key_unkeyed and replay_key_from_env() is None`. Once *any* key
  is present the ambiguity flag is ignored and the stored, credential-blind
  `cache_key` is served verbatim. The key does not re-derive anything; it merely
  silences the check. So a legacy ambiguous interaction is served to whoever presents
  its stored key, regardless of which credential they hold.

Against that, the README's own migration guidance is correct and prominent ("Re-recording
is the only correct migration: the original credential is gone, so an old file cannot be
fixed"), and `lint` raises an error. **Severity LOW–MEDIUM:** the hazard is real but the
documented path is safe. The mismatch is that the code's guard treats "a key exists" as
"the file is now safe", which is not what the docstring for the flag claims
("the key cannot distinguish it from a request carrying a different credential" remains
true *after* a key is configured). Recommend refusing to serve `sensitive_key_unkeyed`
interactions in keyed mode too, or requiring an explicit
`--accept-legacy-ambiguity` opt-in.

---

## 9. Basic auth short credential `dTpw`

`dTpw` decodes to `u:p` — the 8-character-floor case that previously reached disk.

- Masking matrix, **14/14, 0 mismatches**: `dTpw` → masked to `u:p`; `OnB3` (empty
  username, `:pw`) and `bm9jb2xvbg==` (`nocolon`) correctly **not** masked; scheme case
  variations ×4 masked; whitespace / tab / trailing-space variants masked.
- **No false positives**: `plan`, `auth`, `here`, `data` untouched.
- Lifecycle: `dTpw` absent from the cassette on disk, from `lint` output (exit 0), from
  `scrub` output (absent after), from provenance, and from exception text.

---

## 10. Cursor and first-open concurrency *(methodology corrected)*

My first two stress probes were **invalid** and are disclosed so they are not mistaken
for evidence. `Tapewright.rewind` does not exist (`rewind` is on `Cassette` and is
called internally by `_open`), and **replay is a sequential cursor**: N threads asking
for distinct keys in arbitrary order will legitimately get `CacheMissError`, because
`next_interaction` matches the key at the current index. A test that expects otherwise
is testing a contract the library never offered.

Valid methodology — 8 threads × 100 interactions, **all in the same sequential order**,
a real checksummed cassette:

- interactions served twice: **none**
- total served: **100** = `used` 100 / `total` 100
- errors: 7 `CacheMissError` (threads that lost the ordering race, correctly refused)

Concurrent `Cassette.rewind()` racing three readers: **no exceptions**, cursor stayed
within bounds.

**Verdict: no double-serve, no lost update, no cursor corruption.** A test that merely
observes identical output from several threads would have proven nothing; the
no-double-serve property is what was actually checked.

---

## 11. ToolLedger concurrency

- **Linearisable transition [REPRODUCED].** With a live body in flight,
  `begin_transition()` blocks; observed ordering is `live-body-finished` **then**
  `transition-complete`. The transition never completes underneath a running body.
- **No live body after transition [REPRODUCED].** Documented flow `set_mode("replay")`
  then a fresh `t.ledger()` handle: the recorded body is **not** executed
  (`executed=[]`); the call is answered from the recording.
- **Stale handles refused [REPRODUCED].** A handle obtained before a *second* transition
  raises `StaleLedgerError`.
- **Lease released on body exception [REPRODUCED]** — a failing body does not wedge the
  next transition.

**One usability defect (F-48-04, LOW, footgun not vuln).** `ToolLedger.call()` invoked
*inside* a `begin_transition()` block **deadlocks on the same thread**: `begin_transition`
holds `self._admission` (a non-reentrant `threading.Lock`) and then waits for
`_live_leases == 0`, while `call()` tries to re-acquire the same lock. The `timeout`
cannot fire because the wait is on lock acquisition, not on the condition wait. In
practice `begin_transition` is only used internally by `set_mode`, and calling a tool
from inside a mode change is exactly what the code intends to forbid — so this is
operator-facing, not an API-contract breach. Recommend re-entrancy detection or a
distinct error, since a deadlocked CI job is the failure mode the `timeout` parameter
advertises it prevents.

---

## 12. Deep-nesting and lint robustness (400 / 900 / 5000)

`MAX_NESTING_DEPTH = 200`. The limit is **exact and inclusive**: 200 containers
accepted, 201 rejected.

| Depth | lint exit | traceback | RecursionError |
|---|---|---|---|
| 1, 50, 150 | 0 | no | no |
| 198 *body* (200 with envelope) | 1 | no | no |
| 400 | 1 | no | no |
| 900 | 1 | no | no |
| 5000 | 1 | no | no |
| 20000 | 1 | no | no |

**No traceback and no `RecursionError` at any depth**, up to 20 000. The check runs
before parsing, so a hostile or corrupt cassette is rejected cleanly rather than
crashing the CLI. Note the cassette envelope (request → body) consumes two levels, so a
*body* of 198 is refused even though the raw helper accepts 200 containers; that is a
documentation-clarity point, not a safety defect. Per standing instruction, nothing here
is claimed as a denial-of-service weakness.

---

## 13. Mutation quality audit (60/60 — quality, not score)

I re-ran all 60 with the corrected interpreter, tree byte-identical before and after,
and for each mutation recorded **which** tests failed and **what kind** of failure.

- **60/60 detected**; every mutation reached its declared `min_failures` floor — no
  mutation was "detected" by a single incidental test.
- Kills are overwhelmingly behavioural assertions, and the assertion *text* is the
  property. Example (P47-01, header capture removed):
  `AssertionError: X-Tenant-ID: 'tenant-B' was served the response recorded for 'tenant-A'`
  across all ten headers — a cross-tenant collision with real account data, not a
  symbol check.
- The mutations that trip an exception rather than an assertion were each checked
  against the mutation's *intent* and are legitimate:
  - `F-09d` "accept a non-regular target such as a FIFO or a directory" → kills
    `test_a_directory_is_refused`, `test_a_fifo_is_refused`. `IsADirectoryError` *is* the
    defect the mutation introduces.
  - `A-04t` symlink replacement → `CassetteError` from the tests named for symlink refusal.
  - `P47-10` (grok identity removed) → `CacheMissError` on the keyed separation tests,
    whose structure includes a same-key baseline, so the miss is meaningful rather than
    vacuous. I verified this test has a baseline: a "different credential must miss" test
    without a same-credential baseline would be worthless, and this one is not.
- Harness hygiene: the working tree is restored after every mutation, and the suite
  distinguishes collection errors / interpreter crashes from detections rather than
  over-reporting.

**One structural limitation of the gate:** it can only detect regressions in code that
tests exercise. F-48-01 survived 60/60 because *no test covers userinfo identity at all*
— the gate cannot fault a path with no assertions. A 60/60 score is therefore evidence
about test quality on covered paths, **not** evidence of a complete safety contract.
This is the single most important meta-conclusion of the audit.

---

## 14. Packaging, portability and release docs

- Wheel and sdist build; `twine check --strict` PASSED ×2 **[REPRODUCED]**.
- `py.typed`, `depth.py`, `identity.py` all present in the wheel (25 files).
- **No mandatory runtime dependencies**: `httpx`/`pytest`/`tomli` are all extras
  (`Requires-Dist: httpx>=0.27; extra == "live"`). `Requires-Python: >=3.10`.
- **Wheel/sdist parity is real, not asserted.** Installing the wheel and the sdist into
  two clean venvs and running the suite from a copy of the tree gives **1447 passed /
  3 skipped for both**, with the *same* three skips (Windows junction, non-git tree,
  live-API opt-in). That is behavioural equivalence of the two artifacts.
- The 1447 vs 1448 difference is again environmental (`dist/` location), not packaging.
- The CLI works from the installed wheel (`tapewright 0.2.2`).
- **Platform claims are not audited.** I ran Linux + CPython 3.11.2 only. The
  Windows/macOS markers and the 3.10 / 3.12 / 3.13 classifiers are **[AUTHOR CLAIM]** and
  I explicitly do **not** endorse them; the suite skips its Windows-only junction test on
  this platform, so that code path is unverified here.

### Documentation defect (F-48-05, MEDIUM — actively misleading)

`README.md` (~L449) still asserts the **pre-Phase-4.7** reasoning:

> "and so is a client that only sets an `Authorization` header: it identifies the caller,
> not the request."

Verified false on both surfaces: a request whose only credential is
`Authorization: Bearer …` raises `ReplayKeyRequiredError` through core `record()` **and**
through the public `HttpxRecorder`. This is precisely the belief Phase 4.7 reversed. A
reader following it will conclude no key is needed and hit a hard failure — or worse,
will not understand why the key is mandatory. The breaking change itself is documented
elsewhere in the same README; this paragraph contradicts it.

---

## 15. New vulnerability search (beyond the specified scope)

| Probe | Result |
|---|---|
| Hand-edit cassette body, keep checksum | `CassetteIntegrityError` on load **and** through `replay()` |
| `verify=False` | loads tampered content by design — a documented trust hole, acceptable only because it is explicit |
| `request_key(identity=None)` legacy fallback | headers still honoured; header A vs B gave **different** keys — no collision |
| Denylist/floor overlap | none — no identity header silently suppressed |
| Query/fragment/port/scheme | distinct keys; only userinfo collides |
| Cursor after wrong-key replay | unchanged; a correct retry still works |
| Legacy ambiguity + any key | served (F-48-03) |
| Same-thread transition deadlock | F-48-04 |

---

## 16. Verdicts

### PR decision: **REQUEST CHANGES**

Reason: F-48-01 defeats the library's own headline promise — "a cassette recorded with a
key replays only for holders of that key" — for any credential carried in URL userinfo,
on the `GrokClient` surface, with a working offline reproduction. It is a keying defect
confined to keyed deployments and has no credential-disclosure component, so it is not a
"do not merge" emergency; but it is a security invariant regression, the code's own
docstring asserts the opposite, and there is no test. The documentation contradiction
(F-48-05) should land with it. F-48-03 and F-48-04 can be follow-ups if tracked.

### Release decision: **NOT RELEASE READY**

Reason: the release claim is "deterministic replay without cross-tenant response
substitution". I demonstrated cross-tenant response substitution, offline, through a
public adapter, using two different proxy credentials. Until that is closed and pinned
by a baseline-plus-difference test, the release claim is not credible — regardless of
1448 passing tests and a 60/60 mutation score, which are both real but measure covered
paths only.

### Severity-ranked findings

| ID | Severity | Component | Reproduction | Impact | Evidence | Required action |
|---|---|---|---|---|---|---|
| **F-48-01** | **CRITICAL** | `identity.py` / `grok.py` / core `request_key` | `GrokClient` with `base_url` userinfo `alice:alicepw`, `api_key="shared-team-key"` records `ALICE-PRIVATE-PAYLOAD` from a real server; server down; second client with `bob:bobpw`, same `api_key`, network-raising transport returns `ALICE-PRIVATE-PAYLOAD` | Cross-tenant substitution in keyed deployments; stored identity has `headers: {}` so the actual Basic credential contributes nothing | keys `a371c4f810bb`, `f16bd01b017c5290`, core `7eb1e4a5b42fd31b` recorded twice, `replay(bob)` → `{'who':'alice'}`; userinfo redacted on disk (`s3cretpw` absent) | Include userinfo in identity as a keyed credential component (distinct HMAC domain), or reject userinfo in `base_url` and require header-based proxy auth; add baseline+difference test |
| **F-48-05** | **MEDIUM** | `README.md` ~L449 | Core `record()` and `HttpxRecorder` with only `Authorization: Bearer …` both raise `ReplayKeyRequiredError` | Reader concludes no replay key is needed; contradicts the breaking-change section in the same file | Both surfaces raise; paragraph states the opposite | Delete/rewrite the `Authorization`-only exemption to match Phase 4.7 |
| **F-48-03** | **MEDIUM** | `core.py` L982 | Legacy cassette with `sensitive_key_unkeyed: true`, any `TAPEWRIGHT_REPLAY_KEY` set → served `ALICE-DATA` | Guard treats "a key exists" as "safe"; still serves a credential-blind key | `lint` errors correctly; keyed replay serves anyway | Refuse `sensitive_key_unkeyed` in keyed mode too, or require an explicit opt-in flag |
| **F-48-02** | **LOW** | `RequestIdentity.secret_bearing` (`compare=False`) | `replace(i, secret_bearing=False)` equals genuine; `headers=None` → guard False → unkeyed record of a userinfo request | Forgery of a handling instruction; not reachable from documented API | `compare=False` equality; guard returns False | Derive the flag in the constructor; do not trust the caller |
| **F-48-04** | **LOW** | `ToolLedger.begin_transition` / `call` | `led.call(...)` inside a `begin_transition()` block hangs on the same thread (non-reentrant `Lock`; `timeout` cannot fire) | Deadlocked CI job — the failure the `timeout` advertises it prevents | Probe hung until externally killed; documented `set_mode` path is safe | Detect re-entrancy and raise, or document the restriction |

### Answers to the 14 required questions

1. **Is request identity complete?** No — URL userinfo is absent (F-48-01). Headers,
   query, scheme, port and body are covered.
2. **Do custom headers separate tenants?** Yes — 10/10 headers, including a header
   invented after the library was written.
3. **Do header ordering/case/duplicates behave correctly?** Yes — name case normalised,
   values case-sensitive, duplicate order and count both distinguished.
4. **Is credential identity sound (Bearer/Basic/Proxy/Cookie/custom)?** Yes for headers:
   keyless refusal before persistence, keyed separation, no secret or bare digest on disk.
5. **Was the credential-header collision regression truly fixed?** Yes for headers; the
   same reasoning was not extended to userinfo, which is how F-48-01 survived.
6. **Does `secret_bearing` justify its safety role?** Partly — correct as an instruction,
   but forgeable and `compare=False` (F-48-02, LOW).
7. **Does every adapter uphold the credential-blindness contract?** No — `HttpxRecorder`
   yes (incidentally), `GrokClient` and core no for userinfo.
8. **Is legacy migration safe?** Documented path yes (`lint` errors, README says
   re-record); the runtime guard is too permissive once a key exists (F-48-03).
9. **Is the short Basic credential `dTpw` contained?** Yes — 14/14 masking, absent from
   disk, lint, scrub, provenance and exceptions, no false positives.
10. **Are the cursor and first-open concurrency-safe?** Yes — 8×100 with no double-serve,
    cursor exactly 100, concurrent rewind safe. (Earlier probes were invalid and are
    disclosed in §10.)
11. **Is ToolLedger concurrency-safe?** Yes for the documented `set_mode` flow
    (linearisable, stale handles refused, leases released); a same-thread
    `begin_transition` deadlock exists (F-48-04).
12. **Is deep nesting robust?** Yes — clean rejection at 400/900/5000/20000, no traceback
    or `RecursionError`; limit exact at 200.
13. **Is the 60/60 mutation score meaningful?** Yes on covered paths — every mutation met
    its `min_failures`, kills are behavioural, exception-kills match intent. But it cannot
    see F-48-01, because no userinfo identity test exists.
14. **Is it packaging- and portability-ready?** Packaging yes (twine ×2, wheel/sdist
    behavioural parity, no mandatory deps). Portability **unverified** — Linux + 3.11.2
    only; I do not endorse the Windows/macOS/3.10/3.12/3.13 claims.

---

## Appendix — audit integrity statement

- No source, test, configuration, documentation or build file was modified during the
  audit; no commits, pushes, tags or publishes were made; no branch was switched.
- Fingerprint `b2930227…` was identical at the start and end of every destructive probe
  and of the full 60-mutation run (which restores the tree after each mutation).
- The audit venv, snapshot, wheels and sdists were installed fresh; no author venv,
  cache, mutation output, probe script or package was reused.
- One false-negative methodology error (editable install pointing at the snapshot) and
  two invalid concurrency probes are disclosed above rather than quietly corrected,
  because an audit that hides its own near-misses is not an audit.

### Fingerprint delta caused by this document

This report did not exist while the audit ran. Writing it adds exactly one untracked
path, so the canonical fingerprint moves from `b2930227…` to `8e848de8…`. The delta is
**only** the new file:

- `git diff --binary 386e460` is still `014757b9…e0203e` — **unchanged**, proving no
  tracked file (source, test, config, docs) was modified;
- tracked-modified count is still **34**;
- untracked count is **34** (was 33, +1 = this file).

Every result in §§2–15 was obtained against `b2930227…`. A re-audit that wants the exact
original manifest should exclude `docs/audit/phase-4.8-independent-final-audit.md` from
the untracked set.
