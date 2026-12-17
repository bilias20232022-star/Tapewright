# Phase 4.10 — Independent Final Security Audit

**Auditor role:** independent principal security auditor. Every author-reported total,
fingerprint and conclusion was treated as an untrusted claim and re-derived from
behaviour. Findings below are labelled **[REPRODUCED]** (I ran it) or
**[AUTHOR CLAIM]** (accepted only where I could not independently re-derive it).

**Audit date:** 2026-12-13 · **Audit-only:** no source, test, documentation or
configuration file was modified; no commit, push, tag or publish was made.

---

## 1. Frozen implementation

| Check | Reported | Independently measured |
|---|---|---|
| HEAD | `2cfcd18` | **`2cfcd18ef002b8558d87096fa3a629221a905417`** ✔ |
| Branch | — | `arena/fb343ba1-my-project` |
| Parent / ancestry | — | **HEAD has no parent** (`HEAD^` fatal): it is a rooted squashed import. `386e460` is a *fetched* commit, **not an ancestor** of HEAD. |
| Tracked changed vs `386e460` | 38 | **38** ✔ |
| Untracked | 39 | **39** ✔ |
| Total files | 145 | **145** ✔ |
| `git diff --binary 386e460` | `0e53695…` | **`0e5369565c682ae8dd692654c3f84d0754d071f2a2cd2e3c53ac34f5fa1510b1`** ✔ |
| Phase 4.9 incremental | 11 modified / 4 added | **11 / 4** ✔ (reconciled in §1.2) |
| Combined fingerprint `4c56a6b6…` | reported | **not reproduced — see §1.3** |
| Source-only fingerprint | `4c56a6b6…` (policy-invalid) | **`5b8d5731…933497` (A410-SRC-V1)** |

**This is not implementation SHA `2cfcd18`.** The audited content is `386e460` plus
39 untracked files and 38 tracked modifications. `2cfcd18` is only the branch tip the
working tree sits on.

### 1.1 Fingerprint policy applied

The reported `4c56a6b6…` mixes a hash of the audit report into the source manifest —
the self-reference problem the brief forbids. I therefore compute a **source-only**
fingerprint excluding **all** of `docs/audit/`:

```
A410-SRC-V1 = sha256(
    "A410-SRC-V1\n"
  + sha256(git diff --binary 386e460)                      # 0e5369565…510b1
  + "\n" + sha256(manifest "M|A\t<path>\t<blob sha256>")   # 81d7a1d7…6cd703
  + "\n" + sha256(sorted source paths)                     # e99b001e…8b41a3
)
```

**`5b8d573103710c656e95eabafc1cd7529d710720b1c81b098bfb53572d933497`**

A file cannot contain its own final hash, so this report's own digest is deliberately
omitted rather than printed stale: its pre-edit draft was `9c3ea16c…3551621` (33 158 B),
which changed the moment I corrected this section. Verify it out of band with
`sha256sum docs/audit/phase-4.10-independent-final-audit.md`.

- Excluded: **all 9** files under `docs/audit/` (reports and closure notes, not source).
- Included: **137** source-manifest files — 38 tracked-changed, 33 untracked
  non-report, plus unchanged tracked files.
- **Tree totals**: 38 tracked changed, 40 untracked (33 source + 7 pre-existing audit
  docs + this report + the Phase 4.9 report), **146** total. Of the 40 untracked, 9 are
  under `docs/audit/`.

**This value covers the tree *including this report*.** The source manifest and
`git diff` were unchanged from the start of the audit to the end, so the number is
stable in the only dimension that matters: **no source, test or configuration file
changed while I audited.** The only movement was untracked report files.

#### Disclosure: my first computation was wrong

My initial script excluded just one report path (`phase-4.9-…`) and produced
`de3a22b9…`, which I briefly recorded. That contradicted the policy I had just stated
("exclude audit reports"), because `docs/audit/` holds 9 files, not 1. I caught the
inconsistency by re-deriving the count against my own prose, discarded the figure, and
recomputed with the correct exclusion set. `de3a22b9…` should not be used.
This is disclosed rather than silently overwritten because an auditor who quietly
corrects their own arithmetic is indistinguishable from one who never checked.

#### Reports hash, recorded separately

| Report | sha256 | bytes |
|---|---|---|
| cross-platform-verification-0.2.2.md | `1af19794…a28dd8a` | 17 906 |
| phase-4.1-remediation.md | `5216e727…44aaec` | 11 997 |
| phase-4.4-independent-verification.md | `d2176110…b0563ea` | 29 441 |
| phase-4.5-remediation.md | `6fdd575d…dfae1fd` | 20 967 |
| phase-4.7-isolation-remediation.md | `b2bf37cf…ace441e7b` | 21 121 |
| phase-4.8-independent-final-audit.md | `1ba18529…dcd99f7` | 31 410 |
| phase-4.9-userinfo-remediation.md | `e1885101…c580f5b5` | 26 514 |
| phase-4.10-independent-final-audit.md (this file) | *cannot be embedded — see note* | — |
| security-closure-0.2.2.md | `dc950538…5663e2d72` | 17 199 |

### 1.2 Reconciling 11/4 with 38/39

Diffed against the byte-identical Phase 4.8 snapshot:

- **11 modified**: `.env.example`, `CHANGELOG.md`, `README.md`,
  `docs/design/replay-fingerprints.md`, `scripts/mutation_check.py`,
  `src/tapewright/{core,errors,identity}.py`,
  `tests/{test_cursor_transaction,test_docs,test_replay_key_fail_closed}.py`
- **4 added (tests)**: `test_legacy_fingerprint_safety.py`,
  `test_userinfo_grok_identity.py`, `test_userinfo_httpx_adapter.py`,
  `test_userinfo_identity.py`
- The 2 further untracked files are the Phase 4.8 and 4.9 **reports** — which is why
  4 added (Phase 4.9) ≠ 39 untracked (cumulative).

**Reconciled exactly.** Source matches the Phase 4.9 implementation described in the
report; I found no reconstruction-from-description and no missing phase.

### 1.3 The reported combined fingerprint does not reproduce

`4c56a6b6…` cannot be regenerated by any canonicalisation I could construct, because
it hashes a manifest that includes the report whose text quotes the hash. I did not
treat this as tampering — `git diff --binary 386e460` independently reproduces
`0e53695…` exactly, and every per-file blob hash matches the Phase 4.9 description —
but **the reported combined fingerprint is unusable as an audit anchor** and should be
retired in favour of `A410-SRC-V1` above.

---

## 2. Independent verification of reported results

Fresh venv `/tmp/a410venv`. **Python 3.11.2, Linux 6.1.158+ x86_64**, pytest 9.2.0,
httpx 0.29.0, openai 3.68.0, ruff 0.17.7, mypy 2.4.1. Installed `-e ".[dev]"`, and I
confirmed `tapewright.__file__` resolves **inside the repository** before trusting any
result (the Phase 4.8 trap: an editable install pointing at a snapshot makes every
mutation invisible).

| Gate | Reported | Independent |
|---|---|---|
| Full suite | 1510 / 2 | **1510 passed, 2 skipped** ✔ |
| ruff | clean | **All checks passed** ✔ |
| ruff format | clean | **85 files already formatted** ✔ |
| mypy strict | clean | **Success, 17 files** ✔ |
| skip audit | 35 suites, 0 unexpected | **0 unexpected** by the project checker ✔ |
| mutation gate | 70/70 | **70/70**, tree byte-identical ✔ |
| twine strict | PASSED ×2 | **PASSED** whl + tar.gz ✔ |
| wheel / sdist | 1507 / 5 | **1507 / 5** ✔ |

### 2.1 The three-test discrepancy — explained, not assumed

The 3 extra skips are:

| Test | Skip reason | Causative variable |
|---|---|---|
| `test_packaging.py::…82` | "no built wheel in ./dist" | `dist/` absent in the copied tree |
| `test_packaging.py::…93` | "no built sdist in ./dist" | `dist/` absent |
| `test_tools.py::645` | "not a git working tree" | `.git/` removed from the copy |

I controlled for each variable rather than accepting the reason string:

| Configuration | Result |
|---|---|
| wheel, no `dist/`, no `.git` | 1507 passed, **5** skipped |
| wheel, **`dist/` restored**, no `.git` | 1509 passed, **3** skipped |
| wheel, **`dist/` + `.git` restored** | **1510 passed, 2 skipped** |
| sdist, `dist/` + `.git` restored | **1510 passed, 2 skipped** |

**Conclusion: the three skips are packaging-context artifacts, not missing
functionality.** With the same filesystem context the installed wheel and sdist reach
*exactly* the source result, skip for skip. Behavioural parity is therefore **better**
than the author's "1507/5" framing suggests — the artifacts do not lose a single test.

One caveat on the project's own `check_p0_skips.py --strict`: it reports "35 suites,
0 unexpected" while listing only 2 skips, because it does not treat the
non-git/no-`dist` skips as failures. I verified that independently above rather than
relying on it.

---

## 3. F-48-01 — URL userinfo identity

### 3.1 Original vulnerability: independently reproduced as fixed

Real `ThreadingHTTPServer` branching on the decoded Basic credential; recording via
public `GrokClient`; server shut down; replay transport raises on any `post_json`.

```
1. record (alice): 'ALICE-PRIVATE-AUDIT-410'   (server saw: Basic YWxpY2U6YWxpY2Vwdw==)
2. 'alicepw' in cassette: False | 'alice' in cassette: False
3. bob -> CacheMissError (offline)
4. cursor after bob: 0
5. alice replay: 'ALICE-PRIVATE-AUDIT-410' | cursor: 1
```

**[REPRODUCED]** All six required properties hold.

### 3.2 Can the component be dropped at an intermediate stage?

Traced the path end to end by *evaluating each hop*, not by reading source:

| Hop | Observation |
|---|---|
| parse → canonical | `canonical_userinfo_credential("alice:alicepw") == b'alice:alicepw'` |
| canonical → component | `_credential_digest_part(..., identity=i)` → `[['<url-userinfo>', 'a079ba4f…566e7']]` |
| component → final key | alice `131b2671fa4ad734…` ≠ bob `0d496dfa11b62f32…` |
| domain separation | `_CREDENTIAL_USERINFO_DOMAIN = b'tapewright/credential-userinfo/v1'` ≠ header domain |
| **`identity=None`** | **component becomes `None` — silently absent** |

That last row is real and is reported as **F-4.10-02** below. It is *not* a
cross-tenant hole, because the raw `url`/`request` dict still differs between two
different credentials, and in unkeyed mode the redactor still forces a refusal. I
verified all three:

- `record()` with a userinfo URL in the dict, no identity, **unkeyed** → `ReplayKeyRequiredError`, nothing written;
- same, **keyed** → recorded, `alicepw` absent from disk, and bob's key differs → `CacheMissError`, cursor 0;
- stored request keeps the username but masks the password (`'authority': 'alice:[REDACTED]'`), so even the redacted form separates tenants.

### 3.3 Authentication semantics — measured against httpx, not assumed

**14/14 exact match** between what `httpx` puts on the wire (decoded) and the octets
Tapewright HMACs:

| Case | httpx wire | Tapewright HMAC input | |
|---|---|---|---|
| plain | `b'alice:alicepw'` | same | OK |
| pct username `ali%63e` | `b'alice:'` | same | OK |
| pct password `ali%61` | `b'alice:alicepw'` | same | OK |
| missing password | `b'alice:'` | same | OK |
| empty password | `b'alice:'` | same | OK |
| empty username | `b':pw'` | same | OK |
| two `@` | `b'alice:pw@sub'` | same | OK |
| unicode | `b'se\xc3\xb1or:…'` | same | OK |
| pct unicode | identical to raw unicode | same | OK |
| reserved pct `%2F%3F%23` | `b'alice:a/b?c#d'` | same | OK |
| colon in password | `b'alice:a:b'` | same | OK |
| encoded colon | `b'alice:a:b'` | same | OK |
| space | `b'alice:a b'` | same | OK |
| `@` in password | `b'alice:p@w'` | same | OK |

Four pairs collapse to one identity. **All four are correct** — they are genuinely the
same wire credential: `plain`≡`pct password`; `pct username`≡`missing`≡`empty password`;
`unicode`≡`pct unicode`; `colon in pw`≡`encoded colon`. This is the deliberate,
tested equivalence the brief asked me to distinguish from a bug.

### 3.4 Over-keying is a miss, never a substitution

When userinfo *and* an explicit `Authorization` are both present, `httpx` sends only
the Basic credential (userinfo wins). Tapewright keys on **both**, producing a third
distinct key. I confirmed this causes a **miss** for a caller who re-encodes the same
effective credential, never a substitution — and the behaviour is deliberate and
documented in `docs/design/replay-fingerprints.md`.

### 3.5 Cross-adapter coverage

Only two adapters exist (`grok.py`, `httpx_adapter.py`) — verified by enumerating the
package's classes; there is no third.

| Surface | Different userinfo refused | Same credential replays | Credential on disk |
|---|---|---|---|
| `GrokClient` | **yes** (`CacheMissError`, cursor 0) | yes | no |
| `HttpxRecorder` | **yes** (`CacheMissError`, cursor 0) | yes | no |

**Safe by design, not by httpx accident** — I removed the materialised Basic header
from the request and re-derived the identity: `credential_userinfo == b'alice:alicepw'`
and the two keys still separate. The guarantee survives losing httpx's rewrite.

---

## 4. F-48-03 — Legacy cassette safety

All five required conditions, on a real marked cassette:

| Condition | Result |
|---|---|
| 1. No replay key | `LegacyCassetteAmbiguousError`, cursor 0 |
| 2. Correct replay key | **`LegacyCassetteAmbiguousError`**, cursor 0 |
| 3. Incorrect replay key | `LegacyCassetteAmbiguousError`, cursor 0 |
| 4. Newly generated key | `LegacyCassetteAmbiguousError`, cursor 0 |
| 5. Repeated attempts ×3 | refused every time, cursor stays 0 |

**[REPRODUCED]** A key never transforms the old fingerprint into a trustworthy one.
Ordinary unmarked legacy cassettes still replay (with and without a key, cursor 1).
`lint` exits **1** with an error naming the file, the affected path (`body.api_key`)
and the re-record remedy. The error's MRO is
`LegacyCassetteAmbiguousError → ReplayKeyRequiredError → CacheMissError → TapewrightError`,
so existing handlers keep working, and neither message nor hint contains a credential.

The error type and recovery instructions are **appropriate**: the hint explicitly says
setting a key does not repair the file and that re-recording is the only migration.

---

## 5. F-48-04 — ToolLedger reentrancy (**High — reproduced, partially mischaracterised by the author**)

The author described this as "`ToolLedger.call()` inside a `begin_transition()` block
deadlocks". That is true, but it is not the whole defect, and the author's own test
covers only the *safe* case. I instrumented the lease lifecycle and transition state
directly rather than relying on timeouts.

### 5.1 What actually deadlocks

`_admission` is `threading.Condition(threading.Lock())` — **non-reentrant**. The
instrumentation showed the body does **not** hold the lock (re-acquire from the body
succeeds), so a *single* transition from inside a tool body is bounded:

```
tool body                raised LedgerTransitionTimeout in 0.50s   ✅ safe
redaction callback       returned in 0.00s                          ✅ safe
serialization callback   returned in 0.00s                          ✅ safe
exception handler        raised LedgerTransitionTimeout in 0.50s   ✅ safe
nested begin_transition  *** BLOCKED >3s (bounded only by external alarm)   ❌ DEADLOCK
```

The deadlock is **nested acquisition on one thread**, and it is *unbounded*:
`begin_transition(timeout=0.5)` was still blocked after 4 s — **the configured timeout
is ignored**, because the block occurs at `with self._admission:` (lock acquisition)
*before* `self._admission.wait(timeout=…)` is ever armed. Measured directly:
`_admission.acquire(timeout=1.0)` returns `False` from the holding thread.

### 5.2 Reachable through documented public API

Three routes, all through exported public surface (`ToolLedger` **is** in `__all__`;
`Tapewright.ledger()` is public; `begin_transition` is a public method with no
"internal" warning):

1. `begin_transition()` nested inside `begin_transition()` — deadlock.
2. `set_mode()` called inside a `begin_transition()` block — **deadlock** (confirmed: >20 s, killed externally). `set_mode` has no reentrancy guard.
3. `mode_provider` callback that transitions — **deadlock**. `call()` evaluates `mode = self.mode` *while holding `_admission`*, so a provider that transitions re-enters the held lock.

Route 1 and 2 are not exotic: `begin_transition`'s docstring says it is "Used by
`set_mode`", inviting exactly this composition, and nothing documents that nesting is
forbidden.

### 5.3 Judgment

**Unsupported and capable of deadlocking indefinitely.** This is the unacceptable
category. The bounded-timeout behaviour for a single transition from a body is
correct and well tested; the nested case is an unbounded hang that a 30 s default
timeout cannot rescue, in a method whose stated purpose is to "fail loudly instead of
hanging a CI job forever".

**No test and no mutation covers it.** `test_a_reentrant_mode_change_from_inside_a_tool_body_fails_rather_than_deadlocks`
covers only `set_mode`-from-body (which passes). No mutation in the 70 targets
`begin_transition` reentrancy; every mutation would pass while the deadlock persisted.

**Required remediation (not implemented — audit-only):**
1. Guard reentrancy explicitly — track the owning thread (`threading.local` or a
   recorded `tid`) and raise a documented `TapewrightError` immediately on same-thread
   re-entry, *before* acquiring `_admission`.
2. Evaluate `self.mode` outside the `_admission` critical section, or document
   `mode_provider` as forbidden from transitioning.
3. Add tests that assert prompt rejection for nesting, `set_mode`-inside-transition and
   a transitioning `mode_provider`; add a mutation that removes the guard.
4. Document that `begin_transition` is an internal/support primitive if it is not meant
   for callers.

---

## 6. F-48-02 — **Not resolved; I do not accept it as "mitigated"**

### 6.1 Original finding (Phase 4.8 §6, line 475)

`RequestIdentity.secret_bearing` is `compare=False` and honoured blindly.
`dataclasses.replace(i, secret_bearing=False)` compares **equal** to the genuine
object, so a forged identity can record a userinfo-bearing request **unkeyed**.

### 6.2 Current behaviour — independently reproduced, unchanged

```
genuine identity   refused (ReplayKeyRequiredError)
FORGED identity    RECORDED unkeyed | 'alicepw' on disk: False
```

The forgery is **still possible and still records unkeyed**, exactly as in Phase 4.8.

### 6.3 Impact is worse than "Low, defence in depth"

I pushed the forgery through the **documented** replay path:

```
record once with a forged (secret_bearing=False) alice identity  -> unkeyed cassette
bob genuine identity  -> refused ReplayKeyRequiredError   (guard works for an honest caller)
bob FORGED identity   -> SERVED {'private': 'ALICE'}      <- cross-tenant substitution
```

So the guard has a single decision point (`_differs_under_redaction`, reached from
`assert_replay_safe` and from `replay` itself), and that decision is only as
trustworthy as a caller-supplied `compare=False` field. `replay()` *does* call the
guard — the docstring's claim that "a direct `tape.replay(key)` cannot bypass the
refusal" is true only for an *honest* identity.

### 6.4 What the Pha se 4.9 mitigation actually achieves, and what it does not

- **True:** the credential now reaches the *keyed* HMAC independently of the flag
  (`_credential_digest_part` returns the userinfo component even for a forged
  identity). So a forged flag no longer produces a credential-blind **keyed** match.
- **False:** the CHANGELOG assertion that "a forged `secret_bearing=False` no longer
  silently records a userinfo request unkeyed". It does — I reproduced it above. That
  is a **documentation inaccuracy about a security property** (F-4.10-03).

### 6.5 Severity

**Low-to-Medium, and *not* approvable as "closed".** Reachability requires a caller to
(1) import `RequestIdentity` from a non-exported module (`'RequestIdentity' in
tapewright.__all__` is `False`), (2) pass the undocumented `identity=` kwarg, and
(3) deliberately `.replace(secret_bearing=False)`. No normal usage reaches it, and
there is no untrusted-input path. But if a caller *does* construct identities —
plausible for anyone writing a third-party adapter — the failure mode is silent
cross-tenant substitution, which is the exact guarantee this library sells.

Per the brief I will not invent a severity: **I assign Low on reachability grounds and
refuse security approval on impact grounds.** Remediation is the Phase 4.8
recommendation, still unimplemented: derive `secret_bearing` inside the constructor
from `credential_userinfo`/headers so it cannot be forged, rather than accepting it.

---

## 7. Bearer / Authorization / Basic credential policy

**Unkeyed — refuse before persistence (8/8) [REPRODUCED]:**

| Source | Result |
|---|---|
| `Authorization: Bearer` | refused, nothing written |
| `Authorization: Basic dTpw` | refused |
| `Proxy-Authorization` | refused |
| `Cookie` | refused |
| `X-Api-Key` | refused |
| `X-Auth-Token` | refused |
| `X-Amz-Security-Token` | refused |
| URL userinfo | refused |

**Keyed — same replays, different misses, nothing raw on disk [REPRODUCED]:**

| Class | same credential | different credential | raw on disk |
|---|---|---|---|
| Bearer | `{'who':'A'}` | `CacheMissError`, cursor 0 | no |
| Basic | `{'who':'A'}` | `CacheMissError`, cursor 0 | no |
| Proxy-Authorization | `{'who':'A'}` | `CacheMissError`, cursor 0 | no |
| Cookie | `{'who':'A'}` | `CacheMissError`, cursor 0 | no |
| X-Api-Key | `{'who':'A'}` | `CacheMissError`, cursor 0 | no |

Custom schemes (`Negotiate`, `Digest`, `AWS4-HMAC-SHA256`, `CustomScheme`, bare
`Bearer`) all set `secret_bearing=True` and are refused without a key. Unclassified
custom header names (`x-my-custom-key`, `x-session`) are not flagged as credentials but
enter the identity directly, so they separate tenants in **both** modes — verified
behaviourally, no substitution.

### `dTpw` (`u:p`) lifecycle — full pass [REPRODUCED]

| Stage | Result |
|---|---|
| record (keyed) | accepted |
| cassette | `dTpw` absent |
| provenance | `dTpw` absent |
| `lint` | absent from output, exit 0 |
| `scrub` | absent after scrub, exit 0 |
| diagnostics | absent |

Masking matrix: `Basic dTpw`→`Basic [REDACTED]`, and case/whitespace/tab variants all
masked. **No false positives**: `Basic OnB3` (`:pw`) and `Basic bm9jb2xvbg==`
(`nocolon`) correctly unmasked; `plan`, `auth`, `here`, `data`, `Bearer xyz`,
`Basic-notanencoding` untouched.

---

## 8. Request identity and custom headers

**The `903e2e5df0be038d` regression does not reproduce.** Requests differing only in
`X-Tenant-ID`, unkeyed, with the credential-only `headers` argument empty (the exact
Phase 4.7 defect shape):

```
tenant acme: 4129bf89474b8b1a…
tenant evil: 07c1e5e15606d45e…
collide    : False
== '903e2e5df0be038d' for either? False
```

Re-keyed after the fix: the correct build gives `24949565c01f1ae6…` where the defective
merge gives `0aca210621fc7fe5…` — the merge-instead-of-replace repair is intact.

All named headers separate individually (unkeyed, headers arg empty):

| Header | A vs B distinct |
|---|---|
| X-Tenant-ID | ✔ |
| X-Api-Version | ✔ |
| X-Feature-Flag | ✔ |
| X-Gateway-Route | ✔ |
| X-Auth-Scheme | ✔ |
| X-Goog-User-Project | ✔ |
| X-Whatever-Unheard-Of | ✔ |

Keyed mode also distinct. No overlap between the identity floor `IDENTITY_HEADERS` and
`EXCLUDED_HEADERS` (`none`), so no "always part of identity" header can be silently
suppressed. The `identity=None` fallback still honours headers (A vs B distinct).

**End-to-end through a real server with an attached transport** [REPRODUCED]:
`X-Tenant-ID: acme` recorded `DATA-FOR-acme`; tenant `evil` offline → `CacheMissError`,
cursor 0; `acme` replay → correct payload, cursor 1.

---

## 9. Cursor and concurrency

| Property | Result |
|---|---|
| 8 threads × 60 interactions, same sequential order | **no interaction served twice**; total 60; cursor 60/60; 7 `CacheMissError` (correct refusals) |
| Cursor consumed exactly once | second replay of the same key → `CacheMissError`, cursor unchanged |
| First-open race, 6 threads | exactly **1** served, 5 `CacheMissError`, cursor 1 |
| Exception path | wrong key → `CacheMissError`, cursor 0; correct key then serves, cursor 1 |
| Ambiguous legacy refusal | cursor 0 across repeated attempts (§4) |
| Wrong credential then correct credential | cursor 0 then 1 |
| Transition does not return while a body runs | order is `body-done` → `transition-done` ✔ |
| New admission across threads during a transition | blocks, then runs **after** the transition exits ✔ |
| **Same-thread reentrant transition** | **deadlocks indefinitely, timeout ignored (F-4.10-01)** ❌ |

The cursor never advances before validation succeeds on any path I could reach.

---

## 10. Mutation quality

Independently re-ran the gate: **70/70 detected**, working tree **byte-identical**
before and after (`git diff --binary 386e460` unchanged at `0e53695…`). **[REPRODUCED]**

### 10.1 U49-03 — the reduced floor is legitimate

Applied `inner.update(b"constant")`. Exactly **two** tests fail, both with the
collision itself in the message:

```
AssertionError: assert '3e38e16f…8fae' != '3e38e16f…8fae'
  where …fae = _key('https://alice:pw@h.test/x')
  and   …fae = _key('https://bob:pw2@h.test/x')
FAILED test_userinfo_reaches_the_keyed_fingerprint
FAILED test_userinfo_alone_separates_without_any_materialised_header
```

Both are independent, behavioural kills asserting on the **final cache key** — not
source text, not an incidental exception, and not the same test twice (one supplies no
headers at all, isolating the "safe without httpx's rewrite" property). The revised
threshold of 2 matches reality. **Accepted.**

### 10.2 U49-05 — the coverage-gap test is genuine

The test added after the gap is behavioural: it drives public `record()`, asserts
`ReplayKeyRequiredError` **and** that nothing was written **and** that no file contains
`alicepw`. Applying the mutation kills it with `Failed: DID NOT RAISE
ReplayKeyRequiredError`. Crucially, I confirmed the gap was real: with the mutation
applied, `test_userinfo_grok_identity.py` still passes **7/7** — so the grok suite
alone would not have caught it. **Accepted.**

### 10.3 A gate blind spot

**No mutation and no test covers F-48-04.** The deadlock persists while 70/70
"detected". A mutation that removed a (currently non-existent) reentrancy guard is
unimaginable here because the guard does not exist — which is precisely the point: the
gate measures the tests that exist, and the ToolLedger reentrancy contract has one
test that passes and three paths that hang.

---

## 11. Documentation

The stale Authorization-only claim **does not survive** in README, docs, examples or
source. The single textual occurrence is the *correction*, which quotes the old claim
to refute it. (`src/tapewright.egg-info/PKG-INFO` contains a stale copy, but it is an
untracked, git-ignored build artifact, not a shipped document.)

Documentation claims are pinned by tests that also re-derive behaviour —
`test_readme_does_not_repeat_the_authorization_only_exemption`,
`test_readme_states_that_a_key_does_not_repair_a_legacy_cassette`,
`test_readme_documents_url_userinfo`, and
`test_the_authorization_only_claim_is_actually_false_in_code` (23 doc tests pass).
Key rotation, offline replay, re-recording and legacy behaviour are all documented.

**One documentation inaccuracy found (F-4.10-03):** the CHANGELOG asserts that "a
forged `secret_bearing=False` no longer silently records a userinfo request unkeyed".
It does — reproduced in §6.2. The changelog overstates a security property.

---

## 12. Verdicts

### PR decision: **REQUEST CHANGES**

F-48-01 and F-48-03 are genuinely and structurally fixed, verified end-to-end through
both public adapters with real servers and network-disabled replay. But F-48-04 is a
reproducible, unbounded, publicly reachable deadlock that the author's own report
understated and that the test and mutation gates cannot see; and F-48-02 is unchanged
and yields cross-tenant substitution, while the CHANGELOG describes it as mitigated.
Neither is a one-line style issue.

### Release decision: **NOT RELEASE READY**

The central guarantee — deterministic replay without cross-tenant response
substitution — is **credible for honest callers on both adapters**, which is a real
improvement over Phase 4.8. It is not yet credible as an unconditional claim: a
hand-forged `RequestIdentity` still defeats the guard on the documented replay path,
and an unbounded deadlock in a public method whose documented purpose is to fail
loudly rather than hang is not shippable in a CI-facing library.

### Severity-ranked findings

| ID | Severity | Component | Reproduction | Impact | Evidence | Required action |
|---|---|---|---|---|---|---|
| **F-4.10-01** | **HIGH** | `tools.ToolLedger.begin_transition` / `call` / `mode_provider` | (a) nest `begin_transition` in `begin_transition`; (b) `set_mode` inside a `begin_transition` block; (c) `mode_provider` that transitions — all on one thread | Unbounded deadlock; **configured timeout ignored** (`timeout=0.5` still blocked at 4 s); hangs CI and any caller composing two public operations | Instrumented: `_admission.acquire(timeout=1.0)` → `False` from holding thread; block occurs at `with self._admission:` before `wait(timeout=…)` is armed; 3 routes reproduced | Detect same-thread re-entry and raise before acquiring the lock; move `self.mode` evaluation out of the critical section; add tests for all three routes plus a mutation |
| **F-4.10-02** | **LOW (reachability) / MEDIUM (impact)** | `identity.RequestIdentity.secret_bearing` (`compare=False`) | `replace(i, secret_bearing=False)` → records userinfo request unkeyed; bob's forged identity on the documented `assert_replay_safe`+`replay` path is **served alice's response** | Silent cross-tenant substitution; defeats the single guard decision point | `genuine refused / FORGED RECORDED`; `bob forged → SERVED {'private':'ALICE'}`; cursor advanced | Derive the flag in the constructor from `credential_userinfo`/headers; stop trusting a caller-supplied field |
| **F-4.10-03** | **MEDIUM** | `CHANGELOG.md` (Phase 4.9 entry) | Compare the claim against §6.2 | Documentation states a security property that is false; a reviewer would believe F-48-02 is closed | Claim text vs reproduced `RECORDED UNKEYED` | Rewrite the entry to say the *keyed* path is protected and the *unkeyed* refusal remains forgeable; or close F-48-02 |
| **F-4.10-04** | **LOW** | `identity.canonical_userinfo_credential` / `core.request_key(identity=None)` | Callers who omit `identity=` get **no** userinfo credential component | Defence-in-depth gap, not a substitution path (raw request dict still differs; unkeyed still refuses) | `_credential_digest_part(..., identity=None)` → `None` | Document that `identity` is required for adapters; consider refusing a userinfo URL in the request dict without an identity |
| **F-4.10-05** | **INFO** | Repo hygiene | `git ls-files --others` shows `src/tapewright.egg-info/` present but git-ignored; identical staleness risk for `dist/` | Stale `PKG-INFO` repeats the corrected README text; harmless but confusing during review | `PKG-INFO:498` | No action; ignored by Git and not shipped |

---

## 13. Answers to the ten required questions

1. **Is F-48-01 structurally fixed across all supported adapters?**
   **Yes.** Both adapters (there are exactly two) refuse a different userinfo offline
   with the cursor unmoved, and the guarantee survives removing httpx's
   userinfo→Basic rewrite, so it is design-level rather than incidental. Verified with
   14/14 wire-form agreement.

2. **Are legacy `sensitive_key_unkeyed` interactions always refused?**
   **Yes.** Refused with no key, the correct key, a wrong key, a freshly generated key,
   and across repeated attempts; cursor stays 0 every time.

3. **Can ordinary legacy cassettes still replay safely?**
   **Yes.** Unmarked legacy cassettes replay with and without a key, cursor 1.

4. **Is F-48-04 a reproducible deadlock?**
   **Yes, and it is worse than reported.** Unbounded, and the configured `timeout` is
   ignored because the block precedes its arming. Three public routes deadlock: nested
   `begin_transition`, `set_mode` inside a transition, and a transitioning
   `mode_provider`.

5. **Is F-48-02 fully resolved?**
   **No.** The forgery still records unkeyed and still yields cross-tenant substitution
   on the documented replay path. The Phase 4.9 claim of "mitigated" is only true for
   the *keyed* component; the *unkeyed* refusal remains forgeable, and the CHANGELOG
   states otherwise.

6. **Can custom headers still create cross-tenant collisions?**
   **No.** The `903e2e5df0be038d` collision does not reproduce; all seven named headers
   plus an invented one separate in both modes, end to end through a real server.

7. **Can different credentials receive the same replay response?**
   **Not for honest callers** — Bearer, Basic, Proxy-Authorization, Cookie, X-Api-Key
   and URL userinfo all separate with cursor 0 on the loser. **Yes if a caller forges
   `secret_bearing`** (F-4.10-02).

8. **Can replay consume an interaction before validation?**
   **No.** Every refusal path left the cursor unchanged, including concurrent
   first-open, wrong-key, ambiguous-legacy and exception paths.

9. **Do source, wheel, and sdist have explained behavioural parity?**
   **Yes, and parity is exact rather than approximate.** The 3-test delta is fully
   explained by `dist/` and `.git` absence; restoring that context brings wheel **and**
   sdist to 1510/2, identical to source, skip for skip.

10. **Are all remaining security limitations explicit?**
    **No.** F-4.10-01 (deadlock) is understated in the Phase 4.9 report as "out of
    scope"; F-4.10-02 is described as mitigated when the unkeyed path is unchanged; and
    F-4.10-04 (no-identity fallback) is undocumented. Platform coverage
    (Linux/CPython 3.11.2 only) is honestly declared, and I likewise make no claim
    about Windows, macOS, other Python versions or CI.

---

## 14. Audit integrity statement

- No source, test or configuration file was modified. `git diff --binary 386e460`
  stayed at `0e53695…510b1` from the first measurement to the last, and HEAD remained
  `2cfcd18` with no new commit, tag, push or PR change. The only files that appeared
  during the audit are untracked reports under `docs/audit/` (this one included).
- The full 70-mutation run restored the tree byte-identically (checked before/after).
- No author venv, cache, mutation output or installed package was reused; all probes
  ran in fresh environments under `/tmp`.
- Two of my own probe scripts hung and are disclosed rather than hidden: one left a
  thread inside a bare `__enter__` (a bug in my harness, not the library), and the
  same-thread reentrancy probes required external watchdogs precisely because the
  library does not return.
- I did **not** approve the package because the suite and the mutation gate pass. The
  gate is silent on the one high-severity defect I found, which is why the verdicts
  above rest on behaviour, not totals.
