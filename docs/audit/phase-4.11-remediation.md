# Phase 4.11 — Critical Remediation: ToolLedger Re-Entrancy and Secret Classification

**Scope:** fix exactly the two findings Phase 4.10 left open (F-48-04, F-48-02), at their
architectural source, with durable regression tests and reproducible evidence.
**No commit, push, merge, tag or publish was performed.** All changes are in the
working tree for review.

---

## A. Executive verdict

# **BOTH FINDINGS CLOSED**

Both original reproductions now fail to reproduce, and both are closed *structurally*
rather than by adjusting thresholds:

- **F-48-04** — zero of the five affected routes block any more (0.000–0.004 s), and the
  invariant "no caller-supplied callback runs while the admission lock is held" is
  asserted directly, not inferred from the absence of a hang.
- **F-48-02** — the forged field no longer exists (`TypeError`), every post-construction
  edit of the evidence is *detected*, and `record` cross-checks the identity against the
  request it is about to write.

One thing I did **not** claim closed, because it cannot be: a caller who recomputes the
new tamper seal after reading the source can still construct a self-consistent lie. That
is an information-theoretic limit, not a code defect, and it is documented as such in
`docs/security.md` and in §C.5 below. It is strictly harder than the demonstrated attack
and it is no longer something that happens by accident.

Release readiness is **not** declared. A fresh independent audit is still required.

---

## B. F-48-04 — same-thread admission deadlock

### B.1 Original root cause

`ToolLedger` serialised admissions on a **non-reentrant**
`threading.Condition(threading.Lock())`. Every public entry point began with

```python
with self._admission:  # -> lock.acquire() with NO timeout
    ...
```

`Condition.__enter__` calls `lock.acquire()` **without a timeout**. The documented
`timeout` was only used later, inside the block:

```python
with self._admission:
    if not self._admission.wait_for(lambda: self._live_leases == 0, timeout=timeout):
```

So on any path where the calling thread already owned the lock, execution blocked in
`acquire()` and `wait_for(..., timeout=...)` was **never reached**. Measured directly:

```
_admission type        : Condition
underlying lock type   : lock
same-thread acquire(timeout=1.0) -> False after 1.00s
```

The timeout *worked at that layer*; the code simply never passed one there.

### B.2 Affected routes (5 reproduced, 3 more by inspection)

| Route | Before | After |
|---|---|---|
| R1 `begin_transition` nested in `begin_transition` | **BLOCKED >2 s** (timeout 0.3 ignored) | `ReentrantTransitionError`, 0.000 s |
| R2 `set_mode` inside `begin_transition` | **BLOCKED >3 s** | `ReentrantTransitionError`, 0.004 s |
| R3 `mode_provider` that transitions, during `call()` | **BLOCKED >2 s** | **works**, 0.000 s |
| R4a `begin_transition` inside a tool body | bounded (`LedgerTransitionTimeout` 0.30 s) | unchanged, 0.300 s |
| R4b `call()` inside `begin_transition` | **BLOCKED >2 s** | `ReentrantTransitionError`, 0.000 s |

**3 extra routes I found by inspecting the lifecycle** (not in the audit's list):

- `_release()` called from inside a transition → `ReentrantTransitionError`.
- `epoch_provider` ran **under the lock** (`_assert_not_stale` was called inside the
  critical section), giving a second callback-reentrancy surface.
- `Tapewright.set_mode` on a ledger whose `mode_provider` is mid-evaluation.

I measured which callbacks actually run under the lock rather than assuming:

| Callback | Under the lock, before | After |
|---|---|---|
| `mode_provider` | **True** | **False** |
| `epoch_provider` | **True** | **False** |
| redactor | False | False |
| projection | False | False |
| tool body | False | False |

### B.3 Architectural fix

One mutex is still correct — the state it guards genuinely needs a single lock. What
changed is *how it is acquired* and *what runs inside it*.

1. **Every acquisition goes through one helper** that (a) detects same-thread re-entry
   by comparing `_owner_tid` with `threading.get_ident()` **before** acquiring, and
   (b) uses `acquire(timeout=...)` so contention is bounded:

   ```python
   if self._owner_tid == me:  # before any blocking
       raise ReentrantTransitionError(...)
   acquired = self._admission.acquire(timeout=-1 if timeout is None else timeout)
   if not acquired:
       raise LedgerTransitionTimeout(...)
   self._owner_tid = me
   ```

2. **The mode is read before the lock, never inside it.** `_admit()` evaluates
   `self.mode` (and `_assert_not_stale()` → `epoch_provider`) *outside* the critical
   section, then takes the lock only to check `_transitioning` and increment the lease.
   The mode is still the admission decision: it is read once, immediately before
   admission, and the call runs under exactly that value.

3. **The transition's own pre-check is defence in depth**, not the mechanism.

### B.4 Why this is not "`Lock` → `RLock`"

`RLock` would let the nested acquisition *succeed*, which is worse: the inner block
would yield while the outer transition was mid-flight, so `_transitioning` would be
cleared early and a mode flip could interleave with an active transition. That is a
transition-state corruption, not a deadlock. The requirements this fix satisfies
explicitly, with the mechanism for each:

| # | Requirement | Mechanism |
|---|---|---|
| 1 | No same-thread nested acquisition blocks | `_owner_tid` check raises before acquiring |
| 2 | No callback under the lock | `mode`/`epoch` read outside; body/redact/projection never inside |
| 3 | Thread-safe state changes | single condition still guards `_live_leases`/`_transitioning` |
| 4 | No lease after admission closes | `_transitioning` checked and lease incremented in one critical section |
| 5 | Transition cannot complete with a live lease | `wait_for(_live_leases == 0)` |
| 6 | Release guaranteed on all exits | lease release in `finally`; `_owner_tid` cleared in `finally` |
| 7 | No race between checking state and registering | both happen under the same hold of the lock |
| 8 | No torn `(leases, transitioning)` view | both written only under the lock |
| 9 | Timeouts apply where documented | acquisition **and** state waits bounded by `timeout`, with a monotonic deadline shared between them |
| 10 | Public API compatible | no signature change; `ReentrantTransitionError` subclasses `TapewrightError` |

Requirement 9 detail: a single `deadline = monotonic() + timeout` is computed once, so a
call that spends time waiting for the lock cannot then get a *fresh* full timeout in
`wait_for`. The total is bounded, not the sum of two independent bounds.

### B.5 Timeout behaviour, stated precisely

- `transition_timeout` bounds the **lock acquisition**, the **serialisation wait** behind
  another transition, and the **lease drain**. All three now share one deadline.
- A timeout raises `LedgerTransitionTimeout`; it never proceeds (proceeding is the race
  the transition exists to close).
- A **re-entrant** call does not wait at all: it raises `ReentrantTransitionError`
  immediately. Retrying is the right response to a timeout and never to re-entry, which
  is why they are different classes. It is a `TapewrightError`, so existing handlers keep
  working.

### B.6 Tests added — `tests/test_ledger_reentrancy.py` (20 tests)

All four formerly-deadlocking routes; `mode_provider`/`epoch_provider`/redactor/
projection/tool body asserted **outside** the lock via a spy wrapper; the lock-owner
invariant; transition blocked while a body runs; admission closure; timeout under real
contention; 50 transition cycles leaving no residue; lease release on raising body and
raising redactor; 12 threads × 5 calls with lease accounting; the `(0, True)` consistent-pair
assertion; the error contract; and reuse after every rejection route.

Deadlock tests run work in a daemon thread and fail the *test* if it overruns, so a
regression fails in seconds and never leaves a worker hanging.

The pre-existing `test_a_reentrant_mode_change_from_inside_a_tool_body_fails_rather_than_deadlocks`
already covered the one *bounded* route (R4a) and still passes.

### B.7 Mutation results — F-48-04 (all newly added, all killed)

| ID | Mutation | Killed by |
|---|---|---|
| U411-01 | run `mode_provider` while the lock is held | 1 test |
| U411-02 | remove the re-entry guard from admission (**load-bearing**) | 1 test |
| U411-03 | drop the lease instead of counting it | 1 test |
| U411-04 | let a transition complete before leases drain | 3 tests |
| U411-06 | stop tracking the lock owner | 6 tests |
| F11-01c | leak the lease instead of releasing it (retargeted) | 1 test |

**Two honest negative results**, both reported rather than papered over:

- **The `begin_transition` pre-check is deliberately unmutated.** Measurement showed
  removing it alone changes nothing, because the `_enter_admission` guard fires first.
  A mutation no honest test can kill is a false coverage claim, not a gap.
- **`U411-05` (admission after closure) was written and then removed.** A concurrent
  caller cannot be admitted mid-transition: the lock serialises it behind the transition,
  so it is admitted only after the flag is clear. For the same thread the re-entry guard
  fires first. The check is therefore unreachable, and the invariant it expresses is
  instead asserted directly by `test_a_transition_observed_mid_admission_sees_a_consistent_pair`.
  The reasoning is recorded in `scripts/mutation_check.py` at the point of removal.

---

## C. F-48-02 — non-forgable secret classification

### C.1 Original vulnerability, reproduced before any change

```
alice genuine  secret_bearing: True
alice FORGED   secret_bearing: False
forged == genuine (dataclass equality): True
STEP 1-4: forged identity ACCEPTED on the unkeyed path
          cassette written: 1
          'ALICE' present on disk: True
STEP 5-6: bob FORGED identity SERVED: {'private': 'ALICE'}
```

Control: bob's *genuine* identity was correctly refused. The guard was real but keyed on a
`compare=False` field the caller controlled.

### C.2 The trust boundary I changed

Two decision points consumed the flag (`core._differs_under_redaction`,
`httpx_adapter`), and both read `identity.secret_bearing`. I changed the boundary so the
value is:

1. **derived** — a read-only property, computed from the captured request
   (`credential_userinfo`, credential headers, and `declared_secret_bearing` honoured
   only in the stricter direction);
2. **sealed** — a tamper-evident digest over that evidence, checked on every read;
3. **cross-checked** — `record` compares the identity against the request it is about to
   write.

### C.3 Why caller metadata cannot override it

- `secret_bearing` is not a field. `replace(i, secret_bearing=False)` raises `TypeError`.
- `declared_secret_bearing` is ORed, so it can only ever make classification **stricter**.
- `replace()` re-runs `__init__`, so a seal computed purely from the new fields would
  agree with edited evidence and detect nothing. The **incoming seal is folded in**:
  the source carried `S(original)`, the rebuild holds `S(S(original), edited)`, while
  verification expects `S(S(edited), edited)`. Those differ for any edit and agree for
  an unedited reconstruct. This is what makes the whole `replace()` family detectable.
- `_evidence_seal` is a frozen-dataclass field with no setter, and `__post_init__` is the
  only place it is written.

Measured:

| Identity | `tampered` | `secret_bearing` |
|---|---|---|
| genuine | False | True |
| `replace(declared_secret_bearing=False)` | **True** | True |
| `replace(credential_userinfo=None)` | **True** | True |
| `replace(... , headers=())` | **True** | True |
| unedited `replace()` | False | True |
| genuinely credential-free | False | False |
| hand-built, header-only | False | True |
| hand-built, no credential | False | False |

### C.4 Adapters

There are exactly two adapters (`grok.py`, `httpx_adapter.py`); both reach the decision
through the same derived property, and `httpx_adapter`'s explicit
`if unkeyed and identity.secret_bearing` was left intact rather than removed, so it is now
backed by a trustworthy value. The `identity=None` path (no identity supplied) is guarded
by the request-level cross-check instead.

### C.5 The residual, and why I am not calling it fixed

My own adversarial pass (below) found a **fourth** forgery the property alone could not
stop: clear *both* `declared_secret_bearing` **and** `credential_userinfo`, and omit
`url`/`authority` from the request dict, and the forged identity is **byte-identical** to
one for a genuinely credential-free URL:

```
forged == genuinely-clean: True
alice key: 7a148e6d…  bob key: 7a148e6d…  collide: True
*** bob SERVED: {'private': 'ALICE'}
```

No derived property can recover erased information. The seal converts that silent rewrite
into a detectable event, and the exploit now dies at it. But the seal is a **plain
SHA-256, not an HMAC**, because a process-local secret gives false confidence against the
same-process adversary it targets. A caller who reads this source can recompute it over
edited evidence and reach a consistent lie.

That is why the boundary is stated in terms of the adversary (`docs/security.md`):

| Adversary | In scope? |
|---|---|
| Documented API caller | yes — guarantee holds |
| Undocumented but importable internals (`replace()`, `identity=`) | **yes** — detected and refused |
| Caller who recomputes the seal after reading the source | **no** — that is code execution inside the trust boundary |
| Malicious adapter/plugin | no — a plugin already runs arbitrary in-process code |

The *demonstrated* Phase 4.10 attack required three specific calls and now fails at the
first one. The remaining path requires active reverse-engineering, is strictly harder, and
cannot be prevented without an out-of-process trust anchor that this library does not
have. I state it plainly rather than implying the guarantee is absolute.

### C.6 Tests added — `tests/test_identity_forgery.py` (30 tests, 20 of them parametrised cases)

The original disclosure preserved verbatim; direct construction; `.replace()` through four
reconstruction paths including pickle; eight credential sources (userinfo, Bearer, Basic,
Proxy-Authorization, X-Api-Key, Cookie, X-Amz-Security-Token, custom scheme); three
userinfo request shapes; the seal (post-construction edits detected, ordinary requests not
flagged, field-preserving round trip not flagged); keyed identity independent of the
declared flag; tenant headers still separating; the reverse case (safe requests still
record unkeyed, plain URLs not over-classified); and the keyed-mode complement.

Every sensitive unkeyed attempt asserts **refused + no file written + no secret on disk**,
and every refused replay asserts **cursor 0**.

### C.7 Mutation results — F-48-02 (all killed)

| ID | Mutation | Killed by |
|---|---|---|
| U411-07 | trust caller-provided classification as the whole answer | 2 tests |
| U411-08 | unkeyed record without the credential cross-check (+ unkeyed guard off) | 1 test |
| U411-09 | treat a credential header as safe | 1 test |
| U411-10 | never detect a post-construction edit | 1 test |
| U411-11 | treat a tampered identity as safe | 1 test |
| U49-06 | replay userinfo without keyed protection (retargeted to the seal) | 2 tests |

**Why three earlier mutations were retargeted, not deleted:** once the seal landed,
disabling the individual OR-terms (`U49-06`, `U411-07`, `U411-08`) became *unobservable* —
`tampered` already fails closed for any edited identity, and an honest identity always has
the declared flag set. I verified this by measurement rather than assuming it:

```
U49-06 applied -> forged flag: True  tampered: True
```

Each was moved to the guard that is now load-bearing for the same behaviour, and the
reasoning is recorded inline. The mutation count went **70 → 80**; nothing was removed to
obtain a green result, and no threshold was lowered.

---

## D. Regression protection

| Guarantee | Status | Evidence |
|---|---|---|
| **F-48-01** URL userinfo participates in the keyed identity | intact | `test_userinfo_*` suites all pass; `credential_userinfo` untouched by this patch |
| **F-48-03** legacy ambiguous fingerprints rejected | intact | `test_legacy_fingerprint_safety.py` passes unchanged |
| Cross-adapter identity consistency | intact | `test_adapter_contract.py`, `test_credential_identity.py` pass |
| Cursor unchanged after failed validation | intact | asserted in both new suites (`used == 0`) |
| Credential redaction / cassette safety | intact | `test_redact.py`, `test_cassette_load_redaction.py` pass |
| Existing concurrency/transition guarantees | intact | `test_ledger_admission.py` passes unchanged |

**Cross-finding integration**, as required:

- a sensitive request attempting unkeyed admission while another thread transitions →
  refused for the security reason, not a deadlock;
- a failed security validation during active admission → leases released, ledger reusable;
- a callback attempting a nested operation while a transition is pending →
  `ReentrantTransitionError`, state clean;
- a keyed request whose identity includes URL credentials **and** normalized headers →
  tenants separate, cursor 0 on the loser;
- a failed replay → no cursor advance, no other tenant's response.

---

## E. Verification results

| Check | Result | Exact evidence |
|---|---|---|
| **Targeted F-48-04** | **PASS** | `pytest tests/test_ledger_reentrancy.py` → 20 passed, exit 0 |
| **Targeted F-48-02** | **PASS** | `pytest tests/test_identity_forgery.py` → 30 passed, exit 0 |
| **Full source suite** | **PASS** | `pytest` → **1560 passed, 2 skipped**, exit 0, 47 s |
| **Static analysis** | **PASS** | `ruff check .` → All checks passed; `ruff format --check .` → 132 files formatted; `mypy --strict src/tapewright` → Success, 17 files |
| **Mutation testing** | **PASS** | `python scripts/mutation_check.py` → **80/80 detected**, tree byte-identical, exit 0 |
| **Wheel** | **PASS** | installed in `/tmp/fw` (site-packages) → 1560 passed, 2 skipped |
| **Sdist** | **PASS** | installed in `/tmp/fs` (site-packages) → 1560 passed, 2 skipped |
| **Concurrency stress** | **PASS** | 5 seeds × (8 callers + 40 transitions): 0 leaked leases, 0 stuck threads, 0 unexpected errors |
| **Packaging validation** | **PASS** | `twine check --strict dist/*` → PASSED for whl and tar.gz |
| **Documentation review** | **PASS** | 23 doc tests pass; stale 4.9 claim corrected; new sections in `tool-replay.md`, `security.md` |

**Commands** (Python 3.11.2, Linux 6.1.158+ x86_64, pytest 9.2.0, httpx 0.29.0, openai 3.68.0):

```
python -m pytest
python -m ruff check . && python -m ruff format --check .
python -m mypy --strict src/tapewright
python scripts/mutation_check.py
rm -rf dist && python -m build && python -m twine check --strict dist/*
```

**Test-count reconciliation** (measured, not estimated). I reproduced the baseline by
restoring the pre-4.11 sources in a pristine copy and removing the two new files:

```
baseline (dist/ present):  1510 passed, 2 skipped
+ tests/test_ledger_reentrancy.py                      +20
+ tests/test_identity_forgery.py                       +30
                         -> 1560 passed, 2 skipped  ✔  (delta exactly 50)
```

`1510` and not `1508`: the *start-of-phase* run was `1508 passed, 4 skipped` because
`dist/` did not exist and two packaging tests skipped. After `python -m build` they run.
Both numbers are real; they are measured under different filesystem states, and the
difference is entirely those two tests.

---

## F. Remaining risks

1. **The seal is a detector, not an authenticator** (C.5). A caller who recomputes it
   defeats it. Unfixable in-process; documented.
2. **`ReentrantTransitionError` is a new public name.** It subclasses `TapewrightError`,
   so `except TapewrightError` keeps working, but code matching on
   `LedgerTransitionTimeout` for a nested call now has to match the new class. This is
   the only behavioural change and it is documented in the CHANGELOG.
3. **Platform coverage is Linux/CPython 3.11.2 only.** No claim is made about Windows,
   macOS, or other Python versions. The two skips are a Windows-only junction test and a
   live-API test requiring credentials.
4. **Stress testing is supplemental.** The correctness evidence is the deterministic
   tests; the stress run exercises jitter the deterministic tests do not.
5. **`identity=None` relies on the request cross-check**, not on the derived flag. A
   caller who supplies no identity *and* omits the URL from the request dict gets no
   credential protection — but they also supply no credential to protect, so the
   resulting cassette is credential-free by construction.
6. **`begin_transition` remains public.** It is used by `set_mode` and is now safe to
   compose, but it is still a low-level primitive; promoting a documented high-level
   alternative was out of scope for a focused remediation.
7. **The `_evidence_seal` field is part of the dataclass**, so it appears in
   `dataclasses.fields()`. It is `repr=False` and `compare=False`, and `to_dict()` is
   unchanged, so it does not enter any cache key or cassette.

---

## G. Repository state

| Item | Value |
|---|---|
| HEAD | `2cfcd18ef002b8558d87096fa3a629221a905417` (**unchanged**) |
| Branch | `arena/fb343ba1-my-project` (**unchanged**) |
| `git status --short` | 43 modified, 42 untracked (baseline was 43 / 39) |
| `git diff --stat` | 43 files changed, 4643 insertions(+), 230 deletions(-) |
| `git diff --check` | clean (no whitespace errors) |
| Source fingerprint | `W411-SRC-V1 = d08a30c5282b33c9425e66725bae7bfc53e6dfcdf3807cf13d1cc98dca294d67` |

**Files I modified** (6): `src/tapewright/tools.py` (+299 −20),
`src/tapewright/core.py` (+717 −47), `scripts/mutation_check.py` (+684 −11),
`CHANGELOG.md` (+155), `docs/security.md` (+126 −5), `docs/tool-replay.md` (+69 −10).
Plus `src/tapewright/identity.py`, which is **untracked** (pre-existing Phase 4.9 work), so
its change does not appear in `git diff`; it is now 29 300 bytes.

**Files I added** (3): `tests/test_ledger_reentrancy.py`, `tests/test_identity_forgery.py`,
and this report. The two test files are the only additions that affect the test suite.

**Files deleted:** none. **Files reverted:** none.

**Git operations performed:** inspection only (`status`, `diff`, `log`, `rev-parse`,
`ls-files`, `show-ref`, `cat-file`, `reflog`). No commit, push, merge, tag, reset,
branch change, or PR modification. `HEAD` is bit-identical to the phase start.

### G.1 Baseline deviation, and its origin

The task said to verify the audit's claims rather than assume them, so:

| Audited claim | Measured now | Explanation |
|---|---|---|
| HEAD `2cfcd18` | `2cfcd18` ✔ | matches |
| tree unmodified during the audit | ✔ | reports byte-identical (`e1885101…`, `37017893…`) |
| `git diff --binary 386e460` = `0e53695…` | **`386e460` does not exist** | sandbox was **re-cloned shallow (`--depth 1`)**, so the previously fetched object is gone |
| `A410-SRC-V1 = 5b8d5731…933497` | **not reproducible** | its `git diff` component is unavailable |
| only untracked reports appeared | ✔ | 39 untracked at phase start |

**Origin:** `.git/shallow` exists, `git rev-list --all --count` is **1**, and the reflog
shows a fresh `clone: from https://github.com/bilias20232022-star/My-Project.git`. The
working tree was preserved; only the object database lost `386e460`.

I did not treat this as tampering — the path-list hash `e99b001e8007f004db7680b8b3fd8091feef9f48afcb298cceea4473938b41a3`
**exactly matches** the value the Phase 4.10 audit recorded, which proves the source file
*set* is identical. I therefore defined a fingerprint that does not depend on the missing
commit:

```
W411-SRC-V1 = sha256("W411-SRC-V1\n" + sha256(manifest) + "\n" + sha256(pathlist))
manifest = "<path>\t<sha256 bytes>\n" for every tracked+untracked file
           except docs/audit/ (reports excluded; hashed separately)
```

Baseline `W411-SRC-V1 = c95c5148d50ad2fd0e772bfa80610127ceebe7183247d141d9cdeb48890b35f0`;
final `d08a30c5…ca294d67`.

---

## H. Recommendation

# **READY FOR INDEPENDENT AUDIT**

Both findings are closed at their architectural source, both original reproductions now
fail to reproduce, and each closure is protected by tests that assert the invariant rather
than the symptom plus mutations that reintroduce the exact defect.

I am **not** recommending merge, publish or release. A fresh independent reviewer should
attempt to break the two new mechanisms specifically — the chained seal and the
admission-owner guard — since I wrote both and my own adversarial pass found a real gap in
my first attempt at F-48-02 that the tests had missed.
