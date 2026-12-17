"""The inventory of security-critical test suites and their permitted skips.

This module is deliberately data-only and dependency-free: both the audit
(``scripts/check_p0_skips.py``) and the CI workflow read it, so the list of
audited suites lives in exactly one place instead of being duplicated in a
YAML step and drifting.

Why an explicit inventory rather than discovery
-----------------------------------------------
Discovery alone cannot work here. Most of this inventory is *dormant* on any
given runner: on Linux the four ``requires_dir_fd`` tests in
``test_write_layer_isolation.py`` run, and on Windows they skip, so a rule that
only exists to permit a Windows skip is invisible to a Linux run. Mirroring
every suite on every platform is not an option either -- the whole point of a
rule like ``dir_fd-rename`` is that it fires only on the platform that lacks
the capability.

So the design pairs the two mechanisms:

* the inventory below is the reviewable, explicit list of what is audited;
* ``check_p0_skips.py`` additionally *discovers* every test module on disk and
  fails if one that looks security-related is neither audited nor deliberately
  excluded. A new suite therefore cannot be added silently.

The inventory is the truth for "what is audited"; discovery is the guard that
keeps the inventory honest.
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: Rule ids. Every permitted skip names exactly one of these, and every rule
#: carries a justification plus the platform on which the skip is expected.
RULE_FIFO_ABSENT = "fifo-absent"
RULE_SYMLINK_UNAVAILABLE = "symlink-unavailable"
RULE_NO_EXECUTE_BIT = "no-execute-bit"
RULE_WINDOWS_CHMOD = "windows-chmod-attribute"
RULE_DIR_FD_POSIX_ONLY = "dir-fd-rename-posix-only"
RULE_POSIX_PERMISSION_BITS = "posix-permission-bits"
RULE_GIT_GITDIR_SHAPE = "git-gitdir-file-shape"
RULE_JUNCTION_WINDOWS_ONLY = "junction-windows-only"
RULE_GIT_ABSENT = "git-not-installed"
#: The packaging suite inspects built artifacts. CI builds them in a sibling job,
#: so the tests that open a wheel or an sdist legitimately skip when ./dist is
#: empty. Every declaration check in the module still runs everywhere.
RULE_NO_BUILT_ARTIFACTS = "no-built-artifacts"
#: The one test that spends real tokens against the live API. It is opt-in, so it
#: skips on every platform unless the operator set the flag; the suite's local
#: contract is still asserted by the mocked tests next to it.
RULE_LIVE_API_OPT_IN = "live-api-opt-in"


@dataclass(frozen=True)
class SkipRule:
    """A justified, platform-scoped reason a named test may be skipped.

    ``platforms`` is the set of ``os.name`` values on which the skip is
    *expected*. An empty set means the skip is data-dependent and may occur on
    any platform (for example a ``git`` version that writes a directory where a
    gitdir file was expected). Both cases are explicit: a skip outside its
    declared platform is unexpected, which is what stops a rule from silently
    growing into a blanket exception.
    """

    rule: str
    reason: str
    platforms: frozenset[str] = field(default_factory=frozenset)
    justification: str = ""

    def expected_on(self, platform: str) -> bool:
        return not self.platforms or platform in self.platforms


#: ``os.name`` values, kept explicit so the intent reads clearly.
POSIX = "posix"
WINDOWS = "nt"


#: Every skip the audit will accept, keyed by the *exact* test function name.
#: A name absent from this mapping may not be skipped on any platform.
ALLOWED_SKIPS: dict[str, SkipRule] = {
    "test_live_grok_roundtrip": SkipRule(
        rule=RULE_LIVE_API_OPT_IN,
        reason="set TAPEWRIGHT_LIVE_TEST=1 and XAI_API_KEY to run the real API check",
        # Data-dependent by design: the skip happens wherever the operator has not
        # opted in, which is every platform, so no platform restriction applies.
        platforms=frozenset(),
        justification=(
            "The round trip is the only test that spends tokens and is gated on an "
            "explicit opt-in, so it is expected to skip in every ordinary run. The "
            "recorder contract it documents is asserted separately against a local "
            "server, so nothing is left unexercised by the skip."
        ),
    ),
    "test_a_fifo_is_refused": SkipRule(
        rule=RULE_FIFO_ABSENT,
        reason="FIFOs do not exist on this platform",
        platforms=frozenset({WINDOWS}),
        justification=(
            "mkfifo is a POSIX facility; the property is asserted on Linux and macOS, "
            "so Windows skipping it does not leave the property unexercised."
        ),
    ),
    "test_an_executable_file_keeps_its_execute_bit": SkipRule(
        rule=RULE_NO_EXECUTE_BIT,
        reason="Windows has no POSIX execute bit",
        platforms=frozenset({WINDOWS}),
        justification=(
            "chmod maps onto the read-only attribute only; the execute-bit property is "
            "asserted on Linux and macOS."
        ),
    ),
    "test_a_symlink_is_refused": SkipRule(
        rule=RULE_SYMLINK_UNAVAILABLE,
        reason="creating a symlink needs a privilege an unprivileged runner may lack",
        platforms=frozenset({WINDOWS}),
        justification=(
            "Symlink creation requires SeCreateSymbolicLinkPrivilege on Windows; the "
            "refusal is asserted on Linux and macOS. On POSIX a failure here would mean "
            "the runner is misconfigured, so it must not be silently tolerated."
        ),
    ),
    "test_a_symlinked_target_is_refused_before_any_write": SkipRule(
        rule=RULE_SYMLINK_UNAVAILABLE,
        reason="creating a symlink needs a privilege an unprivileged runner may lack",
        platforms=frozenset({WINDOWS}),
        justification="Same capability as test_a_symlink_is_refused; asserted on POSIX.",
    ),
    "test_the_atomic_replacement_refuses_a_parent_swapped_before_it": SkipRule(
        rule=RULE_DIR_FD_POSIX_ONLY,
        reason="the atomic layer's dir_fd rename is POSIX-only",
        platforms=frozenset({WINDOWS}),
        justification=(
            "os.rename with a dir_fd is not available on Windows, so the atomic "
            "layer's own refusal cannot be exercised there. The pre-check layer and "
            "the CLI layer still run on Windows and are asserted separately."
        ),
    ),
    "test_the_atomic_replacement_refuses_a_cassette_symlink": SkipRule(
        rule=RULE_DIR_FD_POSIX_ONLY,
        reason="the atomic layer's dir_fd rename is POSIX-only",
        platforms=frozenset({WINDOWS}),
        justification="Same POSIX-only facility as the parent-swap test.",
    ),
    "test_atomic_replace_refuses_a_non_regular_destination": SkipRule(
        rule=RULE_DIR_FD_POSIX_ONLY,
        reason="the atomic layer's dir_fd rename is POSIX-only",
        platforms=frozenset({WINDOWS}),
        justification="Same POSIX-only facility; the property is asserted on POSIX.",
    ),
    "test_the_atomic_layer_performs_a_real_rename_when_the_tree_is_sane": SkipRule(
        rule=RULE_DIR_FD_POSIX_ONLY,
        reason="the atomic layer's dir_fd rename is POSIX-only",
        platforms=frozenset({WINDOWS}),
        justification=(
            "This is the positive control for the atomic layer: on POSIX it proves the "
            "rename really happens, which is what keeps the refusal tests honest."
        ),
    ),
    "test_a_read_only_target_is_refused": SkipRule(
        rule=RULE_POSIX_PERMISSION_BITS,
        reason="the check depends on POSIX permission bits",
        platforms=frozenset({WINDOWS}),
        justification=(
            "A read-only *directory* is a POSIX permission concept; on Windows the "
            "read-only attribute does not prevent file creation, so the refusal cannot "
            "be provoked. Asserted on Linux and macOS."
        ),
    ),
    "test_a_regular_file_keeps_its_permissions": SkipRule(
        rule=RULE_POSIX_PERMISSION_BITS,
        reason="the check depends on POSIX permission bits",
        platforms=frozenset({WINDOWS}),
        justification=(
            "Comparing a file's POSIX mode across a scrub only makes sense where modes "
            "exist; asserted on Linux and macOS."
        ),
    ),
    # Same reviewed rule as the entries above: making a file unreadable is done
    # with a mode bit, and Windows maps chmod onto the read-only attribute, which
    # does not prevent reading. The key is the *base* name -- the audit strips the
    # "[param]" suffix before lookup, so one entry covers all four parameters.
    # inspect/verify/lint/scrub error handling is still covered on Windows by the
    # missing-file and directory parameters of the same suite.
    "test_a_permission_error_fails_cleanly": SkipRule(
        rule=RULE_POSIX_PERMISSION_BITS,
        reason="the check depends on POSIX permission bits",
        platforms=frozenset({WINDOWS}),
        justification=(
            "Removing a file's read permission has no effect on Windows, where chmod "
            "sets the read-only attribute. The test skips rather than asserting a "
            "permission error it cannot produce, and the fallback is a runtime check "
            "of what the platform enforced, not a hardcoded path."
        ),
    ),
    "test_an_unwritable_directory_reports_an_error_not_a_traceback": SkipRule(
        rule=RULE_POSIX_PERMISSION_BITS,
        reason="the check depends on POSIX permission bits",
        platforms=frozenset({WINDOWS}),
        justification=(
            "Marked skipif(os.name == 'nt') at the test: an unwritable directory is "
            "enforced with a mode bit, which Windows does not honour for this purpose."
        ),
    ),
    "test_a_patch_cannot_replace_the_worktree_git_file": SkipRule(
        rule=RULE_GIT_GITDIR_SHAPE,
        reason="this git version writes a directory here instead of a gitdir file",
        platforms=frozenset(),
        justification=(
            "Data-dependent: depends on how the local git represents a linked worktree. "
            "Permitted on any platform, but the audit reports it on every run so a runner "
            "that silently started taking this branch would be visible in the log."
        ),
    ),
    "test_a_built_wheel_would_not_contain_the_suite": SkipRule(
        rule=RULE_NO_BUILT_ARTIFACTS,
        reason="no built wheel in ./dist (CI builds one separately)",
        platforms=frozenset({POSIX, WINDOWS}),
        justification=(
            "Inspects a real artifact, so it can only run where one exists. The rest "
            "of test_packaging.py still asserts the declarations that cause the "
            "artifact to be correct (MANIFEST.in contents, the package finder scope, "
            "the openai floor), and the new `packaging` CI job builds the artifacts "
            "and runs the sdist's own suite in a clean directory."
        ),
    ),
    "test_an_sdist_would_contain_the_plumbing": SkipRule(
        rule=RULE_NO_BUILT_ARTIFACTS,
        reason="no built sdist in ./dist (CI builds one separately)",
        platforms=frozenset({POSIX, WINDOWS}),
        justification=(
            "Same as the wheel check: this is the assertion that would have caught "
            "the missing tests/__init__.py, and the `packaging` CI job exercises it "
            "against a real sdist rather than a skip."
        ),
    ),
    "test_scrub_refuses_a_windows_junction": SkipRule(
        rule=RULE_JUNCTION_WINDOWS_ONLY,
        reason="junctions are a Windows-only reparse point",
        platforms=frozenset({POSIX}),
        justification=(
            "The inverse of the other rules: junctions exist only on Windows, so this "
            "test is inherently skipped on Linux and macOS and runs on Windows. It lives "
            "in test_scrub_symlink_security.py, which is audited, so its skip is a "
            "reviewed decision rather than an omission."
        ),
    ),
}


@dataclass(frozen=True)
class AuditedSuite:
    """One security-critical test module that must run on every CI cell."""

    path: str
    #: True when every test in the module must always execute on every
    #: platform -- i.e. the module declares no conditional skip at all.
    always_runs: bool
    protects: str


#: The explicit inventory. Ordering is for humans; the audit sorts by path.
AUDITED_SUITES: tuple[AuditedSuite, ...] = (
    AuditedSuite(
        path="tests/test_unidiff_vcs_metadata.py",
        always_runs=False,
        protects="F-01: a patch cannot create files inside VCS metadata directories",
    ),
    AuditedSuite(
        path="tests/test_unidiff_transaction.py",
        always_runs=False,
        protects="F-09: patch apply is transactional and never leaves residue",
    ),
    AuditedSuite(
        path="tests/test_redact_complexity.py",
        always_runs=True,
        protects="F-06: redaction stays linear-time (no quadratic blow-up)",
    ),
    AuditedSuite(
        path="tests/test_n1_n2_redaction.py",
        always_runs=True,
        protects=(
            "N1: a credential-bearing key is masked wholesale; N2: provenance uses "
            "one URL policy covering userinfo, fragments and encoded nesting"
        ),
    ),
    AuditedSuite(
        path="tests/test_replay_key_fail_closed.py",
        always_runs=True,
        protects=(
            "N6: replay refuses a cache key that hides a redacted credential instead "
            "of returning another request's response"
        ),
    ),
    AuditedSuite(
        path="tests/test_request_identity.py",
        always_runs=True,
        protects=(
            "A-4.4-01: a request is identified by its canonical origin, path, query, "
            "response-relevant headers and body, so no origin, tenant or variant can "
            "replay another's recording"
        ),
    ),
    AuditedSuite(
        path="tests/test_cursor_transaction.py",
        always_runs=True,
        protects=(
            "A-4.4-03: read-validate-consume is a single critical section; a "
            "refused replay never moves the cursor, and a served interaction can "
            "never be handed to two callers"
        ),
    ),
    AuditedSuite(
        path="tests/test_basic_auth_credentials.py",
        always_runs=True,
        protects=(
            "SEC-1: an HTTP Basic credential is recognised by decoding to "
            "user:password, masked wherever it appears, and never confused with an "
            "ordinary base64 string, hash or prose"
        ),
    ),
    AuditedSuite(
        path="tests/test_lint_legacy_policy.py",
        always_runs=True,
        protects=(
            "A-4.4-04: lint separates parsing, linting, integrity and replay safety, "
            "and fails at the default policy on a cassette that can replay across "
            "tenants"
        ),
    ),
    AuditedSuite(
        path="tests/test_ledger_admission.py",
        always_runs=True,
        protects=(
            "F11: a mode transition waits for in-flight live tool calls, refuses new "
            "admissions, and releases every lease on every exception path"
        ),
    ),
    AuditedSuite(
        path="tests/test_partial_redaction_identity.py",
        always_runs=True,
        protects=(
            "A-4.4-02: credential redaction is detected from transformation metadata "
            "rather than from the residue, so a credential masked inside a URL still "
            "refuses an unkeyed recording"
        ),
    ),
    AuditedSuite(
        path="tests/test_cassette_recovery.py",
        always_runs=True,
        protects=(
            "N3/N4: recovery is deliberate, acknowledged and non-destructive; sign "
            "refuses a stale checksum instead of attesting to it"
        ),
    ),
    AuditedSuite(
        path="tests/test_tool_ledger_mode_safety.py",
        always_runs=True,
        protects=(
            "F-11 residual: a ToolLedger held across set_mode refuses instead of "
            "executing a live tool during replay"
        ),
    ),
    AuditedSuite(
        path="tests/test_openai_version_boundary.py",
        always_runs=True,
        protects="N5: the declared openai constraint names exactly the broken release",
    ),
    AuditedSuite(
        path="tests/test_patch_error_non_disclosure.py",
        always_runs=True,
        protects="PatchError never discloses patched file content",
    ),
    AuditedSuite(
        path="tests/test_write_layer_isolation.py",
        always_runs=False,
        protects="write-path isolation: pre-check, atomic layer and CLI are independent",
    ),
    # The suites below declare no skip mechanism of any kind: no ``skipif``
    # marker, no runtime ``pytest.skip``, no module-level skip. They are listed
    # because the skip audit is only half the guarantee -- these also assert
    # that the *suite ran at all*, so a module dropped from the CI command line
    # or failing to collect is caught rather than silently absent.
    AuditedSuite(
        path="tests/test_cassette_load_redaction.py",
        always_runs=True,
        protects="cassettes are redacted on load, not only when recorded",
    ),
    AuditedSuite(
        path="tests/test_cli_scrub_tools.py",
        always_runs=True,
        protects="scrub/lint CLI surface reports and refuses correctly",
    ),
    AuditedSuite(
        path="tests/test_cli_secret_non_disclosure.py",
        always_runs=True,
        protects="CLI output never prints a secret",
    ),
    AuditedSuite(
        path="tests/test_hmac_strict_verification.py",
        always_runs=True,
        protects="HMAC verification fails closed when a key is required",
    ),
    AuditedSuite(
        path="tests/test_integrity.py",
        always_runs=True,
        protects="checksum and MAC integrity primitives",
    ),
    AuditedSuite(
        path="tests/test_preview_secret_leak.py",
        always_runs=True,
        protects="diff/preview output never prints a secret",
    ),
    AuditedSuite(
        path="tests/test_privacy_configuration.py",
        always_runs=True,
        protects="redaction policy is honoured per-cassette, not from ambience",
    ),
    AuditedSuite(
        path="tests/test_query_string_redaction.py",
        always_runs=True,
        protects="credentials in query strings and URLs are redacted",
    ),
    AuditedSuite(
        path="tests/test_redact.py",
        always_runs=True,
        protects="the redactor's pattern set and masking behaviour",
    ),
    # Carries a module-level ``skipif(not hasattr(os, "symlink"))`` and two
    # POSIX-permission skips, so it is not unconditional -- but it is audited,
    # and every skip it can produce is either a declared rule above or a test
    # that always runs.
    AuditedSuite(
        path="tests/test_scrub_symlink_security.py",
        always_runs=False,
        protects="scrub refuses to follow a symlink to its target",
    ),
    AuditedSuite(
        path="tests/test_cassette_trust.py",
        always_runs=True,
        protects="F-03/F-04: a signature cannot vouch for a corrupt body, and scrub cannot launder tampering",
    ),
    AuditedSuite(
        path="tests/test_tool_failure_replay.py",
        always_runs=True,
        protects="F-10: a replayed tool failure reaches the model as the same text",
    ),
    AuditedSuite(
        path="tests/test_packaging.py",
        # Two of its tests skip when ./dist does not exist (CI builds the
        # artifacts in a sibling job). The declarations they check -- MANIFEST.in
        # contents, the package finder scope, the openai floor -- run everywhere.
        always_runs=False,
        protects="F-20/F-21: sdist is independently testable and the openai floor is real",
    ),
    AuditedSuite(
        path="tests/test_cli_error_contract.py",
        always_runs=True,
        protects="F-14: every CLI failure is a message and a non-zero exit, never a traceback",
    ),
    AuditedSuite(
        path="tests/test_provenance_and_record_misses.py",
        always_runs=True,
        protects="F-15/F-17: provenance redacted at write time and record_misses honoured",
    ),
    AuditedSuite(
        path="tests/test_mode_switching.py",
        always_runs=True,
        protects="F-11: set_mode validates immediately and a stale ledger cannot execute a live tool",
    ),
    AuditedSuite(
        path="tests/test_replay_fingerprints.py",
        always_runs=True,
        protects="F-07/F-08: keyed replay fingerprints stop secret collisions and policy-dependent keys",
    ),
    AuditedSuite(
        path="tests/test_redact_key_secrets.py",
        always_runs=True,
        protects="F-02: secrets used as dictionary keys are masked and reported",
    ),
    AuditedSuite(
        path="tests/test_tool_exception_redaction.py",
        always_runs=True,
        protects="exceptions raised by tools are redacted before being recorded",
    ),
    AuditedSuite(
        path="tests/test_docs_security_claims.py",
        always_runs=True,
        protects="README security claims (forgery, PyPI status, redaction limits, blocked scope)",
    ),
)

#: Test modules that carry skip logic but are *not* P0 security suites, with the
#: reason each is excluded. Listing them here is what turns "we forgot to audit
#: this" into a reviewed decision. Any module that looks security-related and
#: appears in neither this mapping nor ``AUDITED_SUITES`` fails the audit.
EXCLUDED_SUITES: dict[str, str] = {
    "tests/test_remediation_phase2.py": (
        "Integration suite; its single skip guards an optional symlink capability and "
        "duplicates coverage already audited in test_unidiff_transaction.py."
    ),
    "tests/test_tools.py": "Not a security suite; skips when not in a git working tree.",
    "tests/test_unidiff.py": "Unit tests for the parser; symlink skip duplicates audited coverage.",
    "tests/test_transport.py": "Live-API check, skipped unless TAPEWRIGHT_LIVE_TEST=1.",
}
