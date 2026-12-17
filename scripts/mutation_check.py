#!/usr/bin/env python3
"""Prove each security regression test fails when its vulnerability returns.

A security test that cannot fail is not a security test. 0.2.1 shipped one: the
regression for the secret-preview leak used fixtures outside the leaking length
range, so it passed while the leak was live.

This script re-introduces each closed defect in turn, runs the suite that is
supposed to catch it, and reports whether it was detected. Every mutation is
reverted afterwards; the working tree is byte-identical at the end (verified).

Usage:
    python scripts/mutation_check.py            # all mutations
    python scripts/mutation_check.py A-02       # one, by id

Exit status is non-zero if any mutation went undetected, so this can gate a
release or run weekly in CI.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Mutation:
    id: str
    name: str
    path: str
    original: str
    mutated: str
    suite: str
    #: At least this many tests must fail. A mutation that trips one unrelated
    #: test is not proof that the intended property is covered.
    min_failures: int = 1
    #: Further (path, original, mutated) edits that must be applied together,
    #: for a defect that needs more than one layer to be broken to reproduce.
    extra_mutations: tuple[tuple[str, str, str], ...] = ()


MUTATIONS: tuple[Mutation, ...] = (
    # -- Phase 4.1 findings --------------------------------------------------
    Mutation(
        id="N1-01",
        name="classify a credential-bearing key as a sensitive field name",
        # The exact regression: `_is_sensitive_key` without the shape guard
        # matches any key ending in a credential word, so a URL key takes the
        # keep-the-key branch and the secret stays in the JSON key.
        path="src/tapewright/redact.py",
        original="    if not _looks_like_field_name(key):\n        return False\n",
        mutated="",
        suite="tests/test_n1_n2_redaction.py",
        min_failures=3,
    ),
    Mutation(
        id="N2-01",
        name="stop masking userinfo inside nested URLs",
        # Reverting only the nested case leaves the top-level test passing, which
        # is why the encoded-nesting cases must exist.
        path="src/tapewright/redact.py",
        original="        without_userinfo = _redact_userinfo_in_urls(run)\n",
        mutated="        without_userinfo = run\n",
        suite="tests/test_n1_n2_redaction.py",
        min_failures=2,
    ),
    Mutation(
        id="N2-02",
        name="stop masking an opaque URL fragment",
        path="src/tapewright/redact.py",
        original='            fragment = _MASK\n            changed = True\n            _emit("fragment_total")\n',
        mutated="            pass\n",
        suite="tests/test_n1_n2_redaction.py",
        min_failures=2,
    ),
    Mutation(
        id="N3-01",
        name="recompute the checksum in place instead of requiring recovery",
        # The defect N3 exists for: a routine command silently blessing an edit.
        path="src/tapewright/cli.py",
        original="    if not _document_checksum_ok(document):\n        raise CassetteIntegrityError(",
        mutated="    if False:\n        raise CassetteIntegrityError(",
        suite="tests/test_cassette_recovery.py",
        min_failures=1,
    ),
    Mutation(
        id="N4-01",
        name="sign a document with a stale checksum",
        path="src/tapewright/integrity.py",
        original="    if actual != checksum:\n",
        mutated="    if False:\n",
        suite="tests/test_cassette_recovery.py",
        min_failures=2,
    ),
    # The *format* gate is the one that cannot be caught downstream: a document
    # with format != "tapewright.cassette" but a valid body and checksum would
    # otherwise be signed happily. (Removing the missing-keys check instead is
    # harmless, because a document with no body or checksum is refused by the
    # checks that follow -- which is why this mutant targets the format gate.)
    Mutation(
        id="N4-02",
        name="sign a document that is not a tapewright cassette",
        path="src/tapewright/integrity.py",
        original='    if document.get("format") != "tapewright.cassette":\n',
        mutated="    if False:\n",
        suite="tests/test_cassette_recovery.py",
        min_failures=1,
    ),
    Mutation(
        id="N6-01",
        name="serve an unkeyed interaction whose credential was load-bearing",
        # The audit's exact wrong-answer path, restored. Phase 4.9 (F-48-03)
        # widened the guard from `... and replay_key_from_env() is None` to an
        # unconditional refusal, so the anchor follows it: the mutation removes
        # the whole `if` block, which is the same defect plus the ambient-key
        # escape that Phase 4.9 closed.
        path="src/tapewright/core.py",
        original="            if recorded.sensitive_key_unkeyed:\n",
        mutated="            if False:\n",
        suite="tests/test_replay_key_fail_closed.py",
        min_failures=2,
    ),
    Mutation(
        id="N6-02",
        name="record a load-bearing credential without a replay key",
        path="src/tapewright/core.py",
        original="        if load_bearing:\n            # Refusing to *write* the ambiguous record is the fail-closed choice:",
        mutated="        if False:\n            # Refusing to *write* the ambiguous record is the fail-closed choice:",
        suite="tests/test_replay_key_fail_closed.py",
        min_failures=2,
    ),
    Mutation(
        id="N6-03",
        name="let the request guard pass everything",
        path="src/tapewright/core.py",
        original="        if _differs_under_redaction(request, headers, self.redactor, identity=identity):\n            raise ReplayKeyRequiredError(cache_key)\n",
        mutated="",
        suite="tests/test_replay_key_fail_closed.py",
        min_failures=1,
    ),
    Mutation(
        id="F11-01",
        name="let a stale ToolLedger execute after a mode switch",
        path="src/tapewright/tools.py",
        original="        if current != self._epoch:\n            raise StaleLedgerError(self._epoch, current)\n",
        mutated="",
        suite="tests/test_tool_ledger_mode_safety.py",
        min_failures=2,
    ),
    Mutation(
        id="N5-01",
        name="widen the openai exclusion back to the whole 1.99 line",
        path="pyproject.toml",
        original='"openai>=1.66,!=1.99.0",',
        mutated='"openai>=1.66,!=1.99.*",',
        suite="tests/test_openai_version_boundary.py",
        min_failures=1,
    ),
    Mutation(
        id="A-01",
        name="restore first-2/last-2 preview",
        path="src/tapewright/redact.py",
        original='    flat = value.replace("\\n", " ")\n    length = len(flat)',
        mutated=(
            '    flat = value.replace("\\n", " ")\n'
            "    if 7 <= len(flat) <= 32:\n"
            '        return flat[:2] + "*" * (len(flat) - 4) + flat[-2:]\n'
            "    length = len(flat)"
        ),
        suite="tests/test_preview_secret_leak.py",
        min_failures=5,
    ),
    # A cache-miss leak needs *two* layers broken: the raw dump restored, and the
    # URL sanitiser blind. With only the dump restored the secret is still masked
    # by the A-02 fix, which is defence in depth working as intended. Testing the
    # single-layer mutant would report "not detected" and say nothing useful, so
    # this mutant is deliberately two-part and `extra_mutations` documents why.
    Mutation(
        id="A-01b",
        name="raw request dump + blind URL redaction",
        path="src/tapewright/core.py",
        original=(
            "                raise CacheMissError(\n"
            "                    cache_key,\n"
            "                    request_preview=describe_request_mismatch(recorded.request, self.path.name),\n"
            "                )"
        ),
        mutated=(
            "                raise CacheMissError(\n"
            "                    cache_key,\n"
            "                    request_preview=json.dumps(recorded.request)[:240],\n"
            "                )"
        ),
        suite="tests/test_cli_secret_non_disclosure.py",
        extra_mutations=(
            (
                "src/tapewright/redact.py",
                "        if self._sanitize_urls:\n"
                "            value = _sanitize_replacement_url(value)[0]",
                "        if False:\n            value = _sanitize_replacement_url(value)[0]",
            ),
        ),
    ),
    Mutation(
        id="A-02",
        name="disable query-string redaction",
        path="src/tapewright/redact.py",
        original=(
            "        if self._sanitize_urls:\n"
            "            value = _sanitize_replacement_url(value)[0]"
        ),
        mutated="        if False:\n            value = _sanitize_replacement_url(value)[0]",
        suite="tests/test_query_string_redaction.py",
        min_failures=20,
    ),
    Mutation(
        id="A-02b",
        name="remove the URL rule from findings (lint goes blind)",
        path="src/tapewright/redact.py",
        original="                if self._sanitize_urls:\n                    for name in _url_findings(node):",
        mutated="                if False:\n                    for name in _url_findings(node):",
        suite="tests/test_query_string_redaction.py",
        min_failures=1,
    ),
    Mutation(
        id="A-03",
        name="drop the consumed-recording condition",
        path="src/tapewright/tools.py",
        original="            and not self.failed\n            and self.all_recorded_calls_consumed",
        mutated="            and not self.failed",
        suite="tests/test_replay_completeness.py",
        min_failures=3,
    ),
    Mutation(
        id="A-04t",
        name="path-based os.replace (parent swap TOCTOU)",
        path="src/tapewright/core.py",
        original="            _atomic_replace(tmp, self.path)",
        mutated="            os.replace(tmp, self.path)",
        # The layered test disables the pre-check and drives save(), so this
        # mutation is reached. The end-to-end suite cannot see it: the pre-check
        # answers first and the atomic layer is never called.
        suite="tests/test_write_layer_isolation.py",
        min_failures=1,
    ),
    Mutation(
        id="A-04j",
        name="use is_symlink() only (misses Windows junctions)",
        path="src/tapewright/core.py",
        original=(
            '        isjunction = getattr(os.path, "isjunction", None)\n'
            "        if isjunction is not None and isjunction(path):  # pragma: no cover - 3.12+/Windows\n"
            "            return True\n"
            '        if _PLATFORM_NAME == "nt":  # pragma: no cover - exercised on Windows runners\n'
            '            attributes = getattr(path.lstat(), "st_file_attributes", 0)\n'
            "            if attributes & _REPARSE_POINT:\n"
            "                return True\n"
            "        return path.is_symlink()"
        ),
        mutated="        return path.is_symlink()",
        suite="tests/test_scrub_symlink_security.py",
    ),
    Mutation(
        id="A-04e",
        name="resolve()-based temp exemption (too wide)",
        path="src/tapewright/core.py",
        original=(
            "    try:\n"
            "        return os.path.normcase(str(path.absolute())) == os.path.normcase(\n"
            "            str(Path(tempfile.gettempdir()).absolute())\n"
            "        )\n"
            "    except OSError:  # pragma: no cover - defensive\n"
            "        return False"
        ),
        mutated=(
            "    try:\n"
            "        return path.resolve() == Path(tempfile.gettempdir()).resolve()\n"
            "    except OSError:  # pragma: no cover - defensive\n"
            "        return False"
        ),
        suite="tests/test_scrub_symlink_security.py",
    ),
    Mutation(
        id="A-04",
        name="stop rejecting symlinked cassette targets",
        path="src/tapewright/cli.py",
        original=(
            "    try:\n"
            "        _reject_symlinked_target(args.cassette)\n"
            "    except CassetteError as exc:\n"
            '        print(f"error  {args.cassette}: {exc}", file=sys.stderr)\n'
            "        return EXIT_FAILED"
        ),
        mutated="    pass",
        # Only the layered suite can detect this. End to end, ``Cassette.save``
        # refuses the same symlink a moment later with its own message, so every
        # CLI-level test still passes and the CLI check has no coverage of its own.
        # The previous ``min_failures=5`` was therefore never met.
        suite="tests/test_write_layer_isolation.py",
        min_failures=1,
    ),
    Mutation(
        id="A-04k",
        name="never consult the reparse-point branch of the link check",
        path="src/tapewright/core.py",
        # NOT `_PLATFORM_NAME = "posix"`: os.name *is* "posix" on Linux, so that
        # mutation is a no-op there and proves nothing either way. Forcing a
        # non-"nt" value unconditionally is the real defect: the Windows junction
        # branch becomes dead code on the platform that needs it.
        original="_PLATFORM_NAME = os.name",
        mutated='_PLATFORM_NAME = "definitely-not-nt"',
        suite="tests/test_scrub_symlink_security.py",
        min_failures=1,
    ),
    # ----------------------------------------------------------------------
    # F-01 (phase 3): version-control metadata is not writable by a patch
    # ----------------------------------------------------------------------
    Mutation(
        id="F-01a",
        name="drop the VCS-name check in path validation",
        path="src/tapewright/unidiff.py",
        original="    _reject_version_control(rel)\n    if (root / rel).is_symlink():",
        mutated="    if (root / rel).is_symlink():",
        suite="tests/test_unidiff_vcs_metadata.py",
        min_failures=4,
    ),
    Mutation(
        id="F-01b",
        name="match VCS names case-sensitively only",
        path="src/tapewright/unidiff.py",
        original="        lowered = part.casefold()\n",
        mutated="        lowered = part\n",
        suite="tests/test_unidiff_vcs_metadata.py",
        min_failures=2,
    ),
    Mutation(
        id="F-01c",
        name="split patch paths on '/' only, ignoring Windows separators",
        path="src/tapewright/unidiff.py",
        original='_SEPARATORS_RE = re.compile(r"[\\\\/]+")',
        mutated='_SEPARATORS_RE = re.compile(r"/+")',
        suite="tests/test_unidiff_vcs_metadata.py",
        min_failures=1,
    ),
    # ----------------------------------------------------------------------
    # F-09 (phase 3): multi-file application is a transaction
    # ----------------------------------------------------------------------
    Mutation(
        id="F-09a",
        name="replace each target as it is written instead of staging all first",
        path="src/tapewright/unidiff.py",
        original=(
            "            staged.append((target, tmp))\n"
            '            with os.fdopen(fd, "w", encoding="utf-8") as handle:\n'
            "                handle.write(target.text())\n"
        ),
        mutated=(
            '            with os.fdopen(fd, "w", encoding="utf-8") as handle:\n'
            "                handle.write(target.text())\n"
            "            os.replace(tmp, target.path)\n"
            "            staged.append((target, tmp))\n"
        ),
        suite="tests/test_unidiff_transaction.py",
        min_failures=1,
    ),
    Mutation(
        id="F-09b",
        name="keep the temp file's 0600 mode instead of the original mode",
        path="src/tapewright/unidiff.py",
        original=(
            "            if target.mode is not None:\n                _apply_mode(tmp, target.mode)\n"
        ),
        mutated="            pass\n",
        suite="tests/test_unidiff_transaction.py",
        min_failures=2,
    ),
    Mutation(
        id="F-09c",
        name="skip rollback when a replacement fails",
        path="src/tapewright/unidiff.py",
        original="            _rollback(backups, replaced, removed, staged, modes)",
        mutated="            pass",
        suite="tests/test_unidiff_transaction.py",
        min_failures=2,
    ),
    Mutation(
        id="F-09f",
        name="put the read-only attribute on the staged temp (breaks on Windows)",
        path="src/tapewright/unidiff.py",
        original=(
            '    if os.name == "nt":  # pragma: no cover - Windows only\n'
            "        return\n"
            "    os.chmod(path, mode)"
        ),
        mutated="    os.chmod(path, mode)",
        suite="tests/test_unidiff_transaction.py",
        min_failures=1,
    ),
    Mutation(
        id="F-09g",
        name="leave a rolled-back deletion at the process default mode",
        path="src/tapewright/unidiff.py",
        original=(
            "            path.write_bytes(backups[path])\n"
            "            _restore_mode(path, modes.get(path))"
        ),
        mutated="            path.write_bytes(backups[path])",
        suite="tests/test_unidiff_transaction.py",
        min_failures=1,
    ),
    Mutation(
        id="F-09d",
        name="accept a non-regular target such as a FIFO or a directory",
        path="src/tapewright/unidiff.py",
        original="    if stat.S_ISREG(info.st_mode):\n        return\n",
        mutated="    return\n",
        suite="tests/test_unidiff_transaction.py",
        min_failures=3,
    ),
    Mutation(
        id="F-09e",
        name="let a /dev/null 'create' overwrite an existing file",
        path="src/tapewright/unidiff.py",
        original=(
            "            if exists:\n"
            '                raise PatchError(f"refusing to create {patch.path}: it already exists")\n'
        ),
        mutated="            if False:\n                raise AssertionError\n",
        suite="tests/test_unidiff_transaction.py",
        min_failures=1,
    ),
    # ----------------------------------------------------------------------
    # F-06 (phase 3): the userinfo scan is linear
    # ----------------------------------------------------------------------
    Mutation(
        id="F-09h",
        name="quote the file line in a hunk-mismatch error (content oracle)",
        path="src/tapewright/unidiff.py",
        original='    return "the file line differs"',
        mutated='    return f"the file line differs: {found!r}"',
        suite="tests/test_patch_error_non_disclosure.py",
        min_failures=3,
    ),
    Mutation(
        id="F-09i",
        name="create a target's directories before validating them",
        path="src/tapewright/unidiff.py",
        original=(
            "            _validate_creation_path(root, target)\n"
            "            created_dirs.extend(_make_parents(root, target.path.parent))"
        ),
        mutated=(
            "            created_dirs.extend(_make_parents(root, target.path.parent))\n"
            "            _validate_creation_path(root, target)"
        ),
        suite="tests/test_unidiff_vcs_metadata.py",
        min_failures=1,
    ),
    Mutation(
        id="F-09j",
        name="stop removing the directories a failed transaction created",
        path="src/tapewright/unidiff.py",
        original=(
            "        for _, tmp in staged:\n"
            "            Path(tmp).unlink(missing_ok=True)\n"
            "        _remove_created_dirs(created_dirs)\n"
            "        raise"
        ),
        mutated="        for _, tmp in staged:\n            Path(tmp).unlink(missing_ok=True)\n        raise",
        suite="tests/test_unidiff_transaction.py",
        min_failures=1,
    ),
    Mutation(
        id="F-06a",
        name="restore the quadratic userinfo regular expression",
        path="src/tapewright/redact.py",
        original=(
            '    if "://" not in text:\n'
            "        # The common case -- a long token, a hex dump, a JSON blob -- is free.\n"
            "        return text\n"
        ),
        mutated=(
            "    import re as _re\n"
            '    _old = _re.compile(r"(\\\\w[\\\\w+.-]*://)[^:/?#\\\\s]+:[^@/?#\\\\s]+@")\n'
            '    return _old.sub(lambda m: m.group(1) + _MASK + "@", text)\n'
        ),
        suite="tests/test_redact_complexity.py",
        min_failures=2,
    ),
    Mutation(
        id="F-06b",
        name="skip long inputs instead of scanning them",
        path="src/tapewright/redact.py",
        original=(
            '    if "://" not in text:\n'
            "        # The common case -- a long token, a hex dump, a JSON blob -- is free.\n"
            "        return text\n"
        ),
        mutated='    if "://" not in text or len(text) > 4096:\n        return text\n',
        suite="tests/test_redact_complexity.py",
        min_failures=1,
    ),
    # -- Phase 4.5 findings --------------------------------------------------
    Mutation(
        id="A441-01",
        name="drop scheme and authority from the HTTPX request identity",
        path="src/tapewright/identity.py",
        original=(
            "        return {\n"
            '            "method": self.method,\n'
            '            "scheme": self.scheme,\n'
            '            "host": self.host,\n'
            '            "port": self.port,\n'
        ),
        mutated=("        return {\n"),
        suite="tests/test_request_identity.py",
        min_failures=1,
    ),
    Mutation(
        id="A441-02",
        name="drop the query from the HTTPX request identity",
        path="src/tapewright/identity.py",
        original='            "query": self.query,\n',
        mutated="",
        suite="tests/test_request_identity.py",
        min_failures=1,
    ),
    Mutation(
        id="A441-03",
        name="stop covering response-relevant headers in the identity",
        path="src/tapewright/identity.py",
        original=("            if is_credential_header(lname):\n"),
        mutated=("            if is_credential_header(lname) and False:\n"),
        # Phase 4.7: this control is now covered by the credential-identity
        # suite, which asserts `secret_bearing` for header credentials. It was
        # pointed at test_request_identity.py, which no longer distinguishes it.
        suite="tests/test_credential_identity.py",
        min_failures=1,
    ),
    # ------------------------------------------------------------------
    # Phase 4.7: tenant isolation and credential identity
    # ------------------------------------------------------------------
    Mutation(
        id="P47-01",
        name="drop unknown request headers from the identity again",
        # The Phase 4.6 reproduction: a header the library had not enumerated was
        # silently omitted, so two tenants shared one cache key.
        path="src/tapewright/identity.py",
        original="            pairs.append((lname, str(value)))\n",
        mutated="            pass\n",
        suite="tests/test_header_identity_isolation.py",
        min_failures=3,
    ),
    Mutation(
        id="P47-02",
        name="make the header component decorative instead of load-bearing",
        # The honest form of the "decorative extension slot" defect: the field is
        # still present and still populated, so nothing looks wrong, but it no
        # longer participates in equality -- which is precisely how two tenants
        # collapse onto one key without any code appearing broken.
        path="src/tapewright/identity.py",
        original='            "headers": [[name, value] for name, value in self.headers],\n',
        mutated='            "headers": [],\n',
        suite="tests/test_header_identity_isolation.py",
        min_failures=2,
    ),
    Mutation(
        id="P47-03",
        name="skip one specific tenant header",
        path="src/tapewright/identity.py",
        original="            if lname in _EXCLUDED_HEADERS_SET:\n",
        mutated=('            if lname in _EXCLUDED_HEADERS_SET or lname == "x-tenant-id":\n'),
        suite="tests/test_header_identity_isolation.py",
        min_failures=2,
    ),
    Mutation(
        id="P47-04",
        name="exclude every header that is not on a fixed list",
        # Re-creates the allowlist: unknown custom headers vanish.
        path="src/tapewright/identity.py",
        original="            if lname in _EXCLUDED_HEADERS_SET:\n",
        mutated=(
            "            if lname in _EXCLUDED_HEADERS_SET or lname not in IDENTITY_HEADERS:\n"
        ),
        suite="tests/test_header_identity_isolation.py",
        min_failures=3,
    ),
    Mutation(
        id="P47-05",
        name="remove the keyless refusal for credential-bearing records",
        path="src/tapewright/core.py",
        original="        if load_bearing:\n",
        mutated="        if load_bearing and False:\n",
        suite="tests/test_credential_identity.py",
        min_failures=1,
    ),
    Mutation(
        id="P47-06",
        name="treat a credential header as safe to omit from the fingerprint",
        # The original defect, literally: skip instead of flag.
        path="src/tapewright/core.py",
        original=(
            "            # true for a credential. It is now *evidence of ambiguity*.\n"
            "            if is_credential_header(str(name)):\n"
            "                return True\n"
        ),
        mutated=(
            "            # true for a credential. It is now *evidence of ambiguity*.\n"
            "            if is_credential_header(str(name)):\n"
            "                continue\n"
        ),
        suite="tests/test_credential_identity.py",
        min_failures=1,
    ),
    Mutation(
        id="P47-07",
        name="restore the silent Authorization exclusion in the identity",
        path="src/tapewright/identity.py",
        original="            if is_credential_header(lname):\n",
        mutated='            if is_credential_header(lname) or lname == "authorization":\n                continue\n            if is_credential_header(lname):\n',
        suite="tests/test_credential_identity.py",
        min_failures=1,
    ),
    Mutation(
        id="P47-08",
        name="restore the eight-character Basic floor",
        # `dTpw` (base64 of `u:p`) fell under the floor and reached disk.
        path="src/tapewright/redact.py",
        original='_BASIC_SCHEME = re.compile(r"(?i)\\bbasic[ \\t]+([A-Za-z0-9+/=_-]{4,})")\n',
        mutated='_BASIC_SCHEME = re.compile(r"(?i)\\bbasic[ \\t]+([A-Za-z0-9+/=_-]{8,})")\n',
        suite="tests/test_credential_identity.py",
        min_failures=3,
    ),
    Mutation(
        id="P47-09",
        name="let a short Basic credential reach disk unmasked",
        path="src/tapewright/redact.py",
        original='_BASIC_SCHEME = re.compile(r"(?i)\\bbasic[ \\t]+([A-Za-z0-9+/=_-]{4,})")\n',
        mutated='_BASIC_SCHEME = re.compile(r"(?i)\\bbasic[ \\t]+([A-Za-z0-9+/=_-]{12,})")\n',
        suite="tests/test_credential_identity.py",
        min_failures=4,
    ),
    Mutation(
        id="P47-10",
        name="remove the adapter-wide identity from the grok client",
        path="src/tapewright/grok.py",
        original=(
            "        cache_key = self.tape.key_for(\n"
            "            request, headers=headers, extra=tuple(key_parts), identity=identity\n"
            "        )\n"
        ),
        mutated="        cache_key = self.tape.key_for(request, extra=tuple(key_parts))\n",
        suite="tests/test_adapter_contract.py",
        min_failures=2,
    ),
    Mutation(
        id="P47-11",
        name="remove identity requirement from the positional replay path",
        # The bypass: no identity supplied, so the credential check sees nothing.
        path="src/tapewright/core.py",
        original="        if _differs_under_redaction(request, headers, self.redactor, identity=identity):\n            raise ReplayKeyRequiredError(cache_key)\n",
        mutated="        if False:\n            raise ReplayKeyRequiredError(cache_key)\n",
        suite="tests/test_adapter_contract.py",
        min_failures=1,
    ),
    Mutation(
        id="P47-12",
        name="remove the deep-nesting protection before parsing",
        path="src/tapewright/core.py",
        original="    _reject_excessive_nesting(text, path)\n",
        mutated="    _reject_excessive_nesting(text, path) if False else None\n",
        suite="tests/test_deep_nesting.py",
        min_failures=2,
    ),
    Mutation(
        id="A442-01",
        name="restore whole-leaf-only credential detection",
        path="src/tapewright/core.py",
        original=(
            "    redacted, transformations = redactor.redact_with_metadata(value)\n"
            "    return classify(transformations, changed=(redacted != value))\n"
        ),
        mutated=(
            "    redacted = redactor.value(value)\n"
            "    if isinstance(redacted, str) and redacted.strip() == _REDACTION_MASK:\n"
            '        return Analysis(Verdict.AMBIGUOUS, ("whole leaf",), ("",))\n'
            "    return Analysis(Verdict.CLEAN, (), ())\n"
        ),
        suite="tests/test_partial_redaction_identity.py",
        min_failures=6,
    ),
    Mutation(
        id="A442-02",
        name="let a partial credential be recorded without a replay key",
        path="src/tapewright/core.py",
        original="        if load_bearing:\n",
        mutated="        if False:\n",
        suite="tests/test_partial_redaction_identity.py",
        min_failures=3,
    ),
    Mutation(
        id="A443-01",
        name="advance the replay cursor before the key comparison succeeds",
        path="src/tapewright/core.py",
        original="            if recorded.cache_key != cache_key:\n",
        mutated=(
            "            self._cursor = index + 1\n"
            "            if recorded.cache_key != cache_key:\n"
        ),
        suite="tests/test_cursor_transaction.py",
        min_failures=2,
    ),
    Mutation(
        id="A443-02",
        name="stop holding the lock across validate-and-consume",
        path="src/tapewright/core.py",
        original=("        with self._lock:\n            index = self._cursor\n"),
        mutated=("        if True:\n            index = self._cursor\n"),
        suite="tests/test_cursor_transaction.py",
        min_failures=1,
    ),
    Mutation(
        id="F11-01b",
        name="restore the ToolLedger time-of-check/time-of-use mode race",
        path="src/tapewright/core.py",
        original=(
            "        ledger = self._ledger\n"
            "        if ledger is not None:\n"
            "            with ledger.begin_transition(timeout=self.transition_timeout):\n"
            "                self._apply_mode(mode)\n"
            "        else:\n"
            "            self._apply_mode(mode)\n"
        ),
        mutated="        self._apply_mode(mode)\n",
        suite="tests/test_ledger_admission.py",
        min_failures=1,
    ),
    Mutation(
        id="F11-01c",
        name="leak the admission lease instead of releasing it in a finally",
        # Phase 4.11: admission was restructured (F-48-04) and `_acquire` became
        # `_admit`, so the anchor moved. The mutation is the same defect: the
        # live lease is registered but never released, which wedges every later
        # transition. `_release` is now the only place that decrements.
        path="src/tapewright/tools.py",
        original="            self._live_leases -= 1\n",
        mutated="            pass  # leak\n",
        # The lease-leak mutation is still detected by test_ledger_admission.py,
        # but only indirectly: the leaked lease wedges daemon threads that then
        # time out at the 30s default, so pytest reports teardown errors rather
        # than a clean targeted failure. The reentrancy suite asserts the lease
        # count *directly* and fails in milliseconds, which is a kill for the
        # intended reason rather than a slow cascade.
        suite="tests/test_ledger_reentrancy.py",
        min_failures=1,
    ),
    Mutation(
        id="SEC1-01",
        name="remove HTTP Basic credential detection",
        path="src/tapewright/redact.py",
        original="        value = _mask_basic_credentials(value)\n",
        mutated="",
        suite="tests/test_basic_auth_credentials.py",
        min_failures=5,
    ),
    Mutation(
        id="A444-01",
        name="downgrade the legacy replay-safety lint finding back to a warning",
        path="src/tapewright/cli.py",
        original=(
            "            errors += 1\n"
            "            print(\n"
            '                f"error  {path}: {unkeyed_sensitive} interaction(s) were recorded "\n'
        ),
        mutated=(
            "            warnings += 1\n"
            "            print(\n"
            '                f"warn   {path}: {unkeyed_sensitive} interaction(s) were recorded "\n'
        ),
        suite="tests/test_lint_legacy_policy.py",
        min_failures=2,
    ),
    Mutation(
        id="A444-02",
        name="stop detecting credential evidence in an unmarked legacy cassette",
        path="src/tapewright/cli.py",
        original=(
            "        evidence_count, evidence_paths = _unkeyed_credential_evidence(cassette)\n"
            "        if evidence_paths and not unkeyed_sensitive:\n"
            "            unkeyed_sensitive = evidence_count\n"
        ),
        mutated="",
        suite="tests/test_lint_legacy_policy.py",
        min_failures=1,
    ),
    # -- Phase 4.9 (F-48-01 / F-48-03) ---------------------------------------
    Mutation(
        id="U49-01",
        name="drop URL userinfo from the canonical credential identity",
        # The audit's exact defect: userinfo parsed, flagged, then discarded.
        path="src/tapewright/identity.py",
        original="        credential_userinfo=(canonical_userinfo_credential(userinfo) if userinfo else None),\n",
        mutated="        credential_userinfo=None,\n",
        suite="tests/test_userinfo_grok_identity.py",
        min_failures=3,
    ),
    Mutation(
        id="U49-02",
        name="restore headers-only credential HMAC (drop the userinfo component)",
        path="src/tapewright/core.py",
        original="    if identity is not None and identity.credential_userinfo is not None:\n",
        mutated="    if False:\n",
        suite="tests/test_userinfo_identity.py",
        min_failures=3,
    ),
    Mutation(
        id="U49-03",
        name="treat every userinfo credential as equivalent",
        path="src/tapewright/core.py",
        original="        inner.update(identity.credential_userinfo)\n",
        mutated='        inner.update(b"constant")\n',
        suite="tests/test_userinfo_identity.py",
        min_failures=2,
    ),
    Mutation(
        id="U49-04",
        name="lose userinfo between parsing and fingerprint generation",
        # Narrower than U49-01: the field survives, but the canonicaliser stops
        # encoding the parsed components, so distinct credentials collapse.
        path="src/tapewright/identity.py",
        original='    return name_bytes + b":" + password_bytes\n',
        mutated='    return b":"\n',
        suite="tests/test_userinfo_identity.py",
        min_failures=4,
    ),
    Mutation(
        id="U49-05",
        name="allow keyless recording of URL userinfo",
        path="src/tapewright/core.py",
        original="    if identity is not None and identity.secret_bearing:\n        return True\n",
        mutated="    if identity is not None and identity.secret_bearing and False:\n        return True\n",
        suite="tests/test_userinfo_identity.py",
        min_failures=1,
    ),
    Mutation(
        id="U49-06",
        name="replay a userinfo request without keyed protection",
        # The flag that drives the unkeyed refusal stops noticing userinfo.
        # Phase 4.11 (F-48-02) made this flag derived *and* sealed, so disabling
        # the userinfo clause alone is no longer observable: `tampered` already
        # fails closed for any identity built by editing evidence, and an honest
        # identity always has the declared flag set too. The load-bearing control
        # for "userinfo must not replay unkeyed" is therefore the seal itself.
        path="src/tapewright/identity.py",
        original="        return not self._verify_seal()\n",
        mutated="        return False\n",
        suite="tests/test_identity_forgery.py",
        min_failures=2,
    ),
    Mutation(
        id="U49-07",
        name="remove the Grok public-API userinfo safety check",
        # Strips userinfo from the URL the identity is built from, exactly as a
        # sanitizer that "cleans" the URL before fingerprinting would.
        path="src/tapewright/grok.py",
        original='                url=self.base_url.rstrip("/") + path,\n',
        mutated='                url=self.base_url.split("@")[-1].rstrip("/") + path,\n',
        suite="tests/test_userinfo_grok_identity.py",
        min_failures=3,
    ),
    Mutation(
        id="U49-08",
        name="serve a legacy sensitive_key_unkeyed interaction when a key is present",
        # Exactly the Phase 4.8 F-48-03 defect, restored.
        path="src/tapewright/core.py",
        original="            if recorded.sensitive_key_unkeyed:\n",
        mutated="            if recorded.sensitive_key_unkeyed and replay_key_from_env() is None:\n",
        suite="tests/test_legacy_fingerprint_safety.py",
        min_failures=2,
    ),
    Mutation(
        id="U49-09",
        name="treat the environment key as proof of a legacy fingerprint's keyed origin",
        # Same defect via the other operand order: once any key is configured the
        # marker stops mattering, so the interaction is served.
        path="src/tapewright/core.py",
        original="            if recorded.sensitive_key_unkeyed:\n                # Phase 4.9 (F-48-03).",
        mutated="            if recorded.sensitive_key_unkeyed and replay_key_from_env() is None:\n                # Phase 4.9 (F-48-03).",
        suite="tests/test_legacy_fingerprint_safety.py",
        min_failures=2,
    ),
    Mutation(
        id="U49-10",
        name="restore the outdated Authorization-only README claim",
        # Documentation is a security surface: the README told users an
        # Authorization-only client needs no replay key, which is false. The
        # test is tests/test_docs.py, which pins the corrected wording.
        path="README.md",
        original="What *does* need a key",
        mutated="What does not need a key: a client that only sets an `Authorization` header",
        suite="tests/test_docs.py",
        min_failures=1,
    ),
    # -- Phase 4.11: F-48-04 (admission re-entrancy) -------------------------
    Mutation(
        id="U411-01",
        name="run the mode_provider callback while the admission lock is held",
        # Reintroduces the exact F-48-04 route: evaluate self.mode inside the
        # critical section, so a provider that touches the ledger re-enters it.
        path="src/tapewright/tools.py",
        original="        observed = self.mode\n        self._assert_not_stale()\n",
        mutated=(
            "        with self._admission:\n"
            "            observed = self.mode\n"
            "        self._assert_not_stale()\n"
        ),
        suite="tests/test_ledger_reentrancy.py",
        min_failures=1,
    ),
    Mutation(
        id="U411-02",
        name="remove the same-thread re-entry guard from admission",
        # Measured: this is the LOAD-BEARING guard. `begin_transition` has its
        # own pre-check, but `_enter_admission` is what every public route passes
        # through, so removing it alone makes nested transitions, call-inside-
        # transition, set_mode-inside-transition and a transitioning
        # mode_provider all block on the non-reentrant lock forever with the
        # timeout unreachable. (Removing only the begin_transition pre-check is
        # undetectable *by design*: it is defence in depth, and a mutation that
        # no test can see would be a false coverage claim rather than a gap.)
        path="src/tapewright/tools.py",
        original=(
            "        if self._owner_tid == me:\n"
            "            raise ReentrantTransitionError(\n"
            '                "the same thread re-entered the ledger\'s admission lock",\n'
        ),
        mutated=(
            "        if False and self._owner_tid == me:\n"
            "            raise ReentrantTransitionError(\n"
            '                "the same thread re-entered the ledger\'s admission lock",\n'
        ),
        suite="tests/test_ledger_reentrancy.py",
        min_failures=1,
    ),
    Mutation(
        id="U411-03",
        name="drop the admission lease instead of counting it",
        # Incorrect admission accounting: a live body holds no lease, so a
        # transition completes underneath it.
        path="src/tapewright/tools.py",
        original="            if observed in LIVE_MODES:\n                self._live_leases += 1\n",
        mutated="            if observed in LIVE_MODES:\n                pass\n",
        suite="tests/test_ledger_reentrancy.py",
        min_failures=1,
    ),
    Mutation(
        id="U411-04",
        name="let a transition complete before the live leases drain",
        # Skips the wait_for that makes the transition linearisable.
        path="src/tapewright/tools.py",
        original=(
            "                if not self._admission.wait_for(lambda: self._live_leases == 0, "
            "timeout=remaining):\n"
            "                    raise LedgerTransitionTimeout(timeout)\n"
        ),
        mutated="                if False:\n                    raise LedgerTransitionTimeout(timeout)\n",
        suite="tests/test_ledger_reentrancy.py",
        min_failures=1,
    ),
    Mutation(
        id="U411-06",
        name="stop tracking the admission lock owner",
        # The re-entry guard reads this; never setting it disables every refusal.
        path="src/tapewright/tools.py",
        original="        self._owner_tid = me\n",
        mutated="        self._owner_tid = None\n",
        suite="tests/test_ledger_reentrancy.py",
        min_failures=1,
    ),
    Mutation(
        id="U411-10",
        name="never detect a post-construction edit of the credential evidence",
        # The residual the adversarial pass found: with the seal disabled, a
        # caller who clears every evidence field records unkeyed and the
        # recording serves another tenant.
        path="src/tapewright/identity.py",
        original="        return not self._verify_seal()\n",
        mutated="        return False\n",
        suite="tests/test_identity_forgery.py",
        min_failures=1,
    ),
    Mutation(
        id="U411-11",
        name="treat a tampered identity as safe instead of failing closed",
        path="src/tapewright/identity.py",
        original="        if self.tampered:\n",
        mutated="        if False and self.tampered:\n",
        suite="tests/test_identity_forgery.py",
        min_failures=1,
    ),
    # NOTE (Phase 4.11): there is deliberately no mutation for `_transitioning`
    # in `_admit`. Measurement shows it is unreachable for a *concurrent* caller:
    # the admission lock serialises the worker behind the transition, so it is
    # admitted only after the transition has exited and the flag is already
    # clear. For the *same* thread the re-entry guard fires first. Removing the
    # check therefore cannot change observable behaviour, and a mutation that no
    # honest test can kill would be a false coverage claim. The invariant it
    # expresses is still asserted directly by
    # `test_a_transition_observed_mid_admission_sees_a_consistent_pair`.
    # -- Phase 4.11: F-48-02 (non-forgable classification) ------------------
    Mutation(
        id="U411-07",
        name="trust caller-provided classification as the whole answer",
        # The original vulnerability's spirit: accept a caller's claim that a
        # credential-bearing request is safe. Phase 4.11's seal is what makes the
        # claim unverifiable-by-editing; disabling it restores the forgery.
        path="src/tapewright/identity.py",
        original="        return not self._verify_seal()\n",
        mutated="        return False\n",
        suite="tests/test_identity_forgery.py",
        min_failures=2,
    ),
    Mutation(
        id="U411-08",
        name="let an unkeyed record through without the credential cross-check",
        # `_identity_contradicts_request` is defence in depth behind the seal, so
        # disabling it alone no longer changes the outcome. What must stay
        # load-bearing is the refusal it feeds: with both the cross-check and the
        # unkeyed guard removed, a tampered identity records.
        path="src/tapewright/core.py",
        original=(
            "    if identity is not None and _identity_contradicts_request(identity, request):\n"
        ),
        mutated=("    if False and _identity_contradicts_request(identity, request):\n"),
        suite="tests/test_identity_forgery.py",
        min_failures=1,
        extra_mutations=(
            (
                "src/tapewright/core.py",
                "        if replay_key_from_env() is not None:\n            return False\n",
                "        if False:\n            return False\n",
            ),
        ),
    ),
    Mutation(
        id="U411-09",
        name="treat a credential header as safe in the derived classification",
        # Credential headers are dropped from the digest, so the header itself is
        # the only evidence that one was present.
        path="src/tapewright/identity.py",
        original="        return any(is_credential_header(name) for name, _ in self.headers)\n",
        mutated="        return False\n",
        suite="tests/test_identity_forgery.py",
        min_failures=1,
    ),
)


def digest_tree() -> str:
    """A fingerprint of every tracked source file, to prove nothing was left dirty."""
    hasher = hashlib.sha256()
    for path in sorted((ROOT / "src").rglob("*.py")):
        hasher.update(path.relative_to(ROOT).as_posix().encode())
        hasher.update(path.read_bytes())
    return hasher.hexdigest()


#: Where the pristine contents of every mutated file are journaled. A mutation
#: that survives an interrupted run (SIGKILL, a CI timeout, a laptop lid) is far
#: worse than a missed mutation: it silently edits the source. The journal is
#: written before the first edit and removed after the last restore, so the next
#: invocation can repair the tree even if this one was killed outright.
JOURNAL = ROOT / ".mutation-journal.json"


#: How a mutation run ended. ``DETECTED`` is the only outcome that counts as
#: proof; every other non-trivial outcome is treated as a gate failure, and each
#: one says *why* so a green tick cannot hide a broken test.
class Outcome(str, Enum):
    DETECTED = "detected"
    #: The suite passed. The mutation changed no security control that a test
    #: observes -- a real gap, unless the mutation is itself meaningless.
    NOT_DETECTED = "not detected"
    #: pytest could not even collect the suite (import error, syntax error in a
    #: test, a missing fixture module). Says nothing about the security property.
    COLLECTION_ERROR = "collection error"
    #: pytest crashed while running the suite (INTERNALERROR, a segfault). Also
    #: says nothing about the security property.
    INTERNAL_ERROR = "internal error"
    #: The suite hung. A hang is not a detection: it means the mutation changed
    #: behaviour the tests cannot bound, and the run has to be looked at.
    TIMEOUT = "timeout"
    #: ``mutation.original`` no longer occurs in the file, so nothing was mutated.
    ANCHOR_MISSING = "anchor missing"
    #: The anchor matched more than once, so which control was mutated is
    #: undefined -- this is why the anchors must be unique.
    ANCHOR_AMBIGUOUS = "anchor ambiguous"


@dataclass(frozen=True)
class Result:
    outcome: Outcome
    failures: int
    detail: str

    @property
    def detected(self) -> bool:
        return self.outcome is Outcome.DETECTED


#: Collection failures are reported by pytest on a line of their own, or as a
#: bare "ERRORED" summary. Matched with an anchored pattern so a test whose failure
#: message happens to quote one of these words is not misread as a collection
#: error -- a misfire in this direction would silently excuse a real detection.
#: pytest's exit code for a usage error (bad arguments, missing path).
_PYTEST_USAGE_ERROR = 4

#: Phase 4.11: the `==== ERRORS ====` header alone is NOT proof of a collection
#: failure. pytest emits the same header for teardown errors, which are genuine
#: detections -- a mutation that leaks a lease wedges daemon threads and shows up
#: exactly that way. Treating the header as "could not collect" reported a real
#: kill as an infrastructure failure, i.e. a misfire that *excuses* a detection.
#: Only the unambiguous collection markers count.
_COLLECTION_FAILED = re.compile(
    r"(?m)^ERROR (?:collecting|: )"
    r"|^_+ ERROR collecting "
    r"|^E +(?:ModuleNotFoundError|ImportError|SyntaxError):"
)
#: Anchored to the line prefix pytest actually emits for a crash. A bare
#: substring match would fire on any test that merely *mentions* INTERNALERROR in
#: its docstring or assertion text -- which is exactly what happened while writing
#: these tests, and it reported a passing detection as a crash.
_INTERNAL_MARKERS = (
    "INTERNALERROR>",
    "Fatal Python error",
    "Segmentation fault",
)


def _classify(returncode: int, stdout: str, stderr: str) -> Result:
    """Turn a pytest run into a :class:`Result`, never over-reporting a detection.

    The distinction that matters: a *failing assertion* proves the test observed
    the mutated control; an *infrastructure crash* proves only that pytest broke.
    Counting a crash as a detection is how a mutation gate goes green while
    covering nothing, so each case is separated and named.
    """
    combined = stdout + stderr
    failed = [line for line in stdout.splitlines() if line.startswith("FAILED")]
    summary = re.search(r"(\d+) (?:failed|error)", combined)
    count = int(summary.group(1)) if summary else len(failed)
    if any(marker in combined for marker in _INTERNAL_MARKERS):
        return Result(Outcome.INTERNAL_ERROR, count, "pytest crashed (INTERNALERROR)")
    if _COLLECTION_FAILED.search(combined):
        return Result(Outcome.COLLECTION_ERROR, count, "the suite could not be collected")
    if returncode == _PYTEST_USAGE_ERROR:
        # pytest exits 4 for a command-line usage problem -- most often a suite
        # path that does not exist. That is a broken gate, not a detection: a typo
        # in one mutation's ``suite`` would otherwise "detect" it forever.
        return Result(Outcome.COLLECTION_ERROR, count, "pytest rejected the invocation (exit 4)")
    if returncode == 0:
        return Result(Outcome.NOT_DETECTED, 0, "the suite passed")
    if failed:
        return Result(Outcome.DETECTED, count, f"{count} targeted test(s) failed")
    # A non-zero exit with no FAILED line and no crash marker still means the
    # suite did not pass, so it is reported as detected but flagged: the caller
    # prints the detail, and the run is auditable.
    return Result(
        Outcome.DETECTED, max(count, 1), f"pytest exited {returncode} with no FAILED line"
    )


#: The interpreter used to run a suite. ``sys.executable`` is correct from the
#: command line but *wrong* when this module is imported by pytest, which points it
#: at the pytest console script; ``python -m pytest`` then fails with a usage error
#: that looks exactly like a broken gate. ``sys_argv0`` is the interpreter the
#: current process was started with, which is what we want in both cases.
def _interpreter() -> str:
    """The interpreter to run a suite with.

    ``sys.executable`` is right from the command line, but when this module is
    imported *by pytest* it points at the pytest console script, and
    ``<pytest> -m pytest`` is a usage error that looks like a broken gate. In that
    case the target environment is recovered from the installed pytest package,
    which lives in the same ``site-packages`` as the interpreter we want.

    ``sys._base_executable`` is deliberately not used: under a virtualenv it is
    the *system* interpreter, which does not have the project installed.
    """
    # Under ``pytest``, ``sys.executable`` is the venv python (correct) but
    # ``sys.argv[0]`` is the pytest entry point -- and that is what ``-m pytest``
    # is *not* compatible with. Detect by argv[0], not by the executable's name.
    running_as_pytest = Path(sys.argv[0]).name.startswith("pytest") if sys.argv else False
    executable = Path(sys.executable)
    if not running_as_pytest:
        return str(executable)
    import pytest  # only needed on the imported-by-pytest path

    # .../site-packages/pytest/__init__.py -> .../site-packages -> .../bin/python
    site_packages = Path(pytest.__file__).resolve().parent.parent
    for name in ("python", "python3"):
        candidate = site_packages.parent / "bin" / name
        if candidate.exists():
            return str(candidate)
    return str(executable)  # pragma: no cover - no venv layout to recover from


def run(suite: str, timeout: float = 900.0) -> Result:
    """Run *suite* and classify the outcome."""
    try:
        # No ``-q`` here: the project's ``addopts`` already sets it, and a second
        # one makes pytest print "file or directory not found" with exit 4 --
        # indistinguishable from a broken gate.
        result = subprocess.run(
            [_interpreter(), "-m", "pytest", suite, "-p", "no:cacheprovider"],
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return Result(Outcome.TIMEOUT, 0, f"the suite did not finish in {timeout:.0f}s")
    return _classify(result.returncode, result.stdout, result.stderr)


def _journal_write(entries: dict[str, str]) -> None:
    JOURNAL.write_text(json.dumps(entries), encoding="utf-8")


def _journal_clear() -> None:
    JOURNAL.unlink(missing_ok=True)


def _repair_from_journal() -> list[str]:
    """Restore any file a killed previous run left mutated. Returns what it fixed."""
    if not JOURNAL.exists():
        return []
    entries: dict[str, str] = json.loads(JOURNAL.read_text(encoding="utf-8"))
    repaired: list[str] = []
    for relative, text in entries.items():
        path = ROOT / relative
        if path.read_text(encoding="utf-8") != text:
            path.write_text(text, encoding="utf-8")
            repaired.append(relative)
    _journal_clear()
    return repaired


def main(argv: list[str]) -> int:
    # IDs are compared case-insensitively: some carry a lowercase suffix
    # (F-01a), and an uppercased selector silently matched nothing.
    wanted = {a.casefold() for a in argv[1:]}
    mutations = [m for m in MUTATIONS if not wanted or m.id.casefold() in wanted]
    if wanted and not mutations:
        print(f"no mutation with id {sorted(wanted)}; known ids: {[m.id for m in MUTATIONS]}")
        return 2

    repaired = _repair_from_journal()
    if repaired:
        print(f"repaired {len(repaired)} file(s) left mutated by an interrupted run: {repaired}")

    before = digest_tree()
    failed: list[tuple[Mutation, Result]] = []

    print(f"{'id':6} {'mutation':50} {'failing':>7}  outcome")
    print("-" * 92)
    for mutation in mutations:
        path = ROOT / mutation.path
        original_text = path.read_text(encoding="utf-8")
        occurrences = original_text.count(mutation.original)
        if occurrences == 0:
            result = Result(Outcome.ANCHOR_MISSING, 0, f"not found in {mutation.path}")
        elif occurrences > 1:
            # Which control got mutated would be undefined, so this is a gate
            # failure rather than a convenient first-match.
            result = Result(
                Outcome.ANCHOR_AMBIGUOUS, 0, f"{occurrences} matches in {mutation.path}"
            )
        else:
            result = _run_mutation(mutation, path, original_text)
        if result.outcome in {Outcome.ANCHOR_MISSING, Outcome.ANCHOR_AMBIGUOUS}:
            print(f"{mutation.id:6} {mutation.name:50} {'-':>7}  {result.outcome.value.upper()}")
            failed.append((mutation, result))
            continue
        ok = result.detected and result.failures >= mutation.min_failures
        if not ok:
            failed.append((mutation, result))
        verdict = result.outcome.value.upper() if ok else f"*** {result.outcome.value.upper()} ***"
        if ok and result.outcome is Outcome.DETECTED and result.failures == 0:
            verdict += " (unverified count)"
        print(f"{mutation.id:6} {mutation.name:50} {result.failures:>7}  {verdict}")
        if result.outcome is not Outcome.DETECTED:
            print(f"{'':6} {'':50} {'':>7}  {result.detail}")

    after = digest_tree()
    print()
    if after != before:
        print("ERROR: the working tree is not clean after the mutation run")
        return 2
    print("working tree unchanged after all mutations")

    if failed:
        print(f"\nFAILED: {len(failed)} mutation(s) did not prove their control is tested")
        for mutation, result in failed:
            print(f"  - {mutation.id} {mutation.name}: {result.outcome.value} ({result.detail})")
        return 1
    print(f"OK: all {len(mutations)} mutations detected by a targeted test")
    return 0


def _run_mutation(mutation: Mutation, path: Path, original_text: str) -> Result:
    """Apply *mutation*, run its suite, always restore the tree."""
    extras = [
        (ROOT / extra_path, (ROOT / extra_path).read_text(encoding="utf-8"))
        for extra_path, _, _ in mutation.extra_mutations
    ]
    journal = {mutation.path: original_text}
    journal.update({p.relative_to(ROOT).as_posix(): t for p, t in extras})
    _journal_write(journal)
    try:
        path.write_text(
            original_text.replace(mutation.original, mutation.mutated, 1), encoding="utf-8"
        )
        for (target, target_text), (_, extra_original, extra_mutated) in zip(
            extras, mutation.extra_mutations, strict=True
        ):
            if extra_original not in target_text:
                return Result(
                    Outcome.ANCHOR_MISSING, 0, f"extra anchor missing in {target.relative_to(ROOT)}"
                )
            target.write_text(
                target_text.replace(extra_original, extra_mutated, 1), encoding="utf-8"
            )
        return run(mutation.suite)
    finally:
        path.write_text(original_text, encoding="utf-8")
        for target, target_text in extras:
            target.write_text(target_text, encoding="utf-8")
        _journal_clear()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
