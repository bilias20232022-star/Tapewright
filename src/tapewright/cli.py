"""Command line interface: inspect, lint, verify, and re-scrub cassettes.

No third-party dependencies; argparse only, so ``pip install tapewright`` is
enough to run it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .config import Config
from .core import (
    _FORMAT,
    Cassette,
    Interaction,
    Snapshots,
    _atomic_replace,
    _reject_excessive_nesting,
    _reject_unsafe_write_path,
    _scrub_meta,
    checksum,
    response_text,
)
from .errors import CassetteError, CassetteIntegrityError, TapewrightError
from .redact import Finding, Redactor, _is_sensitive_key

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except TapewrightError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILED
    except BrokenPipeError:  # pragma: no cover - `tapewright ... | head`
        # Python flushes stdout at exit and raises again on a closed pipe; the
        # conventional fix is to silence the second failure. Piping into `head`
        # is normal usage, not an error worth a traceback.
        import os

        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 141
    except KeyboardInterrupt:  # pragma: no cover - interactive
        return 130
    except OSError as exc:
        # A permission error, a directory passed where a file was expected, a
        # disk that filled up: all of these are ordinary operator mistakes, and
        # `scrub` already reported them cleanly while `inspect`/`verify`/`lint`
        # dumped a traceback for the same conditions. One behaviour for all
        # commands: name the operation and the path, exit non-zero, no stack.
        detail = exc.strerror or str(exc)
        target = f" ({exc.filename})" if getattr(exc, "filename", None) else ""
        print(f"error: {detail}{target}", file=sys.stderr)
        return EXIT_FAILED


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tapewright",
        description="Inspect and validate tapewright cassettes (recorded Grok agents).",
    )
    parser.add_argument("--version", action="version", version=f"tapewright {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    inspect = sub.add_parser("inspect", help="show the recorded call graph")
    inspect.add_argument("cassette", type=Path)
    inspect.add_argument("--json", action="store_true", help="machine-readable output")
    inspect.add_argument("--no-verify", action="store_true", help="skip the checksum check")
    inspect.set_defaults(handler=_cmd_inspect)

    verify = sub.add_parser("verify", help="check checksums (a non-zero exit fails CI)")
    verify.add_argument("cassettes", type=Path, nargs="+")
    verify.set_defaults(handler=_cmd_verify)

    lint = sub.add_parser("lint", help="look for secrets and missing checksums")
    lint.add_argument("cassettes", type=Path, nargs="+")
    lint.add_argument(
        "--fail-on",
        choices=["any", "error"],
        default="error",
        help="'any' fails on warnings too (default: errors only)",
    )
    lint.set_defaults(handler=_cmd_lint)

    tools = sub.add_parser("tools", help="list recorded tool calls and audit them")
    tools.add_argument("cassette", type=Path)
    tools.add_argument("--json", action="store_true", help="machine-readable output")
    tools.add_argument("--strict", action="store_true", help="exit non-zero on audit findings")
    tools.set_defaults(handler=_cmd_tools)

    diff = sub.add_parser("diff", help="compare two recordings and report behavioural changes")
    diff.add_argument("left", type=Path, help="baseline cassette")
    diff.add_argument("right", type=Path, help="candidate cassette")
    diff.add_argument("--json", action="store_true", help="machine-readable output")
    diff.set_defaults(handler=_cmd_diff)

    sign = sub.add_parser("sign", help="sign cassettes with HMAC-SHA256 (TAPEWRIGHT_MAC_KEY)")
    sign.add_argument("cassettes", type=Path, nargs="+")
    sign.add_argument("--check", action="store_true", help="report status without signing")
    sign.set_defaults(handler=_cmd_sign)

    scrub = sub.add_parser("scrub", help="re-apply redaction rules to a cassette in place")
    scrub.add_argument("cassette", type=Path)
    scrub.add_argument("--check", action="store_true", help="report without writing")
    scrub.set_defaults(handler=_cmd_scrub)

    recover = sub.add_parser(
        "recover",
        help="deliberately re-establish a cassette checksum (does not sign)",
        description=(
            "Recompute a cassette's checksum after a deliberate edit, writing a NEW "
            "file. This is the only command that recomputes a checksum: `scrub` and "
            "`sign` refuse a body that does not match its stored checksum. The output "
            "is unauthenticated (no MAC) and carries a recovery marker in its metadata."
        ),
    )
    recover.add_argument("cassette", type=Path, help="the cassette whose checksum is invalid")
    recover.add_argument(
        "--output",
        type=Path,
        required=True,
        help="where to write the recovered cassette (never the input file)",
    )
    recover.add_argument(
        "--reason",
        required=True,
        help="why the checksum no longer matches; recorded in the output metadata",
    )
    recover.add_argument(
        "--acknowledge-unauthenticated",
        action="store_true",
        help=(
            "required: confirm you accept that the recovered cassette carries no "
            "cryptographic assurance and must be re-signed deliberately"
        ),
    )
    recover.add_argument(
        "--accept-tampering",
        action="store_true",
        help=(
            "recover even when the body was altered after signing (a valid MAC over "
            "the stored checksum). Refused by default."
        ),
    )
    recover.add_argument("--force", action="store_true", help="overwrite an existing --output file")
    recover.set_defaults(handler=_cmd_recover)

    return parser


def _load(path: Path, *, verify: bool = True) -> Cassette:
    """Load a cassette, refusing a path that is not a readable file.

    ``Cassette.load`` treats a missing file as an empty cassette, which is right
    for the recorder (start fresh) and wrong for every read-only command: it made
    ``inspect`` report "0 interactions" and exit 0 for a typo in the filename, so
    a CI step that meant to check a cassette passed while checking nothing.
    """
    if not path.exists():
        raise CassetteError(f"{path} does not exist")
    if not path.is_file():
        raise CassetteError(f"{path} is not a file")
    return Cassette.load(path, verify=verify)


def _request_parts(item: Interaction) -> tuple[str | None, dict[str, Any]]:
    """Return ``(path, body)`` for one interaction, tolerating malformed bodies.

    A cassette is untrusted input. `Cassette.load` validates the envelope, but
    a request body written by an older build (or by hand) can be a list or a
    scalar; reading `.get()` on it raised `AttributeError` straight out of the
    CLI instead of printing the interaction.
    """
    request = item.request if isinstance(item.request, dict) else {}
    path = request.get("path")
    body = request.get("body")
    return path if isinstance(path, str) else None, body if isinstance(body, dict) else {}


def _cmd_inspect(args: argparse.Namespace) -> int:
    cassette = _load(args.cassette, verify=not args.no_verify)
    if args.json:
        rows = []
        for index, item in enumerate(cassette.interactions):
            path, body = _request_parts(item)
            rows.append(
                {
                    "index": index,
                    "cache_key": item.cache_key,
                    "path": path,
                    "model": body.get("model"),
                    "status": item.status,
                    "text": response_text(item.response_body)[:200],
                    "tool_calls": [c["name"] for c in Snapshots([item]).tool_calls()],
                }
            )
        payload = {
            "path": str(cassette.path),
            "checksum_valid": _checksum_ok(cassette.path),
            "meta": cassette.meta,
            "interactions": rows,
        }
        print(json.dumps(payload, indent=2))
        return EXIT_OK

    print(f"{cassette.path}")
    print(f"  interactions: {len(cassette.interactions)}")
    print(f"  checksum:     {'valid' if _checksum_ok(cassette.path) else 'INVALID'}")
    for key in ("created_at", "updated_at", "tapewright_version", "model", "provenance", "sealed"):
        if key in cassette.meta:
            print(f"  {key + ':':<13} {cassette.meta[key]}")
    print()
    for index, item in enumerate(cassette.interactions):
        path, body = _request_parts(item)
        kind = "json" if "text" in body else "text"
        calls = Snapshots([item]).tool_calls()
        print(f"[{index}] {path or '?'}  status={item.status}  mode={kind}")
        print(f"    model={body.get('model', '?')}  key={item.cache_key[:12]}")
        if calls:
            for call in calls:
                print(f"    -> tool_call {call['name']}({_short(call.get('arguments'))})")
        text = response_text(item.response_body).replace("\n", " ")
        if text:
            print(f"    text: {text[:140]}")
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    """Verify checksums *and* report authentication status separately.

    The two questions are different: "is this file intact?" and "can I prove who
    wrote it?". Conflating them is how a checksum gets mistaken for a signature.
    """
    import json as jsonlib

    from .integrity import verify_document

    failures = 0
    for path in args.cassettes:
        try:
            _load(path)
        except TapewrightError as exc:
            failures += 1
            print(f"FAIL  {path}: {exc}", file=sys.stderr)
            continue
        raw = jsonlib.loads(path.read_text(encoding="utf-8"))
        # Pass the key explicitly: without it a signed cassette is reported as
        # "not verified", which is true but reads as "unsigned".
        from .integrity import mac_key_from_env

        # The checksum must be *evaluated*, not assumed. Defaulting this to True
        # let a file whose body no longer matched its stored checksum report a
        # valid signature: the HMAC covers the checksum *field*, so a stale
        # checksum with an untouched MAC verified perfectly while the body was
        # wrong. An HMAC over stale metadata is not evidence the cassette is sound.
        status = verify_document(
            raw, key=mac_key_from_env(), checksum_valid=_document_checksum_ok(raw)
        )
        if status.satisfied:
            print(f"{path}  ({status.describe()})")
        else:
            # Non-zero exit whenever the status is unacceptable under the mode in
            # force. A signed-but-unverifiable cassette under strict mode used to
            # print "signed, not verified" and exit 0, which reads as success.
            failures += 1
            print(f"FAIL  {path}: {status.failure()}  ({status.describe()})", file=sys.stderr)
    return EXIT_FAILED if failures else EXIT_OK


def _cmd_sign(args: argparse.Namespace) -> int:
    import json as jsonlib

    from .errors import ConfigError
    from .integrity import mac_key_from_env, sign_document, verify_document

    key = mac_key_from_env()
    if args.check:
        bad = 0
        for path in args.cassettes:
            try:
                raw = jsonlib.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                print(f"error  {path}: not readable JSON: {exc}", file=sys.stderr)
                bad += 1
                continue
            # `sign --check` must never report success for a file that is not a
            # cassette. A JSON array or a scalar has no `format`/`body`, and
            # calling `.get()` on it raised AttributeError; an arbitrary object
            # with a matching checksum for `{}` was reported as "unsigned" and
            # exited 0, which reads as a verified cassette.
            if not isinstance(raw, dict) or raw.get("format") != _FORMAT:
                print(f"error  {path}: not a tapewright cassette", file=sys.stderr)
                bad += 1
                continue
            if not isinstance(raw.get("body"), dict):
                print(f"error  {path}: cassette body is not an object", file=sys.stderr)
                bad += 1
                continue
            # Same rule as `verify`: a checksum that does not match the body is
            # corruption, and no MAC can make a corrupt cassette authentic.
            status = verify_document(raw, key=key, checksum_valid=_document_checksum_ok(raw))
            print(f"{path}: {status.describe()}")
            if not status.satisfied:
                bad += 1
        return EXIT_FAILED if bad else EXIT_OK

    # Reject unsafe write paths before touching key/material so the safety
    # error is clear and no write happens through a link.
    for path in args.cassettes:
        try:
            _reject_unsafe_write_path(path)
        except CassetteError as exc:
            print(f"error  {path}: {exc}", file=sys.stderr)
            return EXIT_FAILED

    if key is None:
        raise ConfigError(
            "TAPEWRIGHT_MAC_KEY is not set, so there is nothing to sign with",
            hint=(
                'Generate a team secret, e.g. python -c "import secrets; '
                'print(secrets.token_hex(32))", and export TAPEWRIGHT_MAC_KEY. '
                "Share it out of band with everyone who verifies cassettes."
            ),
        )
    for path in args.cassettes:
        try:
            document = jsonlib.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error  {path}: not readable JSON: {exc}", file=sys.stderr)
            return EXIT_FAILED
        if not isinstance(document, dict) or document.get("format") != "tapewright.cassette":
            print(f"error  {path}: not a tapewright cassette", file=sys.stderr)
            return EXIT_FAILED
        try:
            sign_document(document, key)
        except TapewrightError as exc:
            # The document is not a signable cassette (wrong shape) or its
            # stored checksum is stale. Both are refused, nothing is written,
            # and the hint names the deliberate recovery path.
            print(f"error  {path}: {exc}", file=sys.stderr)
            if exc.hint:
                print(f"       hint: {exc.hint}", file=sys.stderr)
            return EXIT_FAILED
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tapewright-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(jsonlib.dumps(document, indent=2, ensure_ascii=False) + "\n")
            _atomic_replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        # Claim success only after the bytes on disk verify. Printing "signed"
        # for a write that did not land is the failure mode N4 is about: a
        # success line the following `verify` immediately contradicts.
        try:
            written = jsonlib.loads(path.read_text(encoding="utf-8"))
            status = verify_document(
                written, key=key, checksum_valid=_document_checksum_ok(written)
            )
        except (OSError, ValueError) as exc:
            print(f"error  {path}: signed, but the result is not readable: {exc}", file=sys.stderr)
            return EXIT_FAILED
        if not status.authentic:
            print(
                f"error  {path}: signed, but the written file does not verify "
                f"({status.describe()})",
                file=sys.stderr,
            )
            return EXIT_FAILED
        # The verification above is what licenses this line; the wording stays
        # plain so that `sign --check`, which reports status, keeps the only
        # "authenticated"/"CORRUPT" vocabulary a reader has to compare.
        print(f"signed {path}")
    return EXIT_OK


def _raw_document(path: Path) -> dict[str, Any]:
    """Read a cassette file without applying any policy.

    `scrub` and `lint` must see what is *actually on disk*. Going through
    `Cassette.load` would redact it first and then report nothing to fix.
    """
    import json as _json

    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        # "not readable JSON" for a permission error sent the reader looking at
        # the file's contents when the problem was the file's permissions.
        raise CassetteError(str(exc.strerror or exc)) from exc
    # Phase 4.7: same depth policy as Cassette.load, applied before parsing.
    # `scrub` and `lint` read the raw document, so guarding only Cassette.load
    # left them able to raise a raw RecursionError on the same input.
    _reject_excessive_nesting(text, path)
    try:
        raw = _json.loads(text)
    except ValueError as exc:
        raise CassetteError(f"not valid JSON: {exc}") from exc
    except RecursionError as exc:  # pragma: no cover - pre-check normally wins
        raise CassetteError("nests too deeply to parse") from exc
    if not isinstance(raw, dict) or raw.get("format") != "tapewright.cassette":
        raise CassetteError("not a tapewright cassette")
    return raw


def _scan_document(document: dict[str, Any], redactor: Redactor) -> list[Finding]:
    """Every finding in a raw cassette document, structural and textual.

    Only content is scanned: ``checksum`` and ``mac`` are integrity materials, not
    user data, and flagging a base64 digester as a secret would make the check
    useless.
    """
    body = document.get("body") or {}
    findings: list[Finding] = []
    findings.extend(redactor.findings(body.get("meta") or {}))
    for interaction in body.get("interactions") or []:
        if isinstance(interaction, dict):
            findings.extend(redactor.findings(interaction.get("request") or {}))
            response = interaction.get("response") or {}
            if isinstance(response, dict):
                findings.extend(redactor.findings(response.get("body") or {}))
                findings.extend(redactor.findings(response.get("headers") or {}))
    for call in body.get("tool_calls") or []:
        if not isinstance(call, dict):
            continue
        findings.extend(redactor.findings(call.get("arguments") or {}))
        findings.extend(redactor.findings(call.get("result")))
        if call.get("error"):
            findings.extend(redactor.findings(str(call["error"])))
    return findings


def _credential_evidence(node: object, location: str = "") -> list[str]:
    """Locations in a *stored* request where the redactor visibly removed something.

    Used for cassettes that carry no transformation metadata: files written before
    A-4.4-02, or by another tool. Two shapes count, and the second is the one the
    previous whole-leaf heuristic missed:

    * a whole value replaced by the mask under a credential name;
    * a mask *inside* a longer string — ``?api_key=[REDACTED]`` or
      ``https://[REDACTED]@host`` — a credential removed from a value the unkeyed
      cache key still covers.

    This is evidence of *removal*, never of safety, so an unmarked file that shows
    no mask is reported as unknown rather than clean.
    """
    from tapewright.redact import _MASK

    found: list[str] = []
    # Iterative, and bounded by the shared depth policy. The recursive version
    # this replaces raised an uncaught RecursionError on ~400 levels of nesting,
    # which made `tapewright lint` print a traceback instead of a diagnostic.
    stack: list[tuple[object, str]] = [(node, location)]
    while stack:
        current, where = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                label = f"{where}.{key}" if where else str(key)
                if (
                    isinstance(value, str)
                    and isinstance(key, str)
                    and _MASK in value
                    and _is_sensitive_key(key)
                ):
                    found.append(label)
                    continue
                stack.append((value, label))
        elif isinstance(current, list):
            for index, item in enumerate(current):
                stack.append((item, f"{where}[{index}]"))
        elif isinstance(current, str) and _MASK in current:
            # The redactor writes the mask only when a credential rule fired, so a
            # masked leaf is credential evidence wherever it sits.
            found.append(where or "body")
    return found


def _unkeyed_credential_evidence(cassette: Cassette) -> tuple[int, list[str]]:
    """``(interactions with credential evidence, sample locations)``.

    Locations are paths, never values: a lint report is pasted into CI logs.
    """
    if cassette.fingerprint_version:
        # Keyed: the key already covers the unredacted request, so residue is moot.
        return 0, []
    count = 0
    sample: list[str] = []
    for interaction in cassette.interactions:
        locations = _credential_evidence(interaction.request)
        if locations:
            count += 1
            sample.extend(locations[:2])
    return count, sample[:5]


def _cmd_lint(args: argparse.Namespace) -> int:
    config = Config.from_env()
    redactor = config.redactor()
    errors = 0
    warnings = 0
    for path in args.cassettes:
        try:
            cassette = _load(path, verify=False)
            document = _raw_document(path)
        except TapewrightError as exc:
            errors += 1
            print(f"error  {path}: {exc}", file=sys.stderr)
            continue
        if not _checksum_ok(path):
            errors += 1
            print(f"error  {path}: checksum mismatch (file was edited by hand)")

        # Structural scan, not a regex over the serialised file. A value under a
        # key like ``api_key`` is sensitive whatever it looks like, and a secret
        # inside ``tool_calls`` produced no text match at all.
        findings = _scan_document(document, redactor)
        if findings:
            errors += 1
            structural = sum(1 for f in findings if "sensitive key" in f.kind)
            print(
                f"error  {path}: {len(findings)} redactable finding(s) "
                f"({structural} structural, {len(findings) - structural} pattern)"
            )
            for finding in findings[:20]:
                print(f"         {finding}")
            if len(findings) > 20:
                print(f"         ... and {len(findings) - 20} more")
            print(f"         run: tapewright scrub {path}")

        if not cassette.meta.get("provenance"):
            warnings += 1
            print(f"warn   {path}: no provenance recorded")

        # F-08: in unkeyed mode two requests that differ only in a redacted value
        # share one cache key, so replay can return the wrong response and report
        # success. The collision cannot be removed without a key, but it must not
        # be silent: a latent false-positive match is exactly the kind of thing
        # that survives review because every test passes.
        ambiguous = cassette.ambiguous_keys()
        if ambiguous:
            warnings += 1
            print(
                f"warn   {path}: {len(ambiguous)} cache key(s) match more than one "
                "distinct request; replay may return the wrong response"
            )
            print(
                "         set TAPEWRIGHT_REPLAY_KEY (or TAPEWRIGHT_MAC_KEY) and "
                "re-record to fingerprint the unredacted request"
            )
        # N6: a cassette that carries interactions whose cache key hides a
        # load-bearing credential cannot be replayed correctly without a replay
        # key -- the key alone decides which request is served. Recorded by this
        # build it never gets written, but earlier builds wrote them, and a
        # cassette that cannot be made correct must not look clean. The count is
        # reported, never the credential.
        unkeyed_sensitive = sum(1 for i in cassette.interactions if i.sensitive_key_unkeyed)
        # A4.4-04: an unmarked cassette is NOT evidence of safety. Files written
        # before the marker existed are classified from what the redactor left
        # behind, including partial redaction inside a URL — the shape whose
        # unkeyed cache key collapses two tenants.
        evidence_count, evidence_paths = _unkeyed_credential_evidence(cassette)
        if evidence_paths and not unkeyed_sensitive:
            unkeyed_sensitive = evidence_count
        if unkeyed_sensitive:
            # An error, not a warning: the failure mode is a *wrong answer* that
            # reports success, so exit status has to reflect it even at the
            # default --fail-on=error. The message names the fix and reveals
            # nothing about the secret.
            errors += 1
            print(
                f"error  {path}: {unkeyed_sensitive} interaction(s) were recorded "
                "without a replay key while carrying a redacted credential; "
                "replay can return the wrong response"
            )
            if evidence_paths:
                print(
                    "         credential redaction detected at: "
                    + ", ".join(evidence_paths)
                    + " (paths, not values)"
                )
            print(
                "         set TAPEWRIGHT_REPLAY_KEY (or TAPEWRIGHT_MAC_KEY) and "
                "re-record: distinct credentials must produce distinct cache keys"
            )
        if any(i.response_body.get("error") for i in cassette.interactions):
            warnings += 1
            print(f"warn   {path}: contains an error response; replay will re-raise it")
        if not errors and not warnings:
            print(f"ok     {path}")
    if errors or (args.fail_on == "any" and warnings):
        return EXIT_FAILED
    return EXIT_OK


_REPARSE_POINT = 0x400  # stat.FILE_ATTRIBUTE_REPARSE_POINT, Windows only


def _is_link_like(path: Path) -> bool:
    """Backward-compatible wrapper around the shared core check."""
    from .core import _is_link_like as _core_is_link_like

    return _core_is_link_like(path)


def _is_platform_temp_dir(path: Path) -> bool:
    """Backward-compatible wrapper around the shared core check."""
    from .core import _is_platform_temp_dir as _core_is_platform_temp_dir

    return _core_is_platform_temp_dir(path)


def _reject_symlinked_target(path: Path) -> None:
    """Refuse to scrub a path that resolves through a symbolic link/junction.

    Delegates to the shared core check (which also covers ancestor components)
    so scrub, save and sign cannot disagree about what is safe to write.
    """
    try:
        _reject_unsafe_write_path(path)
    except CassetteError as exc:
        # Preserve the user-facing "scrub" wording for the common case.
        message = str(exc)
        if "refusing to write through it. " in message:
            message = message.replace(
                "refusing to write through it. "
                "Writing replaces the link and would leave the real file, and any secrets in it, on disk. "
                "Use the target path directly.",
                "refusing to scrub it. "
                "Scrubbing replaces the link and would leave the real file, and any secrets in it, on disk. "
                "Scrub the target path directly.",
            )
        if "refusing to write through it" in message:
            message = message.replace("refusing to write through it", "refusing to scrub it")
        if "Writing would follow the link" in message:
            message = message.replace(
                "Writing would follow the link rather than the path you asked for. Use the resolved path directly.",
                "Scrubbing would write next to the link target rather than where you asked. Scrub the resolved path directly.",
            )
        raise CassetteError(message) from None


def _cmd_scrub(args: argparse.Namespace) -> int:
    config = Config.from_env()
    redactor = config.redactor()

    # Before reading anything: a symlinked target cannot be scrubbed safely.
    try:
        _reject_symlinked_target(args.cassette)
    except CassetteError as exc:
        print(f"error  {args.cassette}: {exc}", file=sys.stderr)
        return EXIT_FAILED

    # Inspect the file as written. Loading first would launder it and the report
    # would claim there was nothing to find.
    try:
        document = _raw_document(args.cassette)
    except TapewrightError as exc:
        print(f"error  {args.cassette}: {exc}", file=sys.stderr)
        return EXIT_FAILED
    before = _scan_document(document, redactor)

    # Refuse to launder. Scrub rewrites a cassette and recomputes its checksum,
    # so running it on a file whose checksum already fails would turn a detected
    # corruption into a clean-looking file -- and, because the rewrite drops any
    # ``mac`` it is not re-signing, would silently strip the signature that would
    # have incriminated the modification. Verified before any write.
    try:
        _refuse_to_launder(args.cassette, document)
    except CassetteError as exc:
        print(f"error  {args.cassette}: {exc}", file=sys.stderr)
        return EXIT_FAILED

    # Rewrite through the normal object model so checksum, MAC and atomic
    # replacement all come from one implementation.
    cassette = _load(args.cassette, verify=False)
    for index, item in enumerate(cassette.interactions):
        cassette.interactions[index] = item.scrubbed(redactor)
    for index, entry in enumerate(cassette.tool_calls):
        cassette.tool_calls[index] = entry.scrubbed(redactor)
    cassette.meta = _scrub_meta(cassette.meta, redactor)

    if before:
        print(f"{len(before)} finding(s) in {args.cassette}:")
        for finding in before[:50]:
            print(f"  {finding}")
        if len(before) > 50:
            print(f"  ... and {len(before) - 50} more")

    if args.check:
        state = "would be sanitised" if before else "already clean"
        print(
            f"{len(cassette.interactions)} interaction(s), "
            f"{len(cassette.tool_calls)} tool call(s): {state}; nothing written"
        )
        return EXIT_OK

    try:
        cassette.save()
    except OSError as exc:
        # An unwritable directory, a read-only file, a full disk. Report it as a
        # failed scrub with an actionable message instead of a traceback: the
        # command has not achieved its stated goal, and exit status alone was the
        # only thing making that honest.
        print(
            f"error  {args.cassette}: could not write the sanitised cassette: {exc}",
            file=sys.stderr,
        )
        return EXIT_FAILED

    # Verify the write actually achieved the goal rather than trusting it.
    remaining = _scan_document(_raw_document(args.cassette), redactor)
    print(
        f"scrubbed {len(cassette.interactions)} interaction(s), "
        f"{len(cassette.tool_calls)} tool call(s) -> {cassette.path}"
    )
    if remaining:
        print(
            f"error  {len(remaining)} finding(s) remain after scrubbing; "
            "they are in a field this build does not redact",
            file=sys.stderr,
        )
        for finding in remaining[:20]:
            print(f"         {finding}", file=sys.stderr)
        return EXIT_FAILED
    return EXIT_OK


def _cmd_recover(args: argparse.Namespace) -> int:
    """Deliberately re-establish a cassette checksum after a *known* edit.

    The only command that recomputes a checksum. It is kept separate from
    `scrub` and `sign` on purpose: turning a detected edit into a valid-looking
    file must be a named, acknowledged act, never a side effect. See
    ``docs/design/cassette-recovery.md``.
    """
    import datetime as _datetime
    import json as jsonlib

    from .integrity import mac_key_from_env, verify_document

    source = args.cassette
    output = args.output

    if not args.acknowledge_unauthenticated:
        print(
            "error  --acknowledge-unauthenticated is required: recovery produces a "
            "cassette\n       with no cryptographic assurance. Re-sign it with "
            "`tapewright sign` afterwards.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    reason = (args.reason or "").strip()
    if not reason:
        print("error  --reason must not be empty; it is recorded in the output", file=sys.stderr)
        return EXIT_USAGE

    try:
        document = _raw_document(source)
    except CassetteError as exc:
        print(f"error  {source}: {exc}", file=sys.stderr)
        return EXIT_FAILED

    # The output must be a different file, by *resolved* path, so a symlink or a
    # `..` spelling cannot quietly turn recovery into an in-place rewrite.
    try:
        same_file = source.resolve() == output.resolve()
    except OSError:
        same_file = False
    if same_file:
        print(
            "error  recovery writes a new file; --output must not be the input cassette",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if output.exists() and not args.force:
        print(
            f"error  {output} exists; pass --force to overwrite it",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        _reject_unsafe_write_path(output)
    except CassetteError as exc:
        print(f"error  {output}: {exc}", file=sys.stderr)
        return EXIT_FAILED

    checksum_ok = _document_checksum_ok(document)
    status = verify_document(document, key=mac_key_from_env(), checksum_valid=checksum_ok)
    authenticated_before = status.authentic

    # Classify before writing. The four cases have different correct responses,
    # and conflating them is how a "repair" tool becomes a laundering tool.
    if checksum_ok and authenticated_before:
        print(f"{source}: nothing to recover — {status.describe()}")
        return EXIT_OK
    if checksum_ok and not authenticated_before:
        # Body and checksum agree but there is no verified MAC: there is no
        # invalid checksum to recover. `sign` is the right command.
        print(
            f"{source}: the checksum is valid, so there is nothing to recover. "
            f"{status.describe()}. Use `tapewright sign` to add a MAC.",
        )
        return EXIT_OK

    body_edited_after_signing = status.mac_present and status.mac_valid is True
    if body_edited_after_signing and not args.accept_tampering:
        print(
            f"error  {source}: the body was modified after signing — its MAC is valid "
            "for the\n       stored checksum, so the signature is stale. This is "
            "tampering, not corruption.\n       Investigate it. Pass "
            "--accept-tampering only if you know the edit was yours.",
            file=sys.stderr,
        )
        return EXIT_FAILED

    stored_checksum = document.get("checksum")
    body = document.get("body")
    if not isinstance(body, dict):
        print(f"error  {source}: 'body' is not an object; nothing to recover", file=sys.stderr)
        return EXIT_FAILED

    recovered = dict(document)
    # A MAC that does not verify is evidence of nothing. Carrying it forward
    # would leave the output looking signed while being rejectable; dropping it
    # makes the loss of assurance visible, which is the point.
    recovered.pop("mac", None)

    # Build the *final* body first, then checksum it. Checksumming before
    # inserting the recovery marker produced a file whose stored checksum did
    # not describe its own body — which the self-validation below caught, and
    # which is exactly the failure `recover` exists to avoid inflicting.
    recovered_body = dict(body)
    meta = dict(recovered_body["meta"]) if isinstance(recovered_body.get("meta"), dict) else {}
    meta["recovery"] = {
        "recovered_at": _datetime.datetime.now(_datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "reason": reason,
        "source_checksum": stored_checksum if isinstance(stored_checksum, str) else None,
        "authenticated_before": False,
    }
    recovered_body["meta"] = meta
    recovered["body"] = recovered_body
    recovered["checksum"] = checksum(recovered_body)

    # Write atomically, and only after the input is proven unchanged, so a
    # concurrent edit cannot be silently blessed by this command.
    before_bytes = source.read_bytes()
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=output.parent, prefix=".tapewright-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(jsonlib.dumps(recovered, indent=2, ensure_ascii=False) + "\n")
        _atomic_replace(tmp, output)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise

    # Validate what is actually on disk before claiming success.
    problems: list[str] = []
    try:
        written = _raw_document(output)
    except CassetteError as exc:
        print(f"error  {output}: recovered file is not a readable cassette: {exc}", file=sys.stderr)
        return EXIT_FAILED
    if written.get("schema_version") != recovered.get("schema_version"):
        problems.append("schema_version changed during the write")
    if not _document_checksum_ok(written):
        problems.append("the written checksum does not match the written body")
    if "mac" in written:
        problems.append("a MAC survived recovery")
    written_meta = (written.get("body") or {}).get("meta") or {}
    if not isinstance(written_meta.get("recovery"), dict):
        problems.append("the recovery marker is missing")
    if source.read_bytes() != before_bytes:
        problems.append(f"{source} changed while recovery was running")

    if problems:
        print(f"error  {output}: recovery did not produce a valid cassette:", file=sys.stderr)
        for problem in problems:
            print(f"         {problem}", file=sys.stderr)
        return EXIT_FAILED

    print(f"recovered {source} -> {output}")
    print(f"  checksum       {recovered['checksum']}")
    print(f"  reason         {reason}")
    print("  authentication NONE — this file carries no verified MAC")
    print("  next           review the diff, then run `tapewright sign` with your team key")
    return EXIT_OK


def _refuse_to_launder(path: Path, document: dict[str, Any]) -> None:
    """Refuse to scrub a cassette whose integrity cannot be established.

    Scrub's contract is "remove secrets", not "repair". Rewriting a file whose
    checksum does not match its body converts detectable tampering into an
    apparently sound cassette, and discards the MAC in the process. Both are
    silent losses of tamper evidence, so the operation is refused outright
    rather than performed with a warning.

    Raised before anything is written, so a refused scrub leaves the original
    bytes untouched.
    """
    from .integrity import mac_key_from_env, verify_document

    if not _document_checksum_ok(document):
        raise CassetteIntegrityError(
            f"{path} does not match its own checksum, so scrubbing it would "
            "launder the mismatch into a valid-looking cassette",
            hint=(
                "The file was modified after it was written or signed. Restore it from "
                "a trusted copy, or re-record it. If you are certain the contents are "
                "correct and want to accept them, run `tapewright recover "
                '<cassette> --reason "..." --output <new-path> '
                "--acknowledge-unauthenticated`, review the result, then `tapewright "
                "sign` it. (0.2.2 told you to delete the checksum and run `sign`; "
                "`sign` refuses a cassette without a checksum, so that path never "
                "worked.)"
            ),
        )

    status = verify_document(document, key=mac_key_from_env())
    if status.mac_present and status.mac_valid is False:
        raise CassetteIntegrityError(
            f"{path} carries a MAC that does not match its contents",
            hint=(
                "Either the cassette was modified after signing, or TAPEWRIGHT_MAC_KEY "
                "is not the key it was signed with. Scrubbing would discard the "
                "signature rather than report the problem, so it is refused."
            ),
        )
    if status.mac_present and status.unverified:
        raise CassetteIntegrityError(
            f"{path} is signed but TAPEWRIGHT_MAC_KEY is not set, so the signature "
            "cannot be checked",
            hint=(
                "Scrubbing a signed cassette rewrites it and would drop the signature. "
                "Set TAPEWRIGHT_MAC_KEY to the key it was signed with, or re-record the "
                "cassette, before scrubbing."
            ),
        )


def _document_checksum_ok(raw: dict[str, Any]) -> bool:
    """Whether a parsed document's stored checksum matches its body.

    Kept separate from :func:`_checksum_ok` so callers that already hold the
    parsed document do not re-read and re-parse the file.
    """
    stored = raw.get("checksum")
    body = raw.get("body")
    if not isinstance(stored, str) or not isinstance(body, dict):
        return False
    try:
        return bool(stored == checksum(body))
    except Exception:  # a body that cannot be canonicalised is not verifiable
        return False


def _checksum_ok(path: Path) -> bool:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return bool(raw.get("checksum") == checksum(raw.get("body") or {}))
    except (OSError, ValueError, CassetteError):
        return False


def _short(value: object, limit: int = 60) -> str:
    text = value if isinstance(value, str) else json.dumps(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _cmd_tools(args: argparse.Namespace) -> int:
    from .tools import audit

    cassette = _load(args.cassette)
    entries = cassette.tool_calls
    findings = audit(list(entries))
    if args.json:
        payload = {
            "path": str(cassette.path),
            "tool_calls": [e.to_dict() for e in entries],
            "findings": findings,
        }
        print(json.dumps(payload, indent=2))
        return EXIT_FAILED if (args.strict and findings) else EXIT_OK

    print(f"{cassette.path}")
    print(f"  tool calls:   {len(entries)}")
    if not entries:
        print("  (this cassette records no tool calls; model interactions only)")
        return EXIT_OK
    print()
    for index, entry in enumerate(entries, start=1):
        state = "ok" if entry.ok else f"raised {entry.error_type or 'error'}"
        timing = f"{entry.duration_ms}ms" if entry.duration_ms is not None else "-"
        print(f"[{index}] {entry.name}  {state}  {timing}")
        print(f"    args:   {_short(json.dumps(entry.arguments, sort_keys=True, default=str))}")
        if entry.ok:
            rendered = json.dumps(entry.result, sort_keys=True, default=str)
            print(f"    result: {_short(rendered, 160)}")
        else:
            print(f"    error:  {_short(str(entry.error), 160)}")
    if findings:
        print()
        print(f"audit: {len(findings)} finding(s)")
        for finding in findings:
            print(f"  - {finding}")
        if args.strict:
            return EXIT_FAILED
    else:
        print()
        print("audit: clean")
    return EXIT_OK


def _cmd_diff(args: argparse.Namespace) -> int:
    from .diff import compare

    left = _load(args.left)
    right = _load(args.right)
    result = compare(
        left.interactions,
        right.interactions,
        left_tools=left.tool_calls,
        right_tools=right.tool_calls,
        left_label=str(args.left),
        right_label=str(args.right),
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return EXIT_OK if result.identical else EXIT_FAILED

    print(f"baseline:  {args.left}")
    print(f"candidate: {args.right}")
    print(
        f"model calls: {result.left_model_calls} -> {result.right_model_calls}   "
        f"tool calls: {result.left_tool_calls} -> {result.right_tool_calls}"
    )
    print()
    if result.identical:
        print("no behavioural changes")
        return EXIT_OK
    for change in result.changes:
        print(change.render())
        if change.before is not None or change.after is not None:
            print(f"    before: {_short(str(change.before), 200)}")
            print(f"    after:  {_short(str(change.after), 200)}")
    print()
    print(result.summary())
    return EXIT_FAILED


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
