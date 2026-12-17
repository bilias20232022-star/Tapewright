"""The recording engine: deterministic fingerprints, cassettes, and replay.

Design notes
------------
* A **step** is one HTTP request/response pair. Steps are stored in order.
* Each step carries a ``cache_key``: a SHA-256 over the normalised request
  body plus a sorted header subset. Volatile request fields (timestamps,
  request-scoped ids) are stripped by the caller before fingerprinting.
* Steps are matched **in order**: to replay step *n*, the incoming cache key
  must equal the recorded one. Therefore a duplicated identical request (e.g.
  two identical classifications) is served by two distinct recorded steps, and
  a *changed* request produces exactly one clear error instead of a silently
  wrong answer.
* A cassette is a JSON document with a SHA-256 body checksum. Editing a
  recorded response by hand therefore fails verification unless
  ``--no-verify`` is passed; that check is what makes hand-authored fixtures
  trustworthy.
"""

from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import MODES, Config
from .depth import check_depth
from .errors import (
    CacheMissError,
    CassetteError,
    CassetteIntegrityError,
    LegacyCassetteAmbiguousError,
    ReplayKeyRequiredError,
    TapewrightError,
)
from .identity import CREDENTIAL_HEADERS, RequestIdentity, is_credential_header
from .redact import Redactor
from .transforms import Analysis, Verdict, classify

SCHEMA_VERSION = 2
_ENV_MAC_KEY_HINT = "TAPEWRIGHT_MAC_KEY"

#: Refuse to parse a cassette larger than this by default (64 MiB).
_MAX_CASSETTE_BYTES = 64 * 1024 * 1024
_SUPPORTED_SCHEMAS = (1, 2)
_FORMAT = "tapewright.cassette"


#: Deepest bracket nesting tolerated in the raw text of a cassette, before JSON
#: parsing is even attempted. `json.loads` recurses, and CPython's decoder gives
#: up near 1000; this sits under that so the pre-check, not the decoder, is what
#: reports the problem.
_MAX_TEXT_NESTING = 900


def _reject_excessive_nesting(text: str, path: Path) -> None:
    """Refuse a document whose bracket nesting exceeds the policy, cheaply.

    One linear scan, no parsing: this runs before ``json.loads`` so a hostile
    document cannot reach the decoder's own recursion. Strings are skipped so a
    ``{`` inside a JSON string value does not count.
    """
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > _MAX_TEXT_NESTING:
                raise CassetteError(
                    f"{path} nests deeper than {_MAX_TEXT_NESTING} levels in its JSON text",
                    hint=(
                        "A cassette is data, not code: this depth is almost certainly "
                        "hostile or corrupt. Re-record it if you meant it."
                    ),
                )
        elif ch in "}]":
            depth -= 1
    return


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def stable_json(value: Any) -> str:
    """Canonical JSON: sorted keys, no insignificant whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


#: Environment variable holding the replay-fingerprint key. Falls back to the
#: MAC key so a team that already signs cassettes gets collision-free keys for
#: free rather than having to manage a second secret.
ENV_REPLAY_KEY = "TAPEWRIGHT_REPLAY_KEY"

#: Fingerprint algorithm versions. See docs/design/replay-fingerprints.md.
#: ``0`` = SHA-256 over the *redacted* request (historic, collision-prone).
#: ``1`` = HMAC-SHA256 over the *unredacted* request (collision-free).
FP_LEGACY = 0
FP_KEYED = 1
#: ``2`` = unkeyed, but with the request identity folded in (Phase 4.7). Records
#: made by this build use it; cassettes declaring ``0`` or nothing keep replaying
#: under the historic algorithm they were written with.
FP_IDENTITY = 2
SUPPORTED_FINGERPRINTS = (FP_LEGACY, FP_KEYED, FP_IDENTITY)


def replay_key_from_env() -> bytes | None:
    """The replay-fingerprint key, if one is configured."""
    raw = os.environ.get(ENV_REPLAY_KEY, "")
    if raw:
        return raw.encode("utf-8")
    from .integrity import mac_key_from_env

    return mac_key_from_env()


def fingerprint(*parts: Any) -> str:
    """SHA-256 over the canonical JSON of ``parts`` (legacy, unkeyed)."""
    h = hashlib.sha256()
    for part in parts:
        h.update(stable_json(part).encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def keyed_fingerprint(key: bytes, *parts: Any) -> str:
    """HMAC-SHA256 over the canonical JSON of ``parts``.

    The key is what makes the digest unguessable: for a low-entropy credential a
    plain hash lets anyone holding the cassette enumerate candidates offline.
    """
    if not key:
        raise TapewrightError("a replay key must not be empty")
    h = hmac.new(key, digestmod=hashlib.sha256)
    for part in parts:
        h.update(stable_json(part).encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


#: Request components that identify the *caller* rather than the request. They
#: are excluded from the per-interaction cache key -- a rotating bearer token must
#: not invalidate a recording -- and are covered by the keyed fingerprint instead.
#: Kept as a name for callers that build header maps by hand.
#: Retained for callers that build header maps by hand. NOT used to skip a header
#: any more: Phase 4.7 replaced "unkeyable therefore ignored" with "credential
#: therefore refuse when unkeyed". See ``is_credential_header``.
_UNKEYABLE_HEADERS: frozenset[str] = CREDENTIAL_HEADERS

#: The placeholder redaction substitutes. Kept for callers that compare output;
#: no safety decision is made from it any more (A-4.4-02).
_REDACTION_MASK = "[REDACTED]"


def redaction_analysis(value: Any, redactor: Any) -> Analysis:
    """Redact ``value`` and classify what the redactor removed.

    This is the A-4.4-02 replacement for ``_redaction_is_load_bearing``. The old
    predicate compared the output string to ``[REDACTED]``, which is false for a
    credential removed from inside a URL -- the exact shape the unkeyed
    fingerprint cannot distinguish. The decision now comes from the pipeline's own
    report of what it removed, so it does not depend on how the residue looks.
    """
    if redactor is None:
        return Analysis(Verdict.CLEAN, (), ())
    redacted, transformations = redactor.redact_with_metadata(value)
    return classify(transformations, changed=(redacted != value))


#: Keys a stored/normalised request may carry its authority under.
_AUTHORITY_KEYS = ("url", "authority", "host")

#: ``scheme://userinfo@`` with a non-empty userinfo. Deliberately loose: a false
#: positive only makes the library *more* conservative (it demands a replay key),
#: while a false negative would be the disclosure this function exists to stop.
_USERINFO_RE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.\-]*://)?[^/@\s]+@")


def _request_declares_userinfo(request: Any) -> bool:
    """Whether the request text itself shows a URL credential.

    This is the reconstruction-proof half of the F-48-02 fix: it reads the
    request that will be recorded, not metadata about it, so no amount of
    ``replace()`` on an identity can hide it.
    """
    if not isinstance(request, Mapping):
        return False
    for key in _AUTHORITY_KEYS:
        value = request.get(key)
        if isinstance(value, str) and _USERINFO_RE.match(value.strip()):
            return True
    return False


def _identity_contradicts_request(identity: RequestIdentity, request: Any) -> bool:
    """Whether the identity under-reports a credential the request proves it had.

    Used as a second, independent guard. A well-formed identity for a userinfo
    request always has ``credential_userinfo`` set, so the only way to reach this
    is editing the identity after construction -- which is exactly the forgery
    F-48-02 describes.
    """
    if not _request_declares_userinfo(request):
        return False
    return identity.credential_userinfo is None or not identity.secret_bearing


def _differs_under_redaction(
    request: Any,
    headers: Any,
    redactor: Any,
    *,
    identity: RequestIdentity | None = None,
) -> bool:
    """Whether the unkeyed cache key for this request hides a credential.

    The unkeyed key is ``SHA-256`` over the *redacted* request, so two requests
    that differ only in a credential produce the same key. Replaying request B
    then matches the interaction recorded for A and returns A's response while
    reporting success -- a silent wrong answer, worse than any error this library
    can raise.

    Three sources of ambiguity are combined:

    * the request tree, judged from redaction *metadata* rather than from the
      residue (A-4.4-02);
    * request headers that are not caller-identity headers;
    * the request's own canonical identity, when one was supplied (A-4.4-01): a
      URL credential in the authority never reaches the JSON tree.
    """
    if redactor is None:
        return False
    if identity is not None and identity.secret_bearing:
        return True
    if identity is not None and _identity_contradicts_request(identity, request):
        # F-48-02 residual (Phase 4.11). `secret_bearing` is derived from the
        # identity's *fields*, so a caller who clears every evidence field
        # (`replace(i, credential_userinfo=None, declared_secret_bearing=False,
        # headers=())`) still reaches a False. Arbitrary field edits cannot be
        # detected from the fields themselves; what CAN be detected is
        # disagreement with the request that will actually be recorded. A
        # userinfo URL in the request is proof of a credential that no identity
        # field can erase, so the two are cross-checked here.
        return True
    if request and redaction_analysis(request, redactor).verdict.blocks_unkeyed:
        return True
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            # Phase 4.7: a credential header used to be `continue`d -- skipped --
            # which is how `Authorization: Bearer alice` recorded and
            # `Bearer bob` replayed the same response. Skipping a field means
            # asserting it cannot distinguish requests, which is the opposite of
            # true for a credential. It is now *evidence of ambiguity*.
            if is_credential_header(str(name)):
                return True
            if redaction_analysis(value, redactor).verdict.blocks_unkeyed:
                return True
    elif headers:
        for name, value in headers:
            if is_credential_header(str(name)):
                return True
            if redaction_analysis(value, redactor).verdict.blocks_unkeyed:
                return True
    return False


#: Domain-separation label for the credential component of a keyed fingerprint.
_CREDENTIAL_DOMAIN = b"tapewright/credential-identity/v1"

#: Separate domain for URL userinfo. Deliberately distinct from the header
#: domain so a userinfo credential can never collide with a header credential of
#: the same bytes, and so the two components are independently labelled.
_CREDENTIAL_USERINFO_DOMAIN = b"tapewright/credential-userinfo/v1"


def _credential_digest_part(
    key: bytes, headers: Any, *, identity: RequestIdentity | None = None
) -> list[list[str]] | None:
    """HMAC every credential source into a keyed component.

    Returns ``None`` when no credential is present, so ordinary requests keep
    byte-identical keys. The inner HMAC is taken over the *value* and the outer
    fingerprint then covers the digest: two different tokens produce two
    different outer keys, while the cassette records neither the token nor a bare
    hash of it that could be attacked offline without the replay key.

    Phase 4.9 (F-48-01). URL userinfo is a credential source in its own right and
    used to be missing here entirely: ``_canonical_authority`` parsed it, set
    ``secret_bearing``, and then dropped it, so the keyed fingerprint of
    ``https://alice:pw@h/x`` and ``https://bob:pw2@h/x`` was the same. It is now
    folded in as a fourth component under :data:`_CREDENTIAL_USERINFO_DOMAIN`,
    with the **decoded** octets from
    :func:`identity.canonical_userinfo_credential` -- the form RFC 7617 and
    ``httpx`` actually authenticate with -- rather than the raw URL spelling.
    """
    found: list[list[str]] = []
    if headers is not None:
        items = headers.items() if isinstance(headers, Mapping) else headers
        for name, value in items:
            lname = str(name).strip().lower()
            if not is_credential_header(lname):
                continue
            inner = hmac.new(key, _CREDENTIAL_DOMAIN + lname.encode("utf-8"), hashlib.sha256)
            inner.update(str(value).encode("utf-8"))
            found.append([lname, inner.hexdigest()])
    # URL userinfo. Its own domain label and a synthetic component name, so the
    # component list stays a list-of-pairs and remains unambiguously separable
    # from any header name a caller could supply (the "<" prefix cannot occur in
    # a header name).
    if identity is not None and identity.credential_userinfo is not None:
        inner = hmac.new(key, _CREDENTIAL_USERINFO_DOMAIN, hashlib.sha256)
        inner.update(identity.credential_userinfo)
        found.append(["<url-userinfo>", inner.hexdigest()])
    if not found:
        return None
    found.sort(key=lambda pair: pair[0])
    return found


def _merge_header_forms(from_identity: Any, from_argument: Any) -> list[list[str]]:
    """Combine identity headers with a separately supplied mapping.

    Sorted by name, duplicates preserved. Credential headers never reach the
    identity, so they can only arrive here through ``from_argument``; adding
    them keeps the two call styles consistent while making it impossible for
    either source to silently discard the other.
    """
    merged: list[list[str]] = []
    if isinstance(from_identity, list | tuple):
        for item in from_identity:
            if isinstance(item, list | tuple) and len(item) == 2:
                merged.append([str(item[0]), str(item[1])])
    if isinstance(from_argument, Mapping):
        for name, value in from_argument.items():
            if is_credential_header(str(name)):
                # An UNKEYED digest must never cover a credential: a low-entropy
                # secret under an unsalted hash is an offline confirmation oracle,
                # and it also makes a keyless replay unable to find its own
                # recording. Under a replay key the credential is folded in via
                # `_credential_digest_part` instead, where the HMAC keeps it
                # confidential while still separating callers.
                continue
            merged.append([str(name).lower(), str(value)])
    elif from_argument:
        for name, value in from_argument:
            if is_credential_header(str(name)):
                continue
            merged.append([str(name).lower(), str(value)])
    merged.sort(key=lambda pair: pair[0])
    return merged


def request_key(
    request: dict[str, Any],
    headers: dict[str, str] | None = None,
    extra: Sequence[Any] = (),
    *,
    redactor: Any = None,
    key: bytes | None = None,
    identity: RequestIdentity | None = None,
    algorithm: int | None = None,
) -> tuple[str, int]:
    """Compute a cache key and the fingerprint version that produced it.

    Keyed mode hashes the *unredacted* request, so the key is independent of the
    redaction policy (F-07) and never collapses distinct secrets (F-08). Unkeyed
    mode preserves the historic behaviour so existing cassettes keep replaying.

    ``identity`` (A-4.4-01) is the canonical HTTP identity of the exchange. When
    it is supplied it is part of the hashed material in **keyed mode only**, so
    two requests differing in scheme, host, port, path, query, a
    response-relevant header or the body can never share a key. It is optional
    because the lower-level API (``Tapewright.record(request=...)``) is a
    JSON-envelope interface that predates HTTP identity; the adapters always pass
    it.

    **Unkeyed mode deliberately ignores ``identity``.** Version ``0`` is the
    historic algorithm — ``SHA-256`` over the redacted request, an empty header
    component, and the extra key parts — and its whole documented purpose is that
    every cassette ever recorded keeps replaying. Folding the identity in
    here (Phase 4.7) was a silent, unversioned break of that guarantee: the same
    call that produced ``ab2463d6…`` under 0.2.2 produced ``456bf1dd…``, so every
    committed cassette missed and ``examples/recipe`` failed on all twelve CI
    cells. Unkeyed replay is collision-prone by definition (that is F-08); the
    remedy is a replay key, which selects version ``1`` and *does* cover the
    identity and every credential.
    """
    if key is not None:
        parts: list[Any] = [request, [sorted((headers or {}).items())]]
        if identity is not None:
            parts.append(identity.to_dict())
        # Phase 4.7. Credential values are deliberately absent from the identity
        # dict (an unkeyed digest of a low-entropy secret is an offline oracle),
        # but under a replay key they MUST distinguish callers: without this,
        # `Bearer alice` and `Bearer bob` produced one cache key and bob was
        # served alice's recording. Each credential header is included as an
        # HMAC'd component under its own domain label, so the value never appears
        # in the cassette and two credentials can never collide.
        credential_part = _credential_digest_part(key, headers, identity=identity)
        if credential_part is not None:
            parts.append(credential_part)
        return keyed_fingerprint(key, *parts, *extra), FP_KEYED
    material: Any = redactor.value(request) if redactor is not None else request
    if algorithm == FP_LEGACY:
        # The historic algorithm in full: no identity, and the request's headers
        # were never passed either -- the client that wrote these cassettes handed
        # `key_for` a bare request, so the header component was the empty dict.
        # Recomputing it any other way asks a question the file can never answer,
        # which is exactly how `examples/recipe` broke on all twelve CI cells.
        return fingerprint(material, [{}], *extra), FP_LEGACY
    if identity is not None:
        identity_material = (
            redactor.value(identity.to_dict()) if redactor is not None else identity.to_dict()
        )
        # Phase 4.7 CRITICAL: the identity's own headers must not be replaced by
        # the `headers` argument. That argument carries credential headers only
        # (they are deliberately kept out of the digest), so overwriting with it
        # dropped every tenant/route/version header the identity had captured:
        # two requests differing only in `X-Tenant-ID` produced ONE cache key
        # whenever no credential was present. `headers` is folded in additively
        # so nothing the identity captured can be lost here.
        merged = {
            **identity_material,
            "headers": _merge_header_forms(identity_material.get("headers"), headers),
        }
        return fingerprint(material, merged, *extra), FP_IDENTITY
    return fingerprint(material, [headers or {}], *extra), FP_LEGACY


@dataclass(slots=True, frozen=True)
class Interaction:
    """One recorded request/response pair."""

    cache_key: str
    request: dict[str, Any]
    response_body: dict[str, Any]
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)

    #: True when this interaction's cache key was computed without a replay key
    #: *and* the request contained a value that redaction replaced entirely, so
    #: the key cannot distinguish it from a request carrying a different
    #: credential. Written at record time; read before serving on replay (N6).
    sensitive_key_unkeyed: bool = False

    def scrubbed(self, redactor: Redactor) -> Interaction:
        """A copy with redaction rules re-applied (used by ``tapewright scrub``)."""
        request = redactor.value(self.request)
        response = redactor.value(self.response_body)
        headers = redactor.value(dict(self.headers))
        safe_headers: dict[str, str] = {}
        if isinstance(headers, dict):
            for k, v in headers.items():
                if isinstance(k, str) and isinstance(v, str):
                    safe_headers[k] = v
                elif isinstance(k, str):
                    safe_headers[k] = str(v)
        else:
            safe_headers = dict(self.headers)
        return Interaction(
            cache_key=self.cache_key,
            request=request if isinstance(request, dict) else self.request,
            response_body=response if isinstance(response, dict) else self.response_body,
            status=self.status,
            headers=safe_headers,
            # Carried through: `load` re-applies this method to every interaction,
            # so dropping the marker here would erase, on read, the very fact that
            # `next_interaction` exists to refuse.
            sensitive_key_unkeyed=self.sensitive_key_unkeyed,
        )

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "cache_key": self.cache_key,
            "request": self.request,
            "response": {
                "status": self.status,
                "headers": self.headers,
                "body": self.response_body,
            },
        }
        if self.sensitive_key_unkeyed:
            # Written only when true, so existing cassettes are byte-identical and
            # the field means exactly one thing when it is present.
            document["sensitive_key_unkeyed"] = True
        return document

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Interaction:
        try:
            response = raw["response"]
            return cls(
                cache_key=str(raw["cache_key"]),
                request=dict(raw["request"]),
                response_body=dict(response["body"]),
                status=int(response.get("status", 200)),
                headers=dict(response.get("headers") or {}),
                sensitive_key_unkeyed=raw.get("sensitive_key_unkeyed") is True,
            )
        except (KeyError, TypeError, ValueError) as exc:  # pragma: no cover - defensive
            raise CassetteError(f"malformed interaction: {exc}") from exc


class Flag:
    """Assertion evaluated against a replay result."""

    __slots__ = ("check", "description", "severity")

    def __init__(
        self,
        description: str,
        check: Callable[[Snapshots], Any],
        severity: str = "error",
    ) -> None:
        if severity not in {"error", "warn"}:
            raise ValueError("severity must be 'error' or 'warn'")
        self.description = description
        self.check = check
        self.severity = severity

    def evaluate(self, result: Snapshots) -> tuple[bool, str]:
        try:
            outcome = self.check(result)
        except Exception as exc:
            return False, f"raised {type(exc).__name__}: {exc}"
        if isinstance(outcome, tuple) and len(outcome) == 2:
            return bool(outcome[0]), str(outcome[1])
        if isinstance(outcome, str):
            return False, outcome or "condition returned a failure explanation"
        return bool(outcome), ""


class Snapshots:
    """Read-only view over a recorded call graph, handed to assertions."""

    def __init__(self, interactions: Sequence[Interaction]) -> None:
        self._interactions = tuple(interactions)
        self._requests = [i.request for i in self._interactions]
        self._responses = [i.response_body for i in self._interactions]

    # -- raw access ---------------------------------------------------------
    @property
    def count(self) -> int:
        return len(self._interactions)

    @property
    def requests(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._requests)

    @property
    def responses(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._responses)

    def text(self) -> str:
        """All assistant text concatenated with newlines."""
        return "\n".join(t for t in (response_text(r) for r in self._responses) if t)

    def paths(self) -> list[str]:
        """Every JSON path in the responses, one response at a time.

        Tolerates list roots (``.first("/")``) because callers use this as a
        loose "is this field present anywhere" check.
        """
        paths: list[str] = []
        for response in self._responses:
            paths.extend(_walk_paths(response))
        return paths

    def cache_keys(self) -> list[str]:
        """Fingerprints of the interactions in this view."""
        return [i.cache_key for i in self._interactions]

    # -- queries ------------------------------------------------------------
    def calls(self, name: str) -> int:
        """Number of recorded tool calls with this name."""
        return sum(1 for call in self.tool_calls() if call.get("name") == name)

    def tool_calls(self) -> list[dict[str, Any]]:
        calls: list[dict[str, Any]] = []
        for response in self._responses:
            calls.extend(extract_tool_calls(response))
        return calls

    def tool_args(self, name: str) -> list[dict[str, Any]]:
        args: list[dict[str, Any]] = []
        for call in self.tool_calls():
            if call.get("name") != name:
                continue
            raw = call.get("arguments")
            try:
                args.append(json.loads(raw) if isinstance(raw, str) else dict(raw or {}))
            except (TypeError, ValueError):
                args.append({"__unparsed__": raw})
        return args

    def has_path(self, path: str) -> bool:
        """True if the JSON path exists in any response (``[n]`` indexes lists)."""
        return any(_matches_path(candidate, path) for candidate in self.paths())

    def first(self, path: str | None = None) -> Any:
        for response in self._responses:
            if path is None:
                return response
            found, value = _lookup(response, path)
            if found:
                return value
        return None

    def all(self, path: str) -> list[Any]:
        out = []
        for response in self._responses:
            found, value = _lookup(response, path)
            if found:
                out.append(value)
        return out

    def requests_matching(
        self, predicate: Callable[[dict[str, Any]], bool]
    ) -> list[dict[str, Any]]:
        return [r for r in self._requests if predicate(r)]


# ---------------------------------------------------------------------------
# Response shape helpers (Responses API, with Chat Completions fallback)
# ---------------------------------------------------------------------------


def response_text(body: dict[str, Any]) -> str:
    """Assistant text from a Responses or Chat Completions payload.

    The payload comes from a cassette, which is untrusted input: an older build,
    a hand edit or another tool can leave ``choices`` as a string or a choice as
    a bare string. Those shapes have no message to read, so they yield no text
    rather than an ``AttributeError`` in the middle of ``inspect``.
    """
    texts: list[str] = []
    output = body.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict) or item.get("type") != "message":
                continue
            content = item.get("content")
            if not isinstance(content, list):
                continue
            for chunk in content:
                if not isinstance(chunk, dict) or chunk.get("type") not in {"output_text", "text"}:
                    continue
                if isinstance(chunk.get("text"), str):
                    texts.append(chunk["text"])
    if texts:
        return "".join(texts)
    choices = body.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if isinstance(content, str):
                texts.append(content)
    return "".join(texts)


def extract_tool_calls(body: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalised tool calls: ``{"name", "arguments", "call_id"}``.

    Same untrusted-payload contract as :func:`response_text`; malformed entries
    are skipped rather than raising.
    """
    calls: list[dict[str, Any]] = []
    output = body.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict) or item.get("type") not in {
                "function_call",
                "custom_tool_call",
            }:
                continue
            calls.append(
                {
                    "name": item.get("name"),
                    "arguments": item.get("arguments") or item.get("input"),
                    "call_id": item.get("call_id") or item.get("id"),
                }
            )
    choices = body.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            for call in message.get("tool_calls") or []:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function")
                if not isinstance(fn, dict):
                    continue
                calls.append(
                    {
                        "name": fn.get("name"),
                        "arguments": fn.get("arguments"),
                        "call_id": call.get("id"),
                    }
                )
    return calls


# ---------------------------------------------------------------------------
# JSON path utilities
# ---------------------------------------------------------------------------

_MISSING = object()


def _walk_paths(node: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{prefix}.{key}" if prefix else str(key)
            paths.append(child)
            paths.extend(_walk_paths(value, child))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            child = f"{prefix}[{index}]"
            paths.append(child)
            paths.extend(_walk_paths(value, child))
    return paths


def _matches_path(candidate: str, path: str) -> bool:
    """Structural path match where ``*`` matches exactly one key or index.

    ``output[*].content[*].text`` therefore matches any message's text but not
    ``output[0].content[0].type``. ``**`` matches zero or more segments.
    """
    if "*" not in path:
        return candidate == path
    pattern = re.escape(path).replace(r"\[\*\]", r"\[\d+\]").replace(r"\*\*", ".*")
    pattern = pattern.replace(r"\*", "[^.\\[]+")
    return re.fullmatch(pattern, candidate) is not None


def parse_path(path: str) -> list[str] | int:
    """Split ``a.b[0].c`` into tokens; list indexes become ints."""
    tokens: list[str | int] = []
    for chunk in path.split("."):
        if not chunk:
            continue
        name = chunk
        while "[" in name:
            head, _, tail = name.partition("[")
            index_str, _, rest = tail.partition("]")
            if head:
                tokens.append(head)
            try:
                tokens.append(int(index_str))
            except ValueError as exc:
                raise TapewrightError(f"invalid list index in path {path!r}") from exc
            name = rest
        if name:
            tokens.append(name)
    return tokens  # type: ignore[return-value]


def _lookup(node: Any, path: str) -> tuple[bool, Any]:
    tokens = parse_path(path)
    current = node
    for token in tokens:  # type: ignore[union-attr]
        if isinstance(token, int):
            if not isinstance(current, list) or token >= len(current):
                return False, None
            current = current[token]
        else:
            if not isinstance(current, dict) or token not in current:
                return False, None
            current = current[token]
    return True, current


# ---------------------------------------------------------------------------
# Cassette storage
# ---------------------------------------------------------------------------


def _resolve_redactor(redactor: Redactor | None) -> Redactor:
    """Use the caller's policy, or the ambient one. Never none-of-the-above."""
    if redactor is not None:
        return redactor
    from .config import Config

    return Config.from_env().redactor()


def _scrub_meta(meta: Any, redactor: Redactor) -> dict[str, Any]:
    """Redact cassette metadata without losing its shape.

    ``meta`` carries provenance and free-form notes. It is the least likely place
    for a credential and the least defended, so it gets the same rules as bodies.
    """
    if not isinstance(meta, dict):
        return {}
    scrubbed = redactor.value(dict(meta))
    return scrubbed if isinstance(scrubbed, dict) else dict(meta)


def _stored_mac_present(path: Path) -> bool:
    """Whether the cassette on disk carries a ``mac`` field.

    Read defensively: a file that cannot be parsed is not a cassette this build
    may rewrite, and `save()` must not turn a corrupt file into a fresh one by
    accident. Used only to answer "would this write drop a signature?".
    """
    try:
        if not path.is_file() or path.stat().st_size > _MAX_CASSETTE_BYTES:
            return False
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        # A document too deeply nested to parse is not a cassette this build may
        # rewrite; the answer to "does it carry a MAC?" is simply "unknown".
        return False
    return isinstance(document, dict) and isinstance(document.get("mac"), dict)


class Cassette:
    """An ordered list of interactions persisted as one JSON file."""

    #: Which fingerprint algorithm produced this file's cache keys. Set by
    #: ``load`` from the document, and by the recorder before ``save``.
    fingerprint_version: int = FP_LEGACY

    def __init__(
        self,
        *,
        path: Path,
        interactions: list[Interaction] | None = None,
        meta: dict[str, Any] | None = None,
        tool_calls: list[Any] | None = None,
    ) -> None:
        self.path = path
        self.interactions: list[Interaction] = interactions or []
        self.meta = meta or {}
        # Tool invocations live beside model interactions, in their own order,
        # because an agent can call two tools per model turn and zero model
        # calls between them. See ``tapewright.tools``.
        self.tool_calls: list[Any] = tool_calls or []
        self.schema_version: int = SCHEMA_VERSION
        self._cursor = 0
        self._used: set[int] = set()
        # Serialises read-validate-consume in `next_interaction` (A-4.4-03) and
        # `rewind`. Reentrant because `rewind` is reachable through a public path
        # that may already hold it.
        self._lock = threading.RLock()

    # -- construction -------------------------------------------------------
    @classmethod
    def load(
        cls,
        path: Path,
        *,
        verify: bool = True,
        max_bytes: int | None = None,
        redactor: Redactor | None = None,
    ) -> Cassette:
        """Read a cassette from disk.

        ``max_bytes`` guards against a hostile or accidental multi-gigabyte file:
        ``json.loads`` would happily allocate it. The default (64 MiB) is large
        enough for a real agent recording — the committed samples are ~10 KB — and
        small enough that a mistake cannot exhaust memory. Pass ``0`` to disable.

        ``redactor`` is applied to everything read from disk: interactions,
        tool arguments, tool results and tool error text. A cassette is untrusted
        input — it may be older than the current rule set, written by a different
        tool, or edited by hand — so the reader re-establishes the policy rather
        than assuming whatever is on disk is already sanitised. Pass
        ``Config().redactor()`` to follow the ambient configuration (the default
        when omitted), or ``Redactor(())`` to read verbatim.

        This does not rewrite the file. It guarantees that a secret cannot enter
        the running process from a cassette; `tapewright scrub` is what fixes the
        file on disk.
        """
        limit = _MAX_CASSETTE_BYTES if max_bytes is None else max_bytes
        if limit:
            try:
                size = path.stat().st_size
            except FileNotFoundError:
                return cls(path=path)
            if size > limit:
                raise CassetteError(
                    f"{path} is {size / 1e6:.1f} MB, over the {limit / 1e6:.0f} MB limit",
                    hint=(
                        "A cassette this large is almost certainly not a test fixture. "
                        "Pass max_bytes=0 to Cassette.load() if you really meant it."
                    ),
                )
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return cls(path=path)
        # A cheap textual pre-check before `json.loads` gets a chance to recurse.
        # The C decoder raises RecursionError past roughly 1000 nesting levels,
        # so a structural check *after* parsing is unreachable for exactly the
        # input it is meant to catch. Phase 4.6 saw the result: an uncaught
        # RecursionError traceback out of `lint`.
        _reject_excessive_nesting(text, path)
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CassetteError(f"{path} is not valid JSON: {exc}") from exc
        except RecursionError as exc:  # pragma: no cover - pre-check normally wins
            raise CassetteError(
                f"{path} nests too deeply to parse",
                hint="A cassette is data, not code; this depth is hostile or corrupt.",
            ) from exc
        if not isinstance(raw, dict) or raw.get("format") != _FORMAT:
            raise CassetteError(f"{path} is not a tapewright cassette")
        # Phase 4.7: bound structural nesting before anything walks the tree. A
        # few kilobytes of nested dicts overflows the interpreter stack well
        # under the byte cap, and the recursive scanners (credential evidence,
        # redaction, scrub) used to die with a raw RecursionError instead of a
        # diagnostic. Checked once, here, so every reader inherits it.
        check_depth(raw, where=str(path))
        version = raw.get("schema_version")
        if version not in _SUPPORTED_SCHEMAS:
            supported = ", ".join(str(v) for v in _SUPPORTED_SCHEMAS)
            raise CassetteError(
                f"{path} uses schema {version}, this build supports {supported}",
                hint="Re-record with this version, or install an older tapewright.",
            )
        # A cassette declares which fingerprint algorithm produced its cache
        # keys. A version this build does not implement must fail here rather
        # than replay with a key that silently matches nothing -- "no such
        # recording" and "recording made by an incompatible build" are different
        # problems and deserve different messages.
        declared_fp = raw.get("fingerprint_version")
        if declared_fp is None:
            # Written before the field existed: the historic algorithm.
            detected_fp = FP_LEGACY
        elif (
            isinstance(declared_fp, int)
            # ``bool`` is a subclass of ``int``, so ``True`` would otherwise be
            # accepted as version 1 by accident.
            and not isinstance(declared_fp, bool)
            and declared_fp in SUPPORTED_FINGERPRINTS
        ):
            detected_fp = declared_fp
        else:
            supported = ", ".join(str(v) for v in SUPPORTED_FINGERPRINTS)
            raise CassetteError(
                f"{path} uses replay fingerprint version {declared_fp!r}, "
                f"this build supports {supported}",
                hint="Re-record with this version, or install the tapewright that wrote it.",
            )
        # The body envelope is attacker-controlled input, not something this
        # build gets to assume. `body: []` used to load as an empty cassette and
        # `body: "x"` reached `body.get("tool_calls")` as an AttributeError;
        # neither is a cassette, and both looked like one to the CLI.
        raw_body = raw.get("body")
        if raw_body is None:
            body: dict[str, Any] = {}
        elif isinstance(raw_body, dict):
            body = raw_body
        else:
            raise CassetteError(
                f"{path} has a malformed cassette body: expected an object, got "
                f"{type(raw_body).__name__}",
                hint="A cassette body holds 'meta', 'interactions' and optionally "
                "'tool_calls'. Re-record it or restore a known-good copy.",
            )
        raw_interactions = body.get("interactions", [])
        if raw_interactions is None:
            raw_interactions = []
        if not isinstance(raw_interactions, list):
            raise CassetteError(
                f"{path} has a malformed interactions field: expected a list, got "
                f"{type(raw_interactions).__name__}",
            )
        raw_tool_calls = body.get("tool_calls", [])
        if raw_tool_calls is None:
            raw_tool_calls = []
        if not isinstance(raw_tool_calls, list):
            raise CassetteError(
                f"{path} has a malformed tool_calls field: expected a list, got "
                f"{type(raw_tool_calls).__name__}",
            )
        raw_meta = body.get("meta", {})
        if raw_meta is None:
            raw_meta = {}
        if not isinstance(raw_meta, dict):
            raise CassetteError(
                f"{path} has a malformed meta field: expected an object, got "
                f"{type(raw_meta).__name__}",
            )
        if verify:
            expected = raw.get("checksum")
            actual = checksum(body)
            if expected != actual:
                raise CassetteIntegrityError(
                    f"{path} checksum mismatch (expected {str(expected)[:12]}, got {actual[:12]})",
                    hint="The cassette was edited by hand. Re-record it, or load with verify=False.",
                )
        tool_calls = [_load_tool_call(t) for t in raw_tool_calls]
        from .integrity import mac_key_from_env, verify_document

        status = verify_document(raw, key=mac_key_from_env(), checksum_valid=True, required=None)
        if status.mac_valid is False and status.mac_present:
            raise CassetteIntegrityError(
                f"{path} failed authentication: its HMAC does not match the contents",
                hint=(
                    "Either the cassette was modified, or TAPEWRIGHT_MAC_KEY does not "
                    f"hold the key it was signed with. Re-record it, or unset {_ENV_MAC_KEY_HINT} "
                    "if this repository does not sign its cassettes. A plain checksum "
                    "cannot distinguish these two cases; an HMAC can."
                ),
            )
        if status.mac_required and not status.mac_present:
            raise CassetteIntegrityError(
                f"{path} is unsigned but signing is required",
                hint=(
                    "TAPEWRIGHT_REQUIRE_MAC is set, so every cassette must carry an HMAC. "
                    "Sign it with `tapewright sign <cassette>`."
                ),
            )
        if status.mac_required and status.unverified:
            # The file claims a signature we cannot check. Accepting it would let
            # an attacker strip the value that would incriminate them, or replay a
            # forged cassette from an environment that lacks the key.
            raise CassetteIntegrityError(
                f"{path} is signed but cannot be verified: no MAC key is available",
                hint=(
                    "TAPEWRIGHT_REQUIRE_MAC is set, which demands a verified signature, "
                    f"but {_ENV_MAC_KEY_HINT} is unset. Export the key the cassette was "
                    "signed with, or unset TAPEWRIGHT_REQUIRE_MAC if this repository "
                    "does not sign its cassettes."
                ),
            )

        policy = _resolve_redactor(redactor)
        cassette = cls(
            path=path,
            interactions=[Interaction.from_dict(i).scrubbed(policy) for i in raw_interactions],
            meta=_scrub_meta(raw_meta, policy),
            tool_calls=[entry.scrubbed(policy) for entry in tool_calls],
        )
        # Schema 1 cassettes have no tool ledger. Reading one is not an error:
        # the ledger simply starts empty, and any replayed tool call is refused
        # loudly (see ToolReplayError) instead of silently executing.
        cassette.schema_version = int(version or SCHEMA_VERSION)
        cassette.fingerprint_version = detected_fp
        return cassette

    def ambiguous_keys(self) -> dict[str, list[str]]:
        """Cache keys that map to more than one distinct recorded request.

        In unkeyed mode two requests differing only in a redacted value collapse
        to one key (F-08), so replay returns whichever was recorded first and
        reports success. That hazard cannot be removed without a key, but it can
        be *reported*: ``lint`` surfaces these, so a latent false-positive match
        is visible at review time instead of being discovered by a test that
        silently asserted the wrong response.
        """
        seen: dict[str, set[str]] = {}
        for interaction in self.interactions:
            seen.setdefault(interaction.cache_key, set()).add(stable_json(interaction.request))
        return {key: sorted(v) for key, v in seen.items() if len(v) > 1}

    def save(self) -> None:
        from .integrity import mac_key_from_env, sign_document

        key = mac_key_from_env()
        if key is None and _stored_mac_present(self.path):
            # A rewrite recomputes the checksum, so the stored MAC would no longer
            # describe these bytes. Dropping it silently converts a signed file
            # into one that is merely checksummed -- the exact downgrade the
            # scrub refusal exists to prevent. Refuse instead; setting the key
            # re-signs the rewritten cassette.
            raise CassetteIntegrityError(
                f"{self.path} is signed, and {_ENV_MAC_KEY_HINT} is not set, so "
                "rewriting it would silently drop its MAC",
                hint="Set TAPEWRIGHT_MAC_KEY to the key the cassette was signed with and "
                "the rewrite is re-signed; otherwise re-record the cassette. An "
                "unsigned file that looks valid is worse than one that admits it.",
            )
        body: dict[str, Any] = {
            "meta": self.meta,
            "interactions": [i.to_dict() for i in self.interactions],
        }
        if self.tool_calls:
            body["tool_calls"] = [_dump_tool_call(t) for t in self.tool_calls]
        document = {
            "format": _FORMAT,
            "schema_version": SCHEMA_VERSION,
            # Declared explicitly so replay can refuse an algorithm it does not
            # implement rather than silently producing a key that matches nothing.
            "fingerprint_version": self.fingerprint_version,
            "checksum": checksum(body),
            "body": body,
        }
        if key is not None:
            sign_document(document, key)

        # Refuse to write through a symlink/junction (final component or any
        # ancestor). This protects programmatic save() callers, not only the CLI.
        _reject_unsafe_write_path(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".tapewright-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(document, handle, indent=2, ensure_ascii=False, sort_keys=False)
                handle.write("\n")
            _atomic_replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    # -- replay state -------------------------------------------------------
    def rewind(self) -> None:
        with self._lock:
            self._cursor = 0
            self._used.clear()

    @property
    def cursor(self) -> int:
        return self._cursor

    def next_interaction(self, cache_key: str) -> Interaction:
        """Serve the next recorded interaction, consuming it atomically.

        A-4.4-03: the cursor used to advance *before* the key comparison, so a
        cache miss permanently consumed a recording and every later replay of the
        correct request failed. The whole read-validate-consume sequence now runs
        under a lock, and the cursor moves only after every check has passed.

        The lock is what makes replay safe under concurrent callers: without it,
        two threads could both read index *n*, both validate against it, and both
        claim it — serving one interaction twice and skipping the next.
        """
        with self._lock:
            index = self._cursor
            if index >= len(self.interactions):
                raise CacheMissError(
                    cache_key,
                    request_preview=(
                        f"(cassette {self.path.name} has {len(self.interactions)} recorded "
                        f"interaction(s); replay asked for # {index + 1})"
                    ),
                )
            recorded = self.interactions[index]
            if recorded.sensitive_key_unkeyed:
                # Phase 4.9 (F-48-03). This interaction's cache key was computed
                # WITHOUT a replay key over a request whose credential redaction
                # had destroyed. A key configured *today* cannot retroactively
                # authenticate that key: the keyed fingerprint of the original
                # request can never be recomputed, because the credential it
                # would have covered is gone from the file. The previous guard
                # asked only `replay_key_from_env() is None`, which made "a key
                # exists somewhere in the environment" mean "this old fingerprint
                # is trustworthy" -- and served the interaction to whoever
                # presented its stored key.
                #
                # So the refusal is now unconditional and request-independent: it
                # closes every entry point (including a direct `tape.replay(key)`,
                # which never looks at the caller's own credentials) and does not
                # depend on ambient configuration. The cursor is deliberately NOT
                # advanced, so the file is left exactly as found.
                raise LegacyCassetteAmbiguousError(cache_key)
            if recorded.cache_key != cache_key:
                # Report the *shape* of the mismatch, not the recorded request. The
                # request may carry a credential in a shape the redactor does not
                # recognise (a URL query string, for instance), so printing any of
                # it risks writing the secret to a terminal or CI log.
                raise CacheMissError(
                    cache_key,
                    request_preview=describe_request_mismatch(recorded.request, self.path.name),
                )
            # Only now is the interaction claimed. Every validation above can fail
            # without side effects, so a refused replay leaves the cassette exactly
            # as it found it.
            self._cursor = index + 1
            self._used.add(index)
            return recorded

    def unmatched_indices(self) -> list[int]:
        return [i for i in range(len(self.interactions)) if i not in self._used]


def _load_tool_call(raw: Any) -> Any:
    from .tools import ToolCall

    if not isinstance(raw, dict):
        raise CassetteError("malformed tool_calls entry: expected an object")
    return ToolCall.from_dict(raw)


def _dump_tool_call(entry: Any) -> dict[str, Any]:
    dumped: dict[str, Any] = entry.to_dict()
    return dumped


def checksum(body: dict[str, Any]) -> str:
    return hashlib.sha256(stable_json(body).encode("utf-8")).hexdigest()


_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT, Windows only


#: The platform name ``_is_link_like`` consults. A module-level indirection rather
#: than a direct ``os.name`` read, so the Windows junction branch can be driven on
#: POSIX. Patching ``os.name`` instead makes ``pathlib`` try to build a
#: ``WindowsPath``, which raises before the branch under test is reached -- and it
#: breaks pytest's own failure reporting, turning a normal assertion into a
#: confusing ``INTERNALERROR``.
_PLATFORM_NAME = os.name


def _is_link_like(path: Path) -> bool:
    """True when *path* is any filesystem indirection (symlink or Windows junction)."""
    try:
        isjunction = getattr(os.path, "isjunction", None)
        if isjunction is not None and isjunction(path):  # pragma: no cover - 3.12+/Windows
            return True
        if _PLATFORM_NAME == "nt":  # pragma: no cover - exercised on Windows runners
            attributes = getattr(path.lstat(), "st_file_attributes", 0)
            if attributes & _REPARSE_POINT:
                return True
        return path.is_symlink()
    except (OSError, ValueError):
        return False


def _is_platform_temp_dir(path: Path) -> bool:
    """True only for the platform's own temp directory, named as the platform names it."""
    try:
        return os.path.normcase(str(path.absolute())) == os.path.normcase(
            str(Path(tempfile.gettempdir()).absolute())
        )
    except OSError:  # pragma: no cover - defensive
        return False


def _is_temp_path_ancestor(path: Path) -> bool:
    """True when *path* is the temp dir or a symlinked ancestor the temp dir uses.

    On macOS ``/tmp`` is a symlink to ``/private/tmp`` and ``/var`` may resolve
    through ``/private/var``. Refusing those paths would break ordinary temp-file
    workflows, but exempting arbitrary symlinks would reopen A-04. The exemption is
    therefore limited to ancestors that the platform temp directory itself
    traverses.
    """
    try:
        anc = os.path.normcase(str(path.absolute()))
        temp = Path(tempfile.gettempdir())
        candidates = [temp.absolute(), temp.resolve()]
        for candidate in candidates:
            cand = os.path.normcase(str(candidate))
            if anc == cand or cand.startswith(anc + os.sep):
                return True
        anc_real = os.path.normcase(str(path.resolve()))
        for candidate in candidates:
            cand = os.path.normcase(str(candidate))
            if anc_real == cand or cand.startswith(anc_real + os.sep):
                return True
        return False
    except OSError:  # pragma: no cover - defensive
        return False


def _reject_unsafe_write_path(path: Path) -> None:
    """Refuse a write target whose path traverses a link (symlink/junction).

    The final component and *every* ancestor directory are checked. A
    grandparent symlink is as dangerous as an immediate-parent symlink: the
    temp file and the final rename both resolve through it.
    """
    if _is_link_like(path):
        try:
            target = Path(os.readlink(path))
        except OSError:  # pragma: no cover - defensive
            target = Path("(unreadable)")
        raise CassetteError(
            f"{path} is a symbolic link to {target}; refusing to write through it. "
            "Writing replaces the link and would leave the real file, and any "
            "secrets in it, on disk. Use the target path directly."
        )

    # Walk ancestors (nearest first). The platform temp dir itself may be a
    # symlink (macOS /tmp -> /private/tmp); exempt only that specific case.
    for ancestor in [path.absolute().parent, *path.absolute().parents]:
        if not _is_link_like(ancestor):
            continue
        if _is_platform_temp_dir(ancestor) or _is_temp_path_ancestor(ancestor):
            continue
        raise CassetteError(
            f"{path} is inside a directory that is a symbolic link ({ancestor}); "
            "refusing to write through it. Writing would follow the link rather "
            "than the path you asked for. Use the resolved path directly."
        )


def _atomic_replace(tmp: str, destination: Path) -> None:
    """Move *tmp* onto *destination* without following a link in the path.

    ``os.replace`` acts on a path, so it re-resolves every directory component at
    the moment of the rename. If the parent directory is swapped for a symlink
    between the caller's checks and this call, the write lands wherever that link
    points -- a time-of-check/time-of-use gap that a path-based check cannot close.

    Where the platform supports directory file descriptors (POSIX), the rename is
    performed relative to a handle on the *already-open* parent directory. The
    handle refers to the directory that was inspected, so swapping the path
    afterwards cannot redirect the write. ``O_NOFOLLOW`` refuses the open outright
    if the parent is itself a link.

    Windows does not support ``dir_fd`` for ``os.rename``, so there the call falls
    back to ``os.replace``. That is a documented, unavoidable gap on Windows rather
    than an oversight; see docs/security.md.
    """
    if os.name != "nt" and os.rename in os.supports_dir_fd:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            parent_fd = os.open(destination.parent, flags)
        except OSError as exc:
            # A parent that cannot be opened without following a link is exactly the
            # case this function exists to refuse: the path changed under us between
            # the caller's checks and this write.
            Path(tmp).unlink(missing_ok=True)
            raise CassetteError(
                f"refusing to write {destination}: the directory is no longer a "
                f"plain directory ({exc.strerror}). It changed after it was "
                "checked, which is exactly the race this guards against."
            ) from exc
        try:
            # Best-effort TOCTOU narrowing: refuse if the final component is
            # already a symlink/junction. There is still a tiny window between
            # this check and the rename, but the pre-flight checks in save() and
            # the CLI make exploitation require a local race.
            try:
                st = os.lstat(destination.name, dir_fd=parent_fd)
            except FileNotFoundError:
                st = None
            except (OSError, ValueError):
                st = None
            if st is not None and stat.S_ISLNK(st.st_mode):
                Path(tmp).unlink(missing_ok=True)
                raise CassetteError(
                    f"refusing to write {destination}: the target is a symbolic link. "
                    "Use the target path directly."
                )
            # On POSIX, also refuse a target that is not a regular file/absent.
            # (A directory or device at the destination name must not be replaced.)
            if st is not None and not stat.S_ISREG(st.st_mode):
                Path(tmp).unlink(missing_ok=True)
                raise CassetteError(
                    f"refusing to write {destination}: the target exists but is not a regular file."
                )
            os.rename(
                Path(tmp).name,
                destination.name,
                src_dir_fd=parent_fd,
                dst_dir_fd=parent_fd,
            )
        finally:
            os.close(parent_fd)
        return
    os.replace(tmp, destination)  # pragma: no cover - Windows


def describe_request_mismatch(request: dict[str, Any], cassette_name: str) -> str:
    """Describe a mismatched request without printing any of its content.

    Returns something like ``recorded request: path=/v1/responses, 2 input item(s)
    (cassette c.tape.json)``. The counts are enough to tell "wrong body" from "wrong
    endpoint" from "wrong step".

    The path is *not* assumed to be credential-free. ``/v1/x?api_key=...`` is an
    ordinary shape and ``https://user:...@host`` is another, so the path passes
    through the same URL sanitiser that scrub and lint use before it is shown. An
    earlier version printed it verbatim on the reasoning that a path is an endpoint;
    that reasoning was wrong and leaked a query-string key through CacheMissError.
    """
    from .redact import _redact_userinfo_in_urls, _sanitize_replacement_url

    path = request.get("path")
    if isinstance(path, str) and path:
        # Two layers, because they cover different shapes: query parameters
        # (?api_key=...) and userinfo (https://user:secret@host). Neither alone is
        # sufficient, and both are known credential carriers in a request path.
        path = _sanitize_replacement_url(path)[0]
        path = _redact_userinfo_in_urls(path)
    body = request.get("body")
    parts: list[str] = []
    if isinstance(path, str) and path:
        parts.append(f"path={path}")
    if isinstance(body, dict):
        for name in ("input", "messages", "tools"):
            value = body.get(name)
            if isinstance(value, list):
                parts.append(f"{len(value)} {name} item(s)")
            elif value is not None:
                parts.append(f"{name} present")
        if body.get("previous_response_id"):
            parts.append("previous_response_id set")
    summary = ", ".join(parts) or "no describing fields"
    return f"recorded request: {summary} (cassette {cassette_name})"


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class Tapewright:
    """Owns one cassette and the record/replay state machine.

    Pass an explicit ``config`` (usually via :func:`tapewright.wrap`) or rely on
    :meth:`from_env`.
    """

    def __init__(self, cassette: str = "default", *, config: Config | None = None) -> None:
        self.config = config or Config.from_env()
        self.cassette_name = _safe_name(cassette)
        self.path = self.config.dir / f"{self.cassette_name}.tape.json"
        self.redactor = Redactor(
            self.config.redaction_patterns(),
            entropy=self.config.redact_entropy,
            mask_pii=self.config.redact_pii,
        )
        self._cassette: Cassette | None = None
        # Guards the one-time load in `_open`. See the comment there.
        self._open_lock = threading.Lock()
        self._pending: list[Interaction] = []
        #: Which fingerprint algorithm this recorder is using. Declared in the
        #: document it writes so a reader never has to infer it, and so an
        #: unsupported value fails loudly instead of matching nothing.
        self.fingerprint_version: int = FP_LEGACY
        self._mode = self.config.mode
        self._dirty = False
        self.provenance: dict[str, Any] = {}
        self._ledger: Any = None
        # Bumped whenever the mode changes. A ToolLedger captures it so a handle
        # held across a switch can refuse instead of executing a live tool
        # during a replay (F-11 residual).
        self._mode_epoch = 0
        #: How long ``set_mode`` waits for in-flight live tool calls before failing
        #: rather than flipping the mode underneath one. Generous by default; tests
        #: and callers that expect a stuck tool lower it.
        self.transition_timeout: float = 30.0
        self._atexit_registered = False
        self._requested_mode = self.config.mode
        # "once" means: record if the cassette does not exist yet, otherwise
        # replay. Resolving it up front lets the rest of the engine treat it as
        # either a plain record session or a plain replay session.
        if self._requested_mode == "once":
            self._mode = "replay" if self.path.exists() else "record"

    # -- lifecycle ----------------------------------------------------------
    @classmethod
    def from_env(cls, cassette: str = "default") -> Tapewright:
        return cls(cassette, config=Config.from_env())

    @property
    def mode(self) -> str:
        return self._mode

    def set_mode(self, mode: str) -> None:
        """Switch record/replay mode, validating it and invalidating stale state.

        Two defects are fixed here. A typo (``t.set_mode("replay ")``) used to be
        stored as-is, so every later ``if self._mode == "replay"`` compared false
        and the tape quietly behaved like a live one. And a ledger captured its
        mode when it was built, so a caller that built the ledger first and
        switched to replay second kept a *live* ledger: side-effecting tools
        still executed for real while the tape and every log said "replay".

        Validation is immediate — the mistake surfaces where it was made, not
        three tool calls later — and the cached ledger is dropped so the next
        ``ledger()`` rebuilds under the new mode.
        """
        if mode not in MODES:
            raise TapewrightError(
                f"{mode!r} is not a tapewright mode; expected one of {', '.join(MODES)}"
            )
        # F11: the flip is linearised against tool admission. New calls are
        # refused while the transition is pending, and the transition does not
        # return until every live tool body admitted under the old mode has
        # finished. Without this, `set_mode("replay")` returned while a live body
        # was still running, so a run that reported "replay" was still making real
        # side effects.
        ledger = self._ledger
        if ledger is not None:
            with ledger.begin_transition(timeout=self.transition_timeout):
                self._apply_mode(mode)
        else:
            self._apply_mode(mode)
        # Its mode is now stale, and replaying with a live ledger is exactly the
        # failure this method exists to prevent. Bumping the epoch means a *held*
        # handle refuses too, not only the next `ledger()` call.
        self._ledger = None

    def _apply_mode(self, mode: str) -> None:
        """Store the new mode and invalidate the epoch. Called under transition."""
        self._mode = mode
        self.config = self.config.with_mode(mode)
        self._mode_epoch += 1

    def _open(self) -> Cassette:
        """Load the cassette once, atomically.

        The double-checked load has to be locked: two threads replaying for the
        first time would otherwise both see ``None``, both load, and the second
        ``rewind()`` would reset a cursor the first thread had already advanced —
        a replay that silently starts over mid-run. Found by the A-4.4-03
        concurrency test, not by inspection.
        """
        cassette = self._cassette
        if cassette is None:
            with self._open_lock:
                cassette = self._cassette
                if cassette is None:
                    # Use this tape's policy, not the ambient environment: a caller
                    # who set redact_pii=False must get that behaviour back.
                    cassette = Cassette.load(self.path, redactor=self.redactor)
                    cassette.rewind()
                    self._cassette = cassette
        return cassette

    def ledger(self) -> Any:
        """The tool-call ledger for this cassette (built on first use).

        Replay modes read the recorded tool calls; live modes append to them.
        """
        if self._ledger is None:
            from .tools import ToolLedger

            cassette = self._open()
            self._ledger = ToolLedger(
                self._mode,
                redactor=self.redactor.value,
                entries=list(cassette.tool_calls),
                mode_provider=lambda: self._mode,
                epoch=self._mode_epoch,
                epoch_provider=lambda: self._mode_epoch,
            )
        return self._ledger

    def _sync_ledger(self) -> list[Any]:
        """Fold ledger entries recorded this session back into the cassette."""
        if self._ledger is None:
            return []
        return list(self._ledger.pending())

    def lock(self) -> None:
        """Replay the opening interactions once so program startup is stable.

        Grok agents often do an initial plan call before the interesting work
        starts. Locking here means the replay cursor is aligned for the whole
        session instead of only inside a test body.
        """
        if self._mode not in {"replay", "once"}:
            return
        cassette = self._open()
        cassette.rewind()

    # -- record -------------------------------------------------------------
    def key_for(
        self,
        request: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        extra: Sequence[Any] = (),
        identity: RequestIdentity | None = None,
    ) -> str:
        """Cache key for a request. See :func:`request_key`."""
        return self.key_and_version_for(request, headers=headers, extra=extra, identity=identity)[0]

    def key_and_version_for(
        self,
        request: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        extra: Sequence[Any] = (),
        identity: RequestIdentity | None = None,
    ) -> tuple[str, int]:
        """Cache key plus the fingerprint version used to compute it.

        In unkeyed mode redaction is applied first, so a scrubbed cassette still
        produces the same key as the live request. In keyed mode the unredacted
        request is hashed, which is what removes the policy dependency.
        """
        return request_key(
            request,
            headers,
            extra,
            redactor=self.redactor,
            key=replay_key_from_env(),
            identity=identity,
            algorithm=self.replay_algorithm(),
        )

    def replay_algorithm(self) -> int | None:
        """Which unkeyed fingerprint algorithm this tape must compute.

        A cassette states the algorithm that produced its ``cache_key`` values
        (``fingerprint_version``). Replay has to compute the *same* function or
        it asks a question the file can never answer -- which is exactly what
        happened when the identity was folded into version ``0``: every cassette
        recorded under the historic algorithm started missing.

        Recording, and the no-cassette-yet case, use the current default
        (:data:`FP_IDENTITY`). Replay of a file written before the field existed
        uses the historic algorithm it was actually written with.
        """
        if self._mode not in {"replay", "once"}:
            return FP_IDENTITY
        cassette = self._open()
        # ``_open()`` returns an empty in-memory cassette when no file exists yet.
        # Its ``fingerprint_version`` is the legacy default, which would make a
        # brand-new tape compute the weak algorithm; only a file that actually
        # declares a version may select one.
        if not cassette.interactions and not Path(cassette.path).exists():
            return FP_IDENTITY
        return cassette.fingerprint_version

    def assert_replay_safe(
        self,
        request: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        cache_key: str = "",
        identity: RequestIdentity | None = None,
    ) -> None:
        """Refuse to serve a replay that the cache key cannot identify (N6).

        ``_record_exchange`` refuses to *store* such an interaction, so a cassette
        written by this build never contains one. This guard covers cassettes
        written before the check existed: their cache keys are unkeyed SHA-256
        over a redacted request, and a request differing only in a credential
        matches the wrong interaction. **No interaction is consumed** when this
        raises, so retrying with a key configured still replays correctly.
        """
        if replay_key_from_env() is not None:
            return
        if _differs_under_redaction(request, headers, self.redactor, identity=identity):
            raise ReplayKeyRequiredError(cache_key)

    def _load_bearing_unkeyed(
        self,
        request: dict[str, Any],
        headers: dict[str, str] | None,
        *,
        identity: RequestIdentity | None = None,
    ) -> bool:
        """Whether this request needs a replay key to replay correctly.

        False in keyed mode: the key hashes the unredacted request, so distinct
        credentials already produce distinct keys. In unkeyed mode it is exactly
        the condition that makes the legacy key ambiguous (N6).
        """
        if replay_key_from_env() is not None:
            return False
        return _differs_under_redaction(request, headers, self.redactor, identity=identity)

    def record(
        self,
        *,
        request: dict[str, Any],
        response_body: dict[str, Any],
        status: int = 200,
        headers: dict[str, str] | None = None,
        extra_key_parts: Iterable[Any] = (),
        identity: RequestIdentity | None = None,
        request_headers: dict[str, str] | None = None,
    ) -> str:
        """Store one interaction; returns its cache key.

        ``headers`` are *response* headers kept for forensics and never influence
        matching. ``request_headers`` are the request's credential headers, which
        DO influence matching under a replay key (Phase 4.7) and are never stored.
        """
        # Redact the whole envelope, identity fields included: a credential in the
        # URL query is part of the *stored* request, and storing it raw would put
        # the secret in the cassette that the identity model exists to protect.
        safe_request = self.redactor.value(request)
        safe_response = self.redactor.value(response_body)
        key, fp_version = self.key_and_version_for(
            request,
            headers=request_headers,
            extra=tuple(extra_key_parts),
            identity=identity,
        )
        # Recorded *now* because it cannot be recovered later: after redaction the
        # placeholder is indistinguishable from an ordinary string. A cassette
        # that says nothing about this is not silently assumed safe -- see
        # ``assert_replay_safe``.
        load_bearing = self._load_bearing_unkeyed(request, request_headers, identity=identity)
        if load_bearing:
            # Refusing to *write* the ambiguous record is the fail-closed choice:
            # a cassette that contains one will silently serve the wrong response
            # to somebody later, and no lint can repair it after the fact.
            raise ReplayKeyRequiredError(key)
        # The cassette now advertises which algorithm its keys came from, so a
        # reader never has to infer it. Mixing versions in one file would make
        # matching depend on which record you looked at first, so the newest
        # write wins and the field stays a single honest value.
        if fp_version != self.fingerprint_version:
            self.fingerprint_version = fp_version
        raw_headers = {k.lower(): v for k, v in (headers or {}).items()}
        safe_headers = self.redactor.value(raw_headers)
        headers_out: dict[str, str] = {}
        if isinstance(safe_headers, dict):
            for hk, hv in safe_headers.items():
                if isinstance(hk, str) and isinstance(hv, str):
                    headers_out[hk] = hv
                elif isinstance(hk, str):
                    headers_out[hk] = str(hv)
        else:
            headers_out = raw_headers
        self._pending.append(
            Interaction(
                cache_key=key,
                request=safe_request,  # type: ignore[arg-type]
                response_body=safe_response,  # type: ignore[arg-type]
                status=status,
                headers=headers_out,
                sensitive_key_unkeyed=load_bearing,
            )
        )
        self._dirty = True
        self._autosave()
        return key

    def _autosave(self) -> None:
        """Persist after every recorded interaction in record mode.

        A crashed, cancelled or rate-limited run must never lose a recording that
        cost real API tokens.
        """
        # ``record_misses`` records while nominally replaying, so keying this on
        # mode alone dropped exactly the interactions the feature exists to
        # capture: the run appeared to work and the new recording was lost.
        if self._mode == "record" or (self._mode == "replay" and self.config.record_misses):
            self.commit()

    def _register_flush(self) -> None:
        """Persist pending interactions at interpreter exit in record modes.

        Without this, a script that records and exits would silently lose the
        cassette — the most common way to waste a paid recording run.
        """
        if self._atexit_registered or self._mode not in {"record", "once"}:
            return
        self._atexit_registered = True
        atexit.register(self.flush)

    def flush(self) -> Path | None:
        """Commit pending interactions if there are any. Safe to call twice."""
        if not self._pending:
            return None
        try:
            return self.commit()
        except Exception as exc:
            import sys

            print(f"tapewright: failed to write cassette {self.path}: {exc!r}", file=sys.stderr)
            import traceback

            traceback.print_exc()
            return None

    # -- replay -------------------------------------------------------------
    def replay(
        self,
        cache_key: str,
        *,
        request: dict[str, Any] | None = None,
        headers: Any = None,
        identity: RequestIdentity | None = None,
    ) -> Interaction:
        """Serve the next interaction matching ``cache_key``.

        When ``request`` (or an ``identity``) is supplied the replay-safety guard
        runs *here*, before the cassette cursor is touched, so a direct
        ``tape.replay(key)`` cannot bypass the refusal that the adapters perform.
        The adapters still call :meth:`assert_replay_safe` first — belt and braces,
        because a partly-configured caller should not be the one who decides.
        """
        self.assert_replay_safe(
            request or {}, headers=headers, cache_key=cache_key, identity=identity
        )
        cassette = self._open()
        return cassette.next_interaction(cache_key)

    @property
    def used(self) -> int:
        return self._open().cursor if self._cassette else 0

    @property
    def total(self) -> int:
        # `_open()` must be called unconditionally: testing `self._cassette` first
        # evaluates it *before* the open populates it, so a replay tape that had
        # not been touched yet reported 0 interactions.
        return len(self._open().interactions)

    def snapshots(self, *, scope: str = "used") -> Snapshots:
        """Interactions consumed so far, or the whole cassette with ``scope="all"``.

        Falls back to the whole cassette when nothing has been consumed yet, so
        assertions still have something to inspect in a partially exercised run.
        """
        if scope not in {"used", "all"}:
            raise TapewrightError("scope must be 'used' or 'all'")
        cassette = self._open()
        if scope == "all":
            return Snapshots(cassette.interactions)
        used = [cassette.interactions[i] for i in sorted(cassette._used)]
        return Snapshots(used or cassette.interactions)

    def cache_keys(self) -> list[str]:
        return [i.cache_key for i in self._open().interactions]

    def is_sealed(self) -> bool:
        return bool(self._open().meta.get("sealed"))

    def mark_sealed(self) -> None:
        cassette = self._open()
        if not cassette.meta.get("sealed"):
            cassette.meta["sealed"] = True
            cassette.save()

    def unmatched(self) -> list[Interaction]:
        cassette = self._open()
        return [cassette.interactions[i] for i in cassette.unmatched_indices()]

    # -- commit -------------------------------------------------------------
    def commit(
        self,
        *,
        meta: dict[str, Any] | None = None,
        mode: str | None = None,
        provenance: dict[str, Any] | None = None,
    ) -> Path | None:
        """Persist everything recorded in this session.

        In ``once`` mode the cassette is written only if it did not exist. In
        ``record`` mode it is replaced. In ``replay``/``live`` nothing is written
        -- except when ``record_misses`` is on, which records during a replay run
        and must therefore be able to persist what it captured. Without that
        exception the feature records into memory and drops it at exit.
        """
        effective = mode or self._mode
        if effective == "once":
            # ``once`` means "write only if the cassette does not exist yet".
            # Mapping it to ``record`` unconditionally overwrote an existing
            # recording: the documented contract and the implemented one
            # disagreed, and the failure was silent data loss for anyone who
            # passed mode="once" explicitly. Nothing is written in that case;
            # the pending interactions are dropped rather than merged, because
            # merging them would produce exactly the overwrite this branch
            # exists to prevent.
            if self.path.exists():
                self._pending.clear()
                return None
            effective = "record"
        if effective != "record" and not (effective == "replay" and self.config.record_misses):
            self._pending.clear()
            return None

        # Re-read the existing file through this tape's policy. It was written by
        # an earlier run, possibly under different rules, so it is untrusted.
        existing = (
            Cassette.load(self.path, verify=False, redactor=self.redactor)
            if self.path.exists()
            else None
        )
        interactions = list(existing.interactions) if existing else []
        interactions.extend(self._pending)

        tool_calls = list(existing.tool_calls) if existing else []
        tool_calls.extend(self._sync_ledger())

        cassette = Cassette(
            path=self.path,
            interactions=interactions,
            tool_calls=tool_calls,
            meta={
                "created_at": (existing.meta.get("created_at") if existing else None) or utc_now(),
                "updated_at": utc_now(),
                "tapewright_version": _version(),
                **(existing.meta if existing else {}),
                **(meta or {}),
                **(
                    {"provenance": provenance or self.provenance}
                    if (provenance or self.provenance)
                    else {}
                ),
            },
        )
        # The document must declare the algorithm that produced its keys, so the
        # recorder's choice of fingerprint mode travels with the file.
        cassette.fingerprint_version = self.fingerprint_version
        cassette.save()
        self._pending.clear()
        if self._ledger is not None:
            self._ledger.finalize()
        self._cassette = None
        return self.path


# ---------------------------------------------------------------------------


def _safe_name(name: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "-_." else "-" for c in name.strip())
    cleaned = cleaned.strip("-.")
    if not cleaned:
        raise TapewrightError("cassette name must contain at least one alphanumeric character")
    return cleaned


def _version() -> str:
    from . import __version__

    return __version__
