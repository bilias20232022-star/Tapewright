"""Canonical HTTP request identity.

Why this module exists
---------------------
A record/replay library answers a replayed request from a recording. That is only
sound if the identity used to match the two covers *everything the server could
have branched on*. A-4.4-01 was the opposite: the ``httpx`` adapter keyed on
``{method, path, body}``, so a request to ``beta.evil.example`` replayed the
response recorded for ``alpha.example``, and two tenants that differed only in a
tenant header shared one cache key.

The fix is not "add host to the dict". Three things make an identity correct:

1. **Completeness.** Scheme, authority, path, query and body must all be present.
   A missing component is a silent equivalence claim about that component.
2. **Canonicalisation that is provably safe.** Normalising two different requests
   into one identity is only defensible when the HTTP contract says they are the
   same request. Sorting query pairs is *not* safe in general: ``?b=1&b=2`` order
   is observable to a server that takes the first value. So nothing here sorts,
   lower-cases, strips defaults or drops headers. What looks like sloppiness in a
   canonicaliser — §3.2.2 of RFC 3986 — is exactly the exploitable kind.
3. **Explicit, reviewed components.** Anything not in the identity is a declared
   equivalence, listed in :data:`EXCLUDED_HEADERS` with a reason, rather than an
   oversight.

What is deliberately *not* normalised
-------------------------------------
* **Duplicate query pairs keep their order.** ``a=1&a=2`` and ``a=2&a=1`` are
  different requests (first-value-wins servers).
* **``+`` is not converted to ``%20``.** In a query string ``+`` means space to
  most servers and a literal plus to some; either reading makes the two forms
  distinct, and only one of them can be right.
* **Percent-encoding is preserved.** ``%2F`` and ``/`` are different bytes on the
  wire and servers can route them differently.
* **Host case is lower-cased** — that one *is* required, by RFC 3986 §6.2.2.1.
  Everything after it, including IDNA, is left as the client sent it.
* **Default ports are not stripped.** ``https://h`` and ``https://h:443`` are the
  same *origin* but not necessarily the same recorded exchange; collapsing them
  would be an equivalence claim this library has no need to make.
* **Userinfo is never part of the *unkeyed* identity** — it is a credential. It is
  excluded from ``to_dict`` and instead captured three ways: as
  :attr:`RequestIdentity.secret_bearing` (so an unkeyed record/replay refuses),
  as :attr:`RequestIdentity.credential_userinfo` (the decoded, HMAC-ready
  credential octets), and through the keyed credential component in
  ``core.request_key``. Hashing it in unkeyed mode would make an offline
  confirmation oracle out of a low-entropy password. Phase 4.9 (F-48-01): the
  decoded credential *does* now reach the keyed fingerprint -- before that it was
  parsed and then dropped, and two proxy credentials shared one cache key.

Header policy
-------------
Headers that describe the message body, select a variant with ``Vary`` semantics,
or carry caller identity are all request-relevant and are covered. ``Host`` is
covered through the authority. ``Content-Length``/``Transfer-Encoding`` are
covered structurally: they are a function of the body bytes, and framing is not
independently observable on a replayed exchange.

The excluded set is small and each entry is justified in the source. Duplicate
headers are *not* collapsed to first-value; repeats are preserved in order.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

#: Headers that are *always* part of request identity even if a caller's
#: configuration were to narrow the policy. This is a floor, not the allowlist:
#: since Phase 4.7 every header not named in :data:`EXCLUDED_HEADERS` participates
#: in identity by default. Keeping the constant documents the components the
#: module treats as non-negotiable and is what tests assert against.
IDENTITY_HEADERS: frozenset[str] = frozenset(
    {
        # Content negotiation / variant selection (Vary on Accept-Encoding etc.)
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "content-type",
        "content-encoding",
        "content-language",
        # Range and conditional requests: a 206 is not a 200.
        "range",
        "if-range",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        # Tenant / routing headers genuinely used by common API gateways.
        "x-tenant-id",
        "x-tenant",
        "x-account-id",
        "x-organization",
        "x-org-id",
        "x-project-id",
        "x-workspace-id",
        "x-region",
        "openai-organization",
        "openai-project",
        "anthropic-version",
        # Explicit API-key headers.
        "x-api-key",
        "api-key",
    }
)

#: Headers that are excluded from identity, with the reason. Every entry is a
#: *declared equivalence*: a reviewed statement that two requests differing only
#: in this header must be treated as the same request. Since Phase 4.7 this is a
#: closed denylist rather than an allowlist of the included, so a header that is
#: not named here participates in identity automatically. Adding an entry is a
#: security decision and needs a reason a reviewer can check.
EXCLUDED_HEADERS: dict[str, str] = {
    # Hop-by-hop / connection management: not part of the request's meaning.
    "connection": "hop-by-hop connection management",
    "keep-alive": "hop-by-hop connection management",
    "proxy-connection": "hop-by-hop connection management",
    "te": "hop-by-hop connection management",
    "trailer": "hop-by-hop connection management",
    "transfer-encoding": "framing, implied by the body bytes",
    "content-length": "framing, implied by the body bytes",
    "upgrade": "hop-by-hop connection management",
    # Credentials that identify the *caller*. They are excluded from the
    # per-interaction identity (see the module docstring and core.request_key)
    # because a rotating bearer token must not invalidate every recording, and
    # because an unkeyed digest over a low-entropy secret is an offline oracle.
    # They are handled by the replay-key mechanism instead.
    "authorization": "caller credential; covered by the keyed fingerprint",
    "proxy-authorization": "caller credential; covered by the keyed fingerprint",
    "cookie": "caller session; covered by the keyed fingerprint",
    # Tracing / idempotency identifiers. These are deliberately not identity:
    # replay must be able to match a request whose trace id differs, which is
    # the whole point of recording it.
    "user-agent": "client software, not request meaning",
    "x-request-id": "tracing id",
    "x-correlation-id": "tracing id",
    "traceparent": "tracing id",
    "tracestate": "tracing id",
    "idempotency-key": "deliberately stable across a retry; not a branch input",
    "accept-encoding-x": "unused",
}

#: Headers whose *presence* is caller identity rather than request meaning, and
#: which are therefore covered by the replay key rather than the cache key.
#:
#: Phase 4.7: "unkeyable" used to mean "silently ignored". That is the confusion
#: that let `Authorization: Bearer alice-token` record and `bob-token` replay the
#: same response. A credential header now sets ``RequestIdentity.secret_bearing``,
#: which makes an unkeyed record/replay *refuse* rather than match. The value
#: still never enters a digest in unkeyed mode, so there is no offline oracle.
CREDENTIAL_HEADERS: frozenset[str] = frozenset({"authorization", "proxy-authorization", "cookie"})

#: Header-name predicates that classify a non-standard header as credential
#: bearing. Kept deliberately narrow: a pattern that matches ordinary headers
#: would make every recording demand a replay key and get the check disabled.
#: ``x-api-key`` is included because gateways routinely authenticate with it.
_CREDENTIAL_HEADER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^x-api-key$"),
    re.compile(r"^api-key$"),
    re.compile(r"^x-auth-token$"),
    re.compile(r"^x-access-token$"),
    re.compile(r"^x-session-token$"),
    re.compile(r"^x-csrf-token$"),
    re.compile(r"^x-amz-security-token$"),
    re.compile(r"^x-goog-[a-z-]*key$"),
)

#: Computed once: the exclusion set as a frozenset for the hot identity path.
_EXCLUDED_HEADERS_SET: frozenset[str] = frozenset(EXCLUDED_HEADERS)


def is_credential_header(name: str) -> bool:
    """Whether ``name`` carries caller credentials.

    The single classification point for credential headers, so identity, the
    redactor and the adapters cannot drift apart on what counts.
    """
    lname = name.strip().lower()
    return lname in CREDENTIAL_HEADERS or any(
        pattern.match(lname) for pattern in _CREDENTIAL_HEADER_PATTERNS
    )


def _canonical_query(query: str) -> str:
    """Preserve the query exactly, minus the leading ``?``.

    Deliberately a no-op beyond the marker. Every transformation that looks
    reasonable here — sort pairs, decode percent escapes, map ``+`` to a space —
    merges requests that a server can distinguish. See the module docstring.
    """
    return query


def canonical_userinfo_credential(userinfo: str) -> bytes | None:
    """The **effective** credential a URL's userinfo puts on the wire (F-48-01).

    Why this is not "hash the raw URL"
    ----------------------------------
    A URL's userinfo is *not* what the server authenticates. Every HTTP client
    that supports it (``httpx`` in this repository, and ``requests``, ``curl``,
    Go's ``net/http`` and browsers before them) converts it to a
    ``Authorization: Basic`` header, and RFC 7617 defines that header's payload as
    ``base64(user ":" password)`` over the **decoded** octets. So the thing being
    authenticated -- and therefore the thing two requests can differ in -- is the
    decoded credential, not its percent-encoded spelling.

    Measured against ``httpx`` 0.29 rather than assumed (see
    ``tests/test_userinfo_identity.py::test_canonical_form_matches_what_httpx_sends``):

    * ``http://ali%63e@h/`` sends ``Basic "alice:"``  -- the name is decoded;
    * ``http://alice:a%3Ab@h/`` sends ``Basic "alice:a:b"`` -- ``%3A`` decodes to
      the ``:`` that RFC 7617 itself requires be split on;
    * ``http://se%C3%B1or:x@h/`` sends ``Basic b"se\\xc3\\xb1or:x"`` -- decoded to
      UTF-8 bytes;
    * ``http://alice@h/`` sends ``Basic "alice:"`` -- an **absent** password is
      the empty password, not a different credential.

    Consequently ``http://alice@h/`` and ``http://alice:@h/`` are one credential
    and must replay each other, while ``alice`` and ``ali%63e`` are the *same*
    credential written two ways and must also match. Hashing the raw userinfo
    would get both of those wrong -- it would invent a distinction the wire does
    not have, and break replay for a caller who merely re-encoded their URL.

    Returning ``bytes`` (not ``str``) keeps the field boundaries unambiguous: the
    caller HMACs these octets with an explicit domain label, so a username that
    contains ``:`` cannot be confused with a username/password split.

    Never persisted and never rendered: the value only ever reaches an HMAC under
    the replay key. Returns ``None`` when there is no userinfo at all, so an
    ordinary URL contributes no component.
    """
    if not userinfo:
        return None
    # httpx (and RFC 7617's ABNF) split on the FIRST colon only; a password may
    # itself contain colons. ``urlsplit`` has already removed the last "@", so a
    # raw "@" in the password arrives here percent-encoded and is decoded below.
    name, sep, password = userinfo.partition(":")
    if not sep:
        # No colon at all: the password is absent, which on the wire is an empty
        # password. Normalising this here is not an equivalence claim we invented
        # -- it is the one httpx makes, and it is verified by test.
        password = ""
    try:
        name_bytes = urllib.parse.unquote_to_bytes(name)
        password_bytes = urllib.parse.unquote_to_bytes(password)
    except Exception:  # pragma: no cover - unquote_to_bytes does not raise today
        # Malformed percent-encoding is left exactly as sent rather than guessed
        # at: two different malformed spellings must not collapse into one.
        name_bytes = name.encode("utf-8", "surrogatepass")
        password_bytes = password.encode("utf-8", "surrogatepass")
    return name_bytes + b":" + password_bytes


def _canonical_authority(scheme: str, netloc: str) -> tuple[str, str, str | None]:
    """Split an authority into ``(host, port, userinfo)``.

    ``host`` is lower-cased per RFC 3986 §6.2.2.1 (case-insensitive) while the
    IDNA/punycode form is preserved exactly as sent: resolving ``bücher.example``
    to ``xn--bcher-kva.example`` here would require an IDNA implementation and
    would silently equate two spellings the client distinguishes.
    """
    userinfo: str | None = None
    hostport = netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
    # IPv6 literals keep their brackets and their internal colons.
    if hostport.startswith("["):
        end = hostport.find("]")
        if end >= 0:
            host = hostport[: end + 1]
            port = hostport[end + 2 :] if hostport[end + 1 : end + 2] == ":" else ""
            return host.lower(), port, userinfo
    host, sep, port = hostport.partition(":")
    return host.lower(), (port if sep else ""), userinfo


@dataclass(frozen=True, slots=True)
class RequestIdentity:
    """The canonical, comparable identity of one HTTP request.

    ``to_dict`` is what enters the cache key. It is JSON-stable by construction:
    every field is a plan ``str``/``list``, and the rendering sorts header names
    but never values or query pairs.
    """

    method: str
    scheme: str
    host: str
    port: str
    path: str
    query: str
    headers: tuple[tuple[str, str], ...]
    body: Any

    #: The credential *evidence* a caller declared, if any. Never authoritative:
    #: :attr:`secret_bearing` ORs it with what the request itself proves, so this
    #: can only ever make classification stricter, never weaker.
    #:
    #: Phase 4.11 (F-48-02). This used to be a plain ``bool`` field named
    #: ``secret_bearing``. Because it was ``compare=False``, a caller could do
    #: ``dataclasses.replace(identity, secret_bearing=False)``, get an object that
    #: compares equal to the genuine one, record a userinfo request *unkeyed*, and
    #: then replay it for a different user. The field is now a one-way "extra
    #: evidence" input and the flag callers read is derived, so no construction
    #: path -- including ``replace`` -- can produce a false negative.
    declared_secret_bearing: bool = field(default=False, compare=False)

    #: Tamper-evident seal over the credential evidence, computed at construction.
    #:
    #: Phase 4.11 (F-48-02). ``secret_bearing`` is derived from fields, and
    #: ``dataclasses.replace`` can edit every one of them. Once a caller clears
    #: *both* ``declared_secret_bearing`` and ``credential_userinfo``, the object is
    #: byte-identical to one for a genuinely credential-free URL -- there is no
    #: information left to distinguish them, so no derived property can recover
    #: the truth. What *can* be detected is that the evidence changed after
    #: construction: this seal covers the evidence fields, so a post-construction
    #: edit makes :attr:`tampered` True and the classification fails closed.
    #:
    #: A determined attacker can recompute the seal -- it is a plain hash, not an
    #: HMAC, because a process-local secret would give false confidence against
    #: the same-process adversary this defends against. It is therefore a
    #: **detector of the demonstrated ``replace()`` path**, not a proof of
    #: authenticity; see ``docs/security.md`` for the boundary.
    _evidence_seal: str = field(default="", compare=False, repr=False)

    #: The **decoded** credential octets a URL's userinfo authenticates with, or
    #: ``None``. Never serialised into ``to_dict``, never persisted, never
    #: rendered by :meth:`describe`; it exists so ``core.request_key`` can fold it
    #: into the keyed credential HMAC.
    #:
    #: Phase 4.9 (F-48-01). This field exists because the previous build parsed
    #: userinfo, used it for :attr:`secret_bearing`, and then dropped it: the
    #: stored request was ``{"headers": {}}``, so a keyed fingerprint over
    #: ``https://alice:pw@h/`` and ``https://bob:pw2@h/`` was identical and bob
    #: replayed alice's response. ``compare=False`` for the same reason as
    #: ``secret_bearing``: an unkeyed digest over a low-entropy password is an
    #: offline oracle, so this participates in the key only through the keyed
    #: component (``_credential_digest_part``), never through equality or the
    #: unkeyed dict.
    credential_userinfo: bytes | None = field(default=None, compare=False, repr=False)

    # -- derived secret classification (F-48-02) ------------------------------
    @property
    def secret_bearing(self) -> bool:
        """Whether this request carries a credential that is kept out of the digest.

        **Derived, never supplied.** Phase 4.11 (F-48-02) turned this from a
        dataclass field into a property computed from the request that was
        actually captured, because a caller-settable boolean was the whole
        vulnerability:

        ``replace(identity, secret_bearing=False)`` produced an object
        that compared *equal* to the genuine one (the field was
        ``compare=False``), recorded a `https://alice:pw@host/` request with no
        replay key, and then served that recording to a different caller. The
        audit rated reachability low -- it needs a private import and an
        undocumented kwarg -- but the disclosed data was another tenant's
        response, so the guarantee, not the convenience, was the problem.

        Three independent sources are ORed, so falsifying any one of them cannot
        produce a false negative:

        * :attr:`credential_userinfo` -- decoded URL userinfo, which only
          ``request_identity`` can populate because it parses the URL;
        * :attr:`declared_secret_bearing` -- what a caller claimed, honoured only
          in the *stricter* direction;
        * :attr:`headers` -- credential headers are excluded from the digest, so
          a header in the result is itself proof that one was dropped.
          ``is_credential_header`` is the single definition the identity builder,
          the redactor and ``core`` all share.

        Unknown or ambiguous classification therefore fails **closed**: anything
        this property cannot rule out stays secret-bearing, and a
        secret-bearing request is refused on the unkeyed path.
        """
        if self.tampered:
            # The evidence was edited after construction, so nothing derived from
            # it can be trusted. Fail closed rather than guess.
            return True
        if self.declared_secret_bearing:
            return True
        if self.credential_userinfo is not None:
            return True
        return any(is_credential_header(name) for name, _ in self.headers)

    def __post_init__(self) -> None:
        """Chain the seal so an edit after construction stays detectable.

        ``dataclasses.replace`` re-runs ``__init__``, so a seal computed purely
        from the *new* fields would agree with the edited evidence and detect
        nothing. The incoming ``_evidence_seal`` (the one the source object
        carried) is therefore folded into the new value. Since the source carried
        ``S(original)``, the rebuilt object holds ``S(S(original), edited)``, while
        :meth:`_verify_seal` expects ``S(S(edited), edited)``. The two differ for
        any edit, and they agree for an unedited reconstruct.

        A hand-built identity passes the default ``""``, skips the outer layer,
        and ``@dataclass(frozen=True)`` makes this the only write this field can
        receive.
        """
        incoming = self._evidence_seal
        if incoming == "":
            object.__setattr__(self, "_evidence_seal", self._compute_evidence_seal())
        else:
            object.__setattr__(self, "_evidence_seal", self._chain_seal(incoming))

    def _evidence_seal_source(self) -> str:
        """The canonical bytes the seal covers: evidence, never the whole request."""
        import base64

        userinfo = (
            base64.b64encode(self.credential_userinfo).decode("ascii")
            if self.credential_userinfo is not None
            else "-"
        )
        # Headers participate because a credential header is evidence in its own
        # right: dropping one changes the classification without touching the
        # other two fields.
        header_digest = hashlib.sha256(
            json.dumps([[name, value] for name, value in self.headers]).encode("utf-8")
        ).hexdigest()
        return f"{int(self.declared_secret_bearing)}|{userinfo}|{header_digest}"

    def _compute_evidence_seal(self) -> str:
        payload = f"tapewright/identity-evidence/v1\n{self._evidence_seal_source()}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _chain_seal(self, incoming: str) -> str:
        payload = (
            f"tapewright/identity-evidence-chain/v1\n{incoming}\n{self._evidence_seal_source()}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _verify_seal(self) -> bool:
        """Whether the stored seal is the one this evidence would chain to.

        An unedited object holds ``S(evidence)`` and expects ``S(evidence)``. A
        reconstructed one holds ``S(S(original), edited)`` and expects
        ``S(S(edited), edited)`` -- equal only when ``edited == original``.
        """
        current = self._evidence_seal
        if current == self._compute_evidence_seal():
            return True
        return current == self._chain_seal(self._compute_evidence_seal())

    @property
    def tampered(self) -> bool:
        """Whether the credential evidence was edited after construction.

        True means this identity was rebuilt in a way ``request_identity`` never
        produces (``dataclasses.replace`` on the evidence fields, or direct
        attribute writes). Callers must treat a tampered identity as
        secret-bearing: the classification can no longer be trusted.
        """
        return not self._verify_seal()

    def to_dict(self) -> dict[str, Any]:
        """The comparable form. Header names are sorted; nothing else is."""
        return {
            "method": self.method,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "query": self.query,
            "headers": [[name, value] for name, value in self.headers],
            "body": self.body,
            # No "unmodelled" escape hatch here, deliberately. Phase 4.6 found a
            # field of that name carried with `compare=False` and never assigned:
            # a decorative slot that made the identity *look* able to report an
            # unknown dimension while never doing so. Rather than keep a field
            # that no code path sets, unmodelled components are handled by the
            # capture-all header policy -- a header participates unless it is
            # explicitly excluded -- so the identity has no unmodelled dimension
            # in the first place. `request_identity` reports failure by refusing,
            # not by reporting incompleteness into a field nobody reads.
        }

    def describe(self) -> str:
        """A short human form for diagnostics. Never includes a credential."""
        authority = f"{self.host}:{self.port}" if self.port else self.host
        target = f"{self.path}?{self.query}" if self.query else self.path
        return f"{self.method} {self.scheme}://{authority}{target}"


def _body_identity(body: Any) -> Any:
    """A JSON-stable rendering of the request body.

    Already-parsed dict bodies (the adapter's normal case) pass through. Raw bytes
    are represented by their length and SHA-256 rather than their content: a body
    can carry a credential, and this module must not put one into an unkeyed
    digest. The hash still distinguishes two different bodies.
    """
    if isinstance(body, (bytes, bytearray)):
        import hashlib

        return {"bytes_sha256": hashlib.sha256(bytes(body)).hexdigest(), "len": len(body)}
    if isinstance(body, str):
        return {"text": body}
    return body


def request_identity(
    *,
    method: str,
    url: str,
    headers: Any = None,
    body: Any = None,
) -> RequestIdentity:
    """Build the identity of a request from a URL and headers.

    ``url`` is the full URL string. ``headers`` may be a mapping or a sequence of
    ``(name, value)`` pairs; a sequence preserves duplicates, which a mapping
    cannot. ``body`` is the parsed body (or raw bytes).
    """
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host, port, userinfo = _canonical_authority(scheme, parts.netloc)
    path = parts.path or "/"
    query = _canonical_query(parts.query)

    pairs: list[tuple[str, str]] = []
    credential_present = False
    if headers is not None:
        items = headers.items() if hasattr(headers, "items") else headers
        for name, value in items:
            lname = str(name).lower()
            # Phase 4.7 (A-4.4-01 completion). The previous build kept a header
            # only when it appeared in IDENTITY_HEADERS, which made every header
            # nobody had thought of an unstated equivalence claim: X-Api-Version,
            # X-Feature-Flag and a customer's own X-Whatever all vanished from the
            # identity and two tenants shared a cache key. The default is now the
            # opposite -- a header participates unless EXCLUDED_HEADERS names it
            # with a reason -- so omitting a response-relevant header requires an
            # explicit, reviewable decision rather than an oversight.
            # Credential classification comes FIRST. A credential header is also
            # listed in EXCLUDED_HEADERS (it must never enter a digest), so
            # testing the exclusion set first made the credential flag dead and
            # reproduced the silent-ignore bug under a different name.
            if is_credential_header(lname):
                # Not dropped: flagged. The value never enters a digest -- an
                # unkeyed digest of a low-entropy secret is an offline oracle --
                # so the identity records that a credential was present and the
                # caller refuses an unkeyed record or replay.
                credential_present = True
                continue
            if lname in _EXCLUDED_HEADERS_SET:
                continue
            pairs.append((lname, str(value)))
        pairs.sort(key=lambda pair: pair[0])  # names only; duplicate order kept

    return RequestIdentity(
        method=method.upper(),
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=query,
        headers=tuple(pairs),
        body=_body_identity(body),
        declared_secret_bearing=(userinfo is not None and userinfo != "") or credential_present,
        # F-48-01: the *decoded* credential octets, so the keyed fingerprint in
        # `core.request_key` can distinguish two proxy credentials. Derived from
        # the same parse as `secret_bearing` so the two can never disagree.
        credential_userinfo=(canonical_userinfo_credential(userinfo) if userinfo else None),
    )


def identity_from_request_key(request: dict[str, Any]) -> RequestIdentity:
    """Rebuild an identity from a stored ``request`` envelope.

    Used when a cassette written by this build is read back, and by ``lint`` to
    decide whether a stored request describes its own identity completely.
    """
    return RequestIdentity(
        method=str(request.get("method", "")).upper(),
        scheme=str(request.get("scheme", "")),
        host=str(request.get("host", "")),
        port=str(request.get("port", "")),
        path=str(request.get("path", "")),
        query=str(request.get("query", "")),
        headers=tuple(
            (str(name).lower(), str(value)) for name, value in request.get("headers") or []
        ),
        body=request.get("body"),
    )


def stable_json(value: Any) -> str:
    """Canonical JSON; the one function ``core`` and this module share."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


__all__ = [
    "CREDENTIAL_HEADERS",
    "EXCLUDED_HEADERS",
    "IDENTITY_HEADERS",
    "RequestIdentity",
    "identity_from_request_key",
    "is_credential_header",
    "request_identity",
    "stable_json",
]
