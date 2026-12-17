"""Redaction: keep secrets out of cassettes, permanently.

Two independent layers, because each covers what the other misses:

1. **Structural** — object *keys* known to hold credentials (``api_key``,
   ``authorization``, …) are masked whatever the value looks like. A real key
   always arrives under some key, so this is the most reliable layer.
2. **Pattern** — regular expressions over every string leaf, for secrets that
   appear inside prose, tool results, or an exception message.

Anything redaction cannot recognise is the reviewer's job to catch;
:meth:`Redactor.findings` reports what a cassette still contains, so that
review can be a command rather than a hope.
"""

from __future__ import annotations

import math
import re
import urllib.parse
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

_MASK = "[REDACTED]"

# ---------------------------------------------------------------------------
# Transformation metadata (A-4.4-02)
# ---------------------------------------------------------------------------
#
# A-4.4-02 was diagnosed from the *output string*: the old predicate asked
# whether a whole leaf had become ``[REDACTED]``. That is the wrong place to ask.
# ``?api_key=AAA`` becomes ``?api_key=[REDACTED]`` -- a credential was removed,
# yet the leaf is not a mask, so the request looked unambiguous and two tenants
# shared a cache key.
#
# The redaction pipeline is the only code that knows *what* it removed, so it now
# reports it. Every credential substitution site appends a :class:`Transformation`
# to the currently installed sink. ``Redactor.value``/``text`` install a sink for
# the duration of one call and return the collected list through
# :meth:`Redactor.redact_with_metadata`.
#
# Truth direction matters: this metadata is *evidence of a credential removed*,
# never evidence of safety. An older redactor, a rule set that changed, or a
# cassette written before any of this existed produces no transformations and is
# therefore "unknown", not "clean". See ``tapewright.transforms`` for the policy.


@dataclass(frozen=True, slots=True)
class Transformation:
    """One credential substitution performed by the redactor.

    ``kind`` is a closed vocabulary so the replay-identity decision can depend on
    *why* a value changed rather than only on the fact that it did. It names the
    credential carrier, never the value.
    """

    #: ``userinfo`` | ``query`` | ``fragment`` | ``fragment_total``
    #: | ``sensitive_key`` | ``pattern_prefix`` | ``pattern_url`` | ``embedding``
    #: | ``entropy`` | ``key`` | ``assignment``
    kind: str
    #: Dotted/bracketed path in the JSON tree, e.g. ``body.tools[2].callback``.
    #: Empty for a bare string leaf.
    path: str
    #: Whether the substitution removed a value the *request identity* depended
    #: on. Credential kinds are load-bearing by construction; PII and entropy
    #: masks may or may not be, and are classified in ``tapewright.transforms``.
    credential: bool = True

    def __str__(self) -> str:  # pragma: no cover - diagnostics only
        return f"{self.kind} at {self.path or 'body'}"


class _Sink:
    """Collects transformations for the duration of one redaction call."""

    __slots__ = ("items",)

    def __init__(self) -> None:
        self.items: list[Transformation] = []

    def add(self, kind: str, path: str, *, credential: bool = True) -> None:
        self.items.append(Transformation(kind=kind, path=path, credential=credential))


#: The active sink. ``None`` outside a collecting call, which keeps the fast path
#: free: every ``record``/``load`` that does not need metadata pays one is-None
#: test per substitution and nothing else.
_SINK: _Sink | None = None

#: Path prefix applied to transformations recorded while redacting a nested
#: structure (a mapping key, a provenance field, …).
_PATH_PREFIX = ""


def _emit(kind: str, *, credential: bool = True) -> None:
    """Record one credential substitution against the active sink."""
    sink = _SINK
    if sink is not None:
        sink.add(kind, _PATH_PREFIX, credential=credential)


@contextmanager
def _collecting() -> Iterator[_Sink]:
    """Install a fresh sink, restoring any outer one afterwards."""
    global _SINK
    previous = _SINK
    sink = _Sink()
    _SINK = sink
    try:
        yield sink
    finally:
        _SINK = previous


@contextmanager
def _at_path(path: str) -> Iterator[None]:
    """Prefix every transformation emitted inside this block with ``path``."""
    global _PATH_PREFIX
    previous = _PATH_PREFIX
    _PATH_PREFIX = path
    try:
        yield
    finally:
        _PATH_PREFIX = previous


# Keys whose values are always masked, regardless of shape. Matched against
# object keys anywhere in a JSON body, after normalisation (see
# ``_normalise_key``): case is folded and ``_``/``-`` are dropped, so
# ``secretKey``, ``secret_key`` and ``Secret-Key`` are the same credential here.
# Spelling a key in camelCase is not a security control.
SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "secrets",
        "client_secret",
        "private_key",
        "secret_key",
        "session_token",
        "session_id",
        "cookie",
        "set-cookie",
        "x-api-key",
        "auth_token",
        "bearer",
        "credentials",
        "aws_secret_access_key",
        "aws_session_token",
        "card_number",
        "cvv",
        "cvc",
        "iban",
        "ssn",
        "pin",
    }
)

#: Extra key spellings, declared in their readable form and normalised on import
#: so the table above stays readable while the match stays spelling-insensitive.
_EXTRA_SENSITIVE_KEYS: tuple[str, ...] = (
    "token",
    "id-token",
    "auth",
    "auth-token",
    "bearer-token",
    "secret-key",
    "api-secret",
    "client-secret",
    "access-key",
    "access-key-id",
    "private-key",
    "mac-key",
    "signing-key",
    "encryption-key",
    "credential",
    "session-token",
)


def _normalise_key(key: str) -> str:
    """Fold a JSON object key to the form the vocabulary is written in.

    ``x-api-key``, ``X-Api-Key``, ``apiKey`` and ``API_KEY`` all name the same
    credential; only the last of those was matched before 0.2.1.
    """
    return key.lower().replace("_", "").replace("-", "")


SENSITIVE_KEYS = frozenset(_normalise_key(key) for key in (*SENSITIVE_KEYS, *_EXTRA_SENSITIVE_KEYS))

#: Words that make a *vendor-invented* key sensitive by suffix — ``x-auth-token``,
#: ``refreshToken``, ``webhookSecret``. Deliberately short: a rule that masks every
#: key containing "token" would eat ``token_count`` and ``max_tokens``, and a policy
#: that mangles ordinary data gets turned off, which protects nothing.
_CREDENTIAL_SUFFIXES: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "privatekey",
    "credential",
)


#: Characters that make a mapping key *data* rather than the *name* of a field.
#: A field name is an identifier: ``api_key``, ``X-Api-Key``, ``refreshToken``,
#: ``webhookSecret``. A key holding ``https://h/x?api_key=v``, ``Authorization:
#: Bearer ...`` or ``api_key=v`` is carrying a value, not naming one.
_NON_NAME_CHARS: frozenset[str] = frozenset("/?#:=@&;, \t\r\n\v\f()[]{}\"'<>\\|")


def _looks_like_field_name(key: str) -> bool:
    """Whether ``key`` is shaped like the *name* of a field, not like data.

    This distinction is what N1 was missing. The vocabulary below is a list of
    field names, but it was matched against every key with a suffix rule, so
    ``https://api.example.com/v1/x?api_key=my-api-secret`` was classified as a
    sensitive *name* because the string happens to end in ``secret``. The name
    branch keeps the key and masks the value, so the credential sat in the
    cassette's key, in plain text, through record → lint → scrub → replay.
    """
    if not key:
        return False
    return not any(char in _NON_NAME_CHARS for char in key)


def _is_sensitive_key(key: str) -> bool:
    """Whether an object key *names* a field that holds a credential.

    Narrower than it used to be, deliberately: a key that is itself data never
    matches, so it falls through to the credential-bearing branch of
    :meth:`Redactor.value`, which masks the whole key.
    """
    if not _looks_like_field_name(key):
        return False
    normalised = _normalise_key(key)
    return normalised in SENSITIVE_KEYS or normalised.endswith(_CREDENTIAL_SUFFIXES)


#: ``name=value`` or ``name: value`` inside a key string, e.g. a serialized
#: header line or a query fragment used as a dictionary key. Anchored at the
#: start or after a separator so an embedded ``=`` in a path is not treated as
#: an assignment.
_EMBEDDED_ASSIGNMENT: re.Pattern[str] = re.compile(
    r"(?:^|[&;?,\s])([A-Za-z0-9_.\-]{1,64})\s*[=:]\s*(\S+)"
)


def _embedded_assignment_findings(key: str) -> list[str]:
    """Report ``name=value`` credentials carried inside a key.

    Only *strong* credential names count here (:func:`_is_sensitive_key` on the
    name alone). The wider query-parameter vocabulary is not used: it contains
    weak names such as ``code`` and ``key`` that would mask ordinary data like
    ``{"code: 200": ...}``, and a redactor that mangles real records gets turned
    off.
    """
    found: list[str] = []
    for match in _EMBEDDED_ASSIGNMENT.finditer(key):
        name, value = match.group(1), match.group(2)
        if not value or value == _MASK:
            continue
        if _is_sensitive_key(name):
            found.append(f"embedded sensitive parameter {name}")
    return found


# Credentials with a recognisable issuer prefix. These are near-zero-false-
# positive: a string shaped like ``ghp_`` + 36 chars is a GitHub token.
PREFIX_PATTERNS: tuple[str, ...] = (
    # OpenAI (sk-, sk-proj-, sk-svcacct-, sk-admin-) and Anthropic (sk-ant-)
    r"sk-(?:proj-|svcacct-|admin-|ant-[a-z0-9]+-)?[A-Za-z0-9_\-]{20,}",
    # xAI: the documented `xai-` + long base62 form, and UUID-shaped keys.
    r"xai-[A-Za-z0-9]{24,}",
    r"xai-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    # GitHub classic + fine-grained
    r"gh[pousr]_[A-Za-z0-9]{36,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    # AWS access key id
    r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}",
    # Google
    r"AIza[A-Za-z0-9_\-]{35}",
    # Slack
    r"xox[abposr]-[A-Za-z0-9\-]{10,}",
    # Stripe
    r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}",
    # Twilio, SendGrid, Mailgun, npm, PyPI, Hugging Face
    r"SK[0-9a-fA-F]{32}",
    r"SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}",
    r"key-[0-9a-f]{32}",
    r"npm_[A-Za-z0-9]{36}",
    r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{20,}",
    r"hf_[A-Za-z0-9]{30,}",
)

# Generic shapes, independent of any one vendor.
SHAPE_PATTERNS: tuple[str, ...] = (
    r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{16,}",
    # JWT: three base64url segments, the first always starts with 'eyJ'
    r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
    # PEM private key blocks, body included
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
)

#: Shape of a bare email address, used only by :meth:`Redactor.findings`.
EMAIL_PATTERN = (
    r"(?<![A-Za-z0-9._%+\-])"  # not a slice of a longer token
    r"[A-Za-z0-9._%+\-]+@"
    r"[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9:\-])"  # `@github.com:org` is a git remote, not mail
)

#: Personal data. Masked by default because cassettes are committed, and a
#: support-agent recording is exactly where a customer's email lands.
#: Card and phone numbers are validated before masking (see the validators), so
#: that timestamps and quantities do not get eaten.
PII_PATTERNS: tuple[str, ...] = (
    EMAIL_PATTERN,
    # credentials in a URL. The character class excludes ':', so a colon
    # cannot precede the user part — otherwise `git@host:path` would match.
    r"(?i)\b([a-z][a-z0-9+.\-]*://)[^:/\s@]+:[^/\s@]+@",
    r"(?<!\d)(?:\d{4}[ \-]?){3}\d{4}(?!\d)",  # 16-digit card run
    r"(?<![A-Za-z0-9])(?:[A-Z]{2}\d{2}[A-Z0-9]{10,30})(?![A-Za-z0-9])",  # IBAN
    r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)",  # SSN
    # NANP: (415) 555-0142, 415-555-0142, +1 415 555 0142
    r"(?:(?:\+|00)\d{1,3}[ \-.]?)?(?:\(\d{1,4}\)[ \-.]?)?\d{3}[ \-.]\d{3}[ \-.]\d{4}(?!\d)",
    # International grouping: +212 6 12 34 56 78, +44 20 7946 0958
    r"(?:\+|00)\d{1,3}[ \-.]?(?:\d{1,4}[ \-.]?){4,6}\d{1,4}(?!\d)",
)

#: The default set applied to every recorded body.
DEFAULT_REDACTIONS: tuple[str, ...] = PREFIX_PATTERNS + SHAPE_PATTERNS + PII_PATTERNS

#: Minimum length before the optional entropy layer considers a token.
_ENTROPY_MIN_LEN = 20

#: A pattern paired with a predicate deciding whether a match really is a secret.
_Rule = tuple[re.Pattern[str], Callable[[str, "re.Match[str]"], bool]]


def luhn_valid(run: str) -> bool:
    """True if a digit run passes the Luhn checksum.

    Guards the card pattern: without it, `2024-01-15 10:30:00` and ordinary
    quantities would be replaced, which makes a cassette unreadable and teaches
    people to turn redaction off — worse than the leak it prevents.
    """
    digits = [int(c) for c in run if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _always(_run: str, _match: re.Match[str]) -> bool:
    return True


def _phone_ok(run: str, _match: re.Match[str]) -> bool:
    digits = sum(c.isdigit() for c in run)
    return 10 <= digits <= 15


def _card_ok(run: str, _match: re.Match[str]) -> bool:
    return luhn_valid(run)


def _entropy_class_count(text: str) -> int:
    return (
        int(any(c.islower() for c in text))
        + int(any(c.isupper() for c in text))
        + int(any(c.isdigit() for c in text))
        + int(any(not c.isalnum() for c in text))
    )


def _shannon_entropy(text: str) -> float:
    counts = Counter(text)
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


@dataclass(frozen=True, slots=True)
class Finding:
    """A string in a cassette that still looks like it should not be there."""

    kind: str
    preview: str

    def __str__(self) -> str:
        return f"{self.kind}: {self.preview}"


# ---------------------------------------------------------------------------
# URL query-string credentials
# ---------------------------------------------------------------------------
#
# A credential in ``?api_key=...`` survived 0.2.1 entirely: it is not under a
# sensitive *key* (it is inside a string) and it matches no vendor prefix. ``scrub``
# left it in place and ``lint`` then reported the file as clean -- a false
# assurance, which is worse than a known gap.
#
# The policy is an explicit allowlist of parameter *names*, not a fuzzy match.
# ``key`` is included because ``?key=...`` is a real pattern; ``keyword`` and
# ``keys`` are not, because a blanket suffix match would mangle ordinary URLs.

#: Query/fragment parameter names whose values are credentials. Compared
#: case-insensitively after removing ``-`` and ``_``.
SENSITIVE_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "apikey",
        "api_key",
        "apisecret",
        "token",
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "idtoken",
        "id_token",
        "authtoken",
        "auth",
        "authorization",
        "bearertoken",
        "clientsecret",
        "client_secret",
        "password",
        "passwd",
        "secret",
        "signature",
        "sig",
        "key",
        "code",
        "session",
        "sessionid",
        "session_id",
        "xamzsignature",
        "xamzcredential",
        "xamzsecuritytoken",
        "sastoken",
        "sharedaccesssignature",
    }
)


def _normalise_param(name: str) -> str:
    return name.strip().lower().replace("-", "").replace("_", "")


#: Guards the recursive URL scan. A string containing a URL may contain another.
_MAX_URL_DEPTH = 4

#: Characters that can appear in a URL without quoting, plus ``%`` for escapes.
_URL_CHARS = r"A-Za-z0-9\-._~!$&'()*+,;=:@/?#\[\]%"


def _is_sensitive_param(name: str) -> bool:
    return _normalise_param(name) in SENSITIVE_QUERY_PARAMS


def _percent_decode(text: str) -> str:
    try:
        return urllib.parse.unquote(text)
    except (UnicodeDecodeError, ValueError):  # pragma: no cover - defensive
        return text


def _percent_decode_name(name: str) -> str:
    """Decode a parameter name for matching, bounded to avoid pathological loops.

    A single unquote is enough for ordinary percent-encoding. A second pass
    catches double-encoding (%2561pi_key -> %61pi_key -> api_key). Beyond two
    passes there is no legitimate use case and we would rather stop than guess.
    """
    decoded = _percent_decode(name)
    decoded2 = _percent_decode(decoded)
    return decoded2 if decoded2 != decoded else decoded


def _split_params(text: str) -> list[str]:
    """Split a query/fragment parameter string on common separators.

    ``&`` is the standard separator. ``;`` is accepted because it appears in
    legacy query strings and in some matrix-parameter forms; treating it as a
    separator is safer (we may mask) than ignoring it (we may leak).
    """
    # Split on & and ; while preserving empty segments (round-trip safety).
    parts: list[str] = []
    for chunk in text.split("&"):
        parts.extend(chunk.split(";"))
    return parts


def _join_params(original: str, pieces: list[str]) -> str:
    """Rejoin params preserving the original separator style when simple."""
    # Preserve the original separator when there is only one kind; otherwise use '&'.
    if ";" in original and "&" not in original:
        return ";".join(pieces)
    return "&".join(pieces)


def _sanitize_query(query: str, depth: int = 1) -> tuple[str, int]:
    """Mask sensitive values in a ``k=v&k=v`` query/fragment string.

    Returns the rewritten string and how many values were masked. A parameter
    with an empty value is left alone: there is nothing to protect, and blanking
    it would make an ordinary audit trail unreadable.
    """
    masked = 0
    pieces = _split_params(query)
    out: list[str] = []
    for piece in pieces:
        if not piece:
            out.append(piece)
            continue
        name, sep, value = piece.partition("=")
        if not sep or not value:
            out.append(piece)
            continue
        # The name may be percent-encoded (``%61pi%5Fkey``) or double-encoded;
        # decide on the decoded form.
        if _is_sensitive_param(_percent_decode_name(name)):
            out.append(f"{name}={_MASK}")
            masked += 1
            if value != _MASK:
                _emit("query")
        else:
            # The value may itself be a URL (``?next=https://...?api_key=x``), or a
            # percent-encoded URL (%3F / %3A%2F%2F) that hides its query/authority
            # markers -- once-encoded *or* twice-encoded. Recurse on the decoded
            # form rather than trusting the outer parameter's name, and try every
            # layer: decoding only once missed ``https%253A%252F%252Fu%253Apw…``,
            # whose inner authority stays encoded at layer one.
            layers = [value, *_decode_layers(value)]
            decoded_layer = next((layer for layer in layers if _looks_like_url(layer)), None)
            if decoded_layer is not None:
                nested, nested_count = _sanitize_replacement_url(decoded_layer, depth + 1)
                masked += nested_count
                out.append(f"{name}={nested}" if nested_count else piece)
            else:
                out.append(piece)
    return _join_params(query, out), masked


def _sanitize_bare_query(text: str) -> str:
    """Mask sensitive parameters in a query string with no scheme or host.

    ``_sanitize_replacement_url`` works on URL-shaped runs. A stored request keeps
    its query as its own JSON field (``"query": "tenant=A&api_key=..."``), so there
    is no ``://`` to recognise and the parameter scan never ran. The rule is the
    same one used everywhere else — identical vocabulary, identical mask — so this
    is a missing call site rather than a second policy.
    """
    if "=" not in text:
        return text
    # Only treat a bare string as a parameter list when it *is* one: a stray '='
    # inside prose ("x = 1") must not be rewritten into a query string.
    if not _BARE_QUERY_SHAPE.match(text):
        return text
    return _sanitize_query(text)[0]


#: A bare query string: one or more ``name=value`` pairs, optionally separated.
#: Anchored so that prose containing '=' is left alone.
_BARE_QUERY_SHAPE = re.compile(
    r"^[A-Za-z0-9_.%\-]*(?:=[^&;\s]*)?(?:[&;][A-Za-z0-9_.%\-]*(?:=[^&;\s]*)?)*$"
)


def _looks_like_url(text: str) -> bool:
    return "?" in text or "://" in text or "#" in text


def _decode_layers(text: str, layers: int = 2) -> list[str]:
    """Return ``text`` decoded once, twice, … up to ``layers`` times.

    A URL can be percent-encoded into a *parameter value*, and that encoding can
    itself be encoded again (``https%253A%252F%252F…``). One ``unquote`` turns
    the second form into something that still hides its ``//`` and ``@``, so a
    sanitiser that decodes once sees no URL and inspects nothing. The bound is
    the same as :func:`_percent_decode_name`: beyond two layers there is no
    legitimate use case, and stopping is safer than unbounded re-decoding of
    untrusted input.
    """
    out: list[str] = []
    current = text
    for _ in range(max(0, layers)):
        decoded = _percent_decode(current)
        if decoded == current:
            break
        out.append(decoded)
        current = decoded
    return out


def _sanitize_replacement_url(text: str, depth: int = 0) -> tuple[str, int]:
    """Mask credentials in every URL-shaped run inside ``text``.

    Works on runs the regex finds, so it applies to a bare URL, a URL inside
    prose, a URL inside a JSON string, and a URL nested in another URL's value.

    Three credential carriers are handled, because a URL can have any of them:

    * **userinfo** — ``scheme://user:password@host``;
    * **query** — ``?api_key=…``;
    * **fragment** — ``#access_token=…``. OAuth implicit flows and some login
      systems put credentials there, so ``scrub``/``lint`` must treat the
      fragment exactly like a query string.

    This is the one policy every caller uses — text leaves, mapping keys, and the
    provenance metadata written by the client. There is deliberately no second,
    weaker URL sanitiser anywhere: a "provenance-only" variant would mean the
    protection a cassette gets depends on which code path wrote a string, which
    is how the fragment and percent-encoded cases survived.
    """
    if depth > _MAX_URL_DEPTH or not ("?" in text or "#" in text or "://" in text):
        return text, 0

    pattern = re.compile(rf"[{_URL_CHARS}]+")
    total = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal total
        original = match.group(0)
        run = original
        # Userinfo is independent of the query/fragment scan, so it is applied
        # first and to every run -- otherwise `https://u:pw@h/x` (no query at
        # all) is skipped by the early return below, and the same URL nested
        # inside a parameter value is skipped again after decoding.
        without_userinfo = _redact_userinfo_in_urls(run)
        userinfo_changed = without_userinfo != run
        if userinfo_changed:
            run = without_userinfo
            total += 1
            _emit("userinfo")
        if "?" not in run and "#" not in run:
            return run if userinfo_changed else original
        head = run
        query = ""
        fragment = ""
        if "?" in head:
            head, _, query = head.partition("?")
            if "#" in query:
                query, _, fragment = query.partition("#")
        elif "#" in head:
            head, _, fragment = head.partition("#")

        rebuilt = head
        changed = userinfo_changed
        # An opaque fragment inside a real URL is masked wholesale. ``#SECRETFRAG``
        # is not an anchor (anchors keep the ``_is_anchor_fragment`` shape), the
        # fragment never reaches the server, and no later layer inspects it:
        # ``?`` queries are walked, ``#`` payloads were not. The run must be
        # URL-shaped so prose such as ``issue #42`` is untouched, and the mask is
        # skipped when the fragment is already a masked parameter list, so a
        # second pass cannot re-mask our own output.
        if (
            fragment
            and "://" in run
            and not _is_anchor_fragment(fragment)
            and "=" not in fragment
            and fragment != _MASK
        ):
            fragment = _MASK
            changed = True
            _emit("fragment_total")
        if "?" in run:
            new_query, count = _sanitize_query(query, depth + 1)
            total += count
            if count:
                rebuilt += f"?{new_query}"
                changed = True
            else:
                rebuilt += f"?{query}"
        if fragment:
            new_fragment, frag_count = _sanitize_query(fragment, depth + 1)
            total += frag_count
            if frag_count:
                rebuilt += f"#{new_fragment}"
                changed = True
            else:
                rebuilt += f"#{fragment}"
        # A sensitive parameter's value may itself be a URL (possibly percent-encoded).
        if depth < _MAX_URL_DEPTH:
            nested, nested_count = _sanitize_replacement_url(rebuilt, depth + 1)
            if nested_count:
                total += nested_count
                rebuilt = nested
                changed = True
        return rebuilt if changed else original

    return pattern.sub(replace, text), total


#: Characters allowed in a scheme after its first character: RFC 3986 s3.1 plus
#: ``_``, a superset of the word-character class the previous regex used.
_SCHEME_TAIL = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-._")


def _is_word_char(char: str) -> bool:
    """A word character, matching the old pattern's word class (Unicode letters count)."""
    return char.isalnum() or char == "_"


def _is_scheme_char(char: str) -> bool:
    return char in _SCHEME_TAIL or _is_word_char(char)


def _is_user_char(char: str) -> bool:
    """A username character: the previous regex's old username class.

    ``@`` terminates userinfo whether or not a password follows it, so it
    cannot be part of the username run -- otherwise ``scheme://alice@host``
    was consumed whole as "userinfo" and then rejected for having no ``:``.
    """
    return char not in ":/?#@" and not char.isspace()


def _is_password_char(char: str) -> bool:
    """A password character: the previous regex's the old password class."""
    return char not in "@/?#" and not char.isspace()


def _scheme_start(text: str, end: int, floor: int = 0) -> int:
    """Index where the scheme ending at ``end`` begins, or ``-1``.

    ``end`` is the index just past the scheme's last character -- usually the
    ``:`` of ``://``, but the caller passes the true boundary when a longer
    ``://`` that overlaps the same ``:`` was found first. ``floor`` is where the
    search for this candidate started, so the walk cannot reach back across the
    previous boundary of the same ``str.find``.

    The scheme starts at the first word character of the contiguous scheme run
    before ``end``. Every char is walked at most twice on the way back: once
    here, once as a one-character overlap between adjacent runs separated by a
    colon (a colon is not a scheme character). That is what the previous regex
    could not promise.
    """
    index = end - 1
    while index >= floor and _is_scheme_char(text[index]):
        index -= 1
    start = index + 1
    while start < end and not _is_word_char(text[start]):
        start += 1
    return start if start < end else -1


def _redact_userinfo_in_urls(text: str) -> str:
    """Mask the userinfo in ``scheme://user:password@host``.

    Separate from `_sanitize_replacement_url`, which handles query parameters.
    Userinfo and query strings are different credential carriers: a URL can have
    either, both, or neither, and a sanitiser that handled only one of them left
    the other in messages that were supposed to be safe.

    **The scan is linear in ``len(text)``.** The regular expression this
    replaces -- a greedy word-character run with a userinfo suffix -- retried its greedy
    that word-character run at every start position, so a string containing no ``://`` cost
    O(n²): 32 KB of word characters took 3.4 s inside a single ``record`` call,
    and 64 KB took 14 s. Recorded content is untrusted, so that was a
    denial-of-service vector. Detection now walks the string once:

    * each ``://`` is located with ``str.find`` from the previous candidate, so
      candidates are visited in increasing order;
    * the scheme before it is taken from the contiguous scheme run, which cannot
      overlap another candidate (a run never contains ``/``);
    * the userinfo after it is walked forwards with the *same* character classes
      the regular expression used, stopping at the first ``/ ? # @`` or space.

    Because ``/`` ends an authority, no two forwarded walks overlap; every
    character is therefore examined a constant number of times.

    Detection is not weakened: the character classes are those of the old
    pattern, and the whole ``user:password`` is masked while the ``@`` -- part of
    the URL, not of the secret -- is kept. The only behavioural differences are
    deliberate and in the safe direction: an empty username or password
    (``redis://:pw@h``, ``https://user:@h``) is masked too, where the old
    pattern's non-empty classes left it in place.
    """
    if "://" not in text:
        # The common case -- a long token, a hex dump, a JSON blob -- is free.
        return text

    out: list[str] = []
    copied = 0
    search = 0
    length = len(text)
    while True:
        scheme_end = text.find("://", search)
        if scheme_end < 0:
            break
        start = _scheme_start(text, scheme_end, search)
        if start < 0:
            # If this "://" overlaps a longer valid one -- "scheme://://u:p@h",
            # where the inner "://" ends at the same colon -- reconsidering from
            # that colon finds the scheme the old regex matched. The lookahead
            # is a single character, so the scan stays linear.
            if text[scheme_end] == ":" and _scheme_start(text, scheme_end + 1, search) >= 0:
                scheme_end += 1
                start = _scheme_start(text, scheme_end, search)
            if start < 0:
                search = scheme_end + 3
                continue

        authority = scheme_end + 3
        index = authority
        while index < length and _is_user_char(text[index]):
            index += 1
        if index >= length:
            search = authority
            continue
        if text[index] == "@":
            # ``scheme://user@host``: RFC 3986 permits a userinfo with no
            # password, and the wire credential is ``user:`` -- identity.py
            # canonicalises both spellings to the same octets, so treating this
            # as credential-free contradicts the equivalence rule the same
            # library uses for replay keys. Mask it like any other userinfo.
            if index == authority:
                # ``scheme://@host`` carries an empty username; nothing to hide.
                search = authority
                continue
            end = index
        elif text[index] == ":":
            end = index + 1
            while end < length and _is_password_char(text[end]):
                end += 1
            if end >= length or text[end] != "@":
                search = authority
                continue
        else:
            # The authority ran into a path or an unrelated ":"; no userinfo.
            search = authority
            continue

        out.append(text[copied:authority])
        out.append(_MASK)
        _emit("userinfo")
        copied = end  # keep the "@"
        search = end + 1
    if not out:
        return text
    out.append(text[copied:])
    return "".join(out)


#: Shape of a plain HTML section anchor: ``section-2``, ``/dashboard/settings``,
#: ``/users/42?tab=security``. Lowercase identifiers and route paths are what
#: anchors actually look like, and preserving them keeps a cassette readable.
_ANCHOR_SHAPE: re.Pattern[str] = re.compile(r"^/?[a-z0-9][a-z0-9._~\-/]*$")


def _is_anchor_fragment(fragment: str) -> bool:
    """Whether a ``#`` component is a navigational anchor rather than a payload.

    Only used for URL-shaped runs. ``issue #42 fixed`` keeps its ``42`` because
    that run has no ``://`` and no ``?`` -- it is prose, not a URL. Inside a real
    URL the fragment is not sent to the server, so anything opaque there is
    hidden data, not routing: a client that puts a credential in a fragment
    (OAuth implicit flow, some login systems) puts it nowhere else.
    """
    return bool(_ANCHOR_SHAPE.match(fragment))


#: Marker returned by :func:`_url_findings` for a userinfo credential. A string
#: rather than a tuple keeps the return type simple; callers that build a
#: human-readable finding render it as shown below.
_URL_USERINFO_MARKER = "URL userinfo credential"
#: Marker for an opaque URL fragment (``https://h/x#SECRETFRAG``).
_URL_OPAQUE_FRAGMENT_MARKER = "opaque URL fragment"


def _url_findings(text: str, *, _depth: int = 0) -> list[str]:
    """Parameter names in ``text`` that still carry an unredacted credential."""
    if _depth > _MAX_URL_DEPTH:
        return []
    found: list[str] = []
    pattern = re.compile(rf"[{_URL_CHARS}]+")
    for match in pattern.finditer(text):
        run = match.group(0)
        if _redact_userinfo_in_urls(run) != run:
            # `scheme://user:pw@host` has no query or fragment, so the parameter
            # scan below would walk straight past it -- and the same URL nested
            # in a parameter value arrives here as a decoded run with no '#'/'?'
            # of its own. Report it here so lint and scrub agree.
            # The marker is a credential *kind*, never the value.
            found.append(_URL_USERINFO_MARKER)
        if "?" not in run and "#" not in run:
            continue
        query = ""
        fragment = ""
        if "?" in run:
            _, _, query = run.partition("?")
            if "#" in query:
                query, _, fragment = query.partition("#")
        elif "#" in run:
            _, _, fragment = run.partition("#")

        if (
            fragment
            and "://" in run
            and not _is_anchor_fragment(fragment)
            and "=" not in fragment
            and fragment != _MASK
        ):
            # Same rule as the scrubber: an opaque fragment inside a real URL is a
            # credential carrier. Reporting it here keeps `lint` from calling a
            # cassette clean that `scrub` would still change.
            found.append(_URL_OPAQUE_FRAGMENT_MARKER)
        for part in (query, fragment):
            if not part:
                continue
            for piece in _split_params(part):
                name, sep, value = piece.partition("=")
                if not sep or not value:
                    continue
                decoded_name = _percent_decode_name(name)
                if _is_sensitive_param(decoded_name) and value != _MASK:
                    found.append(decoded_name)
                else:
                    layers = [value, *_decode_layers(value)]
                    decoded_layer = next(
                        (layer for layer in layers if _looks_like_url(layer)), None
                    )
                    if decoded_layer is not None:
                        found.extend(_url_findings(decoded_layer, _depth=_depth + 1))
    return found


def _unique_key(candidate: str, used: set[str]) -> str:
    """Return ``candidate``, suffixing it if masking made two keys collide.

    Two distinct entries must stay two entries. Dropping one to avoid the
    collision would lose recorded data; silently overwriting would make replay
    depend on dict ordering.
    """
    if candidate not in used:
        used.add(candidate)
        return candidate
    index = 2
    while f"{candidate}#{index}" in used:
        index += 1
    renamed = f"{candidate}#{index}"
    used.add(renamed)
    return renamed


def _describe_match(match: str) -> str:
    """Name the credential *kind* without revealing any of its value."""
    for prefix in _KNOWN_ISSUER_PREFIXES:
        if match.startswith(prefix):
            return f"credential with issuer prefix {prefix!r}"
    if "@" in match:
        return "email-address-shaped key"
    return "credential-shaped key"


def _dedupe(items: list[Transformation]) -> list[Transformation]:
    """Collapse repeated (kind, path) transformations, preserving first order.

    The sanitiser is applied in layers (whole-run, then nested, then again after
    decoding), so the same credential can be reported more than once for the same
    location. The replay-identity decision needs the *set* of kinds per location,
    not a count, and a stable order makes the metadata testable.
    """
    seen: set[tuple[str, str]] = set()
    out: list[Transformation] = []
    for item in items:
        token = (item.kind, item.path)
        if token in seen:
            continue
        seen.add(token)
        out.append(item)
    return out


# ---------------------------------------------------------------------------
# HTTP Basic credentials
# ---------------------------------------------------------------------------
#
# ``Authorization: Basic <b64>`` is a *credential shape*, not a vendor prefix, so
# no pattern in PREFIX_PATTERNS sees it: the payload is arbitrary base64 and the
# only signal is that it decodes to ``user:password``. The audited commit had no
# detector at all, and a dict value under a recognised header name was the only
# shape that got masked.
#
# The detector is deliberately narrow, because base64 is everywhere. A candidate
# is a credential only when *all* of these hold:
#
#   * it follows the ``Basic`` scheme token (any casing), which is what makes a
#     bare base64 blob — a hash, a digest, an id — not a match;
#   * the payload is valid, correctly padded base64 in the standard alphabet
#     (URL-safe ``-_`` is accepted too, since some clients emit it);
#   * it decodes to valid UTF-8 containing exactly one ``:`` separating a non-empty
#     username from a password (which itself may be empty — ``user:`` is legal);
#   * the payload is long enough not to be a coincidental decode of a short word.
#
# Prose keeps the word ``Basic`` and a hash keeps its bytes; neither decodes to
# a well-formed ``user:password`` pair.

#: A ``Basic`` credential payload. The length floor used to be 8, which excluded
#: every real credential shorter than about five bytes: base64 of ``u:p`` is
#: ``dTpw`` (4 chars) and matched nothing at all, so a valid credential reached
#: cassette storage unmasked. The floor is now the shortest string that can
#: encode ``x:y`` (4 chars, one quantum); validity is decided by decoding to a
#: ``user:password`` pair, not by length. Prose does not survive that test:
#: "plan", "auth", "here" and "data" all decode to non-UTF-8 bytes.
_BASIC_SCHEME = re.compile(r"(?i)\bbasic[ \t]+([A-Za-z0-9+/=_-]{4,})")

#: Longest Basic payload decoded for classification. Credentials are short; a
#: megabyte of base64 is an attachment, and decoding it would be a DoS vector.
_BASIC_MAX_PAYLOAD = 4096


def _decode_basic(payload: str) -> tuple[str, str] | None:
    """Return ``(username, password)`` when ``payload`` is a Basic credential.

    ``None`` for anything that is not a well-formed ``user:password`` pair: an
    arbitrary base64 string, a hash, truncated data, or non-UTF-8 bytes.
    """
    import base64
    import binascii

    if len(payload) > _BASIC_MAX_PAYLOAD:
        return None
    # Padding variants permitted by RFC 4648 §3.2: tolerate a missing '=' tail,
    # which several clients emit, but not malformed interior padding.
    candidate = payload.replace("-", "+").replace("_", "/")
    padding = (-len(candidate)) % 4
    if padding:
        candidate += "=" * padding
    try:
        raw = base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\x00" in decoded or "\n" in decoded or "\r" in decoded:
        return None
    username, sep, password = decoded.partition(":")
    if not sep or not username:
        return None
    # A "decoded credential" whose password is empty still counts (`user:`), but a
    # value with extra colons is a password containing them — which is allowed and
    # does not make it invalid.
    return username, password


def _basic_credentials_in(text: str) -> list[str]:
    """``user:password`` payloads carried by ``Basic`` in ``text``, if any."""
    found: list[str] = []
    for match in _BASIC_SCHEME.finditer(text):
        if _decode_basic(match.group(1)) is not None:
            found.append(match.group(0))
    return found


def _mask_basic_credentials(text: str) -> str:
    """Replace a well-formed ``Basic`` credential with the mask.

    The scheme token is kept so the record still shows that authentication
    happened; only the payload is removed.
    """

    def replace(match: re.Match[str]) -> str:
        if _decode_basic(match.group(1)) is None:
            return match.group(0)
        _emit("basic")
        scheme = match.group(0)[: match.start(1) - match.start(0)]
        return f"{scheme}{_MASK}"

    return _BASIC_SCHEME.sub(replace, text)


def _rule_kind(pattern: re.Pattern[str] | None) -> str:
    """Label a compiled rule: ``pattern_url``, ``pii`` or ``pattern_prefix``.

    PII rules must not be reported as credential evidence: masking an email
    address is not a reason to demand a replay key for every cassette, and a
    classifier that refuses everything gets switched off. Detection is by
    pattern-source identity against the public :data:`PII_PATTERNS` table, so a
    PII rule added there is classified automatically.
    """
    if pattern is None:  # pragma: no cover - defensive
        return "pattern_prefix"
    if _is_url_rule(pattern):
        return "pattern_url"
    if pattern.pattern in PII_PATTERNS:
        return "pii"
    return "pattern_prefix"


def _is_url_rule(pattern: re.Pattern[str] | None) -> bool:
    """Whether a compiled rule is the URL-credentials rule.

    Needed only to label a transformation; the masking behaviour is identical.
    The URL rule is the one whose pattern text carries the ``://`` authority
    lookbehind (see ``Redactor.__init__``).
    """
    return pattern is not None and "://" in pattern.pattern and ")[^:" in pattern.pattern


class Redactor:
    """Applies key-based masking and regular-expression scrubbing.

    The same rules are applied to request and response bodies before they are
    written to disk, and again when a cassette is read (defence in depth for
    cassettes committed before a rule was added).
    """

    def __init__(
        self,
        patterns: tuple[str, ...],
        *,
        entropy: bool = False,
        mask_pii: bool = True,
        sanitize_urls: bool = True,
    ) -> None:
        self._sanitize_urls = sanitize_urls
        self._mask_pii = mask_pii
        self._entropy = entropy
        self._rules: list[_Rule] = []
        self._url_rule: re.Pattern[str] | None = None
        for raw in patterns:
            compiled = re.compile(raw)
            if "://)[^:" in raw:  # the URL-credentials rule, which needs a custom mask
                self._url_rule = compiled
                continue
            if not mask_pii and raw in PII_PATTERNS:
                continue
            if raw.startswith(r"(?<!\d)(?:\d{4}"):
                validator: Callable[[str, re.Match[str]], bool] = _card_ok
            elif "(?:\\+\\|00)" in raw:
                validator = _phone_ok
            else:
                validator = _always
            self._rules.append((compiled, validator))

    # -- metadata API ----------------------------------------------------
    def redact_with_metadata(self, value: object) -> tuple[object, list[Transformation]]:
        """Redact ``value`` and report every credential substitution performed.

        This is the primitive A-4.4-02 is built on. The returned list is *evidence
        of removal*, not evidence of safety: a value that produced no
        transformations may still have been unsafe when it was recorded by an
        older build. Callers must treat an empty list as "unknown", never as
        "clean" — see ``tapewright.transforms.classify``.
        """
        with _collecting() as sink:
            redacted = self.value(value)
            return redacted, _dedupe(sink.items)

    def text_with_metadata(self, value: str) -> tuple[str, list[Transformation]]:
        """The string-leaf counterpart of :meth:`redact_with_metadata`."""
        with _collecting() as sink:
            out = self.text(value)
            return out, _dedupe(sink.items)

    def text(self, value: str) -> str:
        # URL credentials first: they are inside the string, not under a key, and
        # the generic patterns cannot see them.
        if self._sanitize_urls:
            value = _sanitize_replacement_url(value)[0]
            # A request identity stores the *query string* on its own, without a
            # scheme or host to anchor the URL scan. `?api_key=...` and
            # `api_key=...` therefore have to be scanned in their bare form too,
            # or the stored envelope would carry the credential the identity model
            # deliberately keeps out of the digest.
            value = _sanitize_bare_query(value)
        value = _mask_basic_credentials(value)
        value = _redact_userinfo_in_urls(value)
        for pattern, validator in self._rules:
            value = pattern.sub(self._masker(validator, pattern), value)
        if self._entropy:
            value = self._mask_high_entropy(value)
        return value

    @staticmethod
    def _masker(
        validator: Callable[[str, re.Match[str]], bool],
        pattern: re.Pattern[str] | None = None,
    ) -> Callable[[re.Match[str]], str]:
        kind = _rule_kind(pattern)

        def replace(match: re.Match[str]) -> str:
            text = match.group(0)
            if not validator(text, match):
                return text
            # Report which family of rule fired. A URL-credential rule and a
            # vendor-prefix rule are both credential evidence; PII is neither.
            # `tapewright.transforms.classify` consumes the distinction, and the
            # mutation gate targets each family separately.
            _emit(kind, credential=(kind != "pii"))
            return _MASK

        return replace

    def value(self, value: object, _path: str = "") -> object:
        """Recursively mask sensitive keys and scrub string leaves.

        Both halves of a mapping matter. A secret can arrive as a *value* under
        an innocuous key, or as a *key* itself -- ``{"sk-proj-...": 1}``,
        ``{"https://user:pw@host/x": 1}``, ``{"user@example.com": [...]}``.
        Redacting only values left the second shape intact through recording,
        ``lint`` and ``scrub``, so a credential-bearing key survived every
        advertised check.

        The two shapes need *different* treatment, which is the distinction N1
        was missing:

        * a **field name** (``api_key``) is kept and its value masked — renaming
          it would destroy the record's meaning;
        * a **credential-bearing key** (``https://h/x?api_key=v``) is masked
          *wholesale* — keeping it because it ends in a credential-sounding word
          leaves the secret in plain text, and partially masking it would still
          reveal the host and the credential's shape.
        """
        if isinstance(value, dict):
            out: dict[str, object] = {}
            # Keys can collide after masking (`?api_key=a` and `?api_key=b` both
            # become the same shape). Renaming must not silently drop entries.
            used: set[str] = set()
            for key, item in value.items():
                if isinstance(key, str) and _is_sensitive_key(key):
                    out[_unique_key(key, used)] = _MASK
                    _emit("sensitive_key")
                elif isinstance(key, str):
                    # Partial redaction of a key still tells an attacker what
                    # shape the credential had and can leave pieces of it
                    # (`https://[REDACTED]@h/x` keeps the host). A key that
                    # carried a secret is replaced wholesale.
                    if self.key_findings(key):
                        safe_key = _MASK
                        _emit("key", credential=True)
                    else:
                        safe_key = self.text(key)
                    child = f"{_path}.{safe_key}" if _path else str(safe_key)
                    out[_unique_key(safe_key, used)] = self.value(item, child)
                else:
                    out[_unique_key(str(key), used)] = self.value(item, _path)
            return out
        if isinstance(value, list):
            return [self.value(item, f"{_path}[{index}]") for index, item in enumerate(value)]
        if isinstance(value, str):
            with _at_path(_path):
                return self.text(value)
        return value

    # -- optional entropy layer ------------------------------------------
    def _mask_high_entropy(self, value: str) -> str:
        """Mask long tokens that look machine-generated.

        Off by default: it will occasionally eat a commit hash or a base64 blob
        inside ordinary text, and redaction that is too aggressive gets switched
        off, which protects nothing. Enable with
        ``TAPEWRIGHT_REDACT_ENTROPY=1`` when recording against real customer data.
        """
        token_chars = rf"[A-Za-z0-9+/=_\-]{{{_ENTROPY_MIN_LEN},}}"
        return re.sub(token_chars, self._maybe_mask, value)

    def _maybe_mask(self, match: re.Match[str]) -> str:
        token = match.group(0)
        if _entropy_class_count(token) < 3:
            return token
        if _shannon_entropy(token) < 3.5:
            return token
        if re.fullmatch(r"[0-9a-fA-F]{32,64}", token) or re.fullmatch(r"[0-9a-fA-F\-]{36}", token):
            return token  # a hash or UUID is an id, not a secret
        # Not asserted to be a credential: the entropy layer is a heuristic, so
        # its transformations are reported as `credential=False` and the replay
        # policy treats them as "unknown" rather than "safe".
        _emit("entropy", credential=False)
        return _MASK

    # -- key scanning ----------------------------------------------------
    def key_findings(self, key: str) -> list[str]:
        """Describe secrets embedded in a mapping *key*, without echoing it.

        A dict key is a string like any other, so everything ``text`` would mask
        in a value can also appear in a key. The finding deliberately returns a
        description ("github token", "URL credential") rather than the match: the
        key *is* the secret, so quoting it would leak the very value the report
        exists to flag.
        """
        if not isinstance(key, str) or not key:
            return []
        descriptions: list[str] = []
        for pattern, validator in self._rules:
            for match in pattern.finditer(key):
                if validator(match.group(0), match):
                    descriptions.append(_describe_match(match.group(0)))
                    break
        if self._sanitize_urls:
            if _redact_userinfo_in_urls(key) != key:
                # `user:pass@host` is a credential too, and it sits before the
                # query string where the parameter scan never looks.
                descriptions.append("URL userinfo credential")
            names = _url_findings(key)
            descriptions.extend(f"sensitive query parameter {name}" for name in names)
        if _basic_credentials_in(key):
            descriptions.append("HTTP Basic credential")
        descriptions.extend(_embedded_assignment_findings(key))
        return descriptions

    def _safe_key_label(self, key: str) -> str:
        """A key rendered safe for use inside a finding path."""
        return "<redacted-key>" if self.key_findings(key) else key

    # -- audit -----------------------------------------------------------
    def findings(self, value: object) -> list[Finding]:
        """Report what *would* be redacted, without changing the value.

        Lets `tapewright lint` tell a reviewer that a committed cassette still
        contains an email address or a key, even if a rule now covers it.
        """
        found: list[Finding] = []

        def walk(node: object, path: str) -> None:
            if isinstance(node, dict):
                for key, item in node.items():
                    label = (
                        f"{path}.{self._safe_key_label(key) if isinstance(key, str) else '<key>'}"
                    )
                    key_findings = self.key_findings(key) if isinstance(key, str) else []
                    for detail in key_findings:
                        # The finding names what was found and where, never the
                        # key text itself: the key *is* the secret here.
                        found.append(Finding(f"secret in key at {path or 'body'} ({detail})", ""))
                    if isinstance(key, str) and _is_sensitive_key(key) and not _masked(item):
                        # An already-masked value is the desired end state, not a
                        # finding: `scrub` replaces the value and leaves the key,
                        # so treating the key alone as a finding would make a
                        # scrubbed file fail lint forever.
                        found.append(Finding(f"sensitive key {label}", _preview(str(item))))
                    elif not _masked(item):
                        walk(item, label)
            elif isinstance(node, list):
                for index, item in enumerate(node):
                    walk(item, f"{path}[{index}]")
            elif isinstance(node, str):
                for pattern, validator in self._rules:
                    for match in pattern.finditer(node):
                        if validator(match.group(0), match):
                            found.append(Finding(path or "body", _preview(match.group(0))))
                for _payload in _basic_credentials_in(node):
                    found.append(Finding(f"HTTP Basic credential at {path or 'body'}", "<basic>"))
                if self._sanitize_urls:
                    for name in _url_findings(node):
                        # The finding names the parameter, never its value.
                        if name in {_URL_USERINFO_MARKER, _URL_OPAQUE_FRAGMENT_MARKER}:
                            label = f"{name} at {path or 'body'}"
                        else:
                            label = f"sensitive query parameter {name} at {path or 'body'}"
                        found.append(Finding(label, "<URL credential>"))

        walk(value, "")
        return found


#: Issuer prefixes that vendors publish in their own documentation. Reporting one
#: identifies the credential type -- and therefore what to rotate -- without
#: revealing any part of the value. Longest first, so ``sk-proj-`` beats ``sk-``.
_KNOWN_ISSUER_PREFIXES: tuple[str, ...] = (
    "sk-proj-",
    "sk-svcacct-",
    "sk-admin-",
    "sk-ant-api03-",
    "sk-ant-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "xai-",
    "AKIA",
    "ASIA",
    "AIza",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "npm_",
    "hf_",
    "pypi-",
    "SG.",
)

#: Longest shape prefix that may be reported. A vendor prefix such as ``sk-proj-``
#: is a *published* property of the issuer, not part of the secret: it appears in
#: public documentation and identifies the credential's type. 12 is comfortably
#: above every real prefix we recognise and far below any useful secret length.
_MAX_SHAPE_PREFIX = 12


def _preview(value: str) -> str:
    """Describe a finding without revealing any part of the value.

    A scrub or lint report is pasted into CI logs, issues and chat. Printing even
    a few characters of a secret there publishes it, and for a short secret the
    leaked remainder is trivially brute-forced (a 7-character value reduced to its
    first two and last two leaves 36**3 candidates).

    0.2.1 tried to be helpful by showing ``ab***ef`` for values of 7..32 characters.
    That both leaked four characters and contradicted this docstring. The rule is
    now unconditional: **report length and, at most, a published issuer prefix.**
    Nothing derived from the value's interior ever appears.

    Distinguishing two findings is the report's job, and it does that with the
    JSON path and the match kind -- see :meth:`Redactor.findings`.
    """
    flat = value.replace("\n", " ")
    length = len(flat)
    shape = _shape(flat)
    if shape:
        return f"<{length} chars, {shape}>"
    return f"<{length} chars>"


def _masked(value: object) -> bool:
    """True when a value is already the redaction placeholder, at any depth.

    Deliberately an *exact* match on the whole string. ``scrub`` substitutes one
    match at a time, so a string can hold the placeholder *and* a second live
    credential ("[REDACTED] and also ghp_..."). Accepting any string that merely
    contains the marker let that case pass ``lint`` while ``scrub`` had already
    proven a secret was still present. Structures are masked only when every leaf
    under them is, so no sensitive value can sit behind a masked sibling.
    """
    if isinstance(value, str):
        return value.strip() == _MASK
    # Iterative and stack-safe: the recursive version overflowed on deep input
    # and produced a raw RecursionError out of `lint` (Phase 4.6). Semantics are
    # unchanged -- a structure is masked only when every leaf under it is, which
    # is what stops a live credential sitting behind a masked sibling.
    if isinstance(value, dict | list):
        stack: list[object] = list(value.values()) if isinstance(value, dict) else list(value)
        if not stack:
            return False
        while stack:
            node = stack.pop()
            if isinstance(node, str):
                if node.strip() != _MASK:
                    return False
            elif isinstance(node, dict):
                if not node:
                    return False
                stack.extend(node.values())
            elif isinstance(node, list):
                if not node:
                    return False
                stack.extend(node)
            else:
                return False
        return True
    return False


def _shape(value: str) -> str:
    """The published issuer prefix a value advertises, e.g. ``sk-proj-*``.

    Two sources, and nothing else:

    1. **A known issuer prefix**, matched literally. Vendors publish these
       (``sk-proj-``, ``ghp_``, ``xoxb-``, ``AIza``, ``AKIA``), so naming one
       reveals nothing about *this* credential while still telling a reader which
       system to rotate.
    Nothing is inferred from an unrecognised value. Vendors that publish a prefix
    are added to the table; anything else reports its length only.

    Returns an empty string when there is no such prefix; callers must treat that
    as "say nothing". There is deliberately no partial-value fallback: 0.2.1's
    ``ab***ef`` was both a four-character leak and a contradiction of its own
    docstring.
    """
    for prefix in _KNOWN_ISSUER_PREFIXES:
        if value.startswith(prefix) and len(value) > len(prefix):
            return f"{prefix}*"

    # No structural fallback. An earlier attempt inferred a prefix from the first
    # short segment, but a real value can look exactly like that: the string
    # ``first-line-of-a-secret`` yielded ``first-*``. Inferring a prefix from an
    # unknown value is guessing, and a guess that is wrong by one segment is a
    # leak. Only an issuer's published prefix is safe to name.
    return ""
