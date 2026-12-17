"""Turning redaction transformations into a replay-safety decision.

A-4.4-02 in one sentence: the library decided whether a recorded request was
ambiguous by looking at the *redacted output*, and a credential removed from
inside a URL leaves output that does not look redacted, so the decision was
"safe" and two tenants shared a cache key.

The fix has two halves.

1. ``Redactor.redact_with_metadata`` reports what it actually removed
   (``tapewright.redact.Transformation``). That is *evidence*, and it is only
   available for a value being redacted right now.
2. This module decides what the evidence means for replay identity.

The three-valued result matters
-------------------------------
A cassette written by an old build, or a request whose redaction produced no
transformations because the rule set changed, is **unknown** — not **clean**. An
absence of evidence is not evidence of absence, and the previous design's central
error was treating "nothing to report" as "nothing to worry about". So the
classifier is deliberately asymmetric:

* a credential-bearing transformation whose value we removed → ``ambiguous``;
* a transformation we cannot classify (entropy heuristics, PII) → ``unknown``,
  and unknown is treated as ambiguous by the caller unless it can be cleared;
* no transformations at all on a leaf that redaction *did* change → ``unknown``
  (a rule fired through a path that did not record metadata).

PII is separated on purpose
---------------------------
Masking an email address or a phone number is not a credential and does not make
a request ambiguous — the surrounding text still identifies it, and refusing
every cassette that contains an email would make the key requirement permanent
and useless. ``rule: pii`` is therefore classified as *not* identity-affecting.
This is the one place where the "masked value" heuristic is still used, and it is
narrowed to the PII rules specifically rather than every rule.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .redact import PII_PATTERNS, Transformation


class Verdict(Enum):
    """What a set of transformations means for replay identity."""

    #: Nothing was removed, or only values that do not distinguish requests.
    CLEAN = "clean"
    #: A credential was removed from a value the cache key would otherwise cover,
    #: so two requests differing only in that credential collide.
    AMBIGUOUS = "ambiguous"
    #: Something was removed and this build cannot prove it was harmless.
    UNKNOWN = "unknown"

    @property
    def blocks_unkeyed(self) -> bool:
        """Whether an unkeyed recording must be refused.

        ``UNKNOWN`` blocks. That is the fail-closed direction and the whole point
        of the distinction: a caller who cannot demonstrate safety does not get
        the benefit of the doubt.
        """
        return self is not Verdict.CLEAN


#: Transformation kinds that are credential evidence and always affect identity.
CREDENTIAL_KINDS: frozenset[str] = frozenset(
    {
        "userinfo",
        "query",
        "fragment",
        "fragment_total",
        "sensitive_key",
        "pattern_prefix",
        "pattern_url",
        "key",
        "assignment",
        "basic",
    }
)

#: Kinds that are heuristics. They may be credentials; this build cannot say.
UNKNOWN_KINDS: frozenset[str] = frozenset({"entropy", "pii"})


@dataclass(frozen=True, slots=True)
class Analysis:
    """The classifier's output, with the reasons it reached them."""

    verdict: Verdict
    #: Human-readable reasons, safe to print: they name a kind and a path, never
    #: a value.
    reasons: tuple[str, ...]

    #: Paths (within the redacted structure) that carried a credential. Used to
    #: report *where* an ambiguity is, which is what `lint` shows a reviewer.
    paths: tuple[str, ...]

    def __bool__(self) -> bool:  # pragma: no cover - convenience only
        return self.verdict is not Verdict.CLEAN


def classify(
    transformations: list[Transformation] | tuple[Transformation, ...],
    *,
    changed: bool = True,
) -> Analysis:
    """Decide whether ``transformations`` make the request ambiguous for replay.

    ``changed`` is whether the redacted value differs from the original. It is
    used for one specific case: the value changed but nothing was reported, which
    means a rule fired through a path that does not record metadata. Treating
    that as ``CLEAN`` would reintroduce the original defect for exactly the rules
    someone adds later, so it is ``UNKNOWN``.
    """
    reasons: list[str] = []
    paths: list[str] = []
    verdict = Verdict.CLEAN

    for item in transformations:
        location = item.path or "body"
        if not item.credential:
            # Non-credential transformations are PII or entropy heuristics.
            if item.kind in UNKNOWN_KINDS:
                if item.kind == "pii":
                    continue
                verdict = _worse(verdict, Verdict.UNKNOWN)
                reasons.append(f"{item.kind} heuristic fired at {location}")
            continue
        if item.kind in CREDENTIAL_KINDS:
            verdict = _worse(verdict, Verdict.AMBIGUOUS)
            paths.append(item.path)
            reasons.append(f"{item.kind} credential removed at {location}")
        else:  # pragma: no cover - forwards compatibility
            verdict = _worse(verdict, Verdict.UNKNOWN)
            reasons.append(f"unclassified {item.kind} transformation at {location}")

    if verdict is Verdict.CLEAN and changed and not transformations:
        verdict = Verdict.UNKNOWN
        reasons.append("value changed but no transformation was reported")

    return Analysis(verdict=verdict, reasons=tuple(reasons), paths=tuple(dict.fromkeys(paths)))


def _worse(left: Verdict, right: Verdict) -> Verdict:
    """Combine two verdicts, keeping the more severe.

    ``AMBIGUOUS`` outranks ``UNKNOWN``: a positive identification is actionable
    and nameable, while unknown is a gap. Both block, so the ordering only
    affects what the report says.
    """
    order = {Verdict.CLEAN: 0, Verdict.UNKNOWN: 1, Verdict.AMBIGUOUS: 2}
    return left if order[left] >= order[right] else right


#: Patterns that identify PII specifically. Rebuilt from the public table so this
#: module and the redactor cannot drift; a PII rule that is added there becomes
#: non-identity-affecting here automatically.
_PII_SOURCES: tuple[str, ...] = tuple(PII_PATTERNS)


def is_pii_rule(pattern_text: str) -> bool:
    """Whether a rule's pattern text belongs to the PII vocabulary."""
    return pattern_text in _PII_SOURCES


def describe_paths(paths: tuple[str, ...]) -> str:
    """Render affected paths for a report without echoing any value."""
    if not paths:
        return "the request"
    return ", ".join(paths[:3]) + (" …" if len(paths) > 3 else "")


def looks_like_credential(value: Any) -> bool:
    """Whether a *stored* value carries a mask where a credential used to be.

    Used for legacy cassettes, where no metadata exists. This is a heuristic on
    serialized data and is therefore only ever used to *raise* a finding, never
    to clear one.
    """
    if isinstance(value, str):
        return "[REDACTED]" in value
    if isinstance(value, dict):
        return any(looks_like_credential(item) for item in value.values())
    if isinstance(value, list):
        return any(looks_like_credential(item) for item in value)
    return False


__all__ = [
    "CREDENTIAL_KINDS",
    "UNKNOWN_KINDS",
    "Analysis",
    "Verdict",
    "classify",
    "describe_paths",
    "is_pii_rule",
    "looks_like_credential",
]
